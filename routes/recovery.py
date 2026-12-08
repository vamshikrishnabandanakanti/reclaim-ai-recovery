"""
Routes for ownership verification, PIN recovery, staff desk triage, manual review, and notifications.
"""

from datetime import datetime, timedelta, timezone
import secrets
from typing import Any, Optional

from fastapi import APIRouter, Body, Header, HTTPException, Request

import core.config as app_config
from agents.orchestrator import OrchestratorAgent
from agents.recovery_agent import build_handoff_receipt, notify_match_parties
from core.security import hash_token, is_timestamp_expired, sanitize_text
from db.database import (
    approve_manual_review_atomic,
    consume_verification_challenge_atomic,
    get_item_by_id,
    get_match_by_id,
    get_match_recovery_record,
    increment_match_failed_attempts,
    list_notifications_for_claim_tokens,
    list_staff_desk_matches,
    log_agent_event,
    mark_notification_read,
    record_manual_review_decision,
    redeem_match_pin_atomic,
)
from routes.auth import (
    ManualReviewRequest,
    QuestionsRequest,
    RedeemPinRequest,
    VerifyMatchRequest,
    client_key,
    extract_bearer,
    load_verifiable_match_and_token,
    parse_claim_tokens,
    question_rate_limiter,
    rate_limiter,
    require_staff_token,
)


router = APIRouter(tags=["recovery"])


@router.post("/api/matches/{match_id}/questions")
async def get_verification_questions(
    match_id: str,
    request: Request,
    body: Optional[QuestionsRequest] = Body(None),
    authorization: Optional[str] = Header(None),
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict:
    """Generate and persist 3 privacy-safe verification questions from private finder clues."""
    _ = body
    _, matched_claim_token = load_verifiable_match_and_token(
        match_id=match_id,
        authorization=authorization,
        x_claim_token=x_claim_token,
        x_claim_tokens=x_claim_tokens,
        manual_review_detail="Insufficient private finder evidence for automated questions. Manual desk review required.",
        locked_detail="Verification locked due to repeated failed attempts.",
    )

    rate_scope = f"{client_key(request)}:{hash_token(matched_claim_token)[:12]}"
    if not question_rate_limiter.record_attempt(rate_scope, match_id):
        raise HTTPException(status_code=429, detail="Too many verification challenge requests. Please wait.")

    result = await OrchestratorAgent().generate_verification_challenge(match_id, matched_claim_token)
    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])

    return {
        "match_id": match_id,
        "questions": result["questions"],
        "challenge_token": result["challenge_token"],
        "challenge_expires_at": result["challenge_expires_at"],
        "trace": result.get("trace", []),
    }


@router.post("/api/matches/{match_id}/verify")
async def verify_match(
    match_id: str,
    request: Request,
    body: VerifyMatchRequest = Body(...),
    authorization: Optional[str] = Header(None),
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict:
    """Verify ownership against a match using claim token and single-use bound challenge token."""
    _, matched_claim_token = load_verifiable_match_and_token(
        match_id=match_id,
        authorization=authorization,
        x_claim_token=x_claim_token,
        x_claim_tokens=x_claim_tokens,
        manual_review_detail="Insufficient private finder evidence. This match requires manual staff review.",
        locked_detail="Verification for this match is locked due to repeated failed attempts.",
    )

    challenge_token = (body.challenge_token or "").strip()
    if not challenge_token:
        raise HTTPException(status_code=401, detail="A valid challenge_token is required.")
    if not isinstance(body.claimant_answers, list) or len(body.claimant_answers) < 2:
        raise HTTPException(status_code=400, detail="Claimant answers must be provided for all verification questions.")

    rate_key = f"{client_key(request)}:{hash_token(matched_claim_token)[:12]}"
    if not rate_limiter.is_allowed(rate_key, match_id):
        raise HTTPException(status_code=429, detail="Too many verification attempts. Please try again later.")

    chal_status, chal_data, chal_err = consume_verification_challenge_atomic(
        match_id=match_id,
        challenge_token=challenge_token,
        claim_token_hash=hash_token(matched_claim_token),
    )
    if chal_status != 200:
        raise HTTPException(status_code=chal_status, detail=chal_err)
    if not rate_limiter.record_attempt(rate_key, match_id):
        raise HTTPException(status_code=429, detail="Too many verification attempts. Please try again later.")

    sanitized_answers = [sanitize_text(str(ans), max_len=400) for ans in body.claimant_answers]
    result = await OrchestratorAgent().process_verification(
        match_id,
        sanitized_answers,
        questions=(chal_data or {}).get("questions"),
    )
    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])
    if not result.get("verified", False):
        increment_match_failed_attempts(match_id, max_total_attempts=app_config.MAX_FAILED_VERIFICATION_ATTEMPTS)

    response_data: dict[str, Any] = {
        "verified": result.get("verified", False),
        "score": result.get("score", 0),
        "audit_reason": result.get("audit_reason", ""),
        "questions": result.get("questions", []),
        "trace": result.get("trace", []),
    }
    if result.get("handoff"):
        response_data["handoff"] = result["handoff"]
    return response_data


@router.get("/api/matches/{match_id}/recovery")
async def get_match_recovery(
    match_id: str,
    authorization: Optional[str] = Header(None),
    x_recovery_token: Optional[str] = Header(None),
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict:
    """Retrieve handoff PIN and pickup instructions for a verified match."""
    provided_recovery = (x_recovery_token or extract_bearer(authorization) or "").strip()
    claim_tokens = parse_claim_tokens(x_claim_token, x_claim_tokens)
    if not provided_recovery and not claim_tokens:
        raise HTTPException(status_code=401, detail="Authorization token required to access recovery PIN.")

    rec = get_match_recovery_record(match_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Match not found")

    match = rec["match"]
    expected_recovery = (match.get("recovery_token") or "").strip()
    lost_claim_token = ((rec.get("lost_item") or {}).get("claim_token") or "").strip()
    authorized = bool(
        (provided_recovery and expected_recovery and secrets.compare_digest(provided_recovery, expected_recovery))
        or (lost_claim_token and any(secrets.compare_digest(t, lost_claim_token) for t in claim_tokens))
    )
    if not authorized:
        raise HTTPException(status_code=403, detail="Unauthorized access to recovery PIN.")
    if match.get("status") not in ("VERIFIED", "RECOVERED"):
        raise HTTPException(status_code=409, detail="Match has not completed ownership verification.")

    pin_redeemed = bool(match.get("pin_redeemed")) or match.get("status") == "RECOVERED"
    expires_at = match.get("pin_expires_at")
    expired = is_timestamp_expired(expires_at)
    return {
        "match_id": match_id,
        "handoff_pin": None if (pin_redeemed or expired) else (rec.get("found_item") or {}).get("handoff_pin"),
        "pin_expires_at": expires_at,
        "pin_redeemed": pin_redeemed,
        "pin_expired": expired,
        "pickup_desk": app_config.PICKUP_DESK,
        "status": match.get("status"),
    }


@router.post("/api/matches/{match_id}/redeem")
async def redeem_recovery_pin(
    match_id: str,
    body: RedeemPinRequest = Body(...),
    authorization: Optional[str] = Header(None),
    x_staff_token: Optional[str] = Header(None),
) -> dict:
    """Atomically redeem a verified match's single-use PIN and mark items RECOVERED."""
    require_staff_token(x_staff_token, authorization)

    submitted_pin = sanitize_text(str(body.pin or "")).strip()
    staff_id = sanitize_text(str(body.staff_id or "security-desk")).strip() or "security-desk"
    if not submitted_pin:
        raise HTTPException(status_code=400, detail="6-digit recovery PIN is required.")

    rec = get_match_recovery_record(match_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Match not found")

    match = rec["match"]
    if match.get("status") == "RECOVERED" or match.get("pin_redeemed"):
        raise HTTPException(status_code=409, detail="Recovery PIN has already been redeemed.")
    if match.get("status") != "VERIFIED":
        raise HTTPException(status_code=409, detail="Match is not verified for PIN redemption.")
    if is_timestamp_expired(match.get("pin_expires_at")):
        raise HTTPException(status_code=410, detail="Recovery PIN has expired.")

    expected_pin = ((rec.get("found_item") or {}).get("handoff_pin") or "").strip()
    if not expected_pin or not secrets.compare_digest(submitted_pin, expected_pin):
        raise HTTPException(status_code=403, detail="Invalid recovery PIN.")

    redeemed_at = redeem_match_pin_atomic(match_id, staff_id)
    if not redeemed_at:
        raise HTTPException(status_code=409, detail="Recovery PIN has already been redeemed.")

    lost_row, found_row = get_item_by_id(match["lost_item_id"]), get_item_by_id(match["found_item_id"])
    lost_dict = dict(lost_row) if lost_row else None
    found_dict = dict(found_row) if found_row else None
    notify_match_parties(
        lost_item=lost_dict,
        found_item=found_dict,
        match_id=match_id,
        lost_title="Recovery completed",
        lost_message=f"Physical handover confirmed for '{lost_dict['item_name']}' at the Security Desk." if lost_dict else "",
        found_title="Item returned to owner",
        found_message=f"Your found report '{found_dict['item_name']}' has been marked RECOVERED after PIN redemption." if found_dict else "",
    )
    log_agent_event(match_id, "RecoveryAgent", "redeem_pin", 1, status="SUCCESS", detail="PIN redeemed atomically; handover confirmed")
    log_agent_event(match_id, "OrchestratorAgent", "complete_recovery", 1, status="SUCCESS", detail="Match and items marked RECOVERED")
    return {"redeemed": True, "status": "RECOVERED", "match_id": match_id, "redeemed_at": redeemed_at, "redeemed_by": staff_id}


@router.get("/api/staff/desk")
async def get_staff_desk(
    authorization: Optional[str] = Header(None),
    x_staff_token: Optional[str] = Header(None),
) -> dict:
    """Return authenticated Security Desk queue counts and sanitized match records."""
    require_staff_token(x_staff_token, authorization)
    matches = list_staff_desk_matches()
    counts = {
        "pending": sum(1 for m in matches if m["status"] == "PENDING_VERIFICATION"),
        "manual_review": sum(1 for m in matches if m["status"] == "MANUAL_REVIEW_REQUIRED"),
        "verified": sum(1 for m in matches if m["status"] == "VERIFIED"),
        "recovered": sum(1 for m in matches if m["status"] == "RECOVERED"),
        "rejected": sum(1 for m in matches if m["status"] == "REJECTED"),
    }
    return {"matches": matches, "counts": counts}


def _handle_manual_approve(match_id: str, audit_reason: str, staff_id: str, lost_item: dict, found_item: dict) -> dict:
    """Execute atomic staff manual approval, issue handoff PIN, and notify both parties."""
    handoff_pin = str(secrets.randbelow(900000) + 100000)
    recovery_token = secrets.token_urlsafe(24)
    pin_expires_at = (datetime.now(timezone.utc) + timedelta(hours=app_config.PIN_TTL_HOURS)).isoformat()

    app_status, reviewed_at, app_err = approve_manual_review_atomic(
        match_id=match_id,
        audit_reason=audit_reason,
        staff_id=staff_id,
        handoff_pin=handoff_pin,
        recovery_token=recovery_token,
        pin_expires_at=pin_expires_at,
    )
    if app_status != 200:
        raise HTTPException(status_code=app_status, detail=app_err)

    dispatched = notify_match_parties(
        lost_item=lost_item,
        found_item=found_item,
        match_id=match_id,
        lost_title="Manual review approved — ready for pickup",
        lost_message=f"Security Desk approved claim for '{lost_item['item_name']}'. Check your recovery receipt for pickup PIN.",
        found_title="Manual review approved",
        found_message=f"Security Desk approved claimant verification for '{found_item['item_name']}'.",
    )
    handoff = build_handoff_receipt(
        match_id=match_id,
        handoff_pin=handoff_pin,
        recovery_token=recovery_token,
        pin_expires_at=pin_expires_at,
        notification_dispatched=dispatched,
    )
    log_agent_event(match_id, "VerificationAgent", "manual_review_approve", 1, status="SUCCESS", detail=f"Approved by {staff_id}")
    log_agent_event(match_id, "RecoveryAgent", "initiate_handoff", 1, status="SUCCESS", detail="Issued PIN after manual staff approval")
    log_agent_event(match_id, "OrchestratorAgent", "complete_manual_review", 1, status="SUCCESS", detail="Manual review approved")
    return {
        "match_id": match_id,
        "decision": "APPROVE",
        "status": "VERIFIED",
        "reviewed_by": staff_id,
        "reviewed_at": reviewed_at,
        "audit_reason": audit_reason,
        "handoff": handoff,
    }


def _handle_manual_reject(match_id: str, audit_reason: str, staff_id: str, lost_item: dict, found_item: dict) -> dict:
    """Execute guarded staff manual rejection and notify both parties."""
    reviewed_at = record_manual_review_decision(match_id, "REJECTED", audit_reason, staff_id)
    if not reviewed_at:
        raise HTTPException(
            status_code=409,
            detail="Match status changed concurrently and is no longer eligible for manual rejection.",
        )
    notify_match_parties(
        lost_item=lost_item,
        found_item=found_item,
        match_id=match_id,
        lost_title="Manual review rejected",
        lost_message=f"Security Desk declined match claim for '{lost_item['item_name']}': {audit_reason}",
        found_title="Match claim declined",
        found_message=f"Security Desk declined a claim on '{found_item['item_name']}'. Item remains open for valid owner.",
    )
    log_agent_event(match_id, "VerificationAgent", "manual_review_reject", 1, status="FAILED", detail=f"Rejected by {staff_id}")
    log_agent_event(match_id, "OrchestratorAgent", "complete_manual_review", 1, status="SUCCESS", detail="Manual review rejected")
    return {
        "match_id": match_id,
        "decision": "REJECT",
        "status": "REJECTED",
        "reviewed_by": staff_id,
        "reviewed_at": reviewed_at,
        "audit_reason": audit_reason,
    }


@router.post("/api/matches/{match_id}/manual-review")
async def manual_review_match(
    match_id: str,
    body: ManualReviewRequest = Body(...),
    authorization: Optional[str] = Header(None),
    x_staff_token: Optional[str] = Header(None),
) -> dict:
    """Approve or reject manual-review or pending matches as authorized staff with mandatory audit reason."""
    require_staff_token(x_staff_token, authorization)

    decision = sanitize_text(str(body.decision or "")).upper().strip()
    audit_reason = sanitize_text(str(body.audit_reason or ""), max_len=500).strip()
    staff_id = sanitize_text(str(body.staff_id or "security-desk")).strip() or "security-desk"
    if decision not in ("APPROVE", "REJECT"):
        raise HTTPException(status_code=400, detail="Decision must be 'APPROVE' or 'REJECT'.")
    if len(audit_reason) < 5:
        raise HTTPException(status_code=400, detail="A mandatory audit reason (at least 5 characters) is required.")

    match = get_match_by_id(match_id)
    if not match:
        raise HTTPException(status_code=404, detail="Match not found")
    if match.status not in ("MANUAL_REVIEW_REQUIRED", "PENDING_VERIFICATION"):
        raise HTTPException(status_code=409, detail=f"Cannot manually review match in status '{match.status}'.")

    lost_row, found_row = get_item_by_id(match.lost_item_id), get_item_by_id(match.found_item_id)
    if not lost_row or not found_row:
        raise HTTPException(status_code=404, detail="Associated item record not found.")

    handler = _handle_manual_approve if decision == "APPROVE" else _handle_manual_reject
    return handler(match_id, audit_reason, staff_id, dict(lost_row), dict(found_row))


@router.get("/api/notifications")
async def get_notifications(
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> list[dict]:
    """Return in-app notifications scoped strictly to items owned by caller claim tokens."""
    tokens = parse_claim_tokens(x_claim_token, x_claim_tokens)
    if not tokens:
        raise HTTPException(status_code=401, detail="Claim token required to fetch user notifications.")
    return list_notifications_for_claim_tokens(tokens)


@router.post("/api/notifications/{notification_id}/read")
async def read_notification(
    notification_id: str,
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict[str, str]:
    """Mark a scoped notification as read when authorized by caller claim tokens."""
    tokens = parse_claim_tokens(x_claim_token, x_claim_tokens)
    if not tokens:
        raise HTTPException(status_code=401, detail="Claim token required.")
    if not mark_notification_read(notification_id, tokens):
        raise HTTPException(status_code=404, detail="Notification not found or not authorized.")
    return {"status": "read", "id": notification_id}
