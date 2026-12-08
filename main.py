"""
reclaim. (Lost & Found Detective) - FastAPI Application
"""

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import os
import secrets
import threading
from typing import Any, AsyncIterator, Awaitable, Callable, Optional

from fastapi import Body, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

import core.config as app_config
from core.security import (
    SlidingWindowRateLimiter,
    hash_token,
    is_timestamp_expired,
    sanitize_text,
    validate_email,
    validate_image_upload,
)
from db import database as db
from db.database import (
    Match,
    approve_manual_review_atomic,
    get_item_by_id,
    get_match_by_id,
    get_match_recovery_record,
    has_competing_active_claim,
    increment_match_failed_attempts,
    init_db,
    is_match_locked,
    list_audit_logs,
    list_matches_with_items,
    list_notifications_for_claim_tokens,
    list_open_items,
    list_staff_desk_matches,
    log_agent_event,
    mark_notification_read,
    record_manual_review_decision,
    redeem_match_pin_atomic,
    reset_all_tables,
    seed_demo_data,
    serialize_public_item,
    consume_verification_challenge_atomic,
)
from agents.orchestrator import OrchestratorAgent
from agents.recovery_agent import build_handoff_receipt, notify_match_parties


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

rate_limiter = SlidingWindowRateLimiter(
    max_attempts=app_config.VERIFY_RATE_LIMIT_ATTEMPTS,
    window_seconds=app_config.RATE_LIMIT_WINDOW_SECONDS,
    namespace="verify",
)
question_rate_limiter = SlidingWindowRateLimiter(
    max_attempts=app_config.QUESTIONS_RATE_LIMIT_ATTEMPTS,
    window_seconds=app_config.RATE_LIMIT_WINDOW_SECONDS,
    namespace="questions",
)
report_rate_limiter = SlidingWindowRateLimiter(
    max_attempts=app_config.REPORT_RATE_LIMIT_ATTEMPTS,
    window_seconds=app_config.RATE_LIMIT_WINDOW_SECONDS,
    namespace="report",
)

_db_init_lock = threading.Lock()
_initialized_conn_fn: Any = None


class QuestionsRequest(BaseModel):
    """Optional request payload for verification challenge generation."""
    client_id: Optional[str] = None


class VerifyMatchRequest(BaseModel):
    """Typed request payload for submitting ownership verification answers."""
    claimant_answers: Optional[Any] = None
    client_id: Optional[str] = Field(default="anonymous", max_length=120)
    challenge_token: Optional[str] = Field(default="", max_length=512)


class RedeemPinRequest(BaseModel):
    """Typed request payload for staff recovery PIN redemption."""
    pin: Optional[str] = Field(default="", max_length=32)
    staff_id: Optional[str] = Field(default="security-desk", max_length=120)


class ManualReviewRequest(BaseModel):
    """Typed request payload for staff manual review approval or rejection."""
    decision: Optional[str] = Field(default="", max_length=32)
    audit_reason: Optional[str] = Field(default="", max_length=1000)
    staff_id: Optional[str] = Field(default="security-desk", max_length=120)


def _ensure_db_ready() -> None:
    """Thread-safe lazy DB initialization for serverless cold starts."""
    global _initialized_conn_fn
    if _initialized_conn_fn is db.get_connection:
        return
    with _db_init_lock:
        if _initialized_conn_fn is db.get_connection:
            return
        init_db()
        seed_demo_data()
        _initialized_conn_fn = db.get_connection


_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Ensure DB readiness on API requests and attach hardened security headers."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Initialize DB lazily for API calls and attach HTTP security headers."""
        if request.url.path.startswith("/api/"):
            _ensure_db_ready()
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = _CSP_POLICY
        return response


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize schema and seed baseline cases during application startup."""
    _ensure_db_ready()
    yield


app = FastAPI(
    title="reclaim.",
    description="Lost doesn't mean gone.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=app_config.ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Claim-Token",
        "X-Claim-Tokens",
        "X-Recovery-Token",
        "X-Staff-Token",
        "X-Admin-Token",
    ],
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def _extract_bearer(authorization: Optional[str]) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    return None


def _client_key(request: Request) -> str:
    """
    Derive caller IP cleanly from trusted Vercel proxy headers or direct socket,
    ignoring arbitrary leftmost spoofed X-Forwarded-For entries.
    """
    vercel_ip = (request.headers.get("x-real-ip") or "").strip()
    if vercel_ip:
        return vercel_ip
    vercel_fwd = request.headers.get("x-vercel-forwarded-for", "")
    if vercel_fwd:
        hops = [h.strip() for h in vercel_fwd.split(",") if h.strip()]
        if hops:
            return hops[-1]
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        hops = [h.strip() for h in forwarded.split(",") if h.strip()]
        if hops:
            return hops[-1]
    return (request.client.host if request.client else "") or "unknown"


def _require_admin_token(x_admin_token: Optional[str], authorization: Optional[str]) -> None:
    expected = (os.getenv("DEMO_ADMIN_TOKEN", "") or app_config.DEMO_ADMIN_TOKEN).strip()
    if not expected:
        raise HTTPException(
            status_code=403,
            detail="Administrative demo/reset endpoints are disabled unless DEMO_ADMIN_TOKEN is configured.",
        )
    provided = (x_admin_token or _extract_bearer(authorization) or "").strip()
    if not provided:
        raise HTTPException(status_code=401, detail="Admin token required.")
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid admin token.")


def _require_staff_token(x_staff_token: Optional[str], authorization: Optional[str]) -> None:
    expected = (os.getenv("STAFF_AUTH_TOKEN", "") or app_config.STAFF_AUTH_TOKEN).strip()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Staff redemption is unavailable until STAFF_AUTH_TOKEN is configured.",
        )
    provided = (x_staff_token or _extract_bearer(authorization) or "").strip()
    if not provided:
        raise HTTPException(status_code=401, detail="Staff authorization token required.")
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid staff authorization token.")


def _parse_claim_tokens(
    x_claim_token: Optional[str],
    x_claim_tokens: Optional[str],
    authorization: Optional[str] = None,
) -> list[str]:
    tokens: list[str] = []
    bearer = _extract_bearer(authorization)
    if bearer:
        tokens.append(bearer)
    if x_claim_token:
        tokens.append(x_claim_token.strip())
    if x_claim_tokens:
        tokens.extend([t.strip() for t in x_claim_tokens.split(",") if t.strip()])
    return list(dict.fromkeys(tokens))


def _require_claim_token_for_match(match_lost_item_id: str, claim_tokens: list[str]) -> str:
    """Strictly require a valid lost-report claim token for verification operations."""
    if not claim_tokens:
        raise HTTPException(
            status_code=401,
            detail="A valid lost-report claim token is required for ownership verification.",
        )

    lost_row = get_item_by_id(match_lost_item_id)
    if not lost_row:
        raise HTTPException(status_code=404, detail="Lost item not found")

    stored_token = (lost_row["claim_token"] or "").strip()
    if not stored_token:
        raise HTTPException(status_code=403, detail="Unauthorized: no claim token registered for this report.")

    for candidate in claim_tokens:
        if secrets.compare_digest(candidate, stored_token):
            return candidate

    raise HTTPException(status_code=403, detail="Unauthorized claim token for this match.")


def _load_verifiable_match_and_token(
    match_id: str,
    authorization: Optional[str],
    x_claim_token: Optional[str],
    x_claim_tokens: Optional[str],
    manual_review_detail: str,
    locked_detail: str,
) -> tuple[Match, str]:
    """Validate match state, competing claims, lockout, and claimant claim token."""
    match = get_match_by_id(match_id)
    if not match:
        raise HTTPException(status_code=404, detail="Match not found")

    if match.status in ("VERIFIED", "RECOVERED"):
        raise HTTPException(status_code=409, detail="This match has already been verified or recovered.")
    if match.status == "REJECTED":
        raise HTTPException(status_code=409, detail="This match has been closed.")
    if match.status == "MANUAL_REVIEW_REQUIRED":
        raise HTTPException(status_code=422, detail=manual_review_detail)
    if has_competing_active_claim(match_id, match.lost_item_id, match.found_item_id):
        raise HTTPException(
            status_code=409,
            detail="This item has already been claimed or recovered in another match.",
        )
    if is_match_locked(match_id):
        raise HTTPException(status_code=429, detail=locked_detail)

    tokens = _parse_claim_tokens(x_claim_token, x_claim_tokens, authorization)
    matched_claim_token = _require_claim_token_for_match(match.lost_item_id, tokens)
    return match, matched_claim_token


async def _read_optional_image(
    upload: Optional[UploadFile],
    error_prefix: str = "",
) -> tuple[Optional[bytes], Optional[str]]:
    """Read and validate an optional image upload via structural magic-byte checks."""
    if not upload or not upload.filename:
        return None, None
    content = await upload.read()
    if not content:
        return None, None
    try:
        mime_type = validate_image_upload(content_type=upload.content_type or "", data=content)
        return content, mime_type
    except ValueError as exc:
        detail = f"{error_prefix}{exc}" if error_prefix else str(exc)
        raise HTTPException(status_code=400, detail=detail) from exc


@app.api_route("/", methods=["GET", "HEAD"])
async def serve_homepage() -> FileResponse:
    """Serve the main single-page web interface."""
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.api_route("/health", methods=["GET", "HEAD"])
async def health_check() -> dict[str, str]:
    """Return service health and active database backend status."""
    return {
        "status": "healthy",
        "service": "lost-found-detective",
        "database": "postgresql" if db.is_postgres_url() else "sqlite",
    }


@app.get("/api/items")
async def get_items(report_type: Optional[str] = None) -> list[dict]:
    """
    Return public open items, strictly redacting private evidence, tokens,
    embeddings, handoff PINs, contact emails, and raw distinguishing marks.
    """
    items = list_open_items(report_type=report_type)
    return [item.model_dump() for item in items]


@app.get("/api/matches")
async def get_matches() -> list[dict]:
    """Return all matches enriched with public item summaries in a single batch."""
    return list_matches_with_items()


@app.get("/api/audit-logs")
async def get_audit_logs() -> list[dict]:
    """Return latest sanitized agent execution audit log entries."""
    logs = list_audit_logs()
    recent = logs[-app_config.AUDIT_LOGS_LIMIT:] if len(logs) > app_config.AUDIT_LOGS_LIMIT else logs
    return [entry.model_dump() for entry in recent]


@app.post("/api/reports")
async def create_report(
    request: Request,
    report_type: str = Form(...),
    description: str = Form(...),
    location_zone: str = Form(...),
    contact_email: str = Form(...),
    reported_at: Optional[str] = Form(None),
    confidential_evidence: Optional[str] = Form(None),
    image: Optional[UploadFile] = File(None),
    private_image: Optional[UploadFile] = File(None),
) -> dict:
    """
    Submit a new lost/found report, validate text and uploaded images, enforce
    rate limiting, and run the Orchestrator -> Intake -> Matcher pipeline.
    """
    client_ip = _client_key(request)
    if not report_rate_limiter.record_attempt(client_ip, "create_report"):
        raise HTTPException(
            status_code=429,
            detail="Too many report submissions from this client. Please wait before submitting again.",
        )

    clean_type = sanitize_text(report_type).upper()
    clean_desc = sanitize_text(description)
    clean_zone = sanitize_text(location_zone, max_len=120)
    try:
        clean_email = validate_email(sanitize_text(contact_email, max_len=254))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    reported_at_clean = sanitize_text(reported_at, max_len=64) if reported_at else None
    conf_clean = sanitize_text(confidential_evidence, max_len=1000) if confidential_evidence else None

    if clean_type not in ("LOST", "FOUND"):
        raise HTTPException(status_code=400, detail=f"Invalid report_type: {clean_type}. Must be 'LOST' or 'FOUND'")
    if not clean_desc or len(clean_desc) < 5:
        raise HTTPException(status_code=400, detail="A description of at least 5 characters is required.")
    if not clean_zone:
        raise HTTPException(status_code=400, detail="Location zone is required.")

    image_bytes, mime_type = await _read_optional_image(image)
    private_image_bytes, private_mime_type = await _read_optional_image(
        private_image,
        error_prefix="Private evidence photo invalid: ",
    )

    orchestrator = OrchestratorAgent()
    result = await orchestrator.process_new_report(
        report_type=clean_type,
        description=clean_desc,
        location_zone=clean_zone,
        contact_email=clean_email,
        image_bytes=image_bytes,
        mime_type=mime_type,
        reported_at=reported_at_clean,
        confidential_evidence=conf_clean,
        private_image_bytes=private_image_bytes,
        private_mime_type=private_mime_type,
    )

    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])

    item = result["item"]
    public_item = serialize_public_item({
        "id": item["id"],
        "report_type": item["report_type"],
        "item_name": item["item_name"],
        "category": item["category"],
        "brand": item["brand"],
        "primary_color": item["primary_color"],
        "distinguishing_marks": "",
        "public_summary": item["public_summary"],
        "location_zone": item["location_zone"],
        "reported_at": item["reported_at"],
        "image_b64": item.get("image_b64"),
        "status": "OPEN",
    })

    return {
        "item": public_item,
        "claim_token": result["claim_token"],
        "matches": result.get("matches", []),
        "trace": result.get("trace", []),
    }


@app.post("/api/matches/{match_id}/questions")
async def get_verification_questions(
    match_id: str,
    request: Request,
    body: Optional[QuestionsRequest] = Body(None),
    authorization: Optional[str] = Header(None),
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict:
    """
    Generate and persist 3 privacy-safe verification questions from private finder clues.
    Requires a valid lost-report claim token and rate-limits challenge creation.
    """
    _ = body
    _, matched_claim_token = _load_verifiable_match_and_token(
        match_id=match_id,
        authorization=authorization,
        x_claim_token=x_claim_token,
        x_claim_tokens=x_claim_tokens,
        manual_review_detail="Insufficient private finder evidence for automated questions. Manual desk review required.",
        locked_detail="Verification locked due to repeated failed attempts.",
    )

    client_ip = _client_key(request)
    rate_scope = f"{client_ip}:{hash_token(matched_claim_token)[:12]}"
    if not question_rate_limiter.record_attempt(rate_scope, match_id):
        raise HTTPException(status_code=429, detail="Too many verification challenge requests. Please wait.")

    orchestrator = OrchestratorAgent()
    result = await orchestrator.generate_verification_challenge(match_id, matched_claim_token)
    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])

    return {
        "match_id": match_id,
        "questions": result["questions"],
        "challenge_token": result["challenge_token"],
        "challenge_expires_at": result["challenge_expires_at"],
        "trace": result.get("trace", []),
    }


@app.post("/api/matches/{match_id}/verify")
async def verify_match(
    match_id: str,
    request: Request,
    body: VerifyMatchRequest = Body(...),
    authorization: Optional[str] = Header(None),
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict:
    """
    Verify ownership against a match using a valid lost-report claim token and an
    active, claimant-bound, match-bound, single-use challenge_token.
    """
    _, matched_claim_token = _load_verifiable_match_and_token(
        match_id=match_id,
        authorization=authorization,
        x_claim_token=x_claim_token,
        x_claim_tokens=x_claim_tokens,
        manual_review_detail="Insufficient private finder evidence. This match requires manual staff review.",
        locked_detail="Verification for this match is locked due to repeated failed attempts.",
    )

    claimant_answers = body.claimant_answers
    challenge_token = (body.challenge_token or "").strip()

    if not challenge_token:
        raise HTTPException(status_code=401, detail="A valid challenge_token is required.")
    if not isinstance(claimant_answers, list) or len(claimant_answers) < 2:
        raise HTTPException(status_code=400, detail="Claimant answers must be provided for all verification questions.")

    # Derive rate-limit key strictly from trusted server IP & claim token hash (never spoofable body.client_id)
    rate_key = f"{_client_key(request)}:{hash_token(matched_claim_token)[:12]}"
    if not rate_limiter.is_allowed(rate_key, match_id):
        raise HTTPException(
            status_code=429,
            detail="Too many verification attempts. Please try again later.",
        )

    chal_status, chal_data, chal_err = consume_verification_challenge_atomic(
        match_id=match_id,
        challenge_token=challenge_token,
        claim_token_hash=hash_token(matched_claim_token),
    )
    if chal_status != 200:
        raise HTTPException(status_code=chal_status, detail=chal_err)

    if not rate_limiter.record_attempt(rate_key, match_id):
        raise HTTPException(
            status_code=429,
            detail="Too many verification attempts. Please try again later.",
        )

    sanitized_answers = [sanitize_text(str(ans), max_len=400) for ans in claimant_answers]

    orchestrator = OrchestratorAgent()
    result = await orchestrator.process_verification(
        match_id,
        sanitized_answers,
        questions=(chal_data or {}).get("questions"),
    )
    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])

    if not result.get("verified", False):
        increment_match_failed_attempts(
            match_id,
            max_total_attempts=app_config.MAX_FAILED_VERIFICATION_ATTEMPTS,
        )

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


@app.get("/api/matches/{match_id}/recovery")
async def get_match_recovery(
    match_id: str,
    authorization: Optional[str] = Header(None),
    x_recovery_token: Optional[str] = Header(None),
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict:
    """
    Retrieve handoff PIN and pickup instructions for a verified match when
    authorized by recovery_token or the lost item's claim_token.
    """
    provided_recovery = (x_recovery_token or _extract_bearer(authorization) or "").strip()
    claim_tokens = _parse_claim_tokens(x_claim_token, x_claim_tokens)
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

    found_item = rec.get("found_item") or {}
    return {
        "match_id": match_id,
        "handoff_pin": None if (pin_redeemed or expired) else found_item.get("handoff_pin"),
        "pin_expires_at": expires_at,
        "pin_redeemed": pin_redeemed,
        "pin_expired": expired,
        "pickup_desk": app_config.PICKUP_DESK,
        "status": match.get("status"),
    }


@app.post("/api/matches/{match_id}/redeem")
async def redeem_recovery_pin(
    match_id: str,
    body: RedeemPinRequest = Body(...),
    authorization: Optional[str] = Header(None),
    x_staff_token: Optional[str] = Header(None),
) -> dict:
    """
    Atomically redeem a verified match's single-use PIN as Security Desk staff
    and mark both items and the match as RECOVERED.
    """
    _require_staff_token(x_staff_token, authorization)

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

    lost_row = get_item_by_id(match["lost_item_id"])
    found_row = get_item_by_id(match["found_item_id"])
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

    return {
        "redeemed": True,
        "status": "RECOVERED",
        "match_id": match_id,
        "redeemed_at": redeemed_at,
        "redeemed_by": staff_id,
    }


@app.get("/api/staff/desk")
async def get_staff_desk(
    authorization: Optional[str] = Header(None),
    x_staff_token: Optional[str] = Header(None),
) -> dict:
    """Return authenticated Security Desk queue counts and sanitized match records."""
    _require_staff_token(x_staff_token, authorization)
    matches = list_staff_desk_matches()
    counts = {
        "pending": sum(1 for m in matches if m["status"] == "PENDING_VERIFICATION"),
        "manual_review": sum(1 for m in matches if m["status"] == "MANUAL_REVIEW_REQUIRED"),
        "verified": sum(1 for m in matches if m["status"] == "VERIFIED"),
        "recovered": sum(1 for m in matches if m["status"] == "RECOVERED"),
        "rejected": sum(1 for m in matches if m["status"] == "REJECTED"),
    }
    return {"matches": matches, "counts": counts}


@app.post("/api/matches/{match_id}/manual-review")
async def manual_review_match(
    match_id: str,
    body: ManualReviewRequest = Body(...),
    authorization: Optional[str] = Header(None),
    x_staff_token: Optional[str] = Header(None),
) -> dict:
    """
    Approve or reject insufficient-evidence or pending matches as authorized staff
    with a mandatory audit reason. Never auto-approves insufficient evidence.
    """
    _require_staff_token(x_staff_token, authorization)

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

    lost_row = get_item_by_id(match.lost_item_id)
    found_row = get_item_by_id(match.found_item_id)
    if not lost_row or not found_row:
        raise HTTPException(status_code=404, detail="Associated item record not found.")

    lost_item = dict(lost_row)
    found_item = dict(found_row)

    if decision == "APPROVE":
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


@app.get("/api/notifications")
async def get_notifications(
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> list[dict]:
    """Return in-app notifications scoped strictly to items owned by caller claim tokens."""
    tokens = _parse_claim_tokens(x_claim_token, x_claim_tokens)
    if not tokens:
        raise HTTPException(status_code=401, detail="Claim token required to fetch user notifications.")
    return list_notifications_for_claim_tokens(tokens)


@app.post("/api/notifications/{notification_id}/read")
async def read_notification(
    notification_id: str,
    x_claim_token: Optional[str] = Header(None),
    x_claim_tokens: Optional[str] = Header(None),
) -> dict[str, str]:
    """Mark a scoped notification as read when authorized by caller claim tokens."""
    tokens = _parse_claim_tokens(x_claim_token, x_claim_tokens)
    if not tokens:
        raise HTTPException(status_code=401, detail="Claim token required.")
    if not mark_notification_read(notification_id, tokens):
        raise HTTPException(status_code=404, detail="Notification not found or not authorized.")
    return {"status": "read", "id": notification_id}


@app.post("/api/demo/run")
async def run_demo(
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
) -> dict:
    """Run an end-to-end sample scenario matching the seeded MacBook Air M2 Sleeve."""
    _require_admin_token(x_admin_token, authorization)

    now = datetime.now(timezone.utc).isoformat()
    demo_desc = (
        "Found Silver MacBook Air M2 13-inch protective sleeve and MagSafe 3 charger "
        "left on a booth table near the Cafeteria coffee counter."
    )
    demo_conf = (
        "Small coding club sticker on the inner flap; "
        "67W dual USB-C adapter with blue tape on cable inside side pouch; "
        "custom engraving Vamshi 2024 on bottom of laptop."
    )

    orchestrator = OrchestratorAgent()
    result = await orchestrator.process_new_report(
        report_type="FOUND",
        description=demo_desc,
        location_zone="Cafeteria",
        contact_email="cafeteria.desk@campus.edu",
        image_bytes=None,
        mime_type=None,
        reported_at=now,
        confidential_evidence=demo_conf,
    )
    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])

    item = result["item"]
    public_item = serialize_public_item({
        "id": item["id"],
        "report_type": item["report_type"],
        "item_name": item["item_name"],
        "category": item["category"],
        "brand": item["brand"],
        "primary_color": item["primary_color"],
        "distinguishing_marks": "",
        "public_summary": item["public_summary"],
        "location_zone": item["location_zone"],
        "reported_at": item["reported_at"],
        "image_b64": item.get("image_b64"),
        "status": "OPEN",
    })

    return {
        "demo_scenario": "MacBook Air M2 Sleeve Recovery",
        "item": public_item,
        "claim_token": result["claim_token"],
        "matches": result.get("matches", []),
        "trace": result.get("trace", []),
    }


@app.post("/api/demo/reset")
async def reset_demo(
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
) -> dict[str, str]:
    """Reset the database back to the clean 4 baseline seeded campus cases."""
    _require_admin_token(x_admin_token, authorization)

    init_db()
    reset_all_tables()
    rate_limiter.clear()
    question_rate_limiter.clear()
    report_rate_limiter.clear()
    seed_demo_data()
    return {"status": "reset", "message": "Demo state reset to 4 baseline campus cases."}
