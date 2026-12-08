"""
Shared API request schemas, persistent rate limiters, client-IP derivation, and auth helpers.
"""

import os
import secrets
from typing import Any, Optional

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field

import core.config as app_config
from core.security import SlidingWindowRateLimiter
from db.database import (
    Match,
    get_item_by_id,
    get_match_by_id,
    has_competing_active_claim,
    is_match_locked,
)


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


def extract_bearer(authorization: Optional[str]) -> Optional[str]:
    """Extract Bearer token from an Authorization header if formatted cleanly."""
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    return None


def client_key(request: Request) -> str:
    """
    Derive caller IP cleanly from trusted edge proxy headers or direct socket,
    ignoring arbitrary leftmost spoofed X-Forwarded-For entries.
    """
    vercel_ip = (request.headers.get("x-real-ip") or "").strip()
    if vercel_ip:
        return vercel_ip
    for header in ("x-vercel-forwarded-for", "x-forwarded-for"):
        raw = request.headers.get(header, "")
        if raw:
            hops = [h.strip() for h in raw.split(",") if h.strip()]
            if hops:
                return hops[-1]
    return (request.client.host if request.client else "") or "unknown"


def require_admin_token(x_admin_token: Optional[str], authorization: Optional[str]) -> None:
    """Validate administrative demo/reset bearer or X-Admin-Token header."""
    expected = (os.getenv("DEMO_ADMIN_TOKEN", "") or app_config.DEMO_ADMIN_TOKEN).strip()
    if not expected:
        raise HTTPException(
            status_code=403,
            detail="Administrative demo/reset endpoints are disabled unless DEMO_ADMIN_TOKEN is configured.",
        )
    provided = (x_admin_token or extract_bearer(authorization) or "").strip()
    if not provided:
        raise HTTPException(status_code=401, detail="Admin token required.")
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid admin token.")


def require_staff_token(x_staff_token: Optional[str], authorization: Optional[str]) -> None:
    """Validate staff authorization bearer or X-Staff-Token header."""
    expected = (os.getenv("STAFF_AUTH_TOKEN", "") or app_config.STAFF_AUTH_TOKEN).strip()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Staff redemption is unavailable until STAFF_AUTH_TOKEN is configured.",
        )
    provided = (x_staff_token or extract_bearer(authorization) or "").strip()
    if not provided:
        raise HTTPException(status_code=401, detail="Staff authorization token required.")
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=403, detail="Invalid staff authorization token.")


def parse_claim_tokens(
    x_claim_token: Optional[str],
    x_claim_tokens: Optional[str],
    authorization: Optional[str] = None,
) -> list[str]:
    """Collect deduplicated claimant tokens across Bearer and X-Claim-Token headers."""
    tokens: list[str] = []
    bearer = extract_bearer(authorization)
    if bearer:
        tokens.append(bearer)
    if x_claim_token:
        tokens.append(x_claim_token.strip())
    if x_claim_tokens:
        tokens.extend([t.strip() for t in x_claim_tokens.split(",") if t.strip()])
    return list(dict.fromkeys(tokens))


def require_claim_token_for_match(match_lost_item_id: str, claim_tokens: list[str]) -> str:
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


def load_verifiable_match_and_token(
    match_id: str,
    authorization: Optional[str],
    x_claim_token: Optional[str],
    x_claim_tokens: Optional[str],
    manual_review_detail: str,
    locked_detail: str,
) -> tuple[Match, str]:
    """Validate match eligibility, competing claims, lockout state, and claimant claim token."""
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

    tokens = parse_claim_tokens(x_claim_token, x_claim_tokens, authorization)
    matched_claim_token = require_claim_token_for_match(match.lost_item_id, tokens)
    return match, matched_claim_token
