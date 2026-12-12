"""
Routes for public items/matches/audit-logs, report intake submission, and demo controls.
"""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, File, Form, Header, HTTPException, Request, Response, UploadFile

import core.config as app_config
from agents.orchestrator import OrchestratorAgent
from core.security import (
    decode_base64_image,
    detect_image_mime_from_bytes,
    sanitize_text,
    validate_email,
    validate_image_upload,
)
from db.database import (
    get_item_by_id,
    init_db,
    list_audit_logs,
    list_matches_with_items,
    list_open_items,
    reset_all_tables,
    seed_demo_data,
    serialize_public_item,
)
from routes.auth import (
    client_key,
    question_rate_limiter,
    rate_limiter,
    report_rate_limiter,
    require_admin_token,
)


router = APIRouter(tags=["reports"])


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


def _validate_report_fields(
    report_type: str,
    description: str,
    location_zone: str,
    contact_email: str,
    reported_at: Optional[str],
    confidential_evidence: Optional[str],
) -> dict:
    """Validate and sanitize report form fields prior to orchestration."""
    clean_type = sanitize_text(report_type).upper()
    clean_desc = sanitize_text(description)
    clean_zone = sanitize_text(location_zone, max_len=120)
    try:
        clean_email = validate_email(sanitize_text(contact_email, max_len=254))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if clean_type not in ("LOST", "FOUND"):
        raise HTTPException(status_code=400, detail=f"Invalid report_type: {clean_type}. Must be 'LOST' or 'FOUND'")
    if not clean_desc or len(clean_desc) < 5:
        raise HTTPException(status_code=400, detail="A description of at least 5 characters is required.")
    if not clean_zone:
        raise HTTPException(status_code=400, detail="Location zone is required.")

    return {
        "report_type": clean_type,
        "description": clean_desc,
        "location_zone": clean_zone,
        "contact_email": clean_email,
        "reported_at": sanitize_text(reported_at, max_len=64) if reported_at else None,
        "confidential_evidence": sanitize_text(confidential_evidence, max_len=1000) if confidential_evidence else None,
    }


def _build_public_report_item(item: dict) -> dict:
    """Serialize an orchestrator item dict strictly for public API output."""
    return serialize_public_item({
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


@router.get("/api/items")
async def get_items(report_type: Optional[str] = None, include_images: bool = True) -> list[dict]:
    """Return public open items with private evidence, tokens, PINs, and emails redacted."""
    return [item.model_dump() for item in list_open_items(report_type=report_type, include_images=include_images)]


@router.get("/api/items/{item_id}/image")
async def get_item_image(item_id: str) -> Response:
    """Serve decoded public image bytes for active items without exposing private evidence."""
    row = get_item_by_id(item_id)
    if not row or row["status"] not in ("OPEN", "MATCHED"):
        raise HTTPException(status_code=404, detail="Item image unavailable.")

    raw_b64 = dict(row).get("image_b64")
    if not raw_b64:
        raise HTTPException(status_code=404, detail="Item image not found.")

    image_bytes = decode_base64_image(raw_b64)
    if not image_bytes:
        raise HTTPException(status_code=422, detail="Stored item image is malformed.")

    mime_type = detect_image_mime_from_bytes(image_bytes)
    if mime_type not in ("image/jpeg", "image/png", "image/webp"):
        raise HTTPException(status_code=422, detail="Stored item image has an unsupported format.")

    return Response(
        content=image_bytes,
        media_type=mime_type,
        headers={
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/api/matches")
async def get_matches(include_images: bool = True) -> list[dict]:
    """Return all matches enriched with public item summaries in a single batch."""
    return list_matches_with_items(include_images=include_images)


@router.get("/api/audit-logs")
async def get_audit_logs() -> list[dict]:
    """Return latest sanitized agent execution audit log entries."""
    logs = list_audit_logs()
    recent = logs[-app_config.AUDIT_LOGS_LIMIT:] if len(logs) > app_config.AUDIT_LOGS_LIMIT else logs
    return [entry.model_dump() for entry in recent]


@router.post("/api/reports")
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
    """Validate intake inputs, enforce atomic rate limits, and run the multi-agent pipeline."""
    client_ip = client_key(request)
    if not report_rate_limiter.record_attempt(client_ip, "create_report"):
        raise HTTPException(
            status_code=429,
            detail="Too many report submissions from this client. Please wait before submitting again.",
        )

    fields = _validate_report_fields(
        report_type, description, location_zone, contact_email, reported_at, confidential_evidence
    )
    image_bytes, mime_type = await _read_optional_image(image)
    private_bytes, private_mime = await _read_optional_image(private_image, "Private evidence photo invalid: ")

    result = await OrchestratorAgent().process_new_report(
        **fields,
        image_bytes=image_bytes,
        mime_type=mime_type,
        private_image_bytes=private_bytes,
        private_mime_type=private_mime,
    )
    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])

    return {
        "item": _build_public_report_item(result["item"]),
        "claim_token": result["claim_token"],
        "matches": result.get("matches", []),
        "trace": result.get("trace", []),
    }


@router.post("/api/demo/run")
async def run_demo(
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
) -> dict:
    """Run an end-to-end sample scenario matching the seeded MacBook Air M2 Sleeve."""
    require_admin_token(x_admin_token, authorization)

    result = await OrchestratorAgent().process_new_report(
        report_type="FOUND",
        description=(
            "Found Silver MacBook Air M2 13-inch protective sleeve and MagSafe 3 charger "
            "left on a booth table near the Cafeteria coffee counter."
        ),
        location_zone="Cafeteria",
        contact_email="cafeteria.desk@campus.edu",
        reported_at=datetime.now(timezone.utc).isoformat(),
        confidential_evidence=(
            "Small coding club sticker on the inner flap; "
            "67W dual USB-C adapter with blue tape on cable inside side pouch; "
            "custom engraving Vamshi 2024 on bottom of laptop."
        ),
    )
    if "error" in result:
        raise HTTPException(status_code=result.get("error_code", 502), detail=result["error"])

    return {
        "demo_scenario": "MacBook Air M2 Sleeve Recovery",
        "item": _build_public_report_item(result["item"]),
        "claim_token": result["claim_token"],
        "matches": result.get("matches", []),
        "trace": result.get("trace", []),
    }


@router.post("/api/demo/reset")
async def reset_demo(
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
) -> dict[str, str]:
    """Reset the database back to the clean 4 baseline seeded campus cases."""
    require_admin_token(x_admin_token, authorization)
    init_db()
    reset_all_tables()
    rate_limiter.clear()
    question_rate_limiter.clear()
    report_rate_limiter.clear()
    seed_demo_data()
    return {"status": "reset", "message": "Demo state reset to 4 baseline campus cases."}
