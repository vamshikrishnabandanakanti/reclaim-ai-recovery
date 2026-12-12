"""
Shared Pydantic database models, row serialization helpers, and dynamic connection resolution.
"""

import sys
from typing import Any, Optional

from pydantic import BaseModel

from db.connection import get_connection as _default_get_connection


AUDIT_DETAIL_MAX_LEN: int = 300


def resolve_connection() -> Any:
    """Resolve active DB connection through db.database so monkeypatches in tests apply uniformly."""
    facade = sys.modules.get("db.database")
    if facade is not None:
        return facade.get_connection()
    return _default_get_connection()


class InternalItem(BaseModel):
    """Full item record including private verification fields."""
    id: str
    report_type: str  # LOST | FOUND
    item_name: str
    category: str
    brand: str
    primary_color: str
    distinguishing_marks: str
    public_summary: str
    hidden_verification_facts: list[str]
    location_zone: str
    reported_at: str
    contact_email: str
    image_b64: Optional[str]
    embedding_json: str
    status: str  # OPEN | MATCHED | RECOVERED
    handoff_pin: Optional[str]


class PublicItem(BaseModel):
    """Public item record strictly excluding private fields."""
    id: str
    report_type: str  # LOST | FOUND
    item_name: str
    category: str
    brand: str
    primary_color: str
    distinguishing_marks: str
    public_summary: str
    location_zone: str
    reported_at: str
    image_b64: Optional[str] = None
    image_url: Optional[str] = None
    has_image: bool = False
    status: str  # OPEN | MATCHED | RECOVERED


class Match(BaseModel):
    """Match record pairing a lost item and found item."""
    id: str
    lost_item_id: str
    found_item_id: str
    confidence_score: int
    visual_match_notes: str
    spatial_temporal_notes: str
    match_reasoning: str
    status: str  # PENDING_VERIFICATION | MANUAL_REVIEW_REQUIRED | VERIFIED | REJECTED | RECOVERED
    created_at: str


class AuditLog(BaseModel):
    """Sanitized agent execution audit log entry."""
    id: int
    item_id: str
    agent_name: str
    action: str
    latency_ms: int
    status: str = "SUCCESS"
    detail: str = ""
    timestamp: str


def serialize_public_item(row: Any, include_images: bool = True) -> dict:
    """
    Serialize an item row to a public dictionary, strictly excluding private evidence,
    hidden_verification_facts, embedding_json, handoff_pin, contact_email, and claim_token.
    """
    row_keys = row.keys() if hasattr(row, "keys") else ()
    raw_b64 = row["image_b64"] if "image_b64" in row_keys else None
    has_image = bool(row["has_image"]) if "has_image" in row_keys else bool(raw_b64)
    image_accessible = has_image and row["status"] in ("OPEN", "MATCHED")
    return {
        "id": row["id"],
        "report_type": row["report_type"],
        "item_name": row["item_name"],
        "category": row["category"],
        "brand": row["brand"],
        "primary_color": row["primary_color"],
        "distinguishing_marks": "",
        "public_summary": row["public_summary"],
        "location_zone": row["location_zone"],
        "reported_at": row["reported_at"],
        "image_b64": raw_b64 if (include_images and image_accessible) else None,
        "image_url": f"/api/items/{row['id']}/image" if image_accessible else None,
        "has_image": image_accessible,
        "status": row["status"],
    }
