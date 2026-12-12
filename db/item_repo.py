"""
Repository functions for lost and found item records.
"""

import json
from typing import Any, Optional

from db.connection import db_session, exec_sql
from db.models import PublicItem, resolve_connection, serialize_public_item
from db.seed import _insert_seed_item


def insert_item(item: dict) -> str:
    """Insert an item record and return the generated item ID."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        return _insert_seed_item(cursor, item, is_pg)


def get_item_by_id(item_id: str) -> Optional[Any]:
    """Fetch a single item record by ID, or return None if not found."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM items WHERE id = ?", (item_id,), is_pg)
        return cursor.fetchone()


def list_open_item_rows(report_type: str) -> list[dict]:
    """Return full internal item dictionaries for open reports of report_type."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM items WHERE status = 'OPEN' AND report_type = ?", (report_type,), is_pg)
        return [dict(r) for r in cursor.fetchall()]


def list_open_items(report_type: Optional[str] = None, include_images: bool = True) -> list[PublicItem]:
    """List open items serialized strictly for public viewing."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        if include_images:
            if report_type:
                exec_sql(cursor, "SELECT * FROM items WHERE status = 'OPEN' AND report_type = ?", (report_type,), is_pg)
            else:
                exec_sql(cursor, "SELECT * FROM items WHERE status = 'OPEN'", (), is_pg)
        else:
            if report_type:
                exec_sql(
                    cursor,
                    """
                    SELECT id, report_type, item_name, category, brand, primary_color, public_summary,
                           location_zone, reported_at, status,
                           CASE WHEN image_b64 IS NOT NULL AND image_b64 != '' THEN 1 ELSE 0 END AS has_image
                    FROM items WHERE status = 'OPEN' AND report_type = ?
                    """,
                    (report_type,),
                    is_pg,
                )
            else:
                exec_sql(
                    cursor,
                    """
                    SELECT id, report_type, item_name, category, brand, primary_color, public_summary,
                           location_zone, reported_at, status,
                           CASE WHEN image_b64 IS NOT NULL AND image_b64 != '' THEN 1 ELSE 0 END AS has_image
                    FROM items WHERE status = 'OPEN'
                    """,
                    (),
                    is_pg,
                )
        return [PublicItem(**serialize_public_item(row, include_images=include_images)) for row in cursor.fetchall()]


def update_item_status(item_id: str, status: str) -> bool:
    """Update an item's status. Returns True if a row was modified."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(cursor, "UPDATE items SET status = ? WHERE id = ?", (status, item_id), is_pg)
        return cursor.rowcount > 0


def set_item_handoff_pin(item_id: str, handoff_pin: str) -> bool:
    """Store handoff_pin on the found item and mark its status RECOVERED."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(
            cursor,
            "UPDATE items SET handoff_pin = ?, status = 'RECOVERED' WHERE id = ?",
            (handoff_pin, item_id),
            is_pg,
        )
        return cursor.rowcount > 0


def batch_fetch_public_items(
    cursor: Any,
    item_ids: set[str],
    is_pg: bool = False,
    include_images: bool = True,
) -> dict[str, dict]:
    """Batch-fetch and sanitize public item summaries by ID in one SQL query."""
    clean_ids = sorted(i for i in item_ids if i)
    if not clean_ids:
        return {}
    if is_pg:
        sql = (
            "SELECT * FROM items WHERE id = ANY(%s)"
            if include_images
            else """
            SELECT id, report_type, item_name, category, brand, primary_color, public_summary,
                   location_zone, reported_at, status,
                   CASE WHEN image_b64 IS NOT NULL AND image_b64 != '' THEN 1 ELSE 0 END AS has_image
            FROM items WHERE id = ANY(%s)
            """
        )
        cursor.execute(sql, (clean_ids,))
    else:
        sql = (
            "SELECT * FROM items WHERE id IN (SELECT value FROM json_each(?))"
            if include_images
            else """
            SELECT id, report_type, item_name, category, brand, primary_color, public_summary,
                   location_zone, reported_at, status,
                   CASE WHEN image_b64 IS NOT NULL AND image_b64 != '' THEN 1 ELSE 0 END AS has_image
            FROM items WHERE id IN (SELECT value FROM json_each(?))
            """
        )
        cursor.execute(sql, (json.dumps(clean_ids),))
    return {row["id"]: serialize_public_item(row, include_images=include_images) for row in cursor.fetchall()}
