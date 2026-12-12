"""
Repository functions for matches, verification challenges, atomic PIN handoffs, and manual reviews.
"""

from datetime import datetime, timezone
import json
import secrets
from typing import Any, Optional
import uuid

import core.config as app_config
from core.security import is_timestamp_expired
from db.connection import AtomicTransaction, atomic_transaction, db_session, exec_sql
from db.item_repo import batch_fetch_public_items
from db.models import Match, resolve_connection


def _select_match_for_update(tx: AtomicTransaction, match_id: str) -> Optional[Any]:
    """Fetch a match row, acquiring a row-level FOR UPDATE lock on PostgreSQL."""
    sql = "SELECT * FROM matches WHERE id = %s FOR UPDATE" if tx.is_pg else "SELECT * FROM matches WHERE id = ?"
    tx.cursor.execute(sql, (match_id,))
    return tx.cursor.fetchone()


def _lock_items_and_competing_matches_pg(
    tx: AtomicTransaction,
    match_id: str,
    lost_id: str,
    found_id: str,
) -> None:
    """Deterministically lock involved items and competing matches in PostgreSQL to prevent deadlocks."""
    if not tx.is_pg:
        return
    tx.cursor.execute(
        "SELECT id FROM items WHERE id IN (%s, %s) ORDER BY id FOR UPDATE",
        (lost_id, found_id),
    )
    tx.cursor.fetchall()
    tx.cursor.execute(
        """
        SELECT id FROM matches
        WHERE id != %s AND (lost_item_id = %s OR found_item_id = %s)
        ORDER BY id FOR UPDATE
        """,
        (match_id, lost_id, found_id),
    )
    tx.cursor.fetchall()


def _reject_competing_matches_tx(
    cursor: Any,
    match_id: str,
    lost_id: str,
    found_id: str,
    reason: str,
    is_pg: bool,
) -> int:
    """Close competing open/pending matches on either item within the active statement/tx."""
    exec_sql(
        cursor,
        """
        UPDATE matches
        SET status = 'REJECTED',
            manual_review_reason = COALESCE(manual_review_reason, ?)
        WHERE id != ?
          AND (lost_item_id = ? OR found_item_id = ?)
          AND status IN ('PENDING_VERIFICATION', 'MANUAL_REVIEW_REQUIRED')
        """,
        (reason, match_id, lost_id, found_id),
        is_pg,
    )
    return int(cursor.rowcount)


def _has_competing_active_claim_cur(
    cursor: Any,
    match_id: str,
    lost_item_id: str,
    found_item_id: str,
    is_pg: bool,
) -> bool:
    """Check whether another VERIFIED or RECOVERED match exists on either item."""
    exec_sql(
        cursor,
        """
        SELECT 1 AS present FROM matches
        WHERE id != ?
          AND (lost_item_id = ? OR found_item_id = ?)
          AND status IN ('VERIFIED', 'RECOVERED')
        LIMIT 1
        """,
        (match_id, lost_item_id, found_item_id),
        is_pg,
    )
    return cursor.fetchone() is not None


def insert_match(
    lost_item_id: str,
    found_item_id: str,
    confidence_score: int,
    visual_match_notes: str,
    spatial_temporal_notes: str,
    match_reasoning: str,
) -> str:
    """Insert a new PENDING_VERIFICATION match record and return its ID."""
    match_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(
            cursor,
            """
            INSERT INTO matches (
                id, lost_item_id, found_item_id, confidence_score,
                visual_match_notes, spatial_temporal_notes, match_reasoning,
                status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                match_id,
                lost_item_id,
                found_item_id,
                confidence_score,
                visual_match_notes,
                spatial_temporal_notes,
                match_reasoning,
                "PENDING_VERIFICATION",
                created_at,
            ),
            is_pg,
        )
    return match_id


def find_existing_match(lost_item_id: str, found_item_id: str) -> Optional[Match]:
    """Return an existing Match for the given lost/found pair if one exists."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(
            cursor,
            "SELECT * FROM matches WHERE lost_item_id = ? AND found_item_id = ?",
            (lost_item_id, found_item_id),
            is_pg,
        )
        row = cursor.fetchone()
        return Match(**dict(row)) if row else None


def save_verification_challenge(
    match_id: str,
    questions: list[str],
    challenge_token: str,
    claim_token_hash: str,
    expires_at: str,
) -> None:
    """Upsert single-use verification challenge questions bound to claimant and expiry."""
    created_at = datetime.now(timezone.utc).isoformat()
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(
            cursor,
            """
            INSERT INTO verification_challenges (
                match_id, questions_json, challenge_token, claim_token_hash, expires_at, used, created_at
            )
            VALUES (?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(match_id) DO UPDATE SET
                questions_json = excluded.questions_json,
                challenge_token = excluded.challenge_token,
                claim_token_hash = excluded.claim_token_hash,
                expires_at = excluded.expires_at,
                used = 0,
                created_at = excluded.created_at
            """,
            (match_id, json.dumps(questions), challenge_token, claim_token_hash, expires_at, created_at),
            is_pg,
        )


def get_verification_challenge(match_id: str) -> Optional[dict]:
    """Retrieve stored verification challenge metadata and questions for a match."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM verification_challenges WHERE match_id = ?", (match_id,), is_pg)
        row = cursor.fetchone()
        if not row:
            return None
        return {
            "match_id": row["match_id"],
            "questions": json.loads(row["questions_json"]),
            "challenge_token": row["challenge_token"],
            "claim_token_hash": row["claim_token_hash"],
            "expires_at": row["expires_at"],
            "used": bool(row["used"]),
            "created_at": row["created_at"],
        }


def _validate_challenge_row(
    row: Optional[Any],
    challenge_token: str,
    claim_token_hash: str,
) -> tuple[int, str]:
    """Validate challenge row existence, replay status, token bindings, and expiry."""
    if not row:
        return 403, "No active verification challenge exists for this match."
    if row["used"]:
        return 409, "Challenge token has already been used. Request new questions."
    if not secrets.compare_digest(challenge_token, row["challenge_token"]):
        return 403, "Invalid verification challenge token for this match."
    if not row["claim_token_hash"] or not secrets.compare_digest(claim_token_hash, row["claim_token_hash"]):
        return 403, "Challenge token does not belong to this claimant."
    if is_timestamp_expired(row["expires_at"]):
        return 410, "Verification challenge token has expired."
    return 200, ""


def consume_verification_challenge_atomic(
    match_id: str,
    challenge_token: str,
    claim_token_hash: str,
) -> tuple[int, Optional[dict], str]:
    """Atomically validate and mark a verification challenge token as consumed."""
    with atomic_transaction(resolve_connection) as tx:
        sql = (
            "SELECT * FROM verification_challenges WHERE match_id = %s FOR UPDATE"
            if tx.is_pg
            else "SELECT * FROM verification_challenges WHERE match_id = ?"
        )
        tx.cursor.execute(sql, (match_id,))
        row = tx.cursor.fetchone()
        status, err = _validate_challenge_row(row, challenge_token, claim_token_hash)
        if status != 200:
            tx.abort()
            return status, None, err

        tx.execute("UPDATE verification_challenges SET used = 1 WHERE match_id = ? AND used = 0", (match_id,))
        if tx.cursor.rowcount != 1:
            tx.abort()
            return 409, None, "Challenge token has already been used."

        return 200, {
            "match_id": row["match_id"],
            "questions": json.loads(row["questions_json"]),
            "challenge_token": row["challenge_token"],
            "claim_token_hash": row["claim_token_hash"],
            "expires_at": row["expires_at"],
            "used": True,
            "created_at": row["created_at"],
        }, ""


def increment_match_failed_attempts(
    match_id: str,
    max_total_attempts: int = app_config.MAX_FAILED_VERIFICATION_ATTEMPTS,
) -> tuple[int, bool]:
    """Atomically increment failed verification counter and lock match if threshold is reached."""
    with atomic_transaction(resolve_connection) as tx:
        sql = (
            "SELECT failed_attempts, locked FROM matches WHERE id = %s FOR UPDATE"
            if tx.is_pg
            else "SELECT failed_attempts, locked FROM matches WHERE id = ?"
        )
        tx.cursor.execute(sql, (match_id,))
        row = tx.cursor.fetchone()
        if not row:
            tx.abort()
            return 0, False
        new_count = (row["failed_attempts"] or 0) + 1
        locked = 1 if new_count >= max_total_attempts else (row["locked"] or 0)
        tx.execute("UPDATE matches SET failed_attempts = ?, locked = ? WHERE id = ?", (new_count, locked, match_id))
        return new_count, bool(locked)


def is_match_locked(match_id: str) -> bool:
    """Return True if verification is locked on match_id after repeated failures."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT locked FROM matches WHERE id = ?", (match_id,), is_pg)
        row = cursor.fetchone()
        return bool(row and row["locked"])


def set_match_recovery_details(match_id: str, recovery_token: str, pin_expires_at: str) -> None:
    """Persist recovery token and PIN expiry on a verified match."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(
            cursor,
            """
            UPDATE matches
            SET recovery_token = ?, pin_expires_at = ?, pin_redeemed = 0, pin_redeemed_at = NULL, pin_redeemed_by = NULL
            WHERE id = ?
            """,
            (recovery_token, pin_expires_at, match_id),
            is_pg,
        )


def redeem_match_pin_atomic(match_id: str, staff_id: str) -> Optional[str]:
    """Atomically redeem a verified match's single-use PIN and mark match/items RECOVERED."""
    redeemed_at = datetime.now(timezone.utc).isoformat()
    with atomic_transaction(resolve_connection) as tx:
        row = _select_match_for_update(tx, match_id)
        if not row:
            tx.abort()
            return None

        lost_id, found_id = row["lost_item_id"], row["found_item_id"]
        _lock_items_and_competing_matches_pg(tx, match_id, lost_id, found_id)

        tx.execute(
            """
            UPDATE matches
            SET status = 'RECOVERED', pin_redeemed = 1, pin_redeemed_at = ?, pin_redeemed_by = ?, recovered_at = ?
            WHERE id = ? AND status = 'VERIFIED' AND COALESCE(pin_redeemed, 0) = 0
            """,
            (redeemed_at, staff_id, redeemed_at, match_id),
        )
        if tx.cursor.rowcount != 1:
            tx.abort()
            return None

        tx.execute("UPDATE items SET status = 'RECOVERED' WHERE id IN (?, ?)", (lost_id, found_id))
        _reject_competing_matches_tx(
            tx.cursor,
            match_id,
            lost_id,
            found_id,
            "Closed automatically after competing match recovery",
            tx.is_pg,
        )
        return redeemed_at


def has_competing_active_claim(match_id: str, lost_item_id: str, found_item_id: str) -> bool:
    """Return True if either item is already VERIFIED or RECOVERED in another match."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        return _has_competing_active_claim_cur(cursor, match_id, lost_item_id, found_item_id, is_pg)


def reject_competing_matches(match_id: str, lost_item_id: str, found_item_id: str) -> int:
    """Reject competing pending/manual-review matches after a match is verified."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        return _reject_competing_matches_tx(
            cursor,
            match_id,
            lost_item_id,
            found_item_id,
            "Superseded by verified claim on same item",
            is_pg,
        )


def record_manual_review_decision(
    match_id: str,
    status: str,
    audit_reason: str,
    staff_id: str,
) -> Optional[str]:
    """Atomically persist staff manual review decision when status is reviewable."""
    reviewed_at = datetime.now(timezone.utc).isoformat()
    with atomic_transaction(resolve_connection) as tx:
        row = _select_match_for_update(tx, match_id)
        if not row or row["status"] not in ("MANUAL_REVIEW_REQUIRED", "PENDING_VERIFICATION"):
            tx.abort()
            return None
        tx.execute(
            """
            UPDATE matches
            SET status = ?, manual_review_reason = ?, manual_reviewed_by = ?, manual_reviewed_at = ?
            WHERE id = ? AND status IN ('MANUAL_REVIEW_REQUIRED', 'PENDING_VERIFICATION')
            """,
            (status, audit_reason, staff_id, reviewed_at, match_id),
        )
        if tx.cursor.rowcount != 1:
            tx.abort()
            return None
    return reviewed_at


def approve_manual_review_atomic(
    match_id: str,
    audit_reason: str,
    staff_id: str,
    handoff_pin: str,
    recovery_token: str,
    pin_expires_at: str,
) -> tuple[int, Optional[str], str]:
    """Atomically approve a match under manual review and supersede competing claims."""
    reviewed_at = datetime.now(timezone.utc).isoformat()
    with atomic_transaction(resolve_connection) as tx:
        row = _select_match_for_update(tx, match_id)
        if not row:
            tx.abort()
            return 404, None, "Match not found"
        if row["status"] not in ("MANUAL_REVIEW_REQUIRED", "PENDING_VERIFICATION"):
            tx.abort()
            return 409, None, f"Cannot manually review match in status '{row['status']}'."

        lost_id, found_id = row["lost_item_id"], row["found_item_id"]
        _lock_items_and_competing_matches_pg(tx, match_id, lost_id, found_id)
        if _has_competing_active_claim_cur(tx.cursor, match_id, lost_id, found_id, tx.is_pg):
            tx.abort()
            return 409, None, "Cannot approve: item already claimed or recovered in another match."

        tx.execute(
            """
            UPDATE matches
            SET status = 'VERIFIED', recovery_token = ?, pin_expires_at = ?, pin_redeemed = 0,
                pin_redeemed_at = NULL, pin_redeemed_by = NULL,
                manual_review_reason = ?, manual_reviewed_by = ?, manual_reviewed_at = ?
            WHERE id = ? AND status IN ('MANUAL_REVIEW_REQUIRED', 'PENDING_VERIFICATION')
            """,
            (recovery_token, pin_expires_at, audit_reason, staff_id, reviewed_at, match_id),
        )
        if tx.cursor.rowcount != 1:
            tx.abort()
            return 409, None, "Match status changed concurrently."

        tx.execute("UPDATE items SET handoff_pin = ?, status = 'RECOVERED' WHERE id = ?", (handoff_pin, found_id))
        tx.execute("UPDATE items SET status = 'RECOVERED' WHERE id = ?", (lost_id,))
        _reject_competing_matches_tx(
            tx.cursor,
            match_id,
            lost_id,
            found_id,
            "Superseded by verified claim on same item",
            tx.is_pg,
        )
        return 200, reviewed_at, ""


def list_matches_with_items(include_images: bool = True) -> list[dict]:
    """List all matches enriched with public item summaries in two queries total."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM matches", (), is_pg)
        match_rows = cursor.fetchall()
        item_ids = {r["lost_item_id"] for r in match_rows} | {r["found_item_id"] for r in match_rows}
        items_by_id = batch_fetch_public_items(cursor, item_ids, is_pg, include_images=include_images)

    result = []
    for row in match_rows:
        m = Match(**dict(row)).model_dump()
        if row["lost_item_id"] in items_by_id:
            m["lost_item"] = items_by_id[row["lost_item_id"]]
        if row["found_item_id"] in items_by_id:
            m["found_item"] = items_by_id[row["found_item_id"]]
        result.append(m)
    return result


def list_staff_desk_matches() -> list[dict]:
    """List sanitized match records and desk metadata ordered newest-first in two queries."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM matches ORDER BY created_at DESC", (), is_pg)
        rows = cursor.fetchall()
        item_ids = {r["lost_item_id"] for r in rows} | {r["found_item_id"] for r in rows}
        items_by_id = batch_fetch_public_items(cursor, item_ids, is_pg)

    result: list[dict] = []
    for row in rows:
        entry = {
            "id": row["id"],
            "lost_item_id": row["lost_item_id"],
            "found_item_id": row["found_item_id"],
            "confidence_score": row["confidence_score"],
            "visual_match_notes": row["visual_match_notes"],
            "spatial_temporal_notes": row["spatial_temporal_notes"],
            "match_reasoning": row["match_reasoning"],
            "status": row["status"],
            "created_at": row["created_at"],
            "pin_expires_at": row["pin_expires_at"],
            "pin_redeemed": bool(row["pin_redeemed"]),
            "pin_redeemed_at": row["pin_redeemed_at"],
            "pin_redeemed_by": row["pin_redeemed_by"],
            "manual_review_reason": row["manual_review_reason"],
            "manual_reviewed_by": row["manual_reviewed_by"],
            "manual_reviewed_at": row["manual_reviewed_at"],
            "recovered_at": row["recovered_at"],
        }
        if row["lost_item_id"] in items_by_id:
            entry["lost_item"] = items_by_id[row["lost_item_id"]]
        if row["found_item_id"] in items_by_id:
            entry["found_item"] = items_by_id[row["found_item_id"]]
        result.append(entry)
    return result


def get_match_recovery_record(match_id: str) -> Optional[dict]:
    """Fetch internal match, found-item PIN, and lost-item claim token for recovery authorization."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM matches WHERE id = ?", (match_id,), is_pg)
        match_row = cursor.fetchone()
        if not match_row:
            return None
        exec_sql(cursor, "SELECT id, handoff_pin, status FROM items WHERE id = ?", (match_row["found_item_id"],), is_pg)
        found_row = cursor.fetchone()
        exec_sql(cursor, "SELECT id, claim_token, contact_email FROM items WHERE id = ?", (match_row["lost_item_id"],), is_pg)
        lost_row = cursor.fetchone()
        return {
            "match": dict(match_row),
            "found_item": dict(found_row) if found_row else None,
            "lost_item": dict(lost_row) if lost_row else None,
        }


def list_matches() -> list[Match]:
    """List all Match records."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM matches", (), is_pg)
        return [Match(**dict(row)) for row in cursor.fetchall()]


def get_match_by_id(match_id: str) -> Optional[Match]:
    """Return Match by ID, or None if not found."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        exec_sql(cursor, "SELECT * FROM matches WHERE id = ?", (match_id,), is_pg)
        row = cursor.fetchone()
        return Match(**dict(row)) if row else None


def update_match_status(match_id: str, status: str) -> bool:
    """Update a match's status. Returns True if updated."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(cursor, "UPDATE matches SET status = ? WHERE id = ?", (status, match_id), is_pg)
        return cursor.rowcount > 0
