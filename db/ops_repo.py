"""
Repository functions for notifications, audit logs, persistent rate limits, and table resets.
"""

from datetime import datetime, timezone
import json
import time
from typing import Optional
import uuid

import core.config as app_config
from db.connection import atomic_transaction, db_session, exec_sql
from db.models import AUDIT_DETAIL_MAX_LEN, AuditLog, resolve_connection


def create_notification(
    recipient_email: str,
    item_id: str,
    match_id: str,
    title: str,
    message: str,
) -> str:
    """Persist a scoped in-app notification for an item owner or finder."""
    notif_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(
            cursor,
            """
            INSERT INTO notifications (id, recipient_email, item_id, match_id, title, message, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (notif_id, recipient_email.lower().strip(), item_id, match_id, title, message, created_at),
            is_pg,
        )
    return notif_id


def list_notifications_for_claim_tokens(claim_tokens: list[str]) -> list[dict]:
    """List recent notifications scoped strictly to items owned by claim_tokens."""
    clean_tokens = [t.strip() for t in claim_tokens if t and t.strip()]
    if not clean_tokens:
        return []
    with db_session(resolve_connection) as (_, cursor, is_pg):
        if is_pg:
            cursor.execute(
                """
                SELECT n.id, n.item_id, n.match_id, n.title, n.message, n.is_read, n.created_at
                FROM notifications n
                INNER JOIN items i ON n.item_id = i.id
                WHERE i.claim_token = ANY(%s)
                ORDER BY n.created_at DESC
                LIMIT %s
                """,
                (clean_tokens, app_config.NOTIFICATION_FETCH_LIMIT),
            )
        else:
            cursor.execute(
                """
                SELECT n.id, n.item_id, n.match_id, n.title, n.message, n.is_read, n.created_at
                FROM notifications n
                INNER JOIN items i ON n.item_id = i.id
                WHERE i.claim_token IN (SELECT value FROM json_each(?))
                ORDER BY n.created_at DESC
                LIMIT ?
                """,
                (json.dumps(clean_tokens), app_config.NOTIFICATION_FETCH_LIMIT),
            )
        return [dict(r) for r in cursor.fetchall()]


def mark_notification_read(notification_id: str, claim_tokens: list[str]) -> bool:
    """Mark a notification as read only when authorized by caller claim_tokens."""
    clean_tokens = [t.strip() for t in claim_tokens if t and t.strip()]
    if not clean_tokens:
        return False
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        if is_pg:
            cursor.execute(
                """
                UPDATE notifications
                SET is_read = 1
                WHERE id = %s
                  AND item_id IN (SELECT id FROM items WHERE claim_token = ANY(%s))
                """,
                (notification_id, clean_tokens),
            )
        else:
            cursor.execute(
                """
                UPDATE notifications
                SET is_read = 1
                WHERE id = ?
                  AND item_id IN (SELECT id FROM items WHERE claim_token IN (SELECT value FROM json_each(?)))
                """,
                (notification_id, json.dumps(clean_tokens)),
            )
        return cursor.rowcount > 0


def log_agent_event(
    item_id: str,
    agent_name: str,
    action: str,
    latency_ms: int,
    status: str = "SUCCESS",
    detail: str = "",
) -> None:
    """Persist a sanitized agent execution event to audit_logs."""
    timestamp = datetime.now(timezone.utc).isoformat()
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(
            cursor,
            """
            INSERT INTO audit_logs (item_id, agent_name, action, latency_ms, status, detail, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (item_id, agent_name, action, latency_ms, status, detail[:AUDIT_DETAIL_MAX_LEN], timestamp),
            is_pg,
        )


def list_audit_logs(item_id: Optional[str] = None) -> list[AuditLog]:
    """Return audit log entries optionally filtered by item_id."""
    with db_session(resolve_connection) as (_, cursor, is_pg):
        if item_id:
            exec_sql(cursor, "SELECT * FROM audit_logs WHERE item_id = ? ORDER BY id ASC", (item_id,), is_pg)
        else:
            exec_sql(cursor, "SELECT * FROM audit_logs ORDER BY id ASC", (), is_pg)
        return [AuditLog(**dict(row)) for row in cursor.fetchall()]


def check_and_record_rate_limit(
    scope_key: str,
    max_attempts: int,
    window_seconds: int,
    record: bool = True,
) -> tuple[bool, int]:
    """
    Atomically enforce a sliding-window rate limit backed by the rate_limits table.
    Uses advisory transaction locks on PostgreSQL and BEGIN IMMEDIATE on SQLite.
    """
    now = time.time()
    cutoff = now - window_seconds
    with atomic_transaction(resolve_connection) as tx:
        if tx.is_pg:
            tx.cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (scope_key,))

        tx.execute("DELETE FROM rate_limits WHERE scope_key = ? AND created_at <= ?", (scope_key, cutoff))
        tx.execute("SELECT COUNT(*) AS cnt FROM rate_limits WHERE scope_key = ?", (scope_key,))
        count = int((tx.cursor.fetchone() or {"cnt": 0})["cnt"])
        if count >= max_attempts:
            return False, 0

        if record:
            tx.execute("INSERT INTO rate_limits (scope_key, created_at) VALUES (?, ?)", (scope_key, now))
            return True, max(0, max_attempts - (count + 1))
        return True, max(0, max_attempts - count)


def clear_rate_limits(prefix: Optional[str] = None) -> None:
    """Delete persisted rate-limit timestamps (all entries or matching scope prefix)."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        if prefix:
            exec_sql(cursor, "DELETE FROM rate_limits WHERE scope_key LIKE ?", (f"{prefix}%",), is_pg)
        else:
            exec_sql(cursor, "DELETE FROM rate_limits", (), is_pg)


def reset_all_tables() -> None:
    """Delete all application data across tables prior to re-seeding demo data."""
    with db_session(resolve_connection, commit=True) as (_, cursor, is_pg):
        exec_sql(cursor, "DELETE FROM notifications", (), is_pg)
        exec_sql(cursor, "DELETE FROM verification_challenges", (), is_pg)
        exec_sql(cursor, "DELETE FROM audit_logs", (), is_pg)
        exec_sql(cursor, "DELETE FROM matches", (), is_pg)
        exec_sql(cursor, "DELETE FROM items", (), is_pg)
        exec_sql(cursor, "DELETE FROM rate_limits", (), is_pg)
