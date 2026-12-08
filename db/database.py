"""
Database repository facade re-exporting cohesive models, repositories, and lifecycle helpers.
Supports Neon PostgreSQL via DATABASE_URL with seamless local SQLite fallback.
"""

from typing import Any

from db.connection import (
    adapt_sql as _adapt_sql,
    get_connection as _default_get_connection,
    is_postgres_url as is_postgres_url,
)
from db.item_repo import (
    get_item_by_id,
    insert_item,
    list_open_item_rows,
    list_open_items,
    set_item_handoff_pin,
    update_item_status,
)
from db.match_repo import (
    _has_competing_active_claim_cur,
    _lock_items_and_competing_matches_pg,
    _reject_competing_matches_tx,
    _select_match_for_update,
    approve_manual_review_atomic,
    consume_verification_challenge_atomic,
    find_existing_match,
    get_match_by_id,
    get_match_recovery_record,
    get_verification_challenge,
    has_competing_active_claim,
    increment_match_failed_attempts,
    insert_match,
    is_match_locked,
    list_matches,
    list_matches_with_items,
    list_staff_desk_matches,
    record_manual_review_decision,
    redeem_match_pin_atomic,
    reject_competing_matches,
    save_verification_challenge,
    set_match_recovery_details,
    update_match_status,
)
from db.migrations import run_init_db
from db.models import (
    AUDIT_DETAIL_MAX_LEN,
    AuditLog,
    InternalItem,
    Match,
    PublicItem,
    resolve_connection,
    serialize_public_item,
)
from db.ops_repo import (
    check_and_record_rate_limit,
    clear_rate_limits,
    create_notification,
    list_audit_logs,
    list_notifications_for_claim_tokens,
    log_agent_event,
    mark_notification_read,
    reset_all_tables,
)
from db.seed import generate_fallback_embedding, run_seed_demo_data


def get_connection() -> Any:
    """Get a PostgreSQL or SQLite database connection."""
    return _default_get_connection()


def _conn_factory() -> Any:
    return get_connection()


def _generate_fallback_embedding(dim: int = 8) -> list[float]:
    """Generate a deterministic non-zero fallback embedding vector."""
    return generate_fallback_embedding(dim)


def init_db() -> None:
    """Initialize all database tables and incremental migrations."""
    run_init_db(resolve_connection)


def seed_demo_data() -> None:
    """Seed the 4 baseline campus demo items and sample Sony match when database is empty."""
    run_seed_demo_data(resolve_connection)


__all__ = [
    "AUDIT_DETAIL_MAX_LEN",
    "AuditLog",
    "InternalItem",
    "Match",
    "PublicItem",
    "_adapt_sql",
    "_conn_factory",
    "_generate_fallback_embedding",
    "_has_competing_active_claim_cur",
    "_lock_items_and_competing_matches_pg",
    "_reject_competing_matches_tx",
    "_select_match_for_update",
    "approve_manual_review_atomic",
    "check_and_record_rate_limit",
    "clear_rate_limits",
    "consume_verification_challenge_atomic",
    "create_notification",
    "find_existing_match",
    "get_connection",
    "get_item_by_id",
    "get_match_by_id",
    "get_match_recovery_record",
    "get_verification_challenge",
    "has_competing_active_claim",
    "increment_match_failed_attempts",
    "init_db",
    "insert_item",
    "insert_match",
    "is_match_locked",
    "is_postgres_url",
    "list_audit_logs",
    "list_matches",
    "list_matches_with_items",
    "list_notifications_for_claim_tokens",
    "list_open_item_rows",
    "list_open_items",
    "list_staff_desk_matches",
    "log_agent_event",
    "mark_notification_read",
    "record_manual_review_decision",
    "redeem_match_pin_atomic",
    "reject_competing_matches",
    "reset_all_tables",
    "save_verification_challenge",
    "seed_demo_data",
    "serialize_public_item",
    "set_item_handoff_pin",
    "set_match_recovery_details",
    "update_item_status",
    "update_match_status",
]
