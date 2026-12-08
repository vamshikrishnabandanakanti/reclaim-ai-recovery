"""
Real PostgreSQL integration tests (migrations, rollback, row-lock ordering,
concurrent challenge consumption, concurrent PIN redemption, and persistent rate limiting).

Requires an isolated TEST_DATABASE_URL (never touches production DATABASE_URL).
Automatically runs in GitHub Actions against an isolated postgres:16-alpine service.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
import pytest

from core.security import SlidingWindowRateLimiter, hash_token
from db.connection import atomic_transaction
from db import database as db


def _isolated_test_pg_url() -> str:
    url = os.getenv("TEST_DATABASE_URL", "").strip()
    if url.startswith(("postgresql://", "postgres://")):
        return url
    return ""


TEST_PG_URL = _isolated_test_pg_url()
pytestmark = pytest.mark.skipif(
    not TEST_PG_URL,
    reason="TEST_DATABASE_URL not configured; skipping real PostgreSQL integration tests to protect production.",
)


@pytest.fixture(autouse=True)
def isolated_postgres_db(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", TEST_PG_URL)
    db.init_db()
    db.reset_all_tables()
    db.seed_demo_data()
    yield
    db.reset_all_tables()


def test_real_postgres_migrations_idempotency_and_rollback():
    assert db.is_postgres_url() is True
    assert len(db.list_open_items()) == 4

    # Idempotent re-initialization preserves existing recovered status
    first_item = db.list_open_items()[0]
    db.update_item_status(first_item.id, "RECOVERED")
    db.init_db()
    db.seed_demo_data()
    assert db.get_item_by_id(first_item.id)["status"] == "RECOVERED"

    # Explicit rollback guarantees zero partial writes
    with pytest.raises(RuntimeError, match="abort-pg"), atomic_transaction(db.get_connection) as tx:
        tx.execute(
            "INSERT INTO items (id, report_type, item_name, category, brand, primary_color, "
            "distinguishing_marks, public_summary, hidden_verification_facts, location_zone, "
            "reported_at, contact_email, embedding_json) VALUES "
            "('pg-rollback-1', 'LOST', 'Temp', 'Cat', 'B', 'Black', '', 'S', '[]', 'Zone', '2026-01-01', 'a@b.com', '[]')"
        )
        raise RuntimeError("abort-pg")
    assert db.get_item_by_id("pg-rollback-1") is None


def test_real_postgres_concurrent_challenge_pin_redemption_and_rate_limiter():
    matches = db.list_matches()
    assert len(matches) == 1
    match = matches[0]

    # Bind single-use verification challenge and race 4 concurrent consumers -> strictly one 200 winner
    claim_hash = hash_token("pg-claim-secret")
    future_iso = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
    db.save_verification_challenge(match.id, ["Q1?", "Q2?", "Q3?"], "pg-chal-token", claim_hash, future_iso)

    with ThreadPoolExecutor(max_workers=4) as pool:
        chal_results = list(
            pool.map(lambda _: db.consume_verification_challenge_atomic(match.id, "pg-chal-token", claim_hash)[0], range(4))
        )
    assert sorted(chal_results) == [200, 409, 409, 409]

    # Mark match verified + issue PIN, then race 4 concurrent PIN redemptions -> strictly one winner
    db.update_match_status(match.id, "VERIFIED")
    db.set_item_handoff_pin(match.found_item_id, "777888")
    db.set_match_recovery_details(match.id, "pg-rec-tok", future_iso)

    with ThreadPoolExecutor(max_workers=4) as pool:
        redeem_results = list(
            pool.map(lambda idx: db.redeem_match_pin_atomic(match.id, f"officer-{idx}"), range(4))
        )
    successes = [r for r in redeem_results if r is not None]
    assert len(successes) == 1
    assert db.get_match_by_id(match.id).status == "RECOVERED"

    # Concurrent advisory-locked persistent rate limit checks allow exact quota
    limiter = SlidingWindowRateLimiter(max_attempts=3, window_seconds=600, namespace="pg_conc")
    limiter.clear()
    with ThreadPoolExecutor(max_workers=6) as pool:
        allowed_flags = list(pool.map(lambda _: limiter.record_attempt("ip-1", "m-1"), range(6)))
    assert allowed_flags.count(True) == 3
    assert allowed_flags.count(False) == 3
