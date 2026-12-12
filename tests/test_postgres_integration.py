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


def test_real_postgres_lightweight_queries_and_public_image_endpoint():
    import base64
    from fastapi.testclient import TestClient
    from main import app

    valid_png = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00"
        b"\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    private_jpeg = b"\xff\xd8\xff\xe0" + (b"\x00" * 32)
    public_b64 = base64.b64encode(valid_png).decode("ascii")
    private_b64 = base64.b64encode(private_jpeg).decode("ascii")

    lost_id = db.insert_item({
        "report_type": "LOST",
        "item_name": "PG Photo Item",
        "category": "Electronics",
        "brand": "Sony",
        "primary_color": "Black",
        "distinguishing_marks": "Hidden",
        "public_summary": "Lost camera.",
        "hidden_verification_facts": ["Hidden"],
        "location_zone": "Central Library",
        "reported_at": "2026-12-01T10:00:00+00:00",
        "contact_email": "pg@campus.edu",
        "claim_token": "pg-tok",
        "image_b64": f"data:image/png;base64,{public_b64}",
        "private_image_b64": f"data:image/jpeg;base64,{private_b64}",
        "embedding_json": "[]",
        "status": "OPEN",
    })
    found_id = db.insert_item({
        "report_type": "FOUND",
        "item_name": "PG Found Pouch",
        "category": "Electronics",
        "brand": "Sony",
        "primary_color": "Black",
        "distinguishing_marks": "",
        "public_summary": "Found pouch.",
        "hidden_verification_facts": [],
        "location_zone": "Central Library",
        "reported_at": "2026-12-01T11:00:00+00:00",
        "contact_email": "pgf@campus.edu",
        "claim_token": "pg-ftok",
        "image_b64": None,
        "embedding_json": "[]",
        "status": "OPEN",
    })
    db.insert_match(lost_id, found_id, 91, "Visual", "Same zone", "Match")

    client = TestClient(app)
    light_items = client.get("/api/items?report_type=LOST&include_images=false").json()
    pg_lost = next(i for i in light_items if i["id"] == lost_id)
    assert pg_lost["image_b64"] is None
    assert pg_lost["image_url"] == f"/api/items/{lost_id}/image"
    assert pg_lost["has_image"] is True

    light_matches = client.get("/api/matches?include_images=false").json()
    pg_match = next(m for m in light_matches if m["lost_item_id"] == lost_id)
    assert pg_match["lost_item"]["image_b64"] is None
    assert pg_match["lost_item"]["image_url"] == f"/api/items/{lost_id}/image"

    img_res = client.get(f"/api/items/{lost_id}/image")
    assert img_res.status_code == 200
    assert img_res.headers["content-type"] == "image/png"
    assert img_res.headers["cache-control"] == "no-store, private"
    assert img_res.content == valid_png

    assert db.update_item_status(lost_id, "RECOVERED") is True
    assert client.get(f"/api/items/{lost_id}/image").status_code == 404
    rec_match = next(m for m in client.get("/api/matches?include_images=false").json() if m["lost_item_id"] == lost_id)
    assert rec_match["lost_item"]["image_url"] is None
