# reclaim. — Lost & Found Recovery Platform

*Lost doesn't mean gone.*

**reclaim.** is a multi-agent Lost & Found intake, matching, ownership verification, and recovery handoff application built with FastAPI, Neon PostgreSQL (with local SQLite fallback), modular static HTML/CSS/JS, and the Google Gemini API (`google-genai`).

## Architecture

```
Browser UI (static/index.html + static/tailwind.css + static/styles.css + static/js/{a11y,api,ui,cases,verify,desk,app}.js)
        │
        ▼
FastAPI Application Layer (main.py + routes/{auth,reports,recovery}.py)
  ├── Security Middleware (CSP, Permissions-Policy, COOP, no-store on sensitive endpoints, rate limiter)
  ├── Token & Staff Authorization (claim_token, challenge_token, recovery_token, staff/admin tokens)
  └── OrchestratorAgent (agents/orchestrator.py)
        ├── 1. IntakeAgent           ──► Gemini structured extraction + multimodal photo analysis + gemini-embedding-001
        ├── 2. DetectiveMatcherAgent ──► Vector cosine + lexical + zone + timestamp ranking + multimodal Gemini evaluation
        ├── 3. VerificationAgent     ──► Privacy-safe 3-question challenge & server-side semantic grading
        └── 4. RecoveryAgent         ──► Expiring single-use 6-digit handoff PIN + scoped notifications + staff redemption
        │
        ▼
Database Layer (db/{connection,migrations,seed,models,item_repo,match_repo,ops_repo,database}.py)
  ├── Production: Neon PostgreSQL via DATABASE_URL (FOR UPDATE row locks + pg_advisory_xact_lock)
  └── Local Fallback: SQLite (BEGIN IMMEDIATE)
```

## Security Controls

- **Hardened HTTP & CORS Policy**: Enforces `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and explicit origin allowlists (`ALLOWED_ORIGINS`) with credentialed wildcard CORS disabled.
- **Public Redaction**: `/api/items`, `/api/matches`, and `/api/staff/desk` strictly exclude `hidden_verification_facts`, `confidential_evidence`, `private_image_b64`, `embedding_json`, `handoff_pin`, `contact_email`, `claim_token`, and `recovery_token`.
- **Private Evidence & Challenge Isolation**: Ownership challenges use genuinely private finder evidence (fewer than 2 private clues routes cleanly to `MANUAL_REVIEW_REQUIRED`), untrusted inputs are delimited in `<untrusted_*>` tags, and challenges are bound to `match_id`, claimant `claim_token_hash`, expiry (`15m`), and single-use consumption.
- **Persistent Rate Limiting & Lockout**: Database-backed sliding-window limits derive caller identity from trusted edge headers, fail closed on storage failures, enforce cumulative 5-attempt match lockout, and block duplicate recovery PIN redemption (`409`) and expiration (`410`).

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env
# Configure GEMINI_API_KEY, STAFF_AUTH_TOKEN, DEMO_ADMIN_TOKEN,
# and optionally DATABASE_URL (omit for local SQLite fallback)

uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

Open `http://localhost:8080`.

## Running Tests & Quality Checks

```bash
# Deterministic offline regression suite (also works cleanly via bare `pytest`)
pytest

# With coverage
pytest --cov=core --cov=agents --cov=db --cov=routes --cov=main --cov-report=term-missing

# Isolated real PostgreSQL concurrency suite (uses TEST_DATABASE_URL, never production)
TEST_DATABASE_URL="postgresql://user:pass@localhost:5432/reclaim_test" pytest tests/test_postgres_integration.py -v

# Linting & frontend JS check
ruff check .
for js in static/js/*.js; do node --check "$js"; done
```

## Recovery Workflow

1. **Intake**: Lost or found report submitted via `POST /api/reports` with description, zone, timestamp, optional photos, and private evidence.
2. **Matching**: `DetectiveMatcherAgent` evaluates opposite-type open items (`LOST` ↔ `FOUND`) cleanly in either submission order (`>= 65%` threshold) and notifies both parties.
3. **Verification**: Claimant authorizes with `X-Claim-Token` (`POST /api/matches/{id}/questions`), receives 3 private-clue questions, and submits answers (`POST /api/matches/{id}/verify`) graded server-side (`>= 67%` / `2 of 3`).
4. **Handoff & Security Desk**: `RecoveryAgent` issues an expiring 24h single-use 6-digit PIN; Security Desk staff authenticate (`X-Staff-Token`), adjudicate manual reviews if needed (`POST /api/matches/{id}/manual-review`), and atomically redeem PINs at handover (`POST /api/matches/{id}/redeem`), marking match and both items `RECOVERED`.

## Vercel + Neon PostgreSQL Deployment

Configure environment variables in Vercel Project Settings:
- `GEMINI_API_KEY`
- `DATABASE_URL` (`postgresql://...?sslmode=require`)
- `STAFF_AUTH_TOKEN`
- `DEMO_ADMIN_TOKEN`
- `ALLOWED_ORIGINS` (optional comma-separated origins)

```bash
npx vercel --prod
```
