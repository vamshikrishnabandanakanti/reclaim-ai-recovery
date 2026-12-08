# reclaim. — Multi-Agent Lost & Found Recovery Platform

## Architecture Overview
Built with FastAPI, modular router and repository layers (`routes/`, `db/`, `agents/`, `core/`), Neon PostgreSQL (with SQLite fallback), Google Gemini (`gemini-3.5-flash-lite` + `gemini-embedding-001`), and a modular accessible monochrome UI (`static/`).

## Module Layout
- `main.py` & `routes/{auth,reports,recovery}.py`: FastAPI entrypoint, security middleware (`CSP`, `COOP`, `Permissions-Policy`, `no-store` cache headers on sensitive routes), CORS allowlist, report/demo routes, ownership verification, PIN recovery, staff desk, manual review, and notifications.
- `core/{config,gemini_client,security}.py`: Typed constants, structured Gemini wrapper with LRU embedding cache and 503 retry, structural image magic-byte validation (JPEG/PNG/WEBP), prompt delimiting, clue redaction, and atomic `SlidingWindowRateLimiter`.
- `agents/{intake_agent,matcher_agent,verifier_agent,recovery_agent,orchestrator}.py`: 5-agent multimodal pipeline with bounded `0-100` match scoring, private clue isolation, server-side challenge grading, and handoff notifications.
- `db/{connection,migrations,seed,models,item_repo,match_repo,ops_repo,database}.py`: Row-locked (`FOR UPDATE` / `BEGIN IMMEDIATE`) PostgreSQL and SQLite repositories with automatic baseline seeding.
- `static/{index.html,tailwind.css,styles.css,js/*.js}`: WCAG AA accessible, responsive multi-view SPA with pre-compiled Tailwind CSS (zero external script CDN), drawer focus management, dialog focus traps, and `>= 44px` mobile touch targets.

## Quality & Deployment
- Keep repository under 5 MB on `main`, with zero committed `.env` or database files.
- Verify via `pytest`, `ruff check .`, `node --check static/js/*.js`, and `TEST_DATABASE_URL=... pytest tests/test_postgres_integration.py`.
- Deployed on Vercel Serverless (`https://reclaim-ai-recovery.vercel.app`) backed by Neon PostgreSQL.
