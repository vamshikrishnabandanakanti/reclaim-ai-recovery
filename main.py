"""
reclaim. (Lost & Found Detective) - FastAPI Application Entrypoint
"""

from contextlib import asynccontextmanager
import os
import threading
from typing import Any, AsyncIterator, Awaitable, Callable

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

import core.config as app_config
from db import database as db
from db.database import init_db, seed_demo_data
from routes.auth import (
    client_key as _client_key,
    question_rate_limiter,
    rate_limiter,
    report_rate_limiter,
)
from routes.recovery import router as recovery_router
from routes.reports import router as reports_router


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

_db_init_lock = threading.Lock()
_initialized_conn_fn: Any = None

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com data:; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)
_SENSITIVE_NO_STORE_PREFIXES = ("/api/staff/", "/api/notifications", "/api/demo/")
_SENSITIVE_NO_STORE_SUFFIXES = ("/recovery", "/verify", "/questions", "/redeem", "/manual-review")


def _ensure_db_ready() -> None:
    """Thread-safe lazy DB initialization for serverless cold starts."""
    global _initialized_conn_fn
    if _initialized_conn_fn is db.get_connection:
        return
    with _db_init_lock:
        if _initialized_conn_fn is db.get_connection:
            return
        init_db()
        seed_demo_data()
        _initialized_conn_fn = db.get_connection


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Ensure DB readiness on API requests and attach hardened security & cache headers."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Initialize DB lazily for API calls and attach HTTP security headers."""
        path = request.url.path
        if path.startswith("/api/"):
            _ensure_db_ready()
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Content-Security-Policy"] = _CSP_POLICY
        if path.startswith(_SENSITIVE_NO_STORE_PREFIXES) or path.endswith(_SENSITIVE_NO_STORE_SUFFIXES):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize schema and seed baseline cases during application startup."""
    _ensure_db_ready()
    yield


app = FastAPI(
    title="reclaim.",
    description="Lost doesn't mean gone.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=app_config.ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Claim-Token",
        "X-Claim-Tokens",
        "X-Recovery-Token",
        "X-Staff-Token",
        "X-Admin-Token",
    ],
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.include_router(reports_router)
app.include_router(recovery_router)


@app.api_route("/", methods=["GET", "HEAD"])
async def serve_homepage() -> FileResponse:
    """Serve the main single-page web interface."""
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.api_route("/health", methods=["GET", "HEAD"])
async def health_check() -> dict[str, str]:
    """Return service health and active database backend status."""
    return {
        "status": "healthy",
        "service": "lost-found-detective",
        "database": "postgresql" if db.is_postgres_url() else "sqlite",
    }


__all__ = [
    "_client_key",
    "_ensure_db_ready",
    "app",
    "health_check",
    "question_rate_limiter",
    "rate_limiter",
    "report_rate_limiter",
    "serve_homepage",
]
