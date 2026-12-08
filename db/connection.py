"""
Database connection factory, dialect detection, SQL adaptation,
and reusable atomic transaction context managers for SQLite and PostgreSQL.
"""

from contextlib import contextmanager
import logging
import os
import sqlite3
import tempfile
from typing import Any, Callable, Iterator, Optional

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - optional when only SQLite is installed
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

import core.config as app_config

logger = logging.getLogger(__name__)

PG_INIT_ADVISORY_LOCK_ID: int = 948271
PG_SEED_ADVISORY_LOCK_ID: int = 948272
VERCEL_SQLITE_PATH: str = os.path.join(tempfile.gettempdir(), "lost_found.db")
LOCAL_SQLITE_PATH: str = "lost_found.db"


def get_database_url() -> str:
    """Return configured PostgreSQL/database URL from env or core.config."""
    return (os.getenv("DATABASE_URL", "") or app_config.DATABASE_URL).strip()


def is_postgres_url(url: Optional[str] = None) -> bool:
    """Return True when the active or provided connection URL targets PostgreSQL."""
    target = (url if url is not None else get_database_url()).strip().lower()
    return target.startswith("postgresql://") or target.startswith("postgres://")


def is_postgres_conn(conn: Any) -> bool:
    """Detect PostgreSQL vs SQLite per connection object (supports test monkeypatching)."""
    return not isinstance(conn, sqlite3.Connection)


def adapt_sql(sql: str, is_pg: bool) -> str:
    """Translate '?' SQLite parameter placeholders to '%s' for psycopg."""
    return sql.replace("?", "%s") if is_pg else sql


def exec_sql(cursor: Any, sql: str, params: Any = (), is_pg: bool = False) -> Any:
    """Execute a parameterized query using the connection's placeholder style."""
    return cursor.execute(adapt_sql(sql, is_pg), params)


def _is_rollback_ignorable(exc: Exception) -> bool:
    if isinstance(exc, (sqlite3.Error, OSError)):
        return True
    return (type(exc).__module__ or "").startswith("psycopg")


def _rollback_safe(conn: Any, is_pg: bool) -> None:
    """Attempt rollback during error recovery without masking the primary failure."""
    try:
        if is_pg:
            conn.rollback()
        else:
            conn.execute("ROLLBACK")
    except Exception as exc:
        if not _is_rollback_ignorable(exc):
            raise
        logger.debug("Rollback ignored after failure: %s", type(exc).__name__)


def _commit_conn(conn: Any, is_pg: bool) -> None:
    if is_pg:
        conn.commit()
    else:
        conn.execute("COMMIT")


def get_connection() -> Any:
    """
    Create a database connection: PostgreSQL via psycopg when DATABASE_URL is
    configured, otherwise local SQLite fallback.
    """
    db_url = get_database_url()
    if is_postgres_url(db_url):
        if psycopg is None or dict_row is None:
            raise RuntimeError("psycopg is required when DATABASE_URL targets PostgreSQL.")
        return psycopg.connect(db_url, row_factory=dict_row)

    sqlite_path = VERCEL_SQLITE_PATH if os.getenv("VERCEL") else LOCAL_SQLITE_PATH
    conn = sqlite3.connect(
        sqlite_path,
        check_same_thread=False,
        detect_types=sqlite3.PARSE_DECLTYPES,
    )
    conn.row_factory = sqlite3.Row
    return conn


class AtomicTransaction:
    """Handle passed into atomic_transaction blocks for explicit abort/commit control."""

    def __init__(self, conn: Any, cursor: Any, is_pg: bool) -> None:
        self.conn = conn
        self.cursor = cursor
        self.is_pg = is_pg
        self.aborted = False

    def execute(self, sql: str, params: Any = ()) -> Any:
        """Execute a statement within the active atomic transaction."""
        return exec_sql(self.cursor, sql, params, self.is_pg)

    def abort(self) -> None:
        """Mark transaction to roll back cleanly without raising an exception."""
        self.aborted = True


@contextmanager
def db_session(
    conn_factory: Callable[[], Any] = get_connection,
    commit: bool = False,
) -> Iterator[tuple[Any, Any, bool]]:
    """
    Manage connection lifecycle safely for standard reads and single-statement writes.
    Always rolls back on unhandled errors and closes the connection.
    """
    conn = conn_factory()
    is_pg = is_postgres_conn(conn)
    cursor = conn.cursor()
    completed = False
    try:
        yield conn, cursor, is_pg
        if commit:
            conn.commit()
        completed = True
    finally:
        if commit and not completed:
            _rollback_safe(conn, is_pg)
        conn.close()


@contextmanager
def atomic_transaction(
    conn_factory: Callable[[], Any] = get_connection,
) -> Iterator[AtomicTransaction]:
    """
    Open an atomic write transaction (BEGIN IMMEDIATE on SQLite, explicit commit/rollback
    on PostgreSQL), guaranteeing rollback on exceptions or explicit abort(), and cleanup.
    """
    conn = conn_factory()
    is_pg = is_postgres_conn(conn)
    cursor = conn.cursor()
    if not is_pg:
        conn.isolation_level = None
        cursor.execute("BEGIN IMMEDIATE")
    tx = AtomicTransaction(conn, cursor, is_pg)
    finished = False
    try:
        yield tx
        if tx.aborted:
            _rollback_safe(conn, is_pg)
        else:
            _commit_conn(conn, is_pg)
        finished = True
    finally:
        if not finished:
            _rollback_safe(conn, is_pg)
        conn.close()
