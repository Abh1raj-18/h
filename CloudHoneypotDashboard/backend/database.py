"""SQLite storage layer. All queries are parameterized."""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from backend import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_hash    TEXT NOT NULL UNIQUE,   -- SHA-256 of the raw log line (duplicate guard)
    timestamp     TEXT NOT NULL,          -- UTC, 'YYYY-MM-DD HH:MM:SS'
    event_type    TEXT NOT NULL,          -- e.g. cowrie.login.failed
    category      TEXT NOT NULL,          -- Connection / Authentication / Command / ...
    src_ip        TEXT,
    username      TEXT,
    session_id    TEXT,
    login_status  TEXT,                   -- 'success' / 'failure' / NULL
    command       TEXT,                   -- sanitized command text (data only)
    command_label TEXT,                   -- harmless classification label
    details       TEXT,                   -- short human-readable description
    origin        TEXT NOT NULL DEFAULT 'cowrie',  -- 'cowrie' or 'simulation'
    ingested_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_ip       ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_user     ON events(username);
CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
CREATE INDEX IF NOT EXISTS idx_events_session  ON events(session_id);

CREATE TABLE IF NOT EXISTS ingest_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""

COLUMNS = [
    "event_hash", "timestamp", "event_type", "category", "src_ip", "username",
    "session_id", "login_status", "command", "command_label", "details",
    "origin", "ingested_at",
]


def now_utc_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


def connect(db_path=None) -> sqlite3.Connection:
    """Open the database (creating file, folders and tables if needed)."""
    path = Path(db_path) if db_path else config.db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    init_db(conn)
    return conn


def insert_events(conn, events, commit=True) -> int:
    """Insert events, silently skipping duplicates. Returns rows really inserted."""
    rows = []
    for event in events:
        row = {col: event.get(col) for col in COLUMNS}
        row["ingested_at"] = row["ingested_at"] or now_utc_str()
        row["origin"] = row["origin"] or "cowrie"
        rows.append(row)
    before = conn.total_changes
    conn.executemany(
        f"INSERT OR IGNORE INTO events ({', '.join(COLUMNS)}) "
        f"VALUES ({', '.join(':' + c for c in COLUMNS)})",
        rows,
    )
    inserted = conn.total_changes - before
    if commit:
        conn.commit()
    return inserted


def get_state(conn, key, default=None):
    row = conn.execute("SELECT value FROM ingest_state WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_state(conn, key, value, commit=True) -> None:
    conn.execute(
        "INSERT INTO ingest_state (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )
    if commit:
        conn.commit()


def count_events(conn) -> int:
    return conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]


def data_version(conn) -> tuple:
    """Cheap fingerprint used by the dashboard to know when to reload data."""
    row = conn.execute("SELECT COUNT(*) AS n, COALESCE(MAX(id), 0) AS m FROM events").fetchone()
    return (row["n"], row["m"])


def clear_events(conn, reset_log_position=False) -> int:
    """Delete all events. Optionally forget the log offset so the log is re-read."""
    deleted = count_events(conn)
    conn.execute("DELETE FROM events")
    if reset_log_position:
        conn.execute("DELETE FROM ingest_state WHERE key = 'offset'")
    conn.commit()
    return deleted
