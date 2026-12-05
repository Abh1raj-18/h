"""System status shown in the dashboard sidebar."""
from datetime import datetime, timezone

from backend import config, database
from backend.test_generator import honeypot_reachable


def _age_seconds(value):
    if not value:
        return None
    try:
        then = datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - then).total_seconds()


def get_status(conn) -> dict:
    port = config.cowrie_port()
    reachable = honeypot_reachable(port)
    log_exists = config.log_path().exists()
    last_run = database.get_state(conn, "last_run")
    age = _age_seconds(last_run)
    running = age is not None and age < max(15, config.ingest_interval() * 5)
    last_event = conn.execute("SELECT MAX(timestamp) AS t FROM events").fetchone()["t"]
    return {
        "cowrie": ("Reachable", "ok", f"127.0.0.1:{port}") if reachable
                  else ("Not reachable", "warn", f"nothing listening on 127.0.0.1:{port}"),
        "log": ("Found", "ok", str(config.log_path().name)) if log_exists
               else ("Not found yet", "warn", "start Cowrie first"),
        "database": ("Ready", "ok", f"{database.count_events(conn)} events"),
        "ingestion": ("Active", "ok", f"last run {int(age)}s ago") if running
                     else ("Idle", "warn", "run the ingestion service or click 'Ingest now'"),
        "last_event": last_event or "no events yet",
    }
