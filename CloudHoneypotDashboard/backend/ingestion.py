"""Reads the Cowrie JSON log, parses new lines and stores them in SQLite.

How it avoids duplicates (two layers):
  1. It remembers how many bytes of the log it has already processed (offset).
  2. Every event has a unique hash, and the database ignores repeated hashes.
So restarting the service, or re-reading the file, never duplicates events.

Run continuously:   python -m backend.ingestion
Run one pass only:  python -m backend.ingestion --once
"""
import argparse
import logging
import time
from pathlib import Path

from backend import config, database
from backend.parser import parse_line

log = logging.getLogger("ingestion")


def ingest_once(conn, log_path=None, origin="cowrie"):
    """Process any new complete lines. Returns a stats dictionary."""
    path = Path(log_path) if log_path else config.log_path()
    stats = {"read": 0, "inserted": 0, "malformed": 0, "status": "ok"}

    if not path.exists():
        stats["status"] = f"waiting for log file: {path}"
        database.set_state(conn, "last_run", database.now_utc_str(), commit=False)
        database.set_state(conn, "last_status", stats["status"])
        return stats

    offset = int(database.get_state(conn, "offset", "0"))
    size = path.stat().st_size
    if size < offset:  # file was truncated or rotated -> start from the top
        offset = 0

    with open(path, "rb") as handle:
        handle.seek(offset)
        data = handle.read()

    last_newline = data.rfind(b"\n")
    chunk = data[: last_newline + 1] if last_newline != -1 else b""  # ignore half-written line

    events = []
    for raw in chunk.splitlines():
        text = raw.decode("utf-8", errors="replace")
        if not text.strip():
            continue
        stats["read"] += 1
        try:
            events.append(parse_line(text, origin=origin))
        except ValueError as exc:
            stats["malformed"] += 1
            log.warning("Skipping malformed line: %s", exc)

    stats["inserted"] = database.insert_events(conn, events, commit=False)
    database.set_state(conn, "offset", offset + len(chunk), commit=False)
    database.set_state(conn, "last_run", database.now_utc_str(), commit=False)
    database.set_state(conn, "last_status", "ok", commit=False)
    if stats["inserted"]:
        database.set_state(conn, "last_insert", database.now_utc_str(), commit=False)
    conn.commit()  # events and offset are saved together
    return stats


def run_forever(interval=None):
    interval = interval or config.ingest_interval()
    print(f"[ingestion] watching {config.log_path()}")
    print(f"[ingestion] database  {config.db_path()}")
    print(f"[ingestion] checking every {interval:g}s - press Ctrl+C to stop")
    while True:
        try:
            conn = database.connect()
            try:
                stats = ingest_once(conn)
            finally:
                conn.close()
            if stats["inserted"] or stats["malformed"]:
                print(f"[ingestion] +{stats['inserted']} new events, "
                      f"{stats['malformed']} malformed line(s) skipped")
        except Exception as exc:  # keep the service alive no matter what
            print(f"[ingestion] error: {exc}")
        time.sleep(interval)


def main():
    parser = argparse.ArgumentParser(description="Cowrie log ingestion service")
    parser.add_argument("--once", action="store_true", help="process the log once and exit")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING)
    if args.once:
        conn = database.connect()
        print(ingest_once(conn))
        conn.close()
        return
    try:
        run_forever()
    except KeyboardInterrupt:
        print("\n[ingestion] stopped")


if __name__ == "__main__":
    main()
