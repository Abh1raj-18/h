"""Central configuration. Values come from environment variables / .env.

NOTE: the lab host is a constant on purpose. Nothing in this project can be
pointed at another machine by changing a setting.
"""
import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional
    load_dotenv = None

ROOT = Path(__file__).resolve().parent.parent
if load_dotenv:
    load_dotenv(ROOT / ".env")

LAB_HOST = "127.0.0.1"  # fixed - the honeypot is localhost-only


def _resolve(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def cowrie_port() -> int:
    try:
        port = int(os.getenv("COWRIE_PORT", "2222"))
    except ValueError:
        return 2222
    return port if 1024 <= port <= 65535 else 2222


def db_path() -> Path:
    return _resolve(os.getenv("DB_PATH", "data/honeypot.db"))


def log_path() -> Path:
    return _resolve(os.getenv("COWRIE_LOG_PATH", "data/cowrie-logs/cowrie.json"))


def ingest_interval() -> float:
    try:
        return max(0.5, float(os.getenv("INGEST_INTERVAL_SECONDS", "2")))
    except ValueError:
        return 2.0
