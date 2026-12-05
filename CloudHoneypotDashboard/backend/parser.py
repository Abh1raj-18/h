"""Turns one raw Cowrie JSON log line into a clean, safe event dictionary.

Safety rules implemented here:
  * passwords are NEVER copied out of the log line (the field is simply ignored)
  * free-text 'message' fields of login events are NOT stored (Cowrie puts the
    password inside them)
  * command text is sanitized (control characters removed, secrets redacted,
    length limited) and is only ever stored as text - it is never executed
"""
import hashlib
import json
import re
from datetime import datetime, timezone

CATEGORY_MAP = {
    "cowrie.session.connect": "Connection",
    "cowrie.session.closed": "Session",
    "cowrie.session.params": "Session",
    "cowrie.client.version": "Client Info",
    "cowrie.client.kex": "Client Info",
    "cowrie.client.size": "Client Info",
    "cowrie.login.success": "Authentication",
    "cowrie.login.failed": "Authentication",
    "cowrie.command.input": "Command",
    "cowrie.command.success": "Command",
    "cowrie.command.failed": "Command",
    "cowrie.session.file_download": "File Activity",
    "cowrie.session.file_upload": "File Activity",
}
PREFIX_CATEGORY = [
    ("login", "Authentication"), ("command", "Command"), ("file", "File Activity"),
    ("session", "Session"), ("client", "Client Info"),
]

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SECRET_PATTERNS = [
    (re.compile(r"(?i)(--?pass(?:word|wd)?[=\s]+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(pass(?:word|wd)?|pwd|token|secret|api[_-]?key)=\S+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(\s-p)(\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(://[^:/\s]+:)[^@\s]+@"), r"\1[REDACTED]@"),
]

# Harmless classification labels (based only on the first word of the text).
_LABELS = {
    "System reconnaissance": {"whoami", "id", "uname", "hostname", "uptime", "w", "who", "last",
                              "lscpu", "free", "df", "ps", "top", "env", "printenv", "date"},
    "File system browsing": {"ls", "pwd", "cd", "cat", "head", "tail", "find", "less", "more",
                             "stat", "file", "tree"},
    "Network inspection": {"ifconfig", "ip", "netstat", "ss", "ping", "nslookup", "dig",
                           "traceroute", "arp", "nc"},
    "Download attempt (not executed)": {"wget", "curl", "tftp", "ftp", "scp"},
    "Account / permission change": {"sudo", "su", "passwd", "useradd", "adduser", "chmod",
                                    "chown", "chpasswd", "visudo"},
    "Harmless output": {"echo", "printf", "clear", "exit", "logout", "true", "help"},
}
_TOKEN_TO_LABEL = {tok: label for label, toks in _LABELS.items() for tok in toks}


def clean_text(value, max_len=200):
    """Make any value a short, single-line, control-character-free string."""
    if value is None:
        return None
    text = _CONTROL.sub(" ", str(value)).strip()
    return text[:max_len] if text else None


def sanitize_command(command, max_len=200):
    text = clean_text(command, max_len=1000)
    if not text:
        return None
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text[:max_len]


def classify_command(command):
    if not command:
        return None
    first = command.strip().split()[0].lower().rsplit("/", 1)[-1]
    return _TOKEN_TO_LABEL.get(first, "Unclassified")


def normalize_timestamp(value):
    """Return 'YYYY-MM-DD HH:MM:SS' in UTC, or None if the value is unusable."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def categorize(event_type):
    if event_type in CATEGORY_MAP:
        return CATEGORY_MAP[event_type]
    lowered = event_type.lower()
    for word, category in PREFIX_CATEGORY:
        if word in lowered:
            return category
    return "Other"


def _build_details(event_type, data, username):
    if event_type == "cowrie.session.connect":
        return clean_text(f"Connection from {data.get('src_ip', '?')} to port {data.get('dst_port', '?')}")
    if event_type == "cowrie.login.failed":
        return clean_text(f"Login failed for user '{username}'")
    if event_type == "cowrie.login.success":
        return clean_text(f"Login succeeded for user '{username}'")
    if event_type == "cowrie.session.closed":
        return clean_text(f"Session closed after {data.get('duration', '?')} s")
    if event_type == "cowrie.client.version":
        return clean_text(f"SSH client: {data.get('version', 'unknown')}")
    if event_type.startswith("cowrie.command"):
        return "Command text observed (stored as data only)"
    if "login" in event_type.lower():
        return None  # never store free text from anything that looks like a login
    return clean_text(data.get("message"), 150)


def parse_line(line, origin="cowrie"):
    """Parse one JSON log line. Raises ValueError for unusable lines."""
    line = line.strip()
    if not line:
        raise ValueError("empty line")
    try:
        data = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON line is not an object")

    event_type = clean_text(data.get("eventid"), 80) or "unknown"
    username = clean_text(data.get("username"), 64)
    command = sanitize_command(data.get("input")) if event_type.startswith("cowrie.command") else None

    if event_type == "cowrie.login.success":
        login_status = "success"
    elif event_type == "cowrie.login.failed":
        login_status = "failure"
    else:
        login_status = None

    return {
        "event_hash": hashlib.sha256((origin + "|" + line).encode("utf-8", "replace")).hexdigest(),
        "timestamp": normalize_timestamp(data.get("timestamp"))
                     or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "event_type": event_type,
        "category": categorize(event_type),
        "src_ip": clean_text(data.get("src_ip"), 64),
        "username": username,
        "session_id": clean_text(data.get("session"), 64),
        "login_status": login_status,
        "command": command,
        "command_label": classify_command(command),
        "details": _build_details(event_type, data, username),
        "origin": origin,
    }
