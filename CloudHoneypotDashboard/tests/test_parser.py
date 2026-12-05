import json

import pytest

from backend import parser


def line(**kw):
    base = {"eventid": "cowrie.login.failed", "timestamp": "2025-01-02T03:04:05.123456Z",
            "src_ip": "192.0.2.1", "session": "abc", "username": "root", "password": "TopSecret!",
            "message": "login attempt [root/TopSecret!] failed"}
    base.update(kw)
    return json.dumps(base)


def test_password_never_stored():
    event = parser.parse_line(line())
    assert "TopSecret" not in json.dumps(event)
    assert event["login_status"] == "failure" and event["category"] == "Authentication"
    assert event["username"] == "root" and event["session_id"] == "abc"


def test_timestamp_normalized_to_utc():
    assert parser.normalize_timestamp("2025-01-02T03:04:05+05:30") == "2025-01-01 21:34:05"
    assert parser.normalize_timestamp("2025-01-02T03:04:05.5Z") == "2025-01-02 03:04:05"
    assert parser.normalize_timestamp("garbage") is None
    assert parser.normalize_timestamp(None) is None


def test_malformed_lines_raise_valueerror():
    for bad in ["", "   ", "{not json", "[1,2]", '"text"']:
        with pytest.raises(ValueError):
            parser.parse_line(bad)


def test_missing_fields_do_not_crash():
    event = parser.parse_line('{"eventid": "cowrie.session.connect"}')
    assert event["src_ip"] is None and event["username"] is None and event["timestamp"]
    event = parser.parse_line("{}")
    assert event["event_type"] == "unknown" and event["category"] == "Other"


def test_command_sanitized_and_classified():
    event = parser.parse_line(json.dumps({"eventid": "cowrie.command.input", "input": "mysql -pHunter2 --password=abc\x00"}))
    assert "Hunter2" not in event["command"] and "abc" not in event["command"]
    assert parser.classify_command("wget http://x/y") == "Download attempt (not executed)"
    assert parser.classify_command("/bin/ls -la") == "File system browsing"
    assert parser.classify_command("zzz") == "Unclassified"
    assert event["category"] == "Command"


def test_command_length_limited():
    event = parser.parse_line(json.dumps({"eventid": "cowrie.command.input", "input": "echo " + "a" * 5000}))
    assert len(event["command"]) <= 200


def test_same_line_same_hash_different_origin_differs():
    assert parser.parse_line(line())["event_hash"] == parser.parse_line(line())["event_hash"]
    assert parser.parse_line(line())["event_hash"] != parser.parse_line(line(), origin="simulation")["event_hash"]
