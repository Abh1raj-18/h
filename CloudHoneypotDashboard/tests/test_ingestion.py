import json

from backend import database, ingestion


def rec(n, event="cowrie.login.failed"):
    return json.dumps({"eventid": event, "timestamp": f"2025-01-01T00:00:{n:02d}Z", "src_ip": "192.0.2.9",
                       "session": "s1", "username": f"u{n}", "password": "x"}) + "\n"


def test_ingest_and_no_duplicates_on_reread(conn, tmp_path):
    log = tmp_path / "cowrie.json"
    log.write_text(rec(1) + rec(2))
    assert ingestion.ingest_once(conn, log)["inserted"] == 2
    assert ingestion.ingest_once(conn, log)["inserted"] == 0
    # forcing a full re-read (offset reset) must still not duplicate
    database.set_state(conn, "offset", 0)
    assert ingestion.ingest_once(conn, log)["inserted"] == 0
    assert database.count_events(conn) == 2


def test_incremental_and_restart(conn, tmp_path):
    log = tmp_path / "cowrie.json"
    log.write_text(rec(1))
    ingestion.ingest_once(conn, log)
    with open(log, "a") as f:
        f.write(rec(2))
    conn.close()
    conn2 = database.connect(tmp_path / "test.db")  # "restart": new connection, same DB file
    assert ingestion.ingest_once(conn2, log)["inserted"] == 1
    assert database.count_events(conn2) == 2
    conn2.close()


def test_malformed_and_partial_lines(conn, tmp_path):
    log = tmp_path / "cowrie.json"
    log.write_text(rec(1) + "{broken json\n\n" + '{"eventid": "cowrie.sess')  # last line half-written
    stats = ingestion.ingest_once(conn, log)
    assert stats["inserted"] == 1 and stats["malformed"] == 1
    with open(log, "a") as f:
        f.write('ion.connect"}\n')  # the writer finishes the line
    assert ingestion.ingest_once(conn, log)["inserted"] == 1


def test_missing_log_file_is_not_an_error(conn, tmp_path):
    stats = ingestion.ingest_once(conn, tmp_path / "nope.json")
    assert "waiting" in stats["status"] and stats["inserted"] == 0


def test_truncated_log_is_handled(conn, tmp_path):
    log = tmp_path / "cowrie.json"
    log.write_text(rec(1) + rec(2) + rec(3))
    ingestion.ingest_once(conn, log)
    log.write_text(rec(4))  # smaller than stored offset -> rotation
    assert ingestion.ingest_once(conn, log)["inserted"] == 1


def test_passwords_not_in_database(conn, tmp_path):
    log = tmp_path / "cowrie.json"
    log.write_text(rec(1))
    ingestion.ingest_once(conn, log)
    dump = " ".join(str(tuple(r)) for r in conn.execute("SELECT * FROM events"))
    assert "'x'" not in dump and "password" not in dump.lower()
