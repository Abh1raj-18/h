import pytest

from backend import database, test_generator as tg


def test_only_localhost_allowed():
    tg.assert_local_target("127.0.0.1")
    for host in ["8.8.8.8", "localhost", "192.168.1.5", "example.com", "0.0.0.0", ""]:
        with pytest.raises(tg.LabModeError):
            tg.assert_local_target(host)


def test_cli_has_no_host_option():
    import inspect
    assert "--host" not in inspect.getsource(tg.main)


def test_live_refuses_when_honeypot_down(monkeypatch):
    monkeypatch.setattr(tg, "honeypot_reachable", lambda *a, **k: False)
    with pytest.raises(tg.CowrieUnreachable):
        tg.run_live_test(sessions=1)


def test_simulation_is_labelled_and_uses_fake_ips(conn):
    added = tg.simulate_events(conn, sessions=5, seed=3)
    assert added > 0
    origins = {r[0] for r in conn.execute("SELECT DISTINCT origin FROM events")}
    assert origins == {"simulation"}
    ips = {r[0] for r in conn.execute("SELECT DISTINCT src_ip FROM events")}
    assert all(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for ip in ips)
    dump = " ".join(str(tuple(r)) for r in conn.execute("SELECT * FROM events"))
    assert "sim-dummy" not in dump


def test_simulation_session_cap(conn):
    tg.simulate_events(conn, sessions=10_000, include_burst=False, seed=1)
    sessions = conn.execute("SELECT COUNT(DISTINCT session_id) FROM events").fetchone()[0]
    assert sessions <= tg.MAX_SIM_SESSIONS


def test_safe_commands_have_no_dangerous_words():
    for cmd in tg.SAFE_COMMANDS:
        assert not any(w in cmd for w in ("rm ", "wget", "curl", "sudo", "nc ", "chmod", ">"))
