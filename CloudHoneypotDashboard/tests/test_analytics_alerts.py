from backend import alerts, analytics, database, reports, test_generator


def seeded(conn):
    test_generator.simulate_events(conn, sessions=30, seed=1)
    return analytics.load_events(conn)


def test_empty_database_is_safe(conn):
    df = analytics.load_events(conn)
    assert df.empty
    assert analytics.compute_metrics(df)["total_events"] == 0
    assert alerts.generate_alerts(df).empty
    assert analytics.source_stats(df).empty and analytics.username_stats(df).empty
    assert analytics.command_stats(df).empty


def test_metrics_match_database(conn):
    df = seeded(conn)
    m = analytics.compute_metrics(df)
    n = database.count_events(conn)
    assert m["total_events"] == n
    assert m["connection_attempts"] == conn.execute(
        "SELECT COUNT(*) FROM events WHERE event_type='cowrie.session.connect'").fetchone()[0]
    assert m["unique_ips"] == conn.execute("SELECT COUNT(DISTINCT src_ip) FROM events").fetchone()[0]
    assert m["login_failures"] + m["login_successes"] > 0


def test_filters(conn):
    df = seeded(conn)
    only = analytics.apply_filters(df, ips=["203.0.113.50"])
    assert len(only) > 0 and set(only["src_ip"]) == {"203.0.113.50"}
    assert len(analytics.apply_filters(df, text="whoami")) <= len(df)
    assert analytics.apply_filters(df, usernames=["no-such-user"]).empty


def test_burst_triggers_alerts_and_quiet_data_does_not(conn):
    df = seeded(conn)
    result = alerts.generate_alerts(df)
    types = set(result["alert_type"])
    assert "Repeated login attempts" in types and "Multiple usernames tried" in types
    assert "203.0.113.50" in set(result["source_ip"])
    # two events only -> nothing should fire
    assert alerts.generate_alerts(df.head(2)).empty


def test_csv_formula_injection_is_neutralised(conn):
    import pandas as pd
    lines = reports.df_to_csv_bytes(pd.DataFrame({"username": ["=1+1", "@cmd", "ok"]})).decode().splitlines()
    assert lines[1:] == ["'=1+1", "'@cmd", "ok"]


def test_reports_build(conn):
    df = seeded(conn)
    a = alerts.generate_alerts(df)
    assert "KEY METRICS" in reports.build_summary_text(df, a)
    assert reports.build_pdf(df, a)[:4] == b"%PDF"
    assert reports.df_to_csv_bytes(analytics.source_stats(df)).startswith(b"src_ip")


def test_clear_events(conn):
    seeded(conn)
    assert database.clear_events(conn) > 0
    assert database.count_events(conn) == 0
