"""Cloud Honeypot Monitoring Dashboard - Streamlit entry point.

Run with:  streamlit run app.py
"""
import time

import streamlit as st

from backend import analytics, config, database, ingestion, test_generator
from backend.status import get_status
from dashboard import (alerts_page, commands, events, overview, reports, sources,
                       theme, timeline, usernames)

st.set_page_config(page_title="Cloud Honeypot Monitoring Dashboard", page_icon="🛡️", layout="wide")
theme.inject_css()

PAGES = {
    "Overview": overview, "Activity Timeline": timeline, "Source Analysis": sources,
    "Username Analysis": usernames, "Command Analysis": commands, "Event Explorer": events,
    "Alerts": alerts_page, "Reports": reports,
}


@st.cache_data(show_spinner=False)
def cached_events(db_file: str, version: tuple):
    """Reload from SQLite only when the data has changed (version = row count + max id)."""
    conn = database.connect(db_file)
    try:
        return analytics.load_events(conn)
    finally:
        conn.close()


def flash(kind, message):
    st.session_state["flash"] = (kind, message)


def sidebar_lab_controls(conn):
    with st.sidebar.expander("Lab controls", expanded=False):
        st.caption(test_generator.lab_banner())
        if st.button("Ingest now", width="stretch"):
            stats = ingestion.ingest_once(conn)
            flash("success" if stats["status"] == "ok" else "warning",
                  f"Ingestion: {stats['inserted']} new, {stats['malformed']} malformed. {stats['status']}")
            st.rerun()
        sessions = st.slider("Live test sessions", 1, 10, 3)
        if st.button("Generate live test activity (Cowrie)", width="stretch"):
            bar = st.progress(0.0)
            try:
                result = test_generator.run_live_test(sessions=sessions, progress=bar.progress)
                time.sleep(1.5)  # give Cowrie a moment to flush its log
                stats = ingestion.ingest_once(conn)
                msg = (f"Live test: {result['sessions']} sessions, {result['login_failed']} failed logins, "
                       f"{result['commands']} commands. Ingested {stats['inserted']} new events.")
                if result["errors"]:
                    msg += f" Errors: {'; '.join(result['errors'][:2])}"
                flash("success" if not result["errors"] else "warning", msg)
            except test_generator.CowrieUnreachable as exc:
                flash("error", str(exc))
            except Exception as exc:
                flash("error", f"Live test failed: {exc}")
            st.rerun()
        if st.button("Insert simulated sample events", width="stretch"):
            added = test_generator.simulate_events(conn, sessions=25)
            flash("success", f"Inserted {added} SIMULATED events (origin = simulation, fake IPs). "
                             "No network traffic was produced.")
            st.rerun()

    with st.sidebar.expander("Danger zone: clear data"):
        st.caption("Deletes all stored events from SQLite. The Cowrie log file is not touched.")
        reread = st.checkbox("Also re-read the Cowrie log from the start next time")
        confirm = st.text_input("Type DELETE to confirm")
        if st.button("Clear all events", width="stretch", disabled=confirm != "DELETE"):
            removed = database.clear_events(conn, reset_log_position=reread)
            flash("success", f"Deleted {removed} events.")
            st.rerun()


def sidebar_filters(all_df):
    st.sidebar.markdown("**Filters**")
    lo, hi = all_df["timestamp"].min().date(), all_df["timestamp"].max().date()
    picked = st.sidebar.date_input("Date range (UTC)", value=(lo, hi), min_value=lo, max_value=hi)
    start, end = (picked[0], picked[1]) if isinstance(picked, (tuple, list)) and len(picked) == 2 else (lo, hi)
    return dict(
        start=start, end=end,
        categories=st.sidebar.multiselect("Category", sorted(all_df["category"].unique())),
        event_types=st.sidebar.multiselect("Event type", sorted(all_df["event_type"].unique())),
        ips=st.sidebar.multiselect("Source IP", sorted(all_df["src_ip"].dropna().unique())),
        usernames=st.sidebar.multiselect("Username", sorted(all_df["username"].dropna().unique())),
        origins=st.sidebar.multiselect("Origin", sorted(all_df["origin"].unique()),
                                       help="cowrie = real honeypot log, simulation = generated sample data"),
    )


def main():
    conn = database.connect()
    try:
        st.markdown('<p class="app-title">Cloud Honeypot Monitoring Dashboard</p>'
                    '<p class="app-subtitle">Isolated SSH Threat Observation &amp; Event Analytics</p>',
                    unsafe_allow_html=True)
        st.markdown('<div class="safety"><b>Safety notice:</b> local educational lab only. The honeypot is bound '
                    'to 127.0.0.1, uses dummy credentials, and must never be exposed to the internet. Docker '
                    'reduces risk but does not guarantee complete isolation.</div>', unsafe_allow_html=True)

        st.sidebar.markdown("### Navigation")
        page = st.sidebar.radio("Page", list(PAGES), label_visibility="collapsed")

        status = get_status(conn)
        st.sidebar.markdown("### System status")
        with st.sidebar:
            for label, key in (("Cowrie honeypot", "cowrie"), ("Cowrie log", "log"),
                               ("Database", "database"), ("Ingestion", "ingestion")):
                text, level, hint = status[key]
                theme.status_row(label, text, level, hint)
            theme.status_row("Lab mode", "ON (localhost only)", "ok")
            theme.status_row("Last event (UTC)", status["last_event"], "ok")
            st.caption("Cowrie 'Reachable' means a TCP port answered; it does not prove the container is healthy.")

        sidebar_lab_controls(conn)

        flash_msg = st.session_state.pop("flash", None)
        if flash_msg:
            getattr(st, flash_msg[0])(flash_msg[1])

        all_df = cached_events(str(config.db_path()), database.data_version(conn))
        if all_df.empty:
            theme.empty_state()
            auto_refresh_footer()
            return

        filters = sidebar_filters(all_df)
        df = analytics.apply_filters(all_df, **filters)
        if df.empty:
            st.warning("No events match the current filters. Widen the date range or clear some filters.")
        else:
            try:
                PAGES[page].render(df, {"all_df": all_df, "conn": conn})
            except Exception as exc:  # show a readable message instead of a crash
                st.error(f"Could not render '{page}': {exc}")
        auto_refresh_footer()
    finally:
        conn.close()


def auto_refresh_footer():
    st.sidebar.markdown("---")
    auto = st.sidebar.toggle("Auto-refresh", value=False, help="Re-check the database every few seconds")
    seconds = st.sidebar.select_slider("Refresh every (s)", [3, 5, 10, 30], value=5) if auto else 0
    if auto:
        time.sleep(seconds)
        st.rerun()


main()
