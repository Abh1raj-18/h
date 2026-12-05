import streamlit as st

from backend import alerts
from dashboard import theme

ICON = {"High": "🔴 High", "Medium": "🟠 Medium", "Low": "🟡 Low"}


def render(df, ctx):
    st.subheader("Alerts")
    st.markdown('<div class="safety">These are <b>educational heuristic alerts</b> built from simple '
                'threshold rules. They are not professional threat detection.</div>', unsafe_allow_html=True)
    d = alerts.DEFAULTS
    with st.expander("Rule thresholds (change to experiment)"):
        c1, c2, c3 = st.columns(3)
        thresholds = {
            "repeat_logins": c1.number_input("Repeated logins: attempts", 2, 100, d["repeat_logins"]),
            "repeat_window_s": c1.number_input("Repeated logins: window (s)", 5, 3600, d["repeat_window_s"]),
            "volume_events": c2.number_input("High volume: events", 5, 1000, d["volume_events"]),
            "volume_window_s": c2.number_input("High volume: window (s)", 10, 3600, d["volume_window_s"]),
            "multi_users": c3.number_input("Multiple usernames: count", 2, 50, d["multi_users"]),
            "multi_users_window_s": c3.number_input("Multiple usernames: window (s)", 10, 3600, d["multi_users_window_s"]),
            "spike_min_events": c1.number_input("Spike: min events per 5 min", 5, 1000, d["spike_min_events"]),
        }
    result = alerts.generate_alerts(df, thresholds)
    ctx["alerts"] = result
    if result.empty:
        st.success("No alerts triggered for the selected data.")
        return
    counts = result["severity"].value_counts()
    cols = st.columns(3)
    with cols[0]: theme.metric_card("High severity", int(counts.get("High", 0)), "red")
    with cols[1]: theme.metric_card("Medium severity", int(counts.get("Medium", 0)), "amber")
    with cols[2]: theme.metric_card("Low severity", int(counts.get("Low", 0)), "blue")
    shown = result.copy()
    shown["severity"] = shown["severity"].map(ICON)
    st.dataframe(shown, width="stretch", hide_index=True,
                 column_config={"timestamp": st.column_config.DatetimeColumn(
                     "timestamp (UTC)", format="YYYY-MM-DD HH:mm:ss"),
                     "events": "events in window"})
