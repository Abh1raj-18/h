import plotly.express as px
import streamlit as st

from backend import analytics
from dashboard import theme


def render(df, ctx):
    st.subheader("Overview")
    m = analytics.compute_metrics(df)
    cols = st.columns(4)
    with cols[0]: theme.metric_card("Total events", m["total_events"], "blue")
    with cols[1]: theme.metric_card("Connection attempts", m["connection_attempts"], "blue")
    with cols[2]: theme.metric_card("Unique source IPs", m["unique_ips"], "teal")
    with cols[3]: theme.metric_card("Total sessions", m["total_sessions"], "teal")
    cols = st.columns(3)
    with cols[0]: theme.metric_card("Login failures", m["login_failures"], "amber")
    with cols[1]: theme.metric_card("Login successes", m["login_successes"], "red" if m["login_successes"] else "teal")
    with cols[2]: theme.metric_card("Unique usernames", m["unique_usernames"], "teal")

    over_time = analytics.events_over_time(df)
    fig = px.area(over_time, x="timestamp", y="events", title="Events over time (UTC)")
    fig.update_traces(line_color=theme.BLUE, fillcolor="rgba(59,130,246,.25)")
    theme.show(fig)

    left, right = st.columns(2)
    with left:
        fig = px.pie(analytics.type_counts(df), names="event_type", values="count", hole=0.5,
                     title="Event types distribution")
        theme.show(fig)
    with right:
        users = analytics.top_n(df, "username", 10)
        if users.empty:
            st.info("No usernames observed yet.")
        else:
            fig = px.bar(users, x="count", y="username", orientation="h", title="Top usernames")
            fig.update_yaxes(autorange="reversed")
            theme.show(fig)
    ips = analytics.top_n(df, "src_ip", 10)
    if not ips.empty:
        fig = px.bar(ips, x="count", y="src_ip", orientation="h", title="Top source IPs")
        fig.update_traces(marker_color=theme.TEAL)
        fig.update_yaxes(autorange="reversed")
        theme.show(fig)
