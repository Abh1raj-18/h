import plotly.express as px
import streamlit as st

from backend import analytics
from dashboard import theme


def render(df, ctx):
    st.subheader("Source Analysis")
    st.caption("IP addresses are never geolocated or sent to any external service.")
    stats = analytics.source_stats(df)
    if stats.empty:
        st.info("No source IP addresses in the selected data.")
        return
    left, right = st.columns(2)
    with left:
        fig = px.bar(stats.head(10), x="events", y="src_ip", orientation="h", title="Top source IPs")
        fig.update_yaxes(autorange="reversed")
        fig.update_traces(marker_color=theme.TEAL)
        theme.show(fig)
    with right:
        fig = px.bar(stats.head(10), x="src_ip", y=["login_failures", "login_successes"],
                     title="Login outcomes per source", barmode="stack",
                     color_discrete_map={"login_failures": theme.AMBER, "login_successes": theme.RED})
        theme.show(fig)

    st.markdown("**Events per source**")
    st.dataframe(stats, width="stretch", hide_index=True)

    chosen = st.selectbox("Activity over time for source", ["All sources"] + list(stats["src_ip"]))
    subset = df if chosen == "All sources" else df[df["src_ip"] == chosen]
    series = analytics.events_over_time(subset)
    fig = px.line(series, x="timestamp", y="events", markers=True, title=f"Activity over time - {chosen}")
    theme.show(fig)
