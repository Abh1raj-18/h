import plotly.express as px
import streamlit as st

from backend import analytics
from dashboard import theme

FREQS = {"1 minute": "1min", "10 minutes": "10min", "1 hour": "1h", "1 day": "1D"}


def render(df, ctx):
    st.subheader("Activity Timeline")
    st.caption("Times are UTC. Use the date range in the sidebar to zoom in on a period.")
    choice = st.selectbox("Timeline resolution", ["Auto"] + list(FREQS))
    freq = analytics.auto_freq(df) if choice == "Auto" else FREQS[choice]
    stacked = analytics.events_over_time(df, freq, by="category")
    fig = px.bar(stacked, x="timestamp", y="events", color="category",
                 title=f"Events by category (bucket: {freq})")
    theme.show(fig, 360)

    left, right = st.columns(2)
    with left:
        fig = px.bar(analytics.by_hour_of_day(df), x="hour", y="events", title="Events by hour of day (UTC)")
        fig.update_traces(marker_color=theme.BLUE)
        fig.update_xaxes(dtick=2)
        theme.show(fig)
    with right:
        fig = px.bar(analytics.by_day(df), x="day", y="events", title="Events by day")
        fig.update_traces(marker_color=theme.TEAL)
        theme.show(fig)
