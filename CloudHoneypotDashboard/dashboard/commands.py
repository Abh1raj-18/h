import plotly.express as px
import streamlit as st

from backend import analytics
from dashboard import theme


def render(df, ctx):
    st.subheader("Command Analysis")
    st.caption("Commands are stored and shown as plain text only. They are never executed. "
               "Labels are guesses based on the first word of the command.")
    stats = analytics.command_stats(df)
    if stats.empty:
        st.info("No commands observed yet. Generate live test activity (it types harmless commands "
                "into the honeypot shell) or insert simulated events.")
        return
    left, right = st.columns(2)
    with left:
        fig = px.bar(stats.head(12), x="count", y="command", orientation="h", title="Command frequency")
        fig.update_yaxes(autorange="reversed")
        theme.show(fig)
    with right:
        labels = stats.groupby("label")["count"].sum().reset_index()
        fig = px.pie(labels, names="label", values="count", hole=0.5, title="Command categories")
        theme.show(fig)
    st.dataframe(stats, width="stretch", hide_index=True)
