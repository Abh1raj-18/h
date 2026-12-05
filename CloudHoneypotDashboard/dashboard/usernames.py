import plotly.express as px
import streamlit as st

from backend import analytics
from dashboard import theme


def render(df, ctx):
    st.subheader("Username Analysis")
    stats = analytics.username_stats(df)
    if stats.empty:
        st.info("No login attempts with usernames in the selected data.")
        return
    st.caption("Only usernames are stored. Passwords are never saved by this project.")
    query = st.text_input("Search usernames", placeholder="e.g. adm")
    if query:
        stats = stats[stats["username"].str.contains(query, case=False, regex=False, na=False)]
    if stats.empty:
        st.warning("No usernames match that search.")
        return
    top = stats.head(15)
    fig = px.bar(top, x="username", y=["failures", "successes"], barmode="stack",
                 title="Most attempted usernames",
                 color_discrete_map={"failures": theme.AMBER, "successes": theme.RED})
    theme.show(fig)
    st.dataframe(stats, width="stretch", hide_index=True)
