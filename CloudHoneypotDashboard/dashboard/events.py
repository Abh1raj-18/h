import math

import streamlit as st

COLUMNS = ["timestamp", "event_type", "src_ip", "username", "session_id", "category", "command", "origin"]


def render(df, ctx):
    st.subheader("Event Explorer")
    st.caption("The date, event type, source IP, username, category and origin filters in the sidebar "
               "apply here. Add a free-text search below.")
    from backend import analytics
    text = st.text_input("Search text (type, IP, username, session, command)")
    view = analytics.apply_filters(df, text=text).sort_values("timestamp", ascending=False)
    size = st.select_slider("Rows per page", [25, 50, 100, 250], value=50)
    pages = max(1, math.ceil(len(view) / size))
    page = st.number_input(f"Page (1-{pages})", min_value=1, max_value=pages, value=1, step=1)
    st.write(f"{len(view):,} matching events")
    chunk = view.iloc[(page - 1) * size: page * size]
    st.dataframe(chunk[COLUMNS], width="stretch", hide_index=True,
                 column_config={"timestamp": st.column_config.DatetimeColumn(
                     "timestamp (UTC)", format="YYYY-MM-DD HH:mm:ss")})
