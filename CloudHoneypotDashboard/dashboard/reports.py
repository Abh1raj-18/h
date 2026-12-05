from datetime import datetime, timezone

import streamlit as st

from backend import alerts, analytics, reports


def render(df, ctx):
    st.subheader("Reports")
    st.caption("Exports use the current sidebar filters. Cells starting with = + - @ are prefixed with ' "
               "so spreadsheet programs never treat attacker-supplied text as a formula.")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    alert_df = ctx.get("alerts")
    if alert_df is None:
        alert_df = alerts.generate_alerts(df)

    c1, c2, c3 = st.columns(3)
    c1.download_button("Filtered events (CSV)", reports.df_to_csv_bytes(df.drop(columns=["id"])),
                       f"events_{stamp}.csv", "text/csv", width="stretch")
    c2.download_button("Source statistics (CSV)", reports.df_to_csv_bytes(analytics.source_stats(df)),
                       f"sources_{stamp}.csv", "text/csv", width="stretch")
    c3.download_button("Username statistics (CSV)", reports.df_to_csv_bytes(analytics.username_stats(df)),
                       f"usernames_{stamp}.csv", "text/csv", width="stretch")

    summary = reports.build_summary_text(df, alert_df)
    d1, d2 = st.columns(2)
    d1.download_button("Summary report (TXT)", summary, f"summary_{stamp}.txt", "text/plain", width="stretch")
    try:
        d2.download_button("Summary report (PDF)", reports.build_pdf(df, alert_df),
                           f"summary_{stamp}.pdf", "application/pdf", width="stretch")
    except ImportError:
        d2.info("Install reportlab to enable PDF export: pip install reportlab")
    with st.expander("Preview summary report"):
        st.code(summary, language="text")
