"""Report builders: CSV (spreadsheet-safe), plain-text summary and PDF."""
import io
from datetime import datetime, timezone

import pandas as pd

from backend import analytics

DISCLAIMER = ("Educational lab project. Data comes from a localhost-only Cowrie honeypot "
              "(or clearly labelled simulated events). Alerts are simple heuristics, not "
              "professional threat detection.")


def _csv_safe(value):
    """Stop spreadsheet apps from running attacker-supplied text as a formula."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def df_to_csv_bytes(df) -> bytes:
    safe = df.copy()
    for column in safe.columns:
        if safe[column].dtype == object or str(safe[column].dtype).startswith("str"):
            safe[column] = safe[column].map(_csv_safe)
    return safe.to_csv(index=False).encode("utf-8")


def _summary_data(df, alerts_df):
    metrics = analytics.compute_metrics(df)
    return {
        "metrics": metrics,
        "top_ips": analytics.top_n(df, "src_ip", 5),
        "top_users": analytics.top_n(df, "username", 5),
        "top_cmds": analytics.top_n(df, "command", 5),
        "alert_counts": alerts_df["severity"].value_counts().to_dict() if not alerts_df.empty else {},
        "start": df["timestamp"].min() if not df.empty else None,
        "end": df["timestamp"].max() if not df.empty else None,
    }


def build_summary_text(df, alerts_df) -> str:
    d = _summary_data(df, alerts_df)
    m = d["metrics"]
    lines = [
        "CLOUD HONEYPOT MONITORING DASHBOARD - SUMMARY REPORT",
        f"Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}",
        f"Data range (UTC): {d['start']} to {d['end']}",
        "",
        DISCLAIMER,
        "",
        "KEY METRICS",
        f"  Total events:        {m['total_events']}",
        f"  Connection attempts: {m['connection_attempts']}",
        f"  Unique source IPs:   {m['unique_ips']}",
        f"  Login failures:      {m['login_failures']}",
        f"  Login successes:     {m['login_successes']}",
        f"  Unique usernames:    {m['unique_usernames']}",
        f"  Sessions:            {m['total_sessions']}",
        "",
        "ALERTS (heuristic): " + (", ".join(f"{k}: {v}" for k, v in d["alert_counts"].items()) or "none"),
    ]
    for title, key, col in (("TOP SOURCE IPs", "top_ips", "src_ip"), ("TOP USERNAMES", "top_users", "username"),
                            ("TOP COMMANDS (text only, never executed)", "top_cmds", "command")):
        lines += ["", title]
        lines += [f"  {r[col]}: {r['count']}" for _, r in d[key].iterrows()] or ["  (none)"]
    return "\n".join(lines) + "\n"


def build_pdf(df, alerts_df) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    d = _summary_data(df, alerts_df)
    m = d["metrics"]
    styles = getSampleStyleSheet()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, title="Honeypot Summary Report")

    def table(rows, widths=None):
        t = Table(rows, colWidths=widths)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
        ]))
        return t

    def esc(x):  # reportlab paragraphs use XML-ish markup
        return str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    story = [Paragraph("Cloud Honeypot Monitoring Dashboard", styles["Title"]),
             Paragraph("Summary report - Isolated SSH Threat Observation &amp; Event Analytics", styles["Heading3"]),
             Paragraph(f"Generated (UTC): {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S}<br/>"
                       f"Data range (UTC): {d['start']} to {d['end']}", styles["Normal"]),
             Spacer(1, 8), Paragraph(esc(DISCLAIMER), styles["Italic"]), Spacer(1, 12),
             Paragraph("Key metrics", styles["Heading2"]),
             table([["Metric", "Value"], ["Total events", m["total_events"]],
                    ["Connection attempts", m["connection_attempts"]], ["Unique source IPs", m["unique_ips"]],
                    ["Login failures", m["login_failures"]], ["Login successes", m["login_successes"]],
                    ["Unique usernames", m["unique_usernames"]], ["Sessions", m["total_sessions"]]],
                   [250, 100])]
    for title, key, col in (("Top source IPs", "top_ips", "src_ip"), ("Top usernames", "top_users", "username"),
                            ("Top commands (text only, never executed)", "top_cmds", "command")):
        rows = [[col.replace("_", " ").title(), "Count"]] + [[esc(r[col]), r["count"]] for _, r in d[key].iterrows()]
        story += [Spacer(1, 12), Paragraph(title, styles["Heading2"]), table(rows, [300, 60])]
    story += [Spacer(1, 12), Paragraph("Alerts (educational heuristics)", styles["Heading2"])]
    if alerts_df.empty:
        story.append(Paragraph("No alerts for the selected data.", styles["Normal"]))
    else:
        rows = [["Time (UTC)", "Severity", "Type", "Source"]]
        for _, r in alerts_df.head(15).iterrows():
            rows.append([str(r["timestamp"])[:19], r["severity"], esc(r["alert_type"]), esc(r["source_ip"])])
        story.append(table(rows, [110, 55, 150, 100]))
    doc.build(story)
    return buffer.getvalue()
