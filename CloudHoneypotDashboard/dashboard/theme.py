"""Shared look & feel: colours, CSS, metric cards and chart styling."""
import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st

NAVY, SLATE, BORDER = "#0B1220", "#111B2E", "#22314D"
BLUE, TEAL, AMBER, RED = "#3B82F6", "#2DD4BF", "#F59E0B", "#EF4444"
TEXT, MUTED = "#E2E8F0", "#94A3B8"
TONES = {"blue": BLUE, "teal": TEAL, "amber": AMBER, "red": RED}
COLORWAY = [BLUE, TEAL, AMBER, "#A78BFA", "#F472B6", "#38BDF8", RED]

CSS = f"""
<style>
html, body, [class*="css"] {{ font-family: "Segoe UI", system-ui, -apple-system, sans-serif; }}
.block-container {{ padding-top: 1.6rem; max-width: 1280px; }}
[data-testid="stSidebar"] {{ background: {SLATE}; border-right: 1px solid {BORDER}; }}
h1, h2, h3 {{ letter-spacing: -0.01em; }}
.app-title {{ font-size: 1.9rem; font-weight: 700; margin: 0; }}
.app-subtitle {{ color: {MUTED}; margin: 0.15rem 0 1rem 0; }}
.safety {{ background: rgba(245,158,11,.08); border: 1px solid rgba(245,158,11,.45);
          border-radius: 8px; padding: .55rem .9rem; font-size: .87rem; margin-bottom: 1rem; }}
.card {{ background: {SLATE}; border: 1px solid {BORDER}; border-left: 3px solid var(--tone);
        border-radius: 8px; padding: .8rem 1rem; margin-bottom: .6rem; }}
.card .label {{ color: {MUTED}; font-size: .8rem; }}
.card .value {{ font-size: 1.7rem; font-weight: 700; line-height: 1.25; }}
.status-row {{ display: flex; justify-content: space-between; font-size: .83rem;
              padding: .18rem 0; border-bottom: 1px solid {BORDER}; }}
.status-row span:first-child {{ color: {MUTED}; }}
.dot {{ display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }}
.badge {{ display:inline-block; padding: 1px 8px; border-radius: 10px; font-size:.78rem; }}
</style>
"""


def inject_css():
    st.markdown(CSS, unsafe_allow_html=True)


def metric_card(label, value, tone="blue"):
    st.markdown(
        f'<div class="card" style="--tone:{TONES[tone]}"><div class="label">{label}</div>'
        f'<div class="value">{value:,}</div></div>', unsafe_allow_html=True)


def status_row(label, text, level, hint=""):
    colour = TEAL if level == "ok" else AMBER
    st.markdown(
        f'<div class="status-row" title="{hint}"><span>{label}</span>'
        f'<span><span class="dot" style="background:{colour}"></span>{text}</span></div>',
        unsafe_allow_html=True)


def style_fig(fig, height=330):
    fig.update_layout(
        template="plotly_dark", height=height, colorway=COLORWAY,
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=40, b=10), font=dict(color=TEXT, family="Segoe UI"),
        legend=dict(orientation="h", y=-0.2), title_font_size=15)
    fig.update_xaxes(gridcolor=BORDER, zeroline=False)
    fig.update_yaxes(gridcolor=BORDER, zeroline=False)
    return fig


def show(fig, height=330):
    st.plotly_chart(style_fig(fig, height), width="stretch")


def empty_state():
    st.markdown("### No events in the database yet")
    st.markdown(
        "The dashboard only shows real data from SQLite, so there is nothing to display yet. To generate "
        "controlled lab activity:\n\n"
        "1. Start the honeypot: `docker compose up -d`\n"
        "2. Open **Lab controls** in the sidebar and click **Generate live test activity**  \n"
        "   (or run `python -m backend.test_generator live` in a terminal)\n"
        "3. Click **Ingest now** (or start `python -m backend.ingestion`)\n\n"
        "No Docker yet? Click **Insert simulated sample events** - these are clearly labelled "
        "*simulation* and use fake documentation IP addresses.")
