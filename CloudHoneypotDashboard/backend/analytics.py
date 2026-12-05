"""Pandas helpers. Every number shown in the dashboard is computed here from SQLite rows."""
import pandas as pd

EVENT_COLUMNS = ["id", "timestamp", "event_type", "category", "src_ip", "username", "session_id",
                 "login_status", "command", "command_label", "details", "origin"]


def load_events(conn) -> pd.DataFrame:
    df = pd.read_sql_query(f"SELECT {', '.join(EVENT_COLUMNS)} FROM events ORDER BY timestamp, id", conn)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df.dropna(subset=["timestamp"]).reset_index(drop=True)


def apply_filters(df, start=None, end=None, ips=None, usernames=None, event_types=None,
                  categories=None, origins=None, text=None) -> pd.DataFrame:
    out = df
    if start is not None:
        out = out[out["timestamp"] >= pd.Timestamp(start)]
    if end is not None:  # 'end' is a date: include the whole day
        out = out[out["timestamp"] < pd.Timestamp(end) + pd.Timedelta(days=1)]
    for column, values in (("src_ip", ips), ("username", usernames), ("event_type", event_types),
                           ("category", categories), ("origin", origins)):
        if values:
            out = out[out[column].isin(values)]
    if text:
        needle = text.strip().lower()
        if needle:
            haystack = out[["event_type", "src_ip", "username", "session_id", "command", "details"]] \
                .fillna("").astype(str).agg(" ".join, axis=1).str.lower()
            out = out[haystack.str.contains(needle, regex=False)]
    return out


def compute_metrics(df) -> dict:
    return {
        "total_events": int(len(df)),
        "connection_attempts": int((df["event_type"] == "cowrie.session.connect").sum()),
        "unique_ips": int(df["src_ip"].nunique()),
        "login_failures": int((df["login_status"] == "failure").sum()),
        "login_successes": int((df["login_status"] == "success").sum()),
        "unique_usernames": int(df["username"].nunique()),
        "total_sessions": int(df["session_id"].nunique()),
    }


def auto_freq(df) -> str:
    """Pick a sensible chart resolution from the time span of the data."""
    if df.empty:
        return "1h"
    span = df["timestamp"].max() - df["timestamp"].min()
    if span <= pd.Timedelta(hours=2):
        return "1min"
    if span <= pd.Timedelta(days=1):
        return "10min"
    if span <= pd.Timedelta(days=7):
        return "1h"
    return "1D"


def events_over_time(df, freq=None, by=None) -> pd.DataFrame:
    freq = freq or auto_freq(df)
    if df.empty:
        return pd.DataFrame(columns=["timestamp", "events"])
    if by:
        grouped = df.groupby([pd.Grouper(key="timestamp", freq=freq), by]).size().reset_index(name="events")
        return grouped
    series = df.set_index("timestamp").resample(freq).size()
    return series.rename("events").reset_index()


def top_n(df, column, n=10) -> pd.DataFrame:
    series = df[column].dropna()
    series = series[series != ""]
    out = series.value_counts().head(n).rename_axis(column).reset_index(name="count")
    return out


def type_counts(df) -> pd.DataFrame:
    return df["event_type"].value_counts().rename_axis("event_type").reset_index(name="count")


def category_counts(df) -> pd.DataFrame:
    return df["category"].value_counts().rename_axis("category").reset_index(name="count")


def by_hour_of_day(df) -> pd.DataFrame:
    counts = df["timestamp"].dt.hour.value_counts().reindex(range(24), fill_value=0).sort_index()
    return counts.rename_axis("hour").reset_index(name="events")


def by_day(df) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["day", "events"])
    counts = df["timestamp"].dt.floor("D").value_counts().sort_index()
    return counts.rename_axis("day").reset_index(name="events")


def source_stats(df) -> pd.DataFrame:
    cols = ["src_ip", "events", "sessions", "usernames", "login_failures", "login_successes",
            "first_seen", "last_seen"]
    d = df.dropna(subset=["src_ip"])
    if d.empty:
        return pd.DataFrame(columns=cols)
    g = d.groupby("src_ip")
    out = pd.DataFrame({
        "events": g.size(),
        "sessions": g["session_id"].nunique(),
        "usernames": g["username"].nunique(),
        "login_failures": g["login_status"].apply(lambda s: (s == "failure").sum()),
        "login_successes": g["login_status"].apply(lambda s: (s == "success").sum()),
        "first_seen": g["timestamp"].min(),
        "last_seen": g["timestamp"].max(),
    }).reset_index()
    return out.sort_values("events", ascending=False).reset_index(drop=True)[cols]


def username_stats(df) -> pd.DataFrame:
    cols = ["username", "attempts", "failures", "successes", "source_ips", "first_seen", "last_seen"]
    d = df.dropna(subset=["username"])
    d = d[d["login_status"].notna()]
    if d.empty:
        return pd.DataFrame(columns=cols)
    g = d.groupby("username")
    out = pd.DataFrame({
        "attempts": g.size(),
        "failures": g["login_status"].apply(lambda s: (s == "failure").sum()),
        "successes": g["login_status"].apply(lambda s: (s == "success").sum()),
        "source_ips": g["src_ip"].nunique(),
        "first_seen": g["timestamp"].min(),
        "last_seen": g["timestamp"].max(),
    }).reset_index()
    return out.sort_values("attempts", ascending=False).reset_index(drop=True)[cols]


def command_events(df) -> pd.DataFrame:
    return df[df["command"].notna()]


def command_stats(df) -> pd.DataFrame:
    cmds = command_events(df)
    if cmds.empty:
        return pd.DataFrame(columns=["command", "label", "count", "sessions"])
    g = cmds.groupby(["command", "command_label"])
    out = g.agg(count=("id", "size"), sessions=("session_id", "nunique")).reset_index()
    out = out.rename(columns={"command_label": "label"})
    return out.sort_values("count", ascending=False).reset_index(drop=True)
