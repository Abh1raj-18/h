"""Simple rule-based EDUCATIONAL alerts, computed from stored events.

These are heuristics for learning - they are not professional threat detection.
"""
import pandas as pd

DEFAULTS = {
    "repeat_logins": 5,      # login attempts ...
    "repeat_window_s": 60,   # ... from one IP within this many seconds
    "volume_events": 50,     # events from one IP ...
    "volume_window_s": 300,  # ... within this many seconds
    "multi_users": 4,        # distinct usernames from one IP ...
    "multi_users_window_s": 120,  # ... within this many seconds
    "spike_min_events": 20,  # minimum events in a 5-minute bin to count as a spike
}
COLUMNS = ["timestamp", "severity", "alert_type", "source_ip", "events", "explanation"]
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def _severity(count, threshold):
    if count >= threshold * 3:
        return "High"
    if count >= threshold * 2:
        return "Medium"
    return "Low"


def _windows(times, window_s, threshold, values=None):
    """Find non-overlapping windows with >= threshold items (or distinct values)."""
    found, n, i = [], len(times), 0
    while i < n:
        j = i
        while j + 1 < n and (times[j + 1] - times[i]).total_seconds() <= window_s:
            j += 1
        size = len(set(values[i:j + 1])) if values is not None else j - i + 1
        if size >= threshold:
            found.append((times[i], times[j], size, j - i + 1))
            i = j + 1  # skip ahead so one burst gives one alert
        else:
            i += 1
    return found


def generate_alerts(df, thresholds=None) -> pd.DataFrame:
    t = {**DEFAULTS, **(thresholds or {})}
    rows = []
    if df.empty:
        return pd.DataFrame(columns=COLUMNS)

    logins = df[df["login_status"].notna() & df["src_ip"].notna()].sort_values("timestamp")
    for ip, g in logins.groupby("src_ip"):
        times = list(g["timestamp"])
        for start, end, size, _ in _windows(times, t["repeat_window_s"], t["repeat_logins"]):
            rows.append((end, _severity(size, t["repeat_logins"]), "Repeated login attempts", ip, size,
                         f"{size} login attempts from {ip} within {t['repeat_window_s']} seconds "
                         f"(rule: {t['repeat_logins']}+)."))
        names = list(g["username"].fillna(""))
        for start, end, size, total in _windows(times, t["multi_users_window_s"], t["multi_users"], names):
            rows.append((end, _severity(size, t["multi_users"]), "Multiple usernames tried", ip, total,
                         f"{size} different usernames tried from {ip} within {t['multi_users_window_s']} "
                         f"seconds (rule: {t['multi_users']}+)."))

    by_ip = df[df["src_ip"].notna()].sort_values("timestamp")
    for ip, g in by_ip.groupby("src_ip"):
        times = list(g["timestamp"])
        for start, end, size, _ in _windows(times, t["volume_window_s"], t["volume_events"]):
            rows.append((end, _severity(size, t["volume_events"]), "High event volume", ip, size,
                         f"{size} events from {ip} within {t['volume_window_s']} seconds "
                         f"(rule: {t['volume_events']}+)."))

    bins = df.set_index("timestamp").resample("5min").size()
    if len(bins) >= 6:
        limit = max(t["spike_min_events"], bins.median() * 3, bins.mean() + 2 * bins.std())
        for ts, count in bins[bins >= limit].items():
            rows.append((ts + pd.Timedelta(minutes=5), _severity(count, limit), "Unusual activity spike",
                         "(all sources)", int(count),
                         f"{int(count)} events in a 5-minute period; normal level is about "
                         f"{bins.mean():.1f} (threshold {limit:.0f})."))

    out = pd.DataFrame(rows, columns=COLUMNS)
    if out.empty:
        return out
    out["_rank"] = out["severity"].map(SEVERITY_ORDER)
    out = out.sort_values(["timestamp", "_rank"], ascending=[False, True]).drop(columns="_rank")
    return out.reset_index(drop=True)
