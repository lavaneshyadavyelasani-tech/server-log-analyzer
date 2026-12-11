"""Log parsing and analysis logic (no UI code here)."""
from __future__ import annotations

import re
from datetime import datetime

import pandas as pd

# Apache / Nginx "combined" (and "common") log format.
LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)

COLUMNS = ["ip", "time", "method", "url", "path", "status", "size", "referer", "agent"]

STATUS_LABELS = {
    1: "1xx Informational",
    2: "2xx Success",
    3: "3xx Redirect",
    4: "4xx Client Error",
    5: "5xx Server Error",
}


def parse_log(text: str) -> tuple[pd.DataFrame, int]:
    """Parse raw log text. Returns (DataFrame, number_of_skipped_lines)."""
    rows, skipped = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = LOG_PATTERN.match(line)
        if not m:
            skipped += 1
            continue
        try:
            ts = datetime.strptime(m["time"].split(" ")[0], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            skipped += 1
            continue
        size = 0 if m["size"] == "-" else int(m["size"])
        rows.append(
            (
                m["ip"], ts, m["method"], m["url"], m["url"].split("?")[0],
                int(m["status"]), size, m["referer"] or "", m["agent"] or "",
            )
        )
    df = pd.DataFrame(rows, columns=COLUMNS)
    if not df.empty:
        df["time"] = pd.to_datetime(df["time"])
    return df, skipped


def summarize(df: pd.DataFrame) -> dict:
    total = len(df)
    if total == 0:
        return dict(total=0, unique_ips=0, errors_4xx=0, errors_5xx=0,
                    error_rate=0.0, bandwidth_mb=0.0, start=None, end=None)
    e4 = int(df["status"].between(400, 499).sum())
    e5 = int(df["status"].between(500, 599).sum())
    return dict(
        total=total,
        unique_ips=int(df["ip"].nunique()),
        errors_4xx=e4,
        errors_5xx=e5,
        error_rate=(e4 + e5) / total * 100,
        bandwidth_mb=float(df["size"].sum()) / (1024 * 1024),
        start=df["time"].min(),
        end=df["time"].max(),
    )


def top_urls(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    out = df.groupby("path").size().sort_values(ascending=False).head(n)
    return out.rename("Requests").reset_index().rename(columns={"path": "URL"})


def status_breakdown(df: pd.DataFrame) -> pd.DataFrame:
    counts = (df["status"] // 100).map(STATUS_LABELS).value_counts().sort_index()
    return counts.rename("Requests").reset_index().rename(columns={"index": "Class", "status": "Class"})


def status_codes(df: pd.DataFrame) -> pd.DataFrame:
    out = df.groupby("status").size().rename("Requests").reset_index()
    return out.rename(columns={"status": "Status"})


def error_table(df: pd.DataFrame) -> pd.DataFrame:
    err = df[df["status"] >= 400]
    out = (
        err.groupby(["status", "path"]).size().rename("Count").reset_index()
        .sort_values("Count", ascending=False)
    )
    return out.rename(columns={"status": "Status", "path": "URL"})


def requests_per_hour(df: pd.DataFrame) -> pd.Series:
    return df.groupby(df["time"].dt.floor("h")).size().rename("Requests")


def requests_by_hour_of_day(df: pd.DataFrame) -> pd.Series:
    s = df.groupby(df["time"].dt.hour).size().reindex(range(24), fill_value=0)
    s.index = [f"{h:02d}:00" for h in s.index]
    return s.rename("Requests")


def detect_suspicious(df: pd.DataFrame, threshold: int = 60) -> pd.DataFrame:
    """Flag IPs whose peak requests-per-minute is >= threshold."""
    cols = ["IP", "Peak req/min", "Peak minute", "Total requests", "Error responses", "Risk"]
    if df.empty:
        return pd.DataFrame(columns=cols)
    work = df.assign(minute=df["time"].dt.floor("min"))
    per_min = work.groupby(["ip", "minute"]).size().rename("n").reset_index()
    peak = per_min.loc[per_min.groupby("ip")["n"].idxmax()].set_index("ip")
    totals = df.groupby("ip").size()
    errors = df[df["status"] >= 400].groupby("ip").size()
    res = pd.DataFrame({
        "IP": peak.index,
        "Peak req/min": peak["n"].values,
        "Peak minute": peak["minute"].dt.strftime("%Y-%m-%d %H:%M").values,
    })
    res["Total requests"] = res["IP"].map(totals).astype(int)
    res["Error responses"] = res["IP"].map(errors).fillna(0).astype(int)
    res = res[res["Peak req/min"] >= threshold].copy()
    res["Risk"] = res["Peak req/min"].apply(
        lambda v: "High" if v >= threshold * 3 else ("Medium" if v >= threshold * 2 else "Low")
    )
    return res.sort_values("Peak req/min", ascending=False).reset_index(drop=True)[cols]


def build_report(df: pd.DataFrame, source: str, threshold: int) -> str:
    s = summarize(df)
    lines = [
        "=" * 60,
        "SERVER LOG ANALYSIS REPORT",
        "=" * 60,
        f"Generated : {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"Source    : {source}",
    ]
    if s["total"] == 0:
        return "\n".join(lines + ["", "No valid log entries found."])
    lines += [
        f"Period    : {s['start']} -> {s['end']}",
        "",
        "SUMMARY",
        "-" * 60,
        f"Total requests : {s['total']:,}",
        f"Unique IPs     : {s['unique_ips']:,}",
        f"4xx errors     : {s['errors_4xx']:,}",
        f"5xx errors     : {s['errors_5xx']:,}",
        f"Error rate     : {s['error_rate']:.2f}%",
        f"Bandwidth      : {s['bandwidth_mb']:.2f} MB",
        "",
        "TOP 10 URLs",
        "-" * 60,
    ]
    for i, r in enumerate(top_urls(df, 10).itertuples(index=False), 1):
        lines.append(f"{i:>2}. {r[0]:<40} {r[1]:>8,}")
    lines += ["", "REQUESTS PER HOUR", "-" * 60]
    for ts, n in requests_per_hour(df).items():
        lines.append(f"{ts:%Y-%m-%d %H:00}  {n:>8,}")
    sus = detect_suspicious(df, threshold)
    lines += ["", f"SUSPICIOUS IPs (>= {threshold} requests/minute)", "-" * 60]
    if sus.empty:
        lines.append("None detected.")
    else:
        for r in sus.itertuples(index=False):
            lines.append(f"{r[0]:<16} peak {r[1]:>4}/min at {r[2]}  total {r[3]:,}  risk {r[5]}")
    return "\n".join(lines) + "\n"
