"""Server Log Analyser — Streamlit dashboard (PY-114, Python Hackathon A.Y. 2026-27)."""
from pathlib import Path

import pandas as pd
import streamlit as st

import analyzer as an
import auth
from sample_data import generate_sample_log

st.set_page_config(
    page_title="Server Log Analyser",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

REPORT_DIR = Path(__file__).parent / "reports"


@st.cache_data(show_spinner="Parsing log file…")
def load_logs(text: str) -> tuple[pd.DataFrame, int]:
    return an.parse_log(text)


@st.cache_data
def sample_text() -> str:
    return generate_sample_log()


def sidebar() -> tuple[str, str, int]:
    with st.sidebar:
        st.title("🛡️ Log Analyser")
        st.caption(f"Signed in as **{auth.current_user()}**")
        if st.button("Sign out", width="stretch"):
            auth.logout()
            st.rerun()
        st.divider()

        st.subheader("Data source")
        choice = st.radio("Log source", ["Sample data", "Upload log file"],
                          label_visibility="collapsed")
        text, name = "", ""
        if choice == "Sample data":
            text, name = sample_text(), "sample_access.log (generated)"
            st.caption("Synthetic Apache-style log with simulated bot traffic.")
            st.download_button("Download sample log", text, "sample_access.log",
                               width="stretch")
        else:
            up = st.file_uploader("Access log", type=["log", "txt"],
                                  help="Apache / Nginx combined or common log format")
            if up is not None:
                text, name = up.getvalue().decode("utf-8", errors="replace"), up.name

        st.divider()
        st.subheader("Detection settings")
        threshold = st.slider("Suspicious IP: requests per minute ≥", 10, 300, 60, 5)
        st.caption("Smart tip: lower values catch more bots but may flag busy users.")
    return text, name, threshold


def overview_tab(df: pd.DataFrame, s: dict) -> None:
    c = st.columns(5)
    c[0].metric("Total requests", f"{s['total']:,}", border=True)
    c[1].metric("Unique IPs", f"{s['unique_ips']:,}", border=True)
    c[2].metric("4xx errors", f"{s['errors_4xx']:,}", border=True)
    c[3].metric("5xx errors", f"{s['errors_5xx']:,}", border=True)
    c[4].metric("Error rate", f"{s['error_rate']:.1f}%", border=True)

    left, right = st.columns([2, 1])
    with left:
        with st.container(border=True):
            st.subheader("Requests per hour")
            st.bar_chart(an.requests_per_hour(df), color="#38BDF8")
    with right:
        with st.container(border=True):
            st.subheader("Status classes")
            st.bar_chart(an.status_breakdown(df), x="Class", y="Requests", color="#F59E0B")
    st.caption(f"Period: {s['start']:%d %b %Y %H:%M} → {s['end']:%d %b %Y %H:%M} · "
               f"Bandwidth: {s['bandwidth_mb']:.1f} MB")


def urls_tab(df: pd.DataFrame) -> None:
    top = an.top_urls(df, 10)
    left, right = st.columns([1, 1])
    with left:
        st.subheader("Top 10 URLs")
        top.index = range(1, len(top) + 1)
        st.dataframe(top, width="stretch",
                     column_config={"Requests": st.column_config.ProgressColumn(
                         "Requests", format="%d", min_value=0, max_value=int(top["Requests"].max()))})
    with right:
        with st.container(border=True):
            st.bar_chart(top, x="URL", y="Requests", horizontal=True, color="#38BDF8")


def errors_tab(df: pd.DataFrame, s: dict) -> None:
    c = st.columns(3)
    c[0].metric("4xx client errors", f"{s['errors_4xx']:,}", border=True)
    c[1].metric("5xx server errors", f"{s['errors_5xx']:,}", border=True)
    c[2].metric("Error rate", f"{s['error_rate']:.2f}%", border=True)
    left, right = st.columns([1, 2])
    with left:
        st.subheader("By status code")
        st.dataframe(an.status_codes(df), width="stretch", hide_index=True)
    with right:
        st.subheader("Most frequent error URLs")
        st.dataframe(an.error_table(df).head(25), width="stretch", hide_index=True)


def traffic_tab(df: pd.DataFrame) -> None:
    mode = st.segmented_control("View", ["Timeline", "Hour of day"], default="Timeline")
    with st.container(border=True):
        if mode == "Hour of day":
            st.subheader("Requests by hour of day")
            st.bar_chart(an.requests_by_hour_of_day(df), color="#38BDF8")
        else:
            st.subheader("Requests per hour (timeline)")
            st.line_chart(an.requests_per_hour(df), color="#38BDF8")
    st.subheader("Request methods")
    st.bar_chart(df["method"].value_counts(), color="#A78BFA")


def security_tab(df: pd.DataFrame, threshold: int) -> None:
    sus = an.detect_suspicious(df, threshold)
    st.subheader("Suspicious IP detection")
    st.caption(f"IPs that sent at least {threshold} requests within a single minute.")
    if sus.empty:
        st.success("No suspicious IPs detected at this threshold.")
        return
    st.warning(f"{len(sus)} suspicious IP(s) detected.")
    st.dataframe(sus, width="stretch", hide_index=True,
                 column_config={"Peak req/min": st.column_config.ProgressColumn(
                     "Peak req/min", format="%d", min_value=0,
                     max_value=int(sus["Peak req/min"].max()))})
    pick = st.selectbox("Inspect an IP", sus["IP"])
    sub = df[df["ip"] == pick]
    st.caption(f"{len(sub):,} requests from {pick}")
    st.bar_chart(sub.groupby(sub["time"].dt.floor("min")).size().rename("Requests"),
                 color="#EF4444")
    st.dataframe(sub.head(200)[["time", "method", "url", "status"]],
                 width="stretch", hide_index=True)


def report_tab(df: pd.DataFrame, source: str, threshold: int) -> None:
    report = an.build_report(df, source, threshold)
    st.subheader("Analysis report")
    st.code(report, language="text", height=420)
    c1, c2, _ = st.columns([1, 1, 2])
    c1.download_button("⬇️ Download report", report, "log_report.txt",
                       type="primary", width="stretch")
    if c2.button("💾 Save to reports/", width="stretch"):
        try:
            REPORT_DIR.mkdir(exist_ok=True)
            path = REPORT_DIR / f"report_{pd.Timestamp.now():%Y%m%d_%H%M%S}.txt"
            path.write_text(report, encoding="utf-8")
            st.success(f"Saved to {path.name}")
        except OSError as exc:
            st.error(f"Could not save report: {exc}")


def raw_tab(df: pd.DataFrame) -> None:
    st.subheader("Parsed log entries")
    c = st.columns([1, 1, 2])
    classes = c[0].multiselect("Status class", ["2xx", "3xx", "4xx", "5xx"])
    methods = c[1].multiselect("Method", sorted(df["method"].unique()))
    query = c[2].text_input("Search IP or URL")
    view = df
    if classes:
        view = view[(view["status"] // 100).astype(str).add("xx").isin(classes)]
    if methods:
        view = view[view["method"].isin(methods)]
    if query:
        view = view[view["ip"].str.contains(query, regex=False)
                    | view["url"].str.contains(query, case=False, regex=False)]
    st.caption(f"Showing {min(len(view), 1000):,} of {len(view):,} matching rows")
    st.dataframe(view.drop(columns=["path"]).head(1000), width="stretch", hide_index=True)
    st.download_button("⬇️ Download as CSV", view.to_csv(index=False), "parsed_logs.csv")


def dashboard() -> None:
    text, name, threshold = sidebar()
    st.title("Server Log Analyser")
    st.caption("Find out why the college web server is slow.")

    if not text:
        st.info("👈 Upload an access log file from the sidebar, or switch to the sample data.")
        return

    df, skipped = load_logs(text)
    if df.empty:
        st.error("No valid log lines found. Expected Apache/Nginx common or combined format.")
        return
    if skipped:
        st.warning(f"{skipped:,} line(s) did not match the log format and were skipped.")

    s = an.summarize(df)
    tabs = st.tabs(["📊 Overview", "🔗 Top URLs", "⚠️ Errors", "📈 Traffic",
                    "🚨 Security", "📝 Report", "🗂️ Raw logs"])
    with tabs[0]:
        overview_tab(df, s)
    with tabs[1]:
        urls_tab(df)
    with tabs[2]:
        errors_tab(df, s)
    with tabs[3]:
        traffic_tab(df)
    with tabs[4]:
        security_tab(df, threshold)
    with tabs[5]:
        report_tab(df, name, threshold)
    with tabs[6]:
        raw_tab(df)


if auth.is_logged_in():
    dashboard()
else:
    auth.login_page()
