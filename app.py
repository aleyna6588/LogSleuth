from pathlib import Path
import tempfile

import pandas as pd
import streamlit as st

from logsleuth.analyzer import analyze_lines
from logsleuth.reporting import export_csv, export_json

ROOT = Path(__file__).parent
SAMPLE_FILE = ROOT / "data" / "sample.log"

st.set_page_config(
    page_title="LogSleuth | Security Log Analyzer",
    page_icon="🔎",
    layout="wide",
)

st.markdown("""
<style>
.block-container {padding-top: 2rem; padding-bottom: 3rem; max-width: 1400px;}
.hero {padding: 1.4rem 1.6rem; border: 1px solid rgba(128,128,128,.28);
       border-radius: 18px; background: linear-gradient(125deg, rgba(90,40,120,.18), rgba(20,120,150,.12));}
.small-muted {color: #888; font-size: .9rem;}
div[data-testid="stMetric"] {border: 1px solid rgba(128,128,128,.25); padding: 1rem; border-radius: 14px;}
</style>
""", unsafe_allow_html=True)

st.markdown(
    '<div class="hero"><h1>🔎 LogSleuth</h1>'
    '<p>Security log analysis for learning, investigation, and clearer reporting.</p>'
    '<p class="small-muted">Educational prototype • Local processing • No logs are sent to a server by this app</p></div>',
    unsafe_allow_html=True,
)
st.write("")

with st.sidebar:
    st.header("Analysis settings")
    threshold = st.slider("Failed attempts per IP to flag", min_value=1, max_value=20, value=3)
    st.caption("A flag is a review signal, not proof of malicious activity.")
    st.divider()
    st.subheader("Input")
    source_mode = st.radio("Choose log source", ["Use sample data", "Upload a log file"])
    uploaded = None
    if source_mode == "Upload a log file":
        uploaded = st.file_uploader("Upload plain-text log", type=["log", "txt"])
    st.divider()
    st.caption("Only upload logs you are authorized to inspect. Avoid sharing secrets or personal data.")

if source_mode == "Upload a log file":
    if uploaded is None:
        st.info("Upload a .log or .txt file to begin.")
        st.stop()
    text = uploaded.getvalue().decode("utf-8", errors="replace")
    source_name = uploaded.name
else:
    text = SAMPLE_FILE.read_text(encoding="utf-8")
    source_name = SAMPLE_FILE.name

result = analyze_lines(text.splitlines(), source_name=source_name, threshold=threshold)

st.subheader("Overview")
m1, m2, m3, m4 = st.columns(4)
m1.metric("Lines analyzed", f"{result.total_lines:,}")
m2.metric("Failed logins", f"{result.failed_count:,}")
m3.metric("Accepted logins", f"{result.accepted_count:,}")
m4.metric("IPs flagged for review", f"{result.alert_count:,}")

if result.flagged_ips:
    st.warning(
        f"{len(result.flagged_ips)} IP address(es) met the threshold of "
        f"{threshold} failed attempt(s). Investigate in context before drawing conclusions."
    )
else:
    st.success("No IP addresses met the current threshold.")

left, right = st.columns(2)
with left:
    st.subheader("Failed attempts by IP")
    ip_counts = result.failed_by_ip
    if ip_counts:
        chart_df = pd.DataFrame(
            [{"IP address": ip, "Failed attempts": count} for ip, count in ip_counts.most_common()]
        ).set_index("IP address")
        st.bar_chart(chart_df)
    else:
        st.info("No failed-login events were recognized in this file.")

with right:
    st.subheader("Most targeted usernames")
    user_counts = result.failed_by_user
    if user_counts:
        user_df = pd.DataFrame(
            [{"Username": user, "Attempts": count} for user, count in user_counts.most_common(10)]
        ).set_index("Username")
        st.bar_chart(user_df)
    else:
        st.info("No usernames to display.")

st.subheader("Flagged IP addresses")
if result.flagged_ips:
    flagged_df = pd.DataFrame(
        [{"IP address": ip, "Failed attempts": count, "Review status": "Needs review"}
         for ip, count in result.flagged_ips.items()]
    )
    st.dataframe(flagged_df, use_container_width=True, hide_index=True)
else:
    st.write("No flags at this threshold.")

st.subheader("Recognized failed-login events")
if result.failed_attempts:
    event_df = pd.DataFrame([event.as_dict() for event in result.failed_attempts])
    event_df = event_df.rename(columns={
        "line_number": "Line",
        "timestamp": "Timestamp",
        "username": "Username",
        "ip_address": "IP address",
        "raw_line": "Original log line",
    })
    query = st.text_input("Filter events by IP or username", placeholder="e.g. 192.0.2.10 or admin")
    if query.strip():
        mask = event_df.astype(str).apply(
            lambda column: column.str.contains(query.strip(), case=False, regex=False)
        ).any(axis=1)
        event_df = event_df[mask]
    st.dataframe(event_df, use_container_width=True, hide_index=True)
else:
    st.info("No failed-login events were recognized.")

st.subheader("Export reports")
col_csv, col_json, _ = st.columns([1, 1, 3])
with tempfile.TemporaryDirectory() as tmp:
    csv_path = export_csv(result, Path(tmp) / "logsleuth_report.csv")
    json_path = export_json(result, Path(tmp) / "logsleuth_report.json")
    with col_csv:
        st.download_button(
            "Download CSV",
            data=csv_path.read_bytes(),
            file_name="logsleuth_report.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with col_json:
        st.download_button(
            "Download JSON",
            data=json_path.read_bytes(),
            file_name="logsleuth_report.json",
            mime="application/json",
            use_container_width=True,
        )

with st.expander("How this prototype works and its limitations"):
    st.markdown("""
    - It recognizes a limited set of common SSH authentication log messages.
    - It groups recognized failed logins by source IPv4 address.
    - An address meeting the selected threshold is flagged for human review.
    - Log formats vary, so events may be missed; regex matches are not a security verdict.
    - This app does not block traffic, connect to external systems, or perform real-time monitoring.
    """)
