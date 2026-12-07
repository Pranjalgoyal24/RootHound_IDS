"""Streamlit SOC dashboard entry point for RootHound IDS 2.0.

Works locally on Windows (live process monitoring + Windows Security Event Logs
when elevated) and safely on Linux/Streamlit Community Cloud using Safe Simulation Mode.
"""

from __future__ import annotations

import platform
from pathlib import Path

import pandas as pd
import streamlit as st

from agent.system_monitor import get_system_health
from analyzer.pipeline import load_simulation_scenario, run_monitoring_cycle
from analyzer.summary_engine import generate_summary
from analyzer.timeline import build_timeline
from config import Config
from database.db import DatabaseManager
from database.models import VALID_SEVERITIES

st.set_page_config(
    page_title="RootHound IDS 2.0",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def get_database(db_path_str: str) -> DatabaseManager:
    """Initialize and reuse the local SQLite database manager."""
    return DatabaseManager(Path(db_path_str))


def _severity_badge_color(severity: str) -> str:
    return {
        "Critical": "red",
        "High": "orange",
        "Medium": "yellow",
        "Low": "green",
        "Info": "gray",
    }.get(severity, "gray")


def _status_badge_color(status: str) -> str:
    return {
        "New": "green",
        "Acknowledged": "yellow",
        "Resolved": "gray",
    }.get(status, "gray")


db = get_database(str(Config.DATABASE_PATH))

# ------------------------------------------------------------------
# Sidebar Controls & Host Telemetry Actions
# ------------------------------------------------------------------
with st.sidebar:
    st.markdown("### :material/shield: RootHound IDS 2.0")
    st.caption("Host-Based Intrusion Detection & Security Monitoring")
    st.divider()

    is_windows = platform.system() == "Windows"
    if is_windows:
        st.badge("Windows host mode", icon=":material/computer:", color="green")
    else:
        st.badge("Cloud / Linux demo mode", icon=":material/cloud:", color="blue")
        st.caption(
            "Live Windows Security Event Log collection is unavailable on Linux. "
            "Use **Load safe test scenario** below to evaluate detection."
        )

    if st.button(
        "Run live host scan",
        type="primary",
        icon=":material/radar:",
        width="stretch",
    ):
        result = run_monitoring_cycle(db, collect_live_logs=True, scan_processes=True)
        st.session_state["last_action_msg"] = (
            result["log_status"],
            f"Scanned {result['processes_scanned']} process(es) "
            f"({result['suspicious_processes']} flagged). {result['log_message']}",
        )
        st.rerun()

    if st.button(
        "Load safe test scenario",
        icon=":material/science:",
        width="stretch",
    ):
        sim = load_simulation_scenario(db)
        st.session_state["last_action_msg"] = (
            "ok",
            f"Loaded {sim['events_loaded']} simulated Event 4625 record(s); "
            f"evaluated {sim['alerts_generated']} brute-force alert(s).",
        )
        st.rerun()

    if st.button(
        "Clear test data",
        icon=":material/delete_sweep:",
        width="stretch",
    ):
        db.clear_simulation_data()
        st.session_state["last_action_msg"] = (
            "ok",
            "Cleared simulated test events and simulation-generated alerts.",
        )
        st.rerun()

    st.divider()
    st.caption("Local SQLite storage · No external uploads")


# ------------------------------------------------------------------
# Load Real Stored Application State
# ------------------------------------------------------------------
metrics = db.get_dashboard_metrics()
settings = db.get_all_settings()
all_alerts = db.get_alerts(limit=200)
events_series = db.get_event_counts_over_time(limit_buckets=12)
timeline_entries = build_timeline(db, limit=100)
summary_lines = generate_summary(
    metrics=metrics,
    alerts=all_alerts,
    last_collection_status=settings.get("last_collection_status", "Not Run"),
)
health = get_system_health(
    last_collection_at=settings.get("last_collection_at", "Never"),
    last_collection_status=settings.get("last_collection_status", "Not Run"),
    last_collection_message=settings.get("last_collection_message", ""),
)

# Header & Feedback Banner
st.title("RootHound Security Operations Console")
st.caption(
    f"Monitoring status: {health['monitoring_status']} · "
    f"Last collection: {health['last_collection_at']} ({health['last_collection_status']})"
)

if "last_action_msg" in st.session_state:
    kind, msg = st.session_state.pop("last_action_msg")
    if kind in ("access_denied", "unsupported_os", "error"):
        st.warning(msg, icon=":material/warning:")
    else:
        st.success(msg, icon=":material/check_circle:")

# Top Navigation Tabs
view = st.segmented_control(
    "Console section",
    options=["Overview", "Alerts", "Processes", "Timeline", "System health"],
    default="Overview",
    label_visibility="collapsed",
)
if not view:
    view = "Overview"

# ------------------------------------------------------------------
# View 1: Overview
# ------------------------------------------------------------------
if view == "Overview":
    with st.container(horizontal=True):
        st.metric("Events stored", metrics["total_events"], border=True)
        st.metric("Failed logons (4625)", metrics["failed_logons"], border=True)
        st.metric(
            "Flagged processes",
            f"{metrics['suspicious_processes']} / {metrics['total_processes']}",
            border=True,
        )
        st.metric("Active alerts", metrics["active_alerts"], border=True)
        st.metric("High / Critical", metrics["high_critical_alerts"], border=True)

    col_left, col_mid, col_right = st.columns([2, 1, 1])
    with col_left:
        with st.container(border=True):
            st.subheader("Security events over time")
            if events_series:
                df_events = pd.DataFrame(events_series)
                st.area_chart(df_events, x="bucket", y="count", color="#34d399")
            else:
                st.info("No security events stored yet. Run a scan or load the safe test scenario.")

    with col_mid:
        with st.container(border=True):
            st.subheader("Alert severity")
            sev_dist = metrics["severity_distribution"]
            if any(sev_dist.values()):
                df_sev = pd.DataFrame(
                    [{"Severity": k, "Alerts": v} for k, v in sev_dist.items()]
                )
                st.bar_chart(df_sev, x="Severity", y="Alerts", color="#10b981")
            else:
                st.info("No alerts recorded yet.")

    with col_right:
        with st.container(border=True):
            st.subheader("Detection categories")
            cat_dist = metrics["category_distribution"]
            if cat_dist:
                df_cat = pd.DataFrame(
                    [{"Category": k, "Alerts": v} for k, v in cat_dist.items()]
                )
                st.bar_chart(df_cat, x="Category", y="Alerts", color="#22c55e")
            else:
                st.info("No categories recorded yet.")

    sum_col, act_col = st.columns([1, 1.4])
    with sum_col:
        with st.container(border=True):
            st.subheader("Analyst summary")
            for line in summary_lines:
                st.markdown(f"- {line}")

    with act_col:
        with st.container(border=True):
            st.subheader("Recent security activity")
            if timeline_entries:
                df_recent = pd.DataFrame(timeline_entries[:6])[
                    ["timestamp", "event_type", "severity", "description"]
                ]
                st.dataframe(df_recent, hide_index=True, width="stretch")
            else:
                st.info("No security activity recorded yet.")

    with st.container(border=True):
        st.subheader("Recent alerts")
        if all_alerts:
            df_alerts = pd.DataFrame(all_alerts[:10])[
                [
                    "alert_uid",
                    "timestamp",
                    "category",
                    "severity",
                    "risk_score",
                    "source_info",
                    "mitre_id",
                    "status",
                ]
            ]
            st.dataframe(df_alerts, hide_index=True, width="stretch")
        else:
            st.info("No alerts triggered.")

# ------------------------------------------------------------------
# View 2: Alerts & Incident Triage
# ------------------------------------------------------------------
elif view == "Alerts":
    with st.container(border=True):
        f1, f2, f3 = st.columns(3)
        sev_filter = f1.selectbox("Severity", ["All", *VALID_SEVERITIES])
        cat_filter = f2.selectbox(
            "Category", ["All", "Brute Force", "Suspicious Process"]
        )
        status_filter = f3.selectbox(
            "Status", ["All", "New", "Acknowledged", "Resolved"]
        )

    filtered_alerts = db.get_alerts(
        severity=None if sev_filter == "All" else sev_filter,
        category=None if cat_filter == "All" else cat_filter,
        status=None if status_filter == "All" else status_filter,
        limit=200,
    )

    if not filtered_alerts:
        st.info("No alerts match the selected filters.")
    else:
        for alert in filtered_alerts:
            with st.container(border=True):
                head_left, head_right = st.columns([3, 1.2])
                with head_left:
                    st.markdown(f"**{alert['title']}**")
                    st.caption(
                        f"`{alert['alert_uid']}` · {alert['timestamp']} · "
                        f"Category: {alert['category']} · Source: {alert['source_info']}"
                    )
                with head_right:
                    st.badge(
                        f"{alert['severity']} ({alert['risk_score']}/100)",
                        color=_severity_badge_color(alert["severity"]),
                    )
                    st.badge(
                        alert["status"],
                        color=_status_badge_color(alert["status"]),
                    )
                    if alert.get("mitre_id"):
                        st.badge(alert["mitre_id"], color="green")

                st.write(alert["description"])
                with st.expander("Inspect evidence & remediation"):
                    if alert.get("evidence"):
                        st.markdown(f"**Evidence:** `{alert['evidence']}`")
                    if alert.get("rule_name"):
                        st.markdown(f"**Rule:** {alert['rule_name']}")
                    if alert.get("mitre_name"):
                        st.markdown(
                            f"**MITRE ATT&CK:** {alert['mitre_id']} — {alert['mitre_name']}"
                        )
                    if alert.get("recommendation"):
                        st.markdown(f"**Recommended action:** {alert['recommendation']}")

                btn_cols = st.columns([1, 1, 5])
                if alert["status"] != "Acknowledged":
                    if btn_cols[0].button(
                        "Acknowledge",
                        key=f"ack_{alert['alert_uid']}",
                    ):
                        db.update_alert_status(alert["alert_uid"], "Acknowledged")
                        st.rerun()
                if alert["status"] != "Resolved":
                    if btn_cols[1].button(
                        "Resolve",
                        type="primary",
                        key=f"res_{alert['alert_uid']}",
                    ):
                        db.update_alert_status(alert["alert_uid"], "Resolved")
                        st.rerun()

# ------------------------------------------------------------------
# View 3: Process Monitoring
# ------------------------------------------------------------------
elif view == "Processes":
    p1, p2 = st.columns([2, 1])
    search_q = p1.text_input(
        "Search process name, path, or command line",
        placeholder="e.g. powershell, certutil, temp",
    )
    susp_only = p2.toggle("Show flagged indicators only", value=False)

    processes = db.get_latest_process_observations(
        suspicious_only=susp_only,
        search=search_q,
        limit=500,
    )
    if processes:
        df_proc = pd.DataFrame(processes)[
            [
                "pid",
                "ppid",
                "name",
                "severity",
                "exe_path",
                "cmdline",
                "mitre_id",
                "explanation",
            ]
        ]
        st.dataframe(df_proc, hide_index=True, width="stretch")
    else:
        st.info(
            "No process observations stored yet. Click **Run live host scan** in the sidebar."
        )

# ------------------------------------------------------------------
# View 4: Security Timeline
# ------------------------------------------------------------------
elif view == "Timeline":
    t1, t2 = st.columns(2)
    type_filter = t1.selectbox(
        "Event type", ["All", "Alert", "Failed Logon", "Suspicious Process"]
    )
    t_sev_filter = t2.selectbox("Severity", ["All", *VALID_SEVERITIES], key="tl_sev")

    filtered_tl = build_timeline(
        db,
        limit=100,
        event_type_filter=None if type_filter == "All" else type_filter,
        severity_filter=None if t_sev_filter == "All" else t_sev_filter,
    )
    if filtered_tl:
        for entry in filtered_tl:
            with st.container(border=True):
                st.badge(
                    f"{entry['severity']} · {entry['event_type']}",
                    color=_severity_badge_color(entry["severity"]),
                )
                st.caption(f"`{entry['timestamp']}` · Source: `{entry['source']}`")
                st.markdown(f"**{entry['description']}**")
                if entry.get("details"):
                    st.caption(entry["details"])
    else:
        st.info("No timeline events recorded yet.")

# ------------------------------------------------------------------
# View 5: System Health & Rules
# ------------------------------------------------------------------
elif view == "System health":
    with st.container(horizontal=True):
        st.metric("Operating system", health["os_name"], border=True)
        st.metric("CPU utilization", f"{health['cpu_percent']}%", border=True)
        st.metric("RAM utilization", f"{health['ram_percent']}%", border=True)
        st.metric("Disk utilization", f"{health['disk_percent']}%", border=True)

    h_left, h_right = st.columns(2)
    with h_left:
        with st.container(border=True):
            st.subheader("Host readiness")
            st.markdown(f"**OS details:** {health['os_details']}")
            st.markdown(f"**Hostname:** `{health['hostname']}`")
            st.markdown(f"**Python:** `{health['python_version']}`")
            st.markdown(f"**Boot time:** `{health['boot_time']}`")
            st.markdown(f"**Event Log status:** {health['monitoring_status']}")
            st.markdown(f"**Last collection:** `{health['last_collection_at']}`")
            st.caption(health["last_collection_message"])

            st.caption("CPU load")
            st.progress(min(max(int(health["cpu_percent"]), 0), 100))
            st.caption("RAM usage")
            st.progress(min(max(int(health["ram_percent"]), 0), 100))
            st.caption("Disk usage")
            st.progress(min(max(int(health["disk_percent"]), 0), 100))

    with h_right:
        with st.container(border=True):
            st.subheader("Detection thresholds")
            with st.form("threshold_form"):
                bf_thresh = st.number_input(
                    "Failed logon threshold (attempts)",
                    min_value=1,
                    max_value=1000,
                    value=int(settings.get("brute_force_threshold", "5")),
                )
                bf_window = st.number_input(
                    "Brute-force time window (minutes)",
                    min_value=1,
                    max_value=1440,
                    value=int(settings.get("brute_force_window_minutes", "5")),
                )
                ev_limit = st.number_input(
                    "Event log read limit",
                    min_value=10,
                    max_value=5000,
                    value=int(settings.get("event_log_limit", "200")),
                )
                if st.form_submit_button("Save settings", type="primary"):
                    db.set_setting("brute_force_threshold", str(int(bf_thresh)))
                    db.set_setting("brute_force_window_minutes", str(int(bf_window)))
                    db.set_setting("event_log_limit", str(int(ev_limit)))
                    st.success("Detection thresholds updated in SQLite.")

    with st.container(border=True):
        st.subheader("Active detection rules")
        rules = db.get_detection_rules()
        df_rules = pd.DataFrame(rules)[
            ["rule_key", "name", "category", "severity", "description"]
        ]
        st.dataframe(df_rules, hide_index=True, width="stretch")
