
import time
import logging
from datetime import datetime, timedelta

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from streamlit_autorefresh import st_autorefresh

import alerts as alerts_mod
import capture
import config
import database
import detector
import reports as reports_mod
from modules import arp as arp_mod
from modules import bandwidth as bw_mod
from modules import dns as dns_mod
from modules import exporters
from modules import network_map
from modules import packet_detail
from modules import search as search_mod
from modules import statistics as stats_mod
from modules import threat_score
from modules import traffic as traffic_mod
from packet_store import STORE

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    filename="logs/toolkit.log",
)

VERSION = "v1.1"

st.set_page_config(
    page_title=config.get("dashboard.title", "Network Security Toolkit"),
    page_icon="🛡️",
    layout="wide",
)

SEVERITY_COLORS = {"warning": "#F5B301", "high": "#FF7A00", "critical": "#D32F2F"}
NOTIF_ICONS = {"success": "✔", "info": "ℹ", "warning": "⚠", "high": "🔶", "critical": "🚨"}

CUSTOM_CSS = """
<style>
div[data-testid="stMetric"] {
    background-color: #1e293b;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 10px 14px;
}
.nst-footer {
    position: fixed; left: 0; bottom: 0; width: 100%;
    background-color: #0f172a; color: #94a3b8;
    border-top: 1px solid #334155; padding: 6px 16px;
    font-size: 0.8rem; z-index: 999;
}
.nst-notif-item { border-left: 3px solid #334155; padding: 4px 8px; margin-bottom: 6px; }
</style>
"""


# ============================================================== Auth gate
def check_login() -> bool:
    if not config.get("dashboard.require_login", False):
        return True
    if st.session_state.get("authenticated"):
        return True

    st.title("🛡️ " + config.get("dashboard.title", "Network Security Toolkit"))
    st.subheader("Sign in")
    username = st.text_input("Username")
    password = st.text_input("Password", type="password")
    if st.button("Log in"):
        users = config.get("dashboard.users", {}) or {}
        user = users.get(username)
        if user and user.get("password") == password:
            st.session_state["authenticated"] = True
            st.session_state["username"] = username
            st.session_state["role"] = user.get("role", "viewer")
            st.rerun()
        else:
            st.error("Invalid credentials")
    return False


# ========================================================= Global filters
FILTER_DEFAULTS = {
    "protocol": "All", "ip": "", "port": "", "hostname": "",
    "severity": "warning", "hours": 24,
}


def init_filters():
    for k, v in FILTER_DEFAULTS.items():
        st.session_state.setdefault(f"flt_{k}", v)


def render_global_filters():
    """A single filter bar whose values are read by every tab below, so
    picking a protocol/IP/time-range once applies consistently everywhere."""
    with st.expander("🔍 Global Filters (apply across all tabs)", expanded=False):
        c1, c2, c3, c4, c5, c6 = st.columns(6)
        st.session_state["flt_protocol"] = c1.selectbox(
            "Protocol", ["All", "TCP", "UDP", "ICMP", "ARP", "DNS", "OTHER"],
            index=["All", "TCP", "UDP", "ICMP", "ARP", "DNS", "OTHER"].index(
                st.session_state["flt_protocol"]),
        )
        st.session_state["flt_ip"] = c2.text_input("IP contains", st.session_state["flt_ip"])
        st.session_state["flt_port"] = c3.text_input("Port", st.session_state["flt_port"])
        st.session_state["flt_hostname"] = c4.text_input("Hostname contains", st.session_state["flt_hostname"])
        st.session_state["flt_severity"] = c5.selectbox(
            "Min. alert severity", ["warning", "high", "critical"],
            index=["warning", "high", "critical"].index(st.session_state["flt_severity"]),
        )
        st.session_state["flt_hours"] = c6.slider("Lookback (hours)", 1, 168, st.session_state["flt_hours"])
        if st.button("Reset filters"):
            for k, v in FILTER_DEFAULTS.items():
                st.session_state[f"flt_{k}"] = v
            st.rerun()


def filtered_packets_df(limit=2000) -> pd.DataFrame:
    rows = STORE.snapshot_packets(limit)
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    if st.session_state["flt_protocol"] != "All":
        df = df[df["protocol"] == st.session_state["flt_protocol"]]
    if st.session_state["flt_ip"]:
        term = st.session_state["flt_ip"]
        df = df[df["src"].astype(str).str.contains(term, na=False) |
                df["dst"].astype(str).str.contains(term, na=False)]
    if st.session_state["flt_port"]:
        try:
            p = int(st.session_state["flt_port"])
            df = df[(df["sport"] == p) | (df["dport"] == p)]
        except ValueError:
            pass
    return df


# ========================================================= Capture control
def capture_controls():
    with st.sidebar:
        st.header("Capture Control")
        running = capture.is_running()

        session_name = st.text_input("Session name (optional)", key="session_name_input")
        col1, col2 = st.columns(2)
        with col1:
            if st.button("▶ Start", disabled=running, use_container_width=True):
                if session_name:
                    sid = database.start_session(session_name)
                    st.session_state["active_session_id"] = sid
                    st.session_state["session_start_packets"] = STORE.total_packets
                capture.start_capture()
                st.rerun()
        with col2:
            if st.button("■ Stop", disabled=not running, use_container_width=True):
                capture.stop_capture()
                sid = st.session_state.get("active_session_id")
                if sid:
                    pkt_count = STORE.total_packets - st.session_state.get("session_start_packets", 0)
                    alert_count = len(database.query_alerts(limit=5000))
                    database.end_session(sid, pkt_count, alert_count)
                    st.session_state["active_session_id"] = None
                st.rerun()

        st.divider()
        render_status_indicators(running)
        st.divider()
        render_notification_center()
        st.divider()

        st.header("Display Settings")
        refresh = st.slider(
            "Auto-refresh (seconds)", 1, 30,
            config.get("dashboard.refresh_seconds", 3),
        )
        auto = st.checkbox("Auto-refresh enabled", value=True)
        st.caption(f"Uptime: {stats_mod.format_duration(stats_mod.uptime_seconds())}")
        return refresh, auto


def render_status_indicators(running: bool):
    st.subheader("System Status")
    st.markdown(f"{'🟢' if running else '🔴'} Capture {'Running' if running else 'Stopped'}")
    if STORE.interface:
        st.caption(f"Interface: {STORE.interface}")
    if STORE.capture_error:
        st.error(f"Capture error: {STORE.capture_error}")

    try:
        database.get_conn()
        db_ok = True
    except Exception:
        db_ok = False
    st.markdown(f"{'🟢' if db_ok else '🔴'} Database {'Connected' if db_ok else 'Unavailable'}")

    alerts_enabled = config.get("alerts.enabled", True)
    st.markdown(f"{'🟢' if alerts_enabled else '⚪'} Alerts {'Enabled' if alerts_enabled else 'Disabled'}")

    channels = {
        "SMTP": config.get("alerts.email.enabled", False),
        "Slack": config.get("alerts.slack.enabled", False),
        "Discord": config.get("alerts.discord.enabled", False),
        "Teams": config.get("alerts.teams.enabled", False),
        "Webhook": config.get("alerts.webhook.enabled", False),
        "Syslog": config.get("alerts.syslog.enabled", False),
    }
    active = [name for name, on in channels.items() if on]
    if active:
        st.caption("Notifications: " + ", ".join(f"🟢 {n}" for n in active))
    else:
        st.caption("Notifications: ⚪ none configured")

    st.metric("Packets/sec", f"{STORE.pps():.0f}")


def render_notification_center():
    st.subheader("🔔 Notifications")
    notifs = STORE.list_notifications(limit=8)
    if not notifs:
        st.caption("No notifications yet.")
        return
    for n in notifs:
        icon = NOTIF_ICONS.get(n["level"], "•")
        ts = datetime.fromtimestamp(n["time"]).strftime("%H:%M:%S")
        st.markdown(
            f"<div class='nst-notif-item'>{icon} <b>{n['kind']}</b> "
            f"<span style='color:#94a3b8;font-size:0.8em;'>{ts}</span><br>"
            f"<span style='font-size:0.85em;'>{n['message']}</span></div>",
            unsafe_allow_html=True,
        )


# ================================================================ Overview
def render_overview():
    st.subheader("Live Metrics")
    ss = STORE.stats_summary()

    cols = st.columns(6)
    cols[0].metric("Total Packets", f"{ss['total_packets']:,}")
    cols[1].metric("Packets/sec", f"{ss['current_pps']:.1f}")
    cols[2].metric("Active Hosts", ss["active_hosts"])
    cols[3].metric("TCP/UDP Conns", ss["protocol_counts"].get("TCP", 0) + ss["protocol_counts"].get("UDP", 0))
    cols[4].metric("DNS Requests", ss["protocol_counts"].get("DNS", 0))
    cols[5].metric("Data Volume", f"{ss['total_bytes'] / (1024*1024):.1f} MB")

    cols2 = st.columns(4)
    cols2[0].metric("ICMP Packets", ss["protocol_counts"].get("ICMP", 0))
    cols2[1].metric("ARP Activity", ss["protocol_counts"].get("ARP", 0))
    cols2[2].metric("Bandwidth (5s)", f"{bw_mod.current_mbps():.2f} Mbps")
    cols2[3].metric("Known Devices", ss["devices"])

    st.divider()
    render_threat_score()
    st.divider()

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Protocol Distribution**")
        df = traffic_mod.protocol_distribution()
        if not df.empty:
            fig = px.pie(df, names="protocol", values="count", hole=0.4)
            fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=320)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No traffic captured yet.")

    with c2:
        st.markdown("**Traffic Timeline (last 5 min)**")
        df = traffic_mod.traffic_timeline()
        if not df.empty:
            fig = px.line(df, x="time", y="packets")
            fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=320)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No traffic captured yet.")

    c3, c4 = st.columns(2)
    with c3:
        st.markdown("**Top Source IPs**")
        df = traffic_mod.top_talkers("src")
        if not df.empty:
            fig = px.bar(df, x="count", y="ip", orientation="h")
            fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=320,
                               yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No data yet.")

    with c4:
        st.markdown("**Top Destination Ports**")
        df = traffic_mod.top_ports()
        if not df.empty:
            df["port"] = df["port"].astype(str)
            fig = px.bar(df, x="count", y="port", orientation="h")
            fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=320,
                               yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No data yet.")

    st.markdown("**Bandwidth Usage (last 5 min)**")
    df = traffic_mod.bandwidth_timeline()
    if not df.empty:
        fig = px.area(df, x="time", y="mbps")
        fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=280)
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No data yet.")

    st.markdown("**Packet Size Histogram**")
    df = traffic_mod.size_histogram()
    if not df.empty:
        fig = px.bar(df, x="bucket_label", y="count")
        fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=280,
                           xaxis_title="Packet size (bytes)")
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No data yet.")


def render_threat_score():
    st.markdown("**Threat Score** _(heuristic summary — not a substitute for reviewing alerts)_")
    result = threat_score.compute_score(window_seconds=3600)
    c1, c2 = st.columns([1, 3])
    with c1:
        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=result["score"],
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": result["color"]},
                "steps": [
                    {"range": [0, 25], "color": "#14532d"},
                    {"range": [25, 60], "color": "#78350f"},
                    {"range": [60, 100], "color": "#7f1d1d"},
                ],
            },
        ))
        fig.update_layout(height=200, margin=dict(t=10, b=10, l=20, r=20))
        st.plotly_chart(fig, use_container_width=True)
        st.markdown(f"**{result['label']}** risk (last hour)")
    with c2:
        st.markdown("Score breakdown:")
        for factor, pts in result["breakdown"].items():
            st.write(f"- {factor}: **{pts}** pts")
        ac = result["alert_counts"]
        st.caption(f"Alerts in window: {ac['warning']} warning, {ac['high']} high, {ac['critical']} critical")


# ============================================================ Packet viewer
def render_packet_viewer():
    st.subheader("Live Packet Viewer")
    st.caption("Uses the Global Filters above; adjust protocol/IP/port there.")

    df = filtered_packets_df(limit=2000)
    if not df.empty:
        limit = st.number_input("Max rows", min_value=50, max_value=2000, value=300, step=50)
        df = df.sort_values("timestamp", ascending=False).head(limit)
        df["time"] = pd.to_datetime(df["timestamp"], unit="s").dt.strftime("%H:%M:%S.%f").str[:-3]
        display_cols = ["id", "time", "src", "dst", "protocol", "sport", "dport", "length", "info"]
        st.dataframe(df[display_cols], use_container_width=True, height=400, hide_index=True)

        st.markdown("**Packet Detail Viewer**")
        pkt_id = st.number_input(
            "Enter a packet ID from the table above to inspect it",
            min_value=0, value=0, step=1,
        )
        if pkt_id:
            row = packet_detail.get_packet_by_id(int(pkt_id))
            if row is None:
                st.warning("That packet ID isn't in the live buffer anymore.")
            else:
                render_packet_detail(row)

        csv_bytes = exporters.rows_to_csv_bytes(df[display_cols].to_dict("records"))
        st.download_button("⬇ Download filtered view as CSV", csv_bytes,
                            file_name="packets.csv", mime="text/csv")
    else:
        st.info("No packets captured yet (or none match the current filters). Start the capture from the sidebar.")

    st.divider()
    st.markdown("**Saved pcap files**")
    pcap_files = exporters.list_pcap_files()
    if pcap_files:
        for p in pcap_files[:10]:
            c1, c2 = st.columns([4, 1])
            c1.write(f"{p.name} — {p.stat().st_size / 1024:.0f} KB")
            with open(p, "rb") as f:
                c2.download_button("Download", f.read(), file_name=p.name, key=str(p))
    else:
        st.caption("No pcap files written yet.")


def render_packet_detail(row: dict):
    with st.container(border=True):
        st.markdown(f"**Packet #{row['id']}** — {row.get('info', '')}")
        for layer_name, fields in packet_detail.layer_summary(row):
            st.markdown(f"**{layer_name}**")
            st.table(pd.DataFrame(fields.items(), columns=["Field", "Value"]))

        raw = packet_detail.get_raw_bytes(row["id"])
        if raw:
            with st.expander("Hex Dump"):
                st.code(packet_detail.hex_dump(raw), language="text")
        else:
            st.caption("Raw bytes not available for this packet (outside the recent buffer).")


# ================================================================== Alerts
def render_alerts():
    st.subheader("IDS-Style Analytics — Alerts")

    new_alerts = detector.run_detection()
    if new_alerts:
        alerts_mod.dispatch_many(new_alerts)

    since = time.time() - st.session_state["flt_hours"] * 3600
    all_alerts = database.query_alerts(limit=1000, since=since)
    order = {"warning": 0, "high": 1, "critical": 2}
    min_level = order[st.session_state["flt_severity"]]
    all_alerts = [a for a in all_alerts if order.get(a["severity"], 0) >= min_level]

    counts = {"warning": 0, "high": 0, "critical": 0}
    for a in all_alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1

    m1, m2, m3 = st.columns(3)
    m1.metric("⚠️ Warning", counts["warning"])
    m2.metric("🔶 High", counts["high"])
    m3.metric("🚨 Critical", counts["critical"])

    tab_list, tab_timeline = st.tabs(["List View", "Timeline View"])

    with tab_list:
        if all_alerts:
            df = pd.DataFrame(all_alerts)
            fig = px.histogram(pd.to_datetime(df["timestamp"], unit="s"), nbins=30)
            fig.update_layout(margin=dict(t=10, b=10, l=10, r=10), height=200,
                               xaxis_title="Time", yaxis_title="Alerts")
            st.plotly_chart(fig, use_container_width=True)

            for a in all_alerts:
                color = SEVERITY_COLORS.get(a["severity"], "#999")
                ts = datetime.fromtimestamp(a["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
                with st.container(border=True):
                    st.markdown(
                        f"<span style='color:{color}; font-weight:700;'>"
                        f"● {a['severity'].upper()}</span> — **{a['rule']}**  \n"
                        f"<small>{ts}</small>",
                        unsafe_allow_html=True,
                    )
                    st.write(a["description"])
                    cols = st.columns(3)
                    cols[0].write(f"**Source:** {a.get('source') or '—'}")
                    cols[1].write(f"**Destination:** {a.get('destination') or '—'}")
                    cols[2].write(f"**Ack'd:** {'Yes' if a.get('acknowledged') else 'No'}")
                    if a.get("recommended_action"):
                        st.caption(f"Recommended action: {a['recommended_action']}")
                    if not a.get("acknowledged") and st.button("Acknowledge", key=f"ack_{a['id']}"):
                        database.acknowledge_alert(a["id"])
                        st.rerun()
        else:
            st.success("No alerts at or above the selected severity in this time window.")

    with tab_timeline:
        if all_alerts:
            for a in sorted(all_alerts, key=lambda x: -x["timestamp"])[:40]:
                color = SEVERITY_COLORS.get(a["severity"], "#999")
                ts = datetime.fromtimestamp(a["timestamp"]).strftime("%H:%M:%S")
                st.markdown(
                    f"<div style='border-left:3px solid {color}; padding:4px 10px; margin-bottom:6px;'>"
                    f"<b>{ts}</b><br>{a['rule']} "
                    f"<span style='color:{color};'>({a['severity'].upper()})</span>"
                    f"</div>",
                    unsafe_allow_html=True,
                )
        else:
            st.info("No alerts to show on the timeline yet.")


# ============================================================== Network Map
def render_network_map():
    st.subheader("Network Map")
    st.caption("Force-directed graph of which hosts have communicated recently. "
               "Node size scales with number of distinct peers.")
    window = st.slider("Lookback window (seconds)", 30, 600, 120, key="netmap_window")
    fig = network_map.render_figure(seconds_back=window)
    if fig is not None:
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Not enough traffic yet to draw a map. Start the capture and wait a few seconds.")


# ================================================================== DNS/ARP
def render_dns():
    st.subheader("DNS Analytics")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Top Queried Domains**")
        df = dns_mod.top_queried_domains()
        if not df.empty:
            fig = px.bar(df, x="count", y="domain", orientation="h")
            fig.update_layout(height=350, yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No DNS traffic yet.")
    with c2:
        st.markdown("**Top Querying Hosts**")
        df = dns_mod.top_querying_hosts()
        if not df.empty:
            fig = px.bar(df, x="queries", y="host", orientation="h")
            fig.update_layout(height=350, yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No DNS traffic yet.")

    st.markdown("**DNS Query Volume Over Time**")
    df = dns_mod.query_volume_timeline()
    if not df.empty:
        fig = px.line(df, x="time", y="queries")
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No DNS traffic yet.")


def render_arp():
    st.subheader("ARP Activity")
    st.markdown("**Current ARP Table (observed)**")
    df = arp_mod.current_arp_table()
    st.dataframe(df, use_container_width=True, hide_index=True)

    st.markdown("**Potential IP/MAC Conflicts (last 5 min)**")
    conflicts = arp_mod.ip_mac_conflicts()
    if not conflicts.empty:
        st.error("Multiple MAC addresses observed for the same IP — possible spoofing.")
        st.dataframe(conflicts, use_container_width=True, hide_index=True)
    else:
        st.success("No IP/MAC conflicts observed recently.")


def render_devices():
    st.subheader("Device Inventory")
    devices = database.query_devices()
    if st.session_state["flt_hostname"]:
        term = st.session_state["flt_hostname"].lower()
        devices = [d for d in devices if term in str(d.get("hostname") or "").lower()]
    if devices:
        df = pd.DataFrame(devices)
        df["first_seen"] = pd.to_datetime(df["first_seen"], unit="s")
        df["last_seen"] = pd.to_datetime(df["last_seen"], unit="s")
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No devices observed yet (or none match the current filters).")


# ============================================================ Historical
def render_historical():
    st.subheader("Historical Analytics")
    range_label = st.radio("Range", ["Last hour", "Last day", "Last week", "Last month"], horizontal=True)
    hours_map = {"Last hour": 1, "Last day": 24, "Last week": 24 * 7, "Last month": 24 * 30}
    since = time.time() - hours_map[range_label] * 3600

    traffic_history = database.query_traffic_history(since=since)
    alert_history = database.query_alerts(limit=10000, since=since)

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Traffic Trend (packets)**")
        if traffic_history:
            df = pd.DataFrame(traffic_history)
            df["time"] = pd.to_datetime(df["timestamp"], unit="s")
            fig = px.line(df, x="time", y="total_packets")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No historical snapshots yet — these accumulate every ~30s while capturing.")

    with c2:
        st.markdown("**Bandwidth History (pps)**")
        if traffic_history:
            df = pd.DataFrame(traffic_history)
            df["time"] = pd.to_datetime(df["timestamp"], unit="s")
            fig = px.area(df, x="time", y="pps")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No historical snapshots yet.")

    c3, c4 = st.columns(2)
    with c3:
        st.markdown("**Alert Trend**")
        if alert_history:
            df = pd.DataFrame(alert_history)
            df["time"] = pd.to_datetime(df["timestamp"], unit="s")
            fig = px.histogram(df, x="time", color="severity",
                                color_discrete_map=SEVERITY_COLORS, nbins=40)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No alerts in this range.")

    with c4:
        st.markdown("**Active Hosts Over Time**")
        if traffic_history:
            df = pd.DataFrame(traffic_history)
            df["time"] = pd.to_datetime(df["timestamp"], unit="s")
            fig = px.line(df, x="time", y="active_hosts")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No historical snapshots yet.")

    st.markdown("**Device Growth**")
    devices = database.query_devices()
    if devices:
        df = pd.DataFrame(devices)
        df = df[df["first_seen"] >= since] if since else df
        if not df.empty:
            df["first_seen"] = pd.to_datetime(df["first_seen"], unit="s")
            df = df.sort_values("first_seen")
            df["cumulative"] = range(1, len(df) + 1)
            fig = px.line(df, x="first_seen", y="cumulative")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No new devices in this range.")
    else:
        st.info("No devices recorded yet.")


# =============================================================== Sessions
def render_sessions():
    st.subheader("Session Recording")
    st.caption("Name a session before hitting Start in the sidebar to track it here. "
               "Otherwise, capture still runs — it just won't be grouped into a named session.")

    active_id = st.session_state.get("active_session_id")
    if active_id:
        s = database.get_session(active_id)
        if s:
            st.success(f"Active session: **{s['name']}** (started "
                       f"{datetime.fromtimestamp(s['start_time']):%H:%M:%S})")

    sessions = database.query_sessions()
    if not sessions:
        st.info("No recorded sessions yet.")
        return

    for s in sessions:
        start = datetime.fromtimestamp(s["start_time"])
        end = datetime.fromtimestamp(s["end_time"]) if s["end_time"] else None
        duration = stats_mod.format_duration((s["end_time"] or time.time()) - s["start_time"])
        with st.container(border=True):
            c1, c2, c3, c4 = st.columns(4)
            c1.markdown(f"**{s['name']}**\n\n{start:%Y-%m-%d %H:%M}")
            c2.metric("Packets", f"{s['packet_count'] or 0:,}")
            c3.metric("Alerts", s["alert_count"] or 0)
            c4.metric("Duration", duration)
            if end is None:
                st.caption("🟢 In progress")


# ============================================================= Reports
def render_reports():
    st.subheader("Reports")
    st.caption("Generate a report covering the current monitoring session, "
               "or a custom lookback window.")

    lookback_hours = st.slider("Report lookback (hours)", 1, 168, 24, key="report_lookback")
    since = time.time() - lookback_hours * 3600

    c1, c2, c3 = st.columns(3)
    if c1.button("Generate PDF Report", use_container_width=True):
        path = f"data/report_{int(time.time())}.pdf"
        reports_mod.generate_pdf_report(path, since=since)
        STORE.add_notification("report", "PDF report generated", "success")
        with open(path, "rb") as f:
            st.download_button("⬇ Download PDF", f.read(), file_name="security_report.pdf",
                                mime="application/pdf", use_container_width=True)

    if c2.button("Generate CSV Report", use_container_width=True):
        csv_bytes = reports_mod.generate_csv_report(since=since)
        STORE.add_notification("report", "CSV report generated", "success")
        st.download_button("⬇ Download CSV", csv_bytes, file_name="alerts_report.csv",
                            mime="text/csv", use_container_width=True)

    if c3.button("Generate Excel Report", use_container_width=True):
        xlsx_bytes = reports_mod.generate_excel_report(since=since)
        STORE.add_notification("report", "Excel report generated", "success")
        st.download_button("⬇ Download Excel", xlsx_bytes, file_name="security_report.xlsx",
                            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                            use_container_width=True)

    st.divider()
    st.markdown("**Session Summary**")
    st.text(stats_mod.plain_text_summary())


# ======================================================= Configuration
def render_configuration():
    st.subheader("Configuration")
    st.caption("Changes save to config.local.yaml and apply immediately (some capture settings "
               "require restarting the capture; a few require a full app restart).")

    with st.form("config_form"):
        st.markdown("**Capture**")
        c1, c2 = st.columns(2)
        interface = c1.text_input("Interface (blank = default)", config.get("capture.interface") or "")
        bpf_filter = c2.text_input("BPF filter (blank = none)", config.get("capture.bpf_filter") or "")

        st.markdown("**Dashboard**")
        c3, c4 = st.columns(2)
        refresh_seconds = c3.number_input("Refresh interval (s)", 1, 30,
                                           config.get("dashboard.refresh_seconds", 3))
        max_live_rows = c4.number_input("Max live rows", 50, 5000,
                                         config.get("dashboard.max_live_rows", 500))

        st.markdown("**Detection Thresholds**")
        c5, c6, c7 = st.columns(3)
        high_pps = c5.number_input("High packet rate (pps)", 10, 10000,
                                    config.get("detection.high_packet_rate_pps", 300))
        dns_threshold = c6.number_input("DNS query volume threshold", 10, 5000,
                                         config.get("detection.dns_query_volume_threshold", 100))
        large_transfer_mb = c7.number_input("Large transfer threshold (MB)", 1, 5000,
                                             config.get("detection.large_transfer_mb", 50))

        st.markdown("**Alert Channels** _(enable/disable only — credentials via env vars)_")
        c8, c9, c10, c11 = st.columns(4)
        email_on = c8.checkbox("Email", config.get("alerts.email.enabled", False))
        slack_on = c9.checkbox("Slack", config.get("alerts.slack.enabled", False))
        discord_on = c10.checkbox("Discord", config.get("alerts.discord.enabled", False))
        webhook_on = c11.checkbox("Generic Webhook", config.get("alerts.webhook.enabled", False))

        st.markdown("**Storage** _(read-only here — edit config.yaml directly to relocate)_")
        st.code(f"Database: {config.get('database.path')}\n"
                f"Pcap dir: {config.get('capture.pcap_dir')}", language="text")

        submitted = st.form_submit_button("Save Configuration")
        if submitted:
            overrides = {
                "capture": {"interface": interface or None, "bpf_filter": bpf_filter or None},
                "dashboard": {"refresh_seconds": int(refresh_seconds), "max_live_rows": int(max_live_rows)},
                "detection": {
                    "high_packet_rate_pps": int(high_pps),
                    "dns_query_volume_threshold": int(dns_threshold),
                    "large_transfer_mb": int(large_transfer_mb),
                },
                "alerts": {
                    "email": {"enabled": email_on},
                    "slack": {"enabled": slack_on},
                    "discord": {"enabled": discord_on},
                    "webhook": {"enabled": webhook_on},
                },
            }
            config.save_local_overrides(overrides)
            STORE.add_notification("config", "Configuration updated", "success")
            st.success("Configuration saved. Restart the capture for capture-related changes to take effect.")


# =================================================================== Search
def render_search_results():
    term = st.session_state.get("global_search", "")
    if not term:
        return
    results = search_mod.search_all(term)
    with st.expander(f"Search results for \"{term}\"", expanded=True):
        t1, t2, t3 = st.tabs([
            f"Packets ({len(results['packets'])})",
            f"Alerts ({len(results['alerts'])})",
            f"Devices ({len(results['devices'])})",
        ])
        with t1:
            if results["packets"]:
                st.dataframe(pd.DataFrame(results["packets"]), use_container_width=True, hide_index=True)
            else:
                st.caption("No matching packets.")
        with t2:
            if results["alerts"]:
                st.dataframe(pd.DataFrame(results["alerts"]), use_container_width=True, hide_index=True)
            else:
                st.caption("No matching alerts.")
        with t3:
            if results["devices"]:
                st.dataframe(pd.DataFrame(results["devices"]), use_container_width=True, hide_index=True)
            else:
                st.caption("No matching devices.")


# ==================================================================== Footer
def render_footer():
    ss = STORE.stats_summary()
    running = capture.is_running()
    status = "Capture Running" if running else "Capture Stopped"
    now = datetime.now().strftime("%H:%M:%S")
    st.markdown(
        f"<div class='nst-footer'>Network Security Toolkit {VERSION} &nbsp;|&nbsp; "
        f"{status} &nbsp;|&nbsp; Packets: {ss['total_packets']:,} &nbsp;|&nbsp; "
        f"Database: SQLite &nbsp;|&nbsp; Updated: {now}</div>",
        unsafe_allow_html=True,
    )


# =================================================================== Main
def main():
    if not check_login():
        return

    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)
    init_filters()

    st.title("🛡️ " + config.get("dashboard.title", "Network Security Toolkit"))
    st.caption("Passive network monitoring & IDS-style analytics — no traffic is blocked.")

    st.text_input("🔎 Global search (IP, domain, protocol, port, MAC...)", key="global_search")
    render_search_results()

    render_global_filters()

    refresh_seconds, auto_refresh = capture_controls()

    tabs = st.tabs([
        "📊 Overview", "📜 Live Packets", "🚨 Alerts", "🗺️ Network Map", "🌐 DNS",
        "🔗 ARP", "💻 Devices", "📈 Historical", "🗂️ Sessions", "📄 Reports", "⚙️ Configuration",
    ])
    with tabs[0]:
        render_overview()
    with tabs[1]:
        render_packet_viewer()
    with tabs[2]:
        render_alerts()
    with tabs[3]:
        render_network_map()
    with tabs[4]:
        render_dns()
    with tabs[5]:
        render_arp()
    with tabs[6]:
        render_devices()
    with tabs[7]:
        render_historical()
    with tabs[8]:
        render_sessions()
    with tabs[9]:
        render_reports()
    with tabs[10]:
        render_configuration()

    render_footer()

    if auto_refresh:
        # Non-blocking auto-refresh: schedules a rerun on a timer without
        # tying up the app thread the way time.sleep() + st.rerun() does.
        st_autorefresh(interval=refresh_seconds * 1000, key="nst_autorefresh")


if __name__ == "__main__":
    main()
