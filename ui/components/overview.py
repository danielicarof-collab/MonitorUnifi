"""
Visão Geral — WAN, KPIs, distribuição de dispositivos, largura de banda, tendências.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import (
    DEVICE_COLORS, DEVICE_ICONS,
    fmt_bytes, fmt_bytes_rate, fmt_uptime,
    plotly_dark_layout, metric_card, section_header,
    format_datetime, format_number, latency_color, freshness_badge,
)

# ── Palette (matches NOC) ─────────────────────────────────────────────────────
_C = {
    "bg":      "#070b11",
    "surface": "#0d1117",
    "surf2":   "#111820",
    "border":  "#1c2333",
    "border2": "#253047",
    "text":    "#cdd9e5",
    "text2":   "#8b949e",
    "text3":   "#4b5563",
    "green":   "#2ea043",
    "green2":  "#3fb950",
    "amber":   "#d29922",
    "amber2":  "#ffa500",
    "red":     "#da3633",
    "red2":    "#ff4444",
    "blue":    "#388bfd",
    "blue2":   "#58a6ff",
    "purple":  "#8957e5",
}


# ── Loaders ───────────────────────────────────────────────────────────────────

@st.cache_data(ttl=30, show_spinner=False)
def _load_wan(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_latest_wan_status()

@st.cache_data(ttl=60, show_spinner=False)
def _load_stats(_db: DatabaseManager) -> dict:
    return _db.get_summary_stats(days=30)

@st.cache_data(ttl=60, show_spinner=False)
def _load_device_type_counts(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_device_type_counts()

@st.cache_data(ttl=60, show_spinner=False)
def _load_top_bandwidth(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_top_bandwidth_consumers(limit=7)

@st.cache_data(ttl=60, show_spinner=False)
def _load_latest_snapshots(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_latest_client_snapshots()

@st.cache_data(ttl=60, show_spinner=False)
def _load_vpn(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_vpn_status()

@st.cache_data(ttl=300, show_spinner=False)
def _load_vpn_uptime(_db: DatabaseManager) -> dict:
    return _db.get_vpn_uptime_stats(days=7)

@st.cache_data(ttl=60, show_spinner=False)
def _load_system_uptime(_db: DatabaseManager) -> int | None:
    return _db.get_system_uptime()

@st.cache_data(ttl=120, show_spinner=False)
def _load_latest_insight(_db: DatabaseManager) -> dict | None:
    return _db.get_latest_insight()

@st.cache_data(ttl=60, show_spinner=False)
def _load_monthly_bytes(_db: DatabaseManager) -> dict:
    return _db.get_monthly_wan_bytes()

@st.cache_data(ttl=60, show_spinner=False)
def _load_wan_uptime(_db: DatabaseManager, year: int, month: int) -> dict:
    return _db.get_wan_uptime_stats(year, month)

@st.cache_data(ttl=300, show_spinner=False)
def _load_wan_throughput(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_wan_throughput_history(hours=24, interval="hourly")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _section(label: str, sub: str = "", accent: str = None) -> None:
    color = accent or _C["blue"]
    sub_html = f'<div style="color:{_C["text3"]}; font-size:10px; margin-top:1px;">{sub}</div>' if sub else ""
    st.markdown(f"""
<div style="margin:18px 0 10px; display:flex; align-items:flex-start; gap:8px;
     padding-bottom:10px; border-bottom:1px solid {_C['border']};">
  <div style="width:2px; height:{'28px' if sub else '18px'}; background:{color};
       border-radius:1px; margin-top:2px; flex-shrink:0;"></div>
  <div>
    <div style="color:{_C['text']}; font-size:13px; font-weight:700; letter-spacing:-0.01em;">{label}</div>
    {sub_html}
  </div>
</div>
""", unsafe_allow_html=True)


def _kpi_card(label: str, value: str, sub: str, color: str, sub_color: str = None) -> str:
    sc = sub_color or _C["text3"]
    return f"""
<div style="background:{_C['surface']}; border:1px solid {_C['border']};
     border-top:2px solid {color}; border-radius:4px; padding:14px 16px;">
  <div style="color:{_C['text3']}; font-size:8px; font-weight:700; text-transform:uppercase;
       letter-spacing:0.16em; font-family:'JetBrains Mono',monospace; margin-bottom:6px;">{label}</div>
  <div style="color:{color}; font-size:26px; font-weight:800; line-height:1;
       font-family:'JetBrains Mono',monospace;">{value}</div>
  <div style="color:{sc}; font-size:9px; margin-top:5px;
       font-family:'JetBrains Mono',monospace;">{sub}</div>
</div>"""


# ── WAN ───────────────────────────────────────────────────────────────────────

def _render_wan(wan_df: pd.DataFrame) -> None:
    _section("WAN LINKS", "Real-time connectivity status", _C["blue"])

    if wan_df.empty:
        st.info("No WAN data collected yet.")
        return

    cols = st.columns(len(wan_df))
    for col, (_, row) in zip(cols, wan_df.iterrows()):
        is_ok    = str(row.get("status","")).lower() == "ok"
        lat      = row.get("latency_ms")
        lat_v    = float(lat) if pd.notna(lat) else None
        lc       = latency_color(lat_v)
        lat_str  = f"{int(lat_v)} ms" if lat_v else "—"
        rx_s     = fmt_bytes_rate(row.get("rx_bytes"))
        tx_s     = fmt_bytes_rate(row.get("tx_bytes"))
        upt_s    = fmt_uptime(row.get("uptime")) if row.get("uptime") else "—"
        ts       = row.get("timestamp")
        fresh    = freshness_badge(ts, warn_minutes=5)
        iface    = row.get("interface","WAN")
        ip_s     = row.get("wan_ip") or "—"

        color = _C["green2"] if is_ok else _C["red2"]
        bg    = "rgba(46,160,67,0.05)" if is_ok else "rgba(218,54,51,0.05)"
        rgb   = "46,160,67" if is_ok else "218,54,51"
        badge = "● ONLINE" if is_ok else "✕ OFFLINE"

        with col:
            st.markdown(f"""
<div style="background:linear-gradient(160deg,{_C['surface']} 0%,{bg} 100%);
     border:1px solid {_C['border']}; border-top:2px solid {color};
     border-radius:4px; padding:16px 18px; margin:0 4px;">
  <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:12px;">
    <div>
      <div style="color:{_C['text']}; font-size:15px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{iface}{fresh}</div>
      <div style="color:{color}; font-size:9px; font-weight:700; text-transform:uppercase;
           letter-spacing:0.14em; margin-top:2px;">{badge}</div>
    </div>
    <div style="color:{_C['blue2']}; font-size:14px; font-weight:600; text-align:right;
         font-family:'JetBrains Mono',monospace;">{ip_s}</div>
  </div>
  <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:6px;">
    <div style="background:{_C['bg']}; border:1px solid {_C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{_C['text3']}; font-size:8px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:2px; font-family:monospace;">LATENCY</div>
      <div style="color:{lc}; font-size:15px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{lat_str}</div>
    </div>
    <div style="background:{_C['bg']}; border:1px solid {_C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{_C['text3']}; font-size:8px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:2px; font-family:monospace;">RX ↓</div>
      <div style="color:{_C['blue2']}; font-size:13px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{rx_s}</div>
    </div>
    <div style="background:{_C['bg']}; border:1px solid {_C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{_C['text3']}; font-size:8px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:2px; font-family:monospace;">TX ↑</div>
      <div style="color:{_C['green2']}; font-size:13px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{tx_s}</div>
    </div>
  </div>
  <div style="border-top:1px solid {_C['border']}; margin-top:10px; padding-top:8px;">
    <span style="color:{_C['text3']}; font-size:9px; font-family:monospace;">UPTIME </span>
    <span style="color:{_C['text2']}; font-size:9px; font-family:monospace;">{upt_s}</span>
  </div>
</div>
""", unsafe_allow_html=True)


# ── System bar ────────────────────────────────────────────────────────────────

def _render_system_bar(db: DatabaseManager) -> None:
    uptime_sec = _load_system_uptime(db)
    monthly    = _load_monthly_bytes(db)
    vpn_df     = _load_vpn(db)
    vpn_uptime = _load_vpn_uptime(db)

    _section("SYSTEM & VPN", "UDM-Pro gateway · IPSec tunnels", _C["purple"])

    import calendar
    now           = datetime.now()
    days_in_month = calendar.monthrange(now.year, now.month)[1]
    days_elapsed  = now.day
    month_pct     = round(days_elapsed / days_in_month * 100, 1)
    rx = monthly.get("rx_bytes", 0)
    tx = monthly.get("tx_bytes", 0)

    if vpn_df.empty:
        vpn_val, vpn_sub, vpn_color = "—", "No data", _C["text3"]
    else:
        n_up    = int((vpn_df["status"] == "running").sum())
        n_total = len(vpn_df)
        vpn_val   = f"{n_up}/{n_total}"
        vpn_sub   = "tunnels online"
        vpn_color = _C["green2"] if n_up == n_total else (_C["amber2"] if n_up > 0 else _C["red2"])

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(_kpi_card("SYSTEM UPTIME", fmt_uptime(uptime_sec), "UDM-Pro", _C["blue2"]), unsafe_allow_html=True)
    with c2:
        st.markdown(_kpi_card("MONTHLY RX", fmt_bytes(rx), f"{month_pct}% of month elapsed", _C["green2"]), unsafe_allow_html=True)
    with c3:
        st.markdown(_kpi_card("MONTHLY TOTAL", fmt_bytes(rx + tx), f"Day {days_elapsed}/{days_in_month}", _C["blue2"]), unsafe_allow_html=True)
    with c4:
        st.markdown(_kpi_card("VPN IPSEC", vpn_val, vpn_sub, vpn_color), unsafe_allow_html=True)

    if not vpn_df.empty:
        vpn_rows = []
        for _, row in vpn_df.iterrows():
            is_up   = str(row.get("status","")).lower() == "running"
            source  = row.get("source") or ""
            is_est  = source == "syslog_heuristic"
            name    = row.get("tunnel_name") or "—"
            rip     = row.get("remote_ip") or "—"
            upt_s   = ("~" if is_est else "") + fmt_uptime(row.get("uptime"))
            ts      = row.get("timestamp")
            stats   = vpn_uptime.get(name, {})
            uptime_pct  = stats.get("uptime_pct")
            down_events = stats.get("down_events", 0)
            bc = _C["green2"] if is_up else _C["red2"]
            badge = f'<span style="color:{bc}; font-size:11px; font-weight:700;">{"● UP" if is_up else "✕ DOWN"}</span>'

            pct_html = ""
            if uptime_pct is not None:
                pc = _C["green2"] if uptime_pct >= 99 else (_C["amber2"] if uptime_pct >= 95 else _C["red2"])
                pct_html = f'<span style="color:{pc}; font-size:9px; margin-left:8px; font-family:monospace;">7d: {uptime_pct}%</span>'

            if is_up:
                upt_color = _C["text2"]
                upt_label = f"UP {upt_s}"
            else:
                upt_color = _C["red2"]
                if ts:
                    try:
                        age_s = (datetime.utcnow() - ts).total_seconds()
                        age_m = int(age_s // 60)
                        upt_label = f"DOWN {age_m}m ago"
                    except:
                        upt_label = "DOWN"
                else:
                    upt_label = "DOWN"

            vpn_rows.append(f"""
<div style="display:flex; justify-content:space-between; align-items:center;
     padding:10px 14px; background:{_C['bg']}; border-radius:3px; margin:3px 0;
     border:1px solid {_C['border']}; border-left:2px solid {bc};">
  <div>
    <span style="color:{_C['text']}; font-size:13px; font-weight:600;
         font-family:'JetBrains Mono',monospace;">{name}</span>
    <span style="color:{_C['text3']}; font-size:10px; margin-left:8px;
         font-family:monospace;">→ {rip}</span>
    {pct_html}
  </div>
  <div style="display:flex; align-items:center; gap:14px;">
    <span style="color:{upt_color}; font-size:10px; font-family:monospace;">{upt_label}</span>
    {badge}
  </div>
</div>""")

        with st.expander("VPN Tunnel Details", expanded=True):
            st.markdown("".join(vpn_rows), unsafe_allow_html=True)


# ── KPIs ──────────────────────────────────────────────────────────────────────

def _render_kpis(stats: dict) -> None:
    _section("SECURITY SUMMARY", "Last 30 days", _C["red"])

    c1, c2, c3, c4, c5 = st.columns(5)
    kpis = [
        (c1, "FIREWALL BLOCKS",  stats.get("total_blocks",0),       "Traffic rules + firewall", _C["red2"]),
        (c2, "UNIQUE VIOLATORS", stats.get("unique_violators",0),    "Distinct source IPs",      _C["amber2"]),
        (c3, "IPS THREATS",      stats.get("total_threats",0),       "IDS/IPS events",           _C["amber"]),
        (c4, "SUSPICIOUS",       stats.get("suspicious_devices",0),  "Audit engine",             _C["red2"] if stats.get("suspicious_devices",0) > 0 else _C["text3"]),
        (c5, "ONLINE NOW",       stats.get("online_devices",0),      "Snapshot ≤5 min",          _C["green2"]),
    ]
    for col, label, val, sub, color in kpis:
        with col:
            st.markdown(_kpi_card(label, str(val), sub, color), unsafe_allow_html=True)


# ── Device donut ──────────────────────────────────────────────────────────────

def _render_device_donut(type_df: pd.DataFrame) -> None:
    if type_df.empty:
        st.info("No device classification data yet.")
        return

    df     = type_df.copy()
    df["device_type"] = df["device_type"].fillna("unknown")
    labels = df["device_type"].tolist()
    values = df["count"].tolist()
    colors = [DEVICE_COLORS.get(l, "#484f58") for l in labels]
    icons  = [DEVICE_ICONS.get(l, "?") for l in labels]
    disp   = [f"{icons[i]} {l.capitalize()}" for i, l in enumerate(labels)]

    fig = go.Figure(go.Pie(
        labels=disp, values=values, hole=0.62,
        marker_colors=colors, textinfo="percent",
        textposition="inside", insidetextorientation="radial",
        hovertemplate="<b>%{label}</b><br>%{value} devices (%{percent})<extra></extra>",
    ))
    total = sum(values)
    fig.add_annotation(
        text=f"<b>{total}</b><br><span style='font-size:11px;color:#8b949e'>devices</span>",
        x=0.5, y=0.5, showarrow=False,
        font=dict(size=22, color="#cdd9e5"),
    )
    layout = plotly_dark_layout()
    layout.update({
        "title":      {"text": "Device Types", "font": {"size": 13, "color": "#8b949e"}, "x": 0},
        "showlegend": True,
        "legend":     {"orientation": "v", "x": 1.02, "y": 0.5, "font": {"size": 11}},
        "height":     300,
        "margin":     {"t": 40, "b": 10, "l": 10, "r": 100},
    })
    fig.update_layout(**layout)
    st.plotly_chart(fig, use_container_width=True)


# ── Top bandwidth ─────────────────────────────────────────────────────────────

def _render_top_bandwidth(bw_df: pd.DataFrame) -> None:
    if bw_df.empty:
        st.info("No bandwidth data. Run the collector.")
        return

    df = bw_df.copy()
    df["label"]      = df["name"].fillna(df["mac"])
    df["rx_mb"]      = pd.to_numeric(df["rx_bytes_rate"], errors="coerce").fillna(0) / 1_000_000
    df["tx_mb"]      = pd.to_numeric(df["tx_bytes_rate"], errors="coerce").fillna(0) / 1_000_000
    df["total_rate"] = pd.to_numeric(df["total_rate"], errors="coerce").fillna(0)
    df = df.sort_values("total_rate", ascending=True).tail(7)

    fig = go.Figure()
    fig.add_trace(go.Bar(
        y=df["label"], x=df["rx_mb"], name="RX ↓", orientation="h",
        marker=dict(color=_C["blue2"], opacity=0.85),
        hovertemplate="<b>%{y}</b><br>Download: %{x:.2f} MB/s<extra></extra>",
    ))
    fig.add_trace(go.Bar(
        y=df["label"], x=df["tx_mb"], name="TX ↑", orientation="h",
        marker=dict(color=_C["green2"], opacity=0.85),
        hovertemplate="<b>%{y}</b><br>Upload: %{x:.2f} MB/s<extra></extra>",
    ))
    layout = plotly_dark_layout()
    layout.update({
        "title":   {"text": "Top Bandwidth Consumers", "font": {"size": 13, "color": "#8b949e"}, "x": 0},
        "barmode": "stack", "height": 300,
        "xaxis":   {"title": "MB/s", "gridcolor": "#1c2333", "zerolinecolor": "#1c2333"},
        "yaxis":   {"gridcolor": "#1c2333", "tickfont": {"size": 11}},
        "legend":  {"orientation": "h", "y": 1.08},
        "margin":  {"t": 40, "b": 30, "l": 20, "r": 20},
    })
    fig.update_layout(**layout)
    st.plotly_chart(fig, use_container_width=True)


# ── WAN throughput trend ──────────────────────────────────────────────────────

def _render_wan_trend(df: pd.DataFrame) -> None:
    if df.empty:
        st.info("No WAN throughput history yet.")
        return

    df = df.copy()
    df["rx_mb"] = df["rx_bytes"] / 1_048_576
    df["tx_mb"] = df["tx_bytes"] / 1_048_576

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=df["timestamp"], y=df["rx_mb"], name="RX ↓", mode="lines",
        line=dict(color=_C["blue2"], width=1.5),
        fill="tozeroy", fillcolor="rgba(56,139,253,0.06)",
        hovertemplate="<b>%{x|%d/%m %H:%M}</b><br>RX: %{y:.1f} MB<extra></extra>",
    ))
    fig.add_trace(go.Scatter(
        x=df["timestamp"], y=df["tx_mb"], name="TX ↑", mode="lines",
        line=dict(color=_C["green2"], width=1.5),
        fill="tozeroy", fillcolor="rgba(46,160,67,0.06)",
        hovertemplate="<b>%{x|%d/%m %H:%M}</b><br>TX: %{y:.1f} MB<extra></extra>",
    ))
    layout = plotly_dark_layout()
    layout.update({
        "title":  {"text": "WAN Throughput — Last 24h (hourly)", "font": {"size": 13, "color": "#8b949e"}, "x": 0},
        "height": 240,
        "xaxis":  {"gridcolor": "#1c2333", "zerolinecolor": "#1c2333"},
        "yaxis":  {"title": "MB/hr", "gridcolor": "#1c2333", "zerolinecolor": "#1c2333"},
        "legend": {"orientation": "h", "y": 1.1},
        "margin": {"t": 40, "b": 30, "l": 40, "r": 20},
    })
    fig.update_layout(**layout)
    st.plotly_chart(fig, use_container_width=True)


# ── WAN uptime gauge ──────────────────────────────────────────────────────────

def _render_uptime_gauge(db: DatabaseManager) -> None:
    now  = datetime.utcnow()
    data = _load_wan_uptime(db, now.year, now.month)
    pct  = data.get("uptime_pct")

    _section(f"WAN AVAILABILITY — {now.strftime('%B %Y').upper()}", "Based on collected snapshots", _C["green"])

    if pct is None:
        st.info("Insufficient data for this month.")
        return

    bar_color = _C["green2"] if pct >= 99 else (_C["amber2"] if pct >= 95 else _C["red2"])
    col_g, col_d = st.columns([1, 1])

    with col_g:
        fig = go.Figure(go.Indicator(
            mode="gauge+number", value=pct,
            number={"suffix": "%", "font": {"size": 34, "color": "#cdd9e5"}},
            gauge={
                "axis":        {"range": [0, 100], "tickcolor": "#4b5563"},
                "bar":         {"color": bar_color},
                "bgcolor":     _C["surface"],
                "bordercolor": _C["border"],
                "steps": [
                    {"range": [0, 95],  "color": "rgba(218,54,51,0.08)"},
                    {"range": [95, 99], "color": "rgba(210,153,34,0.08)"},
                    {"range": [99,100], "color": "rgba(46,160,67,0.08)"},
                ],
                "threshold": {
                    "line":      {"color": _C["blue2"], "width": 2},
                    "thickness": 0.75, "value": 99.9,
                },
            },
            title={"text": "Uptime", "font": {"color": "#8b949e", "size": 12}},
        ))
        fig.update_layout(
            height=230, paper_bgcolor="rgba(0,0,0,0)",
            margin=dict(t=40, b=0, l=20, r=20),
            font=dict(color="#cdd9e5"),
        )
        st.plotly_chart(fig, use_container_width=True)

    with col_d:
        def _stat(label, value, color):
            return f"""
<div style="background:{_C['surface']}; border:1px solid {_C['border']}; border-left:2px solid {color};
     border-radius:3px; padding:12px 16px; margin-bottom:6px;">
  <div style="color:{_C['text3']}; font-size:8px; text-transform:uppercase; letter-spacing:0.14em;
       font-family:monospace; margin-bottom:3px;">{label}</div>
  <div style="color:{color}; font-size:20px; font-weight:700;
       font-family:'JetBrains Mono',monospace;">{value}</div>
</div>"""
        st.markdown(
            _stat("SAMPLES COLLECTED", data.get("total_samples","—"), _C["text2"]) +
            _stat("SAMPLES ONLINE",    data.get("up_samples","—"),    _C["green2"]) +
            _stat("AVG LATENCY",       f"{data.get('avg_latency_ms','—')} ms" if data.get("avg_latency_ms") else "—", _C["blue2"]),
            unsafe_allow_html=True,
        )


# ── Last collection timestamp ─────────────────────────────────────────────────

def _render_last_collection(snap_df: pd.DataFrame) -> None:
    if snap_df.empty or "timestamp" not in snap_df.columns:
        return
    last_ts = pd.to_datetime(snap_df["timestamp"]).max()
    age_sec = (datetime.utcnow() - last_ts.to_pydatetime()).total_seconds()
    if age_sec < 600:
        color = _C["green2"]; label = "Data current"
    elif age_sec < 3600:
        color = _C["amber2"]; label = "Data slightly stale"
    else:
        color = _C["red2"]; label = "Data stale"
    age_s   = f"{int(age_sec)}s" if age_sec < 60 else (f"{int(age_sec//60)}m" if age_sec < 3600 else f"{int(age_sec//3600)}h")
    ts_br   = format_datetime(last_ts.to_pydatetime(), show_seconds=True)
    st.markdown(
        f'<div style="text-align:right; color:{_C["text3"]}; font-size:10px; margin-top:-6px; font-family:monospace;">'
        f'<span style="color:{color};">●</span> {label} — {ts_br} ({age_s} ago)</div>',
        unsafe_allow_html=True,
    )


# ── Agent insight ─────────────────────────────────────────────────────────────

def _strip_markdown(text: str) -> str:
    import re
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    text = re.sub(r"\*(.+?)\*",     r"\1", text)
    text = re.sub(r"^#{1,6}\s+",    "",    text, flags=re.MULTILINE)
    text = re.sub(r"^\s*[-*]\s+",   "",    text, flags=re.MULTILINE)
    text = re.sub(r"\n{3,}",        "\n\n", text)
    return text.strip()


def _render_agent_insight(db: DatabaseManager) -> None:
    insight = _load_latest_insight(db)
    if not insight:
        return

    age_min = int((datetime.utcnow() - insight["created_at"]).total_seconds() / 60)
    trigger = insight.get("trigger", "periodic")
    wan_st  = insight.get("wan_status", "ok")
    vpn_st  = insight.get("vpn_status", "ok")

    if wan_st != "ok" or vpn_st != "ok":
        bc, icon = _C["red2"],   "✕"
    elif trigger == "anomaly":
        bc, icon = _C["amber2"], "▲"
    else:
        bc, icon = _C["green2"], "●"

    age_s  = f"{age_min}m ago" if age_min < 60 else f"{age_min//60}h ago"
    tokens = insight.get("tokens_used", 0)

    st.markdown(f"""
<div style="background:{_C['surface']}; border:1px solid {_C['border']};
     border-left:2px solid {bc}; border-radius:4px; padding:14px 18px; margin-bottom:14px;">
  <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:10px;">
    <div style="display:flex; align-items:center; gap:8px;">
      <span style="color:{bc}; font-weight:700; font-family:monospace;">{icon}</span>
      <span style="color:{_C['text']}; font-size:12px; font-weight:700;
            text-transform:uppercase; letter-spacing:0.08em;">AI Network Analysis</span>
      <span style="background:{_C['surf2']}; color:{_C['text2']}; font-size:9px;
             padding:1px 7px; border-radius:2px; font-family:monospace;">
        {"ANOMALY" if trigger == "anomaly" else "PERIODIC"}</span>
    </div>
    <div style="color:{_C['text3']}; font-size:9px; font-family:monospace;">
      {age_s} · {tokens} tokens</div>
  </div>
  <div style="color:{_C['text2']}; font-size:12px; line-height:1.65;">
    {_strip_markdown(insight["insight_text"])}
  </div>
</div>
""", unsafe_allow_html=True)


# ── Main render ───────────────────────────────────────────────────────────────

def render(db: DatabaseManager) -> None:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    st.markdown(f"""
<div style="display:flex; justify-content:space-between; align-items:flex-end;
     margin-bottom:6px; padding-bottom:14px; border-bottom:1px solid {_C['border']};">
  <div>
    <div style="color:{_C['text3']}; font-size:9px; font-weight:700; text-transform:uppercase;
         letter-spacing:0.18em; font-family:'JetBrains Mono',monospace; margin-bottom:3px;">
      FOMENTO DO BRASIL · DASHBOARD</div>
    <div style="color:{_C['text']}; font-size:20px; font-weight:700;
         letter-spacing:-0.02em;">Network Overview</div>
  </div>
  <div style="color:{_C['text3']}; font-size:10px; text-align:right;
       font-family:'JetBrains Mono',monospace;">{now_str}</div>
</div>
""", unsafe_allow_html=True)

    wan_df  = _load_wan(db)
    stats   = _load_stats(db)
    type_df = _load_device_type_counts(db)
    bw_df   = _load_top_bandwidth(db)
    snap_df = _load_latest_snapshots(db)

    _render_agent_insight(db)
    _render_wan(wan_df)
    st.markdown(f'<div style="height:4px;"></div>', unsafe_allow_html=True)
    _render_system_bar(db)
    st.markdown(f'<div style="height:4px;"></div>', unsafe_allow_html=True)
    _render_kpis(stats)
    st.markdown(f'<div style="height:4px;"></div>', unsafe_allow_html=True)

    _section("INVENTORY & BANDWIDTH", "", _C["blue"])
    col_d, col_b = st.columns([1, 1])
    with col_d:
        _render_device_donut(type_df)
    with col_b:
        _render_top_bandwidth(bw_df)
    _render_last_collection(snap_df)

    st.markdown(f'<div style="height:4px;"></div>', unsafe_allow_html=True)
    _section("WAN THROUGHPUT TREND", "Last 24 hours · hourly buckets", _C["blue"])
    wan_trend = _load_wan_throughput(db)
    _render_wan_trend(wan_trend)

    st.markdown(f'<div style="height:4px;"></div>', unsafe_allow_html=True)
    _render_uptime_gauge(db)
