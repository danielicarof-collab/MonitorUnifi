"""
NOC Monitor — Dashboard de Alerta para exibição em monitor dedicado.
Acesse em http://localhost:8502
Auto-refresh a cada 30 segundos.
"""
from __future__ import annotations

import html
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

import streamlit as st
from loguru import logger

from src.database_manager import DatabaseManager

st.set_page_config(
    page_title="NOC | Fomento do Brasil",
    page_icon="▣",
    layout="wide",
    initial_sidebar_state="collapsed",
)

_REFRESH = 30

# ── Palette ──────────────────────────────────────────────────────────────────
C = {
    "bg":       "#070b11",
    "surface":  "#0d1117",
    "surface2": "#111820",
    "border":   "#1c2333",
    "border2":  "#253047",
    "text":     "#cdd9e5",
    "text2":    "#8b949e",
    "text3":    "#7d8798",
    "green":    "#2ea043",
    "green2":   "#3fb950",
    "amber":    "#d29922",
    "amber2":   "#ffa500",
    "red":      "#da3633",
    "red2":     "#ff4444",
    "blue":     "#388bfd",
    "blue2":    "#58a6ff",
    "purple":   "#8957e5",
}

_SEV = {
    "critical": (C["red2"],   "rgba(218,54,51,0.10)",  "rgba(218,54,51,0.20)"),
    "warning":  (C["amber2"], "rgba(210,153,34,0.10)", "rgba(210,153,34,0.20)"),
    "info":     (C["blue2"],  "rgba(56,139,253,0.10)", "rgba(56,139,253,0.20)"),
}

_CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

html, body, [class*="css"] {{
    font-family: 'Inter', system-ui, sans-serif !important;
    background: {C['bg']} !important;
}}

#MainMenu, footer, header, .stDeployButton {{ display: none !important; }}
.stApp {{ background: {C['bg']}; }}
[data-testid="stSidebar"] {{ display: none !important; }}
[data-testid="collapsedControl"] {{ display: none !important; }}
section.main > div {{ padding-top: 0 !important; }}
.block-container {{ padding: 0 !important; max-width: 100% !important; }}
div[data-testid="stVerticalBlock"] > div {{ padding: 0 !important; gap: 0 !important; }}

::-webkit-scrollbar {{ width: 3px; }}
::-webkit-scrollbar-track {{ background: {C['bg']}; }}
::-webkit-scrollbar-thumb {{ background: {C['border2']}; border-radius: 2px; }}

@keyframes blink {{ 0%,100% {{ opacity:1; }} 50% {{ opacity:0.2; }} }}
@keyframes pulse-ring {{ 0% {{ box-shadow:0 0 0 0 rgba(218,54,51,0.4); }} 100% {{ box-shadow:0 0 0 8px rgba(218,54,51,0); }} }}
</style>
"""


@st.cache_resource
def _get_db() -> DatabaseManager:
    db_url = os.getenv("DB_URL", "sqlite:///./data/unifi_hub.db")
    db = DatabaseManager(db_url)
    db.initialize_schema()
    return db


def _esc(value) -> str:
    """Escapa strings vindas da rede (SSID, hostname, nome de AP...) antes de injetar em HTML cru."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _age(dt: datetime | None) -> str:
    if dt is None:
        return "—"
    try:
        dt_utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
        s = int((datetime.now(timezone.utc) - dt_utc).total_seconds())
        if s < 60:   return f"{s}s"
        if s < 3600: return f"{s//60}m"
        if s < 86400:return f"{s//3600}h{(s%3600)//60:02d}m"
        return f"{s//86400}d"
    except Exception:
        return "—"


def _sparkline(values: list, color: str, width: int = 96, height: int = 26, fill: bool = True) -> str:
    """
    Sparkline em SVG puro embutido no HTML — sem lib de gráfico (Plotly seria
    pesado demais pra um wall-display que recarrega a cada 30s). Mostra o
    FORMATO da série recente, não valores exatos — resposta visual rápida pra
    "isso é normal pra agora ou é um pico?" sem precisar clicar em nada.
    """
    vals = [v for v in values if v is not None]
    if len(vals) < 2:
        return ""
    vmin, vmax = min(vals), max(vals)
    rng = (vmax - vmin) or 1
    pad = 2
    step = (width - 2 * pad) / (len(vals) - 1)
    pts = [
        (pad + i * step, height - pad - ((v - vmin) / rng) * (height - 2 * pad))
        for i, v in enumerate(vals)
    ]
    points_str = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    fill_html = ""
    if fill:
        area = f"{pad},{height-pad} " + points_str + f" {width-pad},{height-pad}"
        fill_html = f'<polygon points="{area}" fill="{color}" opacity="0.12"/>'
    last_x, last_y = pts[-1]
    return f"""<svg width="{width}" height="{height}" style="display:block; overflow:visible;">
{fill_html}
<polyline points="{points_str}" fill="none" stroke="{color}" stroke-width="1.5"
     stroke-linejoin="round" stroke-linecap="round"/>
<circle cx="{last_x:.1f}" cy="{last_y:.1f}" r="2" fill="{color}"/>
</svg>"""


def _fmt_uptime(s) -> str:
    if s is None: return "—"
    try: s = int(float(s))
    except (TypeError, ValueError): return "—"
    d, r = divmod(s, 86400); h, r = divmod(r, 3600); m, _ = divmod(r, 60)
    if d: return f"{d}d {h:02d}h"
    if h: return f"{h}h {m:02d}m"
    return f"{m}m"


def _fmt_rate(n) -> str:
    if n is None: return "—"
    try: n = float(n)
    except (TypeError, ValueError): return "—"
    for u in ("B/s","KB/s","MB/s","GB/s"):
        if n < 1024: return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB/s"


def _collector_status() -> tuple[str, str, str]:
    import sqlite3
    try:
        db_url  = os.getenv("DB_URL", "sqlite:///./data/unifi_hub.db")
        db_path = db_url.replace("sqlite:///", "")
        conn    = sqlite3.connect(db_path)
        row     = conn.execute(
            "SELECT value FROM collection_state WHERE key='last_collection_ts'"
        ).fetchone()
        conn.close()
        if row:
            last_ts = datetime.fromisoformat(row[0]).replace(tzinfo=timezone.utc)
            age     = (datetime.now(timezone.utc) - last_ts).total_seconds()
            if age < 90:  return "ONLINE",   C["green2"],   f"{int(age)}s"
            if age < 300: return "DEGRADED",  C["amber2"],  f"{int(age//60)}m"
            return "OFFLINE", C["red2"], f"{int(age//60)}m"
    except Exception as exc:
        logger.warning("Falha ao checar status do collector: {}", exc)
    return "UNKNOWN", C["text3"], "—"


def _global_status(db: DatabaseManager) -> tuple[str, str, str]:
    """Returns (label, color, bg_tint) based on active critical alerts."""
    try:
        alerts = db.get_active_alerts()
        if not alerts.empty:
            n_crit = len(alerts[alerts["severity"] == "critical"])
            n_warn = len(alerts[alerts["severity"] == "warning"])
            if n_crit > 0:
                return f"DEGRADED — {n_crit} CRITICAL", C["red2"], "rgba(218,54,51,0.04)"
            if n_warn > 0:
                return f"WARNING — {n_warn} ACTIVE", C["amber2"], "rgba(210,153,34,0.04)"
        return "ALL SYSTEMS OPERATIONAL", C["green2"], "rgba(46,160,67,0.04)"
    except Exception as exc:
        logger.warning("Falha ao checar alertas ativos — status real desconhecido: {}", exc)
        # NUNCA cair em "tudo operacional" quando a própria checagem falhou —
        # isso esconderia do operador exatamente o momento em que o painel
        # parou de conseguir confirmar que está tudo bem.
        return "STATUS DESCONHECIDO — falha ao checar alertas", C["amber2"], "rgba(210,153,34,0.04)"


# ── Header ───────────────────────────────────────────────────────────────────

def _header(db: DatabaseManager) -> None:
    coll_label, coll_color, coll_age = _collector_status()
    sys_label, sys_color, _ = _global_status(db)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    st.markdown(f"""
<div style="background:{C['surface']}; border-bottom:1px solid {C['border']};
     padding:10px 24px; display:flex; justify-content:space-between; align-items:center;">

  <div style="display:flex; align-items:center; gap:20px;">
    <div style="display:flex; align-items:center; gap:10px;">
      <div style="width:2px; height:28px; background:{C['blue']}; border-radius:1px;"></div>
      <div>
        <div style="color:{C['blue2']}; font-size:11px; font-weight:700; text-transform:uppercase;
             letter-spacing:0.22em; font-family:'JetBrains Mono',monospace;">FOMENTO DO BRASIL</div>
        <div style="color:{C['text']}; font-size:15px; font-weight:700; letter-spacing:-0.01em;
             line-height:1.2;">Network Operations Center</div>
      </div>
    </div>
    <div style="width:1px; height:28px; background:{C['border']};"></div>
    <div style="display:flex; align-items:center; gap:6px;">
      <div style="width:6px; height:6px; background:{sys_color}; border-radius:50%;
           {'animation:blink 1.4s infinite;' if 'DEGRADED' in sys_label or 'WARNING' in sys_label else ''}"></div>
      <div style="color:{sys_color}; font-size:12px; font-weight:700; letter-spacing:0.12em;
           font-family:'JetBrains Mono',monospace;">{sys_label}</div>
    </div>
  </div>

  <div style="display:flex; align-items:center; gap:20px;">
    <div style="text-align:center;">
      <div style="color:{C['text3']}; font-size:11px; text-transform:uppercase; letter-spacing:0.1em;
           font-family:'JetBrains Mono',monospace;">COLLECTOR</div>
      <div style="color:{coll_color}; font-size:11px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{coll_label}</div>
      <div style="color:{C['text3']}; font-size:11px; font-family:'JetBrains Mono',monospace;">{coll_age} ago</div>
    </div>
    <div style="width:1px; height:28px; background:{C['border']};"></div>
    <div style="text-align:right;">
      <div style="color:{C['text3']}; font-size:11px; text-transform:uppercase; letter-spacing:0.1em;
           font-family:'JetBrains Mono',monospace;">LOCAL TIME</div>
      <div style="color:{C['text2']}; font-size:11px; font-weight:600;
           font-family:'JetBrains Mono',monospace;">{now_str}</div>
      <div style="color:{C['text3']}; font-size:11px; font-family:'JetBrains Mono',monospace;">
        AUTO-REFRESH {_REFRESH}s</div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)


# ── Section label ─────────────────────────────────────────────────────────────

def _section(label: str, accent: str = None) -> None:
    color = accent or C["blue"]
    st.markdown(f"""
<div style="padding:14px 24px 6px; display:flex; align-items:center; gap:8px;">
  <div style="width:2px; height:14px; background:{color}; border-radius:1px;"></div>
  <div style="color:{C['text3']}; font-size:11px; font-weight:700; text-transform:uppercase;
       letter-spacing:0.18em; font-family:'JetBrains Mono',monospace;">{label}</div>
</div>
""", unsafe_allow_html=True)


# ── WAN ───────────────────────────────────────────────────────────────────────

def _wan(db: DatabaseManager) -> None:
    wan_df    = db.get_latest_wan_status()
    baselines = db.get_wan_latency_baseline()
    isp_names = db.get_wan_isp_names()

    _section("WAN LINKS", C["blue"])

    if wan_df.empty:
        st.markdown(f'<div style="margin:0 24px; background:{C["surface"]}; border:1px solid {C["border"]}; border-radius:4px; padding:16px; color:{C["text3"]}; font-size:12px;">No WAN data</div>', unsafe_allow_html=True)
        return

    cols = st.columns(len(wan_df))
    for col, (_, row) in zip(cols, wan_df.iterrows()):
        is_ok  = str(row.get("status","")).lower() == "ok"
        color  = C["green2"] if is_ok else C["red2"]
        bg     = f"rgba(46,160,67,0.05)" if is_ok else f"rgba(218,54,51,0.05)"
        iface_raw = row.get("interface","WAN")
        iface  = _esc(iface_raw)
        isp    = isp_names.get(iface_raw)
        isp_html = (f' <span style="color:{C["text2"]}; font-weight:500;">· {_esc(isp)}</span>'
                    if isp else "")
        ip     = _esc(row.get("wan_ip") or "—")
        # Perda medida pelo UDM na última janela de 5 min fechada (mesmos limiares
        # do alerta wan:loss — 1% atenção visual, 5% janela ruim).
        loss   = row.get("packet_loss_pct")
        loss_v = float(loss) if loss is not None and loss == loss else None
        loss_str = "—" if loss_v is None else f"{loss_v:.1f}"
        loss_color = (C["text3"] if loss_v is None else C["red2"] if loss_v >= 5
                      else C["amber2"] if loss_v >= 1 else C["green2"])
        lat    = row.get("latency_ms")
        lat_v  = float(lat) if lat and lat == lat else None
        lat_str= f"{int(lat_v)}" if lat_v else "—"
        upt    = _fmt_uptime(row.get("uptime"))
        rx_s   = _fmt_rate(row.get("rx_bytes"))
        tx_s   = _fmt_rate(row.get("tx_bytes"))
        ago    = _age(row.get("timestamp"))

        avail = row.get("availability")
        avail_v = float(avail) if avail is not None and avail == avail else None
        if avail_v is None:
            avail_str, avail_color = "—", C["text3"]
        else:
            avail_str = f"{avail_v:.1f}%"
            if avail_v < 95.0:
                avail_color = C["red2"]
            elif avail_v < 99.0:
                avail_color = C["amber2"]
            else:
                avail_color = C["green2"]

        baseline = baselines.get(iface)
        if lat_v and baseline and baseline > 0:
            ratio = lat_v / baseline
            if ratio >= 3.0:
                lat_color = C["red2"]; lat_tag = f"▲{ratio:.1f}× CRITICAL"
            elif ratio >= 1.5:
                lat_color = C["amber2"]; lat_tag = f"▲{ratio:.1f}× ELEVATED"
            else:
                lat_color = C["text"]; lat_tag = "NORMAL"
        else:
            lat_color = C["text"]; lat_tag = "—"

        base_str = f"{int(baseline)}ms baseline" if baseline else ""

        spark_vals = db.get_wan_latency_sparkline(iface_raw, points=30)
        spark_svg  = _sparkline(spark_vals, lat_color if lat_color != C["text"] else C["blue2"])
        spark_html = (
            f'<div style="margin-bottom:10px;">{spark_svg}'
            f'<div style="color:{C["text3"]}; font-size:10px; margin-top:-2px;">últimas {len(spark_vals)} leituras</div></div>'
            if spark_svg else ""
        )

        with col:
            st.markdown(f"""
<div style="margin:0 6px 0 24px; background:linear-gradient(160deg,{C['surface']} 0%,{bg} 100%);
     border:1px solid {C['border']}; border-top:2px solid {color};
     border-radius:4px; padding:16px 18px;">

  <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:12px;">
    <div>
      <div style="color:{C['text']}; font-size:16px; font-weight:700; letter-spacing:-0.01em;
           font-family:'JetBrains Mono',monospace;">{iface}{isp_html}</div>
      <div style="color:{color}; font-size:11px; font-weight:700; text-transform:uppercase;
           letter-spacing:0.14em; margin-top:2px;">{'● ONLINE' if is_ok else '✕ OFFLINE'}</div>
    </div>
    <div style="text-align:right;">
      <div style="color:{C['blue2']}; font-size:13px; font-weight:600;
           font-family:'JetBrains Mono',monospace;">{ip}</div>
      <div style="color:{C['text3']}; font-size:11px; margin-top:1px;
           font-family:'JetBrains Mono',monospace;">{ago} ago</div>
    </div>
  </div>

  {spark_html}

  <div style="display:grid; grid-template-columns:1fr 1fr 1fr 1fr; gap:6px; margin-bottom:10px;">
    <div style="background:{C['bg']}; border:1px solid {C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{C['text3']}; font-size:10px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:3px; font-family:'JetBrains Mono',monospace;">LATENCY</div>
      <div style="color:{lat_color}; font-size:18px; font-weight:700;
           font-family:'JetBrains Mono',monospace; line-height:1;">{lat_str}<span style="font-size:12px; font-weight:400;"> ms</span></div>
      <div style="color:{lat_color}; font-size:10px; margin-top:2px; font-weight:600;
           font-family:'JetBrains Mono',monospace;">{lat_tag}</div>
    </div>
    <div style="background:{C['bg']}; border:1px solid {C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{C['text3']}; font-size:10px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:3px; font-family:'JetBrains Mono',monospace;">LOSS</div>
      <div style="color:{loss_color}; font-size:18px; font-weight:700;
           font-family:'JetBrains Mono',monospace; line-height:1;">{loss_str}<span style="font-size:12px; font-weight:400;"> %</span></div>
      <div style="color:{C['text3']}; font-size:10px; margin-top:2px;
           font-family:'JetBrains Mono',monospace;">últimos 5 min</div>
    </div>
    <div style="background:{C['bg']}; border:1px solid {C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{C['text3']}; font-size:10px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:3px; font-family:'JetBrains Mono',monospace;">RX ↓</div>
      <div style="color:{C['green2']}; font-size:13px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{rx_s}</div>
    </div>
    <div style="background:{C['bg']}; border:1px solid {C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{C['text3']}; font-size:10px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:3px; font-family:'JetBrains Mono',monospace;">TX ↑</div>
      <div style="color:{C['amber2']}; font-size:13px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{tx_s}</div>
    </div>
  </div>

  <div style="display:flex; justify-content:space-between; border-top:1px solid {C['border']};
       padding-top:8px;">
    <div style="color:{C['text3']}; font-size:11px; font-family:'JetBrains Mono',monospace;">
      UPTIME <span style="color:{C['text2']};">{upt}</span></div>
    <div style="color:{C['text3']}; font-size:11px; font-family:'JetBrains Mono',monospace;">
      {base_str}</div>
  </div>
</div>
""", unsafe_allow_html=True)


# ── VPN ───────────────────────────────────────────────────────────────────────

def _vpn(db: DatabaseManager) -> None:
    vpn_df = db.get_vpn_status()

    _section("VPN TUNNELS", C["purple"])

    if vpn_df.empty:
        st.markdown(f'<div style="margin:0 24px 0 6px; background:{C["surface"]}; border:1px solid {C["border"]}; border-radius:4px; padding:16px; color:{C["text3"]}; font-size:12px;">No VPN data</div>', unsafe_allow_html=True)
        return

    cols = st.columns(len(vpn_df))
    for col, (_, row) in zip(cols, vpn_df.iterrows()):
        is_up  = str(row.get("status","")).lower() == "running"
        color  = C["green2"] if is_up else C["red2"]
        bg     = "rgba(46,160,67,0.05)" if is_up else "rgba(218,54,51,0.05)"
        name   = _esc(row.get("tunnel_name") or "VPN")
        rip    = _esc(row.get("remote_ip") or "—")
        source = row.get("source") or ""
        is_est = source == "syslog_heuristic"
        upt    = ("~" if is_est else "") + _fmt_uptime(row.get("uptime"))
        ago    = _age(row.get("timestamp"))
        src_lbl= "SYSLOG" if is_est else (source.upper().replace("_"," ") if source else "—")

        with col:
            st.markdown(f"""
<div style="margin:0 24px 0 6px; background:linear-gradient(160deg,{C['surface']} 0%,{bg} 100%);
     border:1px solid {C['border']}; border-top:2px solid {color};
     border-radius:4px; padding:16px 18px;">

  <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:12px;">
    <div>
      <div style="color:{C['text']}; font-size:16px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{name}</div>
      <div style="color:{color}; font-size:11px; font-weight:700; text-transform:uppercase;
           letter-spacing:0.14em; margin-top:2px;">{'● CONNECTED' if is_up else '✕ DOWN'}</div>
    </div>
    <div style="text-align:right;">
      <div style="color:{C['blue2']}; font-size:12px; font-weight:600;
           font-family:'JetBrains Mono',monospace;">{rip}</div>
      <div style="color:{C['text3']}; font-size:11px; margin-top:1px;
           font-family:'JetBrains Mono',monospace;">{ago} ago</div>
    </div>
  </div>

  <div style="display:grid; grid-template-columns:1fr 1fr; gap:6px; margin-bottom:10px;">
    <div style="background:{C['bg']}; border:1px solid {C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{C['text3']}; font-size:10px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:3px; font-family:'JetBrains Mono',monospace;">UPTIME</div>
      <div style="color:{C['text']}; font-size:16px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{upt}</div>
    </div>
    <div style="background:{C['bg']}; border:1px solid {C['border']}; border-radius:3px; padding:8px 10px;">
      <div style="color:{C['text3']}; font-size:10px; text-transform:uppercase; letter-spacing:0.1em;
           margin-bottom:3px; font-family:'JetBrains Mono',monospace;">SOURCE</div>
      <div style="color:{C['text2']}; font-size:11px; font-weight:600;
           font-family:'JetBrains Mono',monospace;">{src_lbl}</div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)


# ── KPI Strip ─────────────────────────────────────────────────────────────────

def _kpi_strip(db: DatabaseManager) -> None:
    stats  = db.get_summary_stats(days=1)
    online = stats.get("online_devices", 0)
    blocks = stats.get("total_blocks", 0)
    sus    = stats.get("suspicious_devices", 0)
    threats= stats.get("total_threats", 0)

    cur_h, prev_h = db.get_blocks_last_two_hours()
    if prev_h == 0:
        trend_arrow, trend_color = "—", C["text3"]
    elif cur_h > prev_h * 1.2:
        trend_arrow, trend_color = "▲", C["red2"]
    elif cur_h < prev_h * 0.8:
        trend_arrow, trend_color = "▼", C["green2"]
    else:
        trend_arrow, trend_color = "→", C["amber2"]

    sus_color = C["red2"] if sus > 0 else C["text3"]

    blocks_hourly = db.get_blocks_hourly(hours=12)

    items = [
        ("ONLINE NOW",    str(online),  "devices · 5min window", C["blue2"],  None,       None),
        ("BLOCKS 24H",    str(blocks),  f"{trend_arrow} {cur_h}/h trend",      "#ff7b72", trend_color, blocks_hourly),
        ("IPS EVENTS",    str(threats), "IDS detections",         C["amber2"], None,       None),
        ("SUSPICIOUS",    str(sus),     "audit engine",           sus_color,   None,       None),
    ]

    cols = st.columns(len(items))
    for col, (label, val, sub, color, sub_color, spark_vals) in zip(cols, items):
        sc = sub_color or C["text3"]
        spark_svg = _sparkline(spark_vals, color, width=80, height=20) if spark_vals else ""
        spark_html = f'<div style="display:flex; justify-content:center; margin:4px 0 2px;">{spark_svg}</div>' if spark_svg else ""
        with col:
            st.markdown(f"""
<div style="margin:0 4px; background:{C['surface']}; border:1px solid {C['border']};
     border-top:2px solid {color}; border-radius:4px; padding:12px 14px; text-align:center;">
  <div style="color:{C['text3']}; font-size:10px; font-weight:700; text-transform:uppercase;
       letter-spacing:0.16em; font-family:'JetBrains Mono',monospace; margin-bottom:4px;">{label}</div>
  <div style="color:{color}; font-size:30px; font-weight:800; line-height:1;
       font-family:'JetBrains Mono',monospace;">{val}</div>
  {spark_html}
  <div style="color:{sc}; font-size:11px; margin-top:2px;
       font-family:'JetBrains Mono',monospace;">{sub}</div>
</div>
""", unsafe_allow_html=True)


# ── Reliability Score ─────────────────────────────────────────────────────────

def _reliability(db: DatabaseManager) -> None:
    scores = db.get_reliability_scores()
    total  = scores["total"]["score"]
    max_t  = scores["total"]["max"]

    if total >= 95:   grade, gc = "A+", C["green2"]
    elif total >= 90: grade, gc = "A",  C["green2"]
    elif total >= 80: grade, gc = "B",  C["amber2"]
    elif total >= 70: grade, gc = "C",  C["amber2"]
    else:             grade, gc = "D",  C["red2"]

    dims = [v for k, v in scores.items() if k != "total"]

    def _bar(score: int, max_v: int) -> str:
        pct = round(score / max_v * 100) if max_v else 0
        bc  = C["green2"] if pct >= 95 else (C["amber2"] if pct >= 75 else C["red2"])
        return (
            f'<div style="background:{C["border"]}; border-radius:2px; height:4px; margin-top:5px;">'
            f'<div style="background:{bc}; width:{pct}%; height:4px; border-radius:2px;"></div></div>'
        )

    dims_html = ""
    for d in dims:
        pct = round(d["score"] / d["max"] * 100) if d["max"] else 0
        pc  = C["green2"] if pct >= 95 else (C["amber2"] if pct >= 75 else C["red2"])
        dims_html += f"""
  <div style="background:{C['bg']}; border:1px solid {C['border']}; border-radius:3px;
       padding:10px 12px; text-align:center;">
    <div style="color:{C['text3']}; font-size:10px; text-transform:uppercase; letter-spacing:0.1em;
         margin-bottom:3px; font-family:'JetBrains Mono',monospace;">{d['label']}</div>
    <div style="color:{pc}; font-size:16px; font-weight:700;
         font-family:'JetBrains Mono',monospace; line-height:1;">{d['score']}<span style="color:{C['text3']}; font-size:12px;">/{d['max']}</span></div>
    {_bar(d['score'], d['max'])}
  </div>"""

    st.markdown(f"""
<div style="margin:0 24px; background:{C['surface']}; border:1px solid {C['border']};
     border-left:2px solid {gc}; border-radius:4px; padding:14px 18px;">
  <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:12px;">
    <div>
      <div style="color:{C['text3']}; font-size:10px; font-weight:700; text-transform:uppercase;
           letter-spacing:0.18em; font-family:'JetBrains Mono',monospace;">RELIABILITY SCORE</div>
      <div style="color:{C['text3']}; font-size:11px; margin-top:1px;">
        Connectivity · Security · Hardware · Coverage</div>
    </div>
    <div style="display:flex; align-items:baseline; gap:6px;">
      <div style="color:{gc}; font-size:38px; font-weight:800;
           font-family:'JetBrains Mono',monospace; line-height:1;">{total}</div>
      <div>
        <div style="color:{C['text3']}; font-size:12px; font-weight:600;">/ {max_t}</div>
        <div style="background:{gc}; color:#000; font-size:12px; font-weight:800;
             padding:1px 6px; border-radius:2px; text-align:center;">{grade}</div>
      </div>
    </div>
  </div>
  <div style="display:grid; grid-template-columns:repeat(4,1fr); gap:6px;">
    {dims_html}
  </div>
</div>
""", unsafe_allow_html=True)


# ── Rogue AP signal comparison (triangulação) ──────────────────────────────────

def _rogue_signal(db: DatabaseManager) -> None:
    df = db.get_active_rogue_signal_comparison()
    if df.empty:
        return

    _section("ROGUE AP — SIGNAL BY MANAGED AP", C["red2"])

    cards_html = ""
    for bssid, group in df.groupby("bssid"):
        group = group.sort_values("signal", ascending=False)
        ssid  = _esc(group.iloc[0]["ssid"] or "(sem SSID)")
        bssid_s = _esc(bssid)
        bars  = ""
        strongest_val = group.iloc[0]["signal"]
        for _, row in group.iterrows():
            sig      = row["signal"]
            is_best  = sig == strongest_val
            # dBm tipicamente -30 (muito forte) a -90 (muito fraco) — normaliza pra barra 0-100%
            pct   = max(0, min(100, int((sig + 90) / (-30 + 90) * 100)))
            color = C["red2"] if is_best else C["text2"]
            bars += f"""
    <div style="display:flex; align-items:center; gap:8px; margin-bottom:6px;">
      <div style="width:52px; color:{color}; font-size:12px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{_esc(row['ap_name'])}</div>
      <div style="flex:1; background:{C['bg']}; border-radius:2px; height:8px;">
        <div style="width:{pct}%; height:8px; border-radius:2px; background:{color};"></div>
      </div>
      <div style="width:56px; text-align:right; color:{color}; font-size:11px; font-weight:700;
           font-family:'JetBrains Mono',monospace;">{sig}dBm{' ★' if is_best else ''}</div>
    </div>"""
        cards_html += f"""
<div style="margin:0 24px 8px; background:{C['surface']}; border:1px solid {C['border']};
     border-top:2px solid {C['red2']}; border-radius:4px; padding:12px 16px;">
  <div style="color:{C['text']}; font-size:12px; font-weight:700; margin-bottom:2px;">
    SSID "{ssid}" — <span style="color:{C['text3']}; font-family:'JetBrains Mono',monospace; font-weight:400;">{bssid_s}</span></div>
  <div style="color:{C['text3']}; font-size:11px; margin-bottom:8px;">
    Sinal mais forte indica AP mais próximo fisicamente do transmissor não autorizado.</div>
  {bars.strip()}
</div>"""

    st.markdown(cards_html, unsafe_allow_html=True)


# ── Alerts ────────────────────────────────────────────────────────────────────

def _alerts(db: DatabaseManager) -> None:
    groups = db.get_active_alerts_grouped()

    n_crit = sum(1 for g in groups if g["severity"] == "critical")
    n_warn = sum(1 for g in groups if g["severity"] == "warning")
    n_total_alerts = sum(g["count"] for g in groups)

    dot_color = C["red2"] if n_crit > 0 else (C["amber2"] if n_warn > 0 else C["green2"])
    dot_label = f"{len(groups)} INCIDENT{'S' if len(groups) != 1 else ''}" if groups else "CLEAR"
    anim      = "animation:blink 1.4s infinite;" if n_crit > 0 else ""

    _section("ALERTS & INCIDENTS", dot_color)

    correlated_note = (
        f' <span style="color:{C["text3"]};">({n_total_alerts} alertas correlacionados)</span>'
        if n_total_alerts > len(groups) else ""
    )
    st.markdown(f"""
<div style="margin:-4px 24px 8px; display:flex; align-items:center; gap:8px;">
  <div style="width:7px; height:7px; background:{dot_color}; border-radius:50%; {anim}"></div>
  <div style="color:{dot_color}; font-size:11px; font-weight:700; letter-spacing:0.14em;
       font-family:'JetBrains Mono',monospace;">{dot_label}</div>
  {f'<div style="background:rgba(218,54,51,0.12); color:{C["red2"]}; border:1px solid {C["red2"]}; border-radius:2px; padding:1px 8px; font-size:11px; font-weight:700; font-family:monospace;">{n_crit} CRITICAL</div>' if n_crit > 0 else ''}
  {f'<div style="background:rgba(210,153,34,0.12); color:{C["amber2"]}; border:1px solid {C["amber2"]}; border-radius:2px; padding:1px 8px; font-size:11px; font-weight:700; font-family:monospace;">{n_warn} WARNING</div>' if n_warn > 0 else ''}
  <div style="font-size:12px;">{correlated_note}</div>
</div>
""", unsafe_allow_html=True)

    if not groups:
        st.markdown(f"""
<div style="margin:0 24px; background:rgba(46,160,67,0.05); border:1px solid {C['green']}; border-radius:4px; padding:18px 22px; text-align:center;">
  <div style="color:{C['green2']}; font-size:13px; font-weight:700; letter-spacing:0.06em;
       font-family:'JetBrains Mono',monospace;">● ALL CLEAR — No active alerts</div>
</div>
""", unsafe_allow_html=True)
        return

    rows_html = ""
    for g in groups:
        sev = g["severity"]
        color, bg, bg2 = _SEV.get(sev, _SEV["info"])
        is_incident = g["count"] > 1

        if not is_incident:
            a = g["alerts"][0]
            title = _esc(a.get("title") or "Alert")
            msg   = _esc(a.get("message") or "")
            cat   = _esc((a.get("category") or "").upper())
            age   = _age(a.get("created_at"))
            rows_html += f"""
<div style="background:linear-gradient(135deg,{C['surface']},{bg});
     border:1px solid {C['border']}; border-top:2px solid {color};
     border-radius:4px; padding:12px 16px; margin:0 24px 6px;">
  <div style="display:flex; justify-content:space-between; align-items:flex-start;">
    <div style="flex:1;">
      <div style="display:flex; align-items:center; gap:6px; margin-bottom:5px;">
        <span style="background:{bg2}; color:{color}; border:1px solid {color};
             border-radius:2px; padding:1px 7px; font-size:10px; font-weight:700;
             letter-spacing:0.12em; font-family:'JetBrains Mono',monospace;">{cat}</span>
        <span style="color:{color}; font-size:10px; font-weight:700; letter-spacing:0.12em;
             font-family:'JetBrains Mono',monospace;">{sev.upper()}</span>
      </div>
      <div style="color:{C['text']}; font-size:13px; font-weight:600; margin-bottom:3px;">{title}</div>
      <div style="color:{C['text2']}; font-size:11px; line-height:1.5;">{msg}</div>
    </div>
    <div style="color:{C['text3']}; font-size:11px; margin-left:14px; flex-shrink:0;
         font-family:'JetBrains Mono',monospace;">{age}</div>
  </div>
</div>
"""
            continue

        # ── Incidente correlacionado: N alertas na mesma entidade ──
        entity_label = _esc(g.get("entity_label") or "?")
        newest_age = _age(g["alerts"][0].get("created_at"))
        sub_html = ""
        for a in g["alerts"]:
            a_color, _, _ = _SEV.get(a["severity"], _SEV["info"])
            sub_html += f"""
    <div style="display:flex; justify-content:space-between; align-items:flex-start;
         padding:6px 0; border-top:1px solid {C['border']};">
      <div style="flex:1;">
        <span style="color:{a_color}; font-size:10px; font-weight:700; letter-spacing:0.1em;
             font-family:'JetBrains Mono',monospace;">{a['severity'].upper()}</span>
        <span style="color:{C['text']}; font-size:12px; font-weight:600; margin-left:6px;">{_esc(a.get('title') or '')}</span>
        <div style="color:{C['text2']}; font-size:12px; margin-top:2px; padding-left:2px;">{_esc(a.get('message') or '')}</div>
      </div>
      <div style="color:{C['text3']}; font-size:11px; margin-left:10px; flex-shrink:0;
           font-family:'JetBrains Mono',monospace;">{_age(a.get('created_at'))}</div>
    </div>"""

        rows_html += f"""
<div style="background:linear-gradient(135deg,{C['surface']},{bg});
     border:1px solid {C['border']}; border-top:2px solid {color};
     border-radius:4px; padding:12px 16px; margin:0 24px 8px;">
  <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:2px;">
    <div style="display:flex; align-items:center; gap:8px;">
      <span style="background:{bg2}; color:{color}; border:1px solid {color};
           border-radius:2px; padding:1px 7px; font-size:10px; font-weight:700;
           letter-spacing:0.12em; font-family:'JetBrains Mono',monospace;">INCIDENTE</span>
      <span style="color:{C['text']}; font-size:13px; font-weight:700;">{entity_label}</span>
      <span style="color:{color}; font-size:12px; font-weight:700;">{g['count']} alertas correlacionados</span>
    </div>
    <div style="color:{C['text3']}; font-size:11px; font-family:'JetBrains Mono',monospace;">{newest_age}</div>
  </div>
  {sub_html.strip()}
</div>
"""
    st.markdown(rows_html, unsafe_allow_html=True)


# ── Footer ────────────────────────────────────────────────────────────────────

def _footer() -> None:
    st.markdown(f"""
<div style="height:12px;"></div>
<div style="margin:0 24px; background:{C['surface']}; border:1px solid {C['border']};
     border-radius:4px; padding:8px 14px;
     display:flex; align-items:center; justify-content:space-between;">
  <div style="color:{C['text3']}; font-size:11px; font-family:'JetBrains Mono',monospace;
       text-transform:uppercase; letter-spacing:0.14em;">
    NOC v3.0 · UDM-Pro · UniFi Intelligence Hub</div>
  <div style="color:{C['text3']}; font-size:11px; font-family:'JetBrains Mono',monospace;">
    FOMENTO DO BRASIL · AUTO-REFRESH {_REFRESH}s</div>
</div>
<div style="height:12px;"></div>
<script>
(function(){{
  const d = {_REFRESH * 1000};
  setTimeout(() => window.location.reload(), d);
}})();
</script>
""", unsafe_allow_html=True)


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    st.markdown(_CSS, unsafe_allow_html=True)
    db = _get_db()

    _header(db)

    st.markdown(f'<div style="height:8px;"></div>', unsafe_allow_html=True)

    c_left, c_right = st.columns([1, 1])
    with c_left:
        _wan(db)
    with c_right:
        _vpn(db)

    st.markdown(f'<div style="margin:12px 24px; border-top:1px solid {C["border"]};"></div>', unsafe_allow_html=True)

    _kpi_strip(db)

    st.markdown(f'<div style="height:10px;"></div>', unsafe_allow_html=True)

    _reliability(db)

    st.markdown(f'<div style="height:10px;"></div>', unsafe_allow_html=True)

    _rogue_signal(db)

    _alerts(db)

    _footer()


if __name__ == "__main__":
    main()
