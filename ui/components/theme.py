"""
Sistema de design — injeção de CSS, componentes HTML e utilitários de formatação.
"""
from __future__ import annotations

import html
import math
from datetime import datetime, timezone, timedelta
from typing import Optional

# Timezone local do servidor — lido automaticamente do sistema (America/Fortaleza = UTC-3)
try:
    from zoneinfo import ZoneInfo
    _LOCAL_TZ = ZoneInfo("America/Fortaleza")
except ImportError:
    # Python < 3.9 fallback — usa offset fixo UTC-3
    _LOCAL_TZ = timezone(timedelta(hours=-3))


def _to_local(dt: datetime) -> datetime:
    """Converte datetime (UTC naive ou aware) para horário local."""
    if dt.tzinfo is None:
        # Assume UTC quando naive (padrão do DB)
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(_LOCAL_TZ)

import streamlit as st

# ------------------------------------------------------------------
# CSS — tema dark NOC moderno
# ------------------------------------------------------------------

_CSS = """
<style>
/* ── Fontes e reset base ── */
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', system-ui, -apple-system, sans-serif !important;
    background-color: #070b11 !important;
}

.stApp { background: #070b11 !important; }

/* ── Sidebar ── */
section[data-testid="stSidebar"] {
    background: #0d1117 !important;
    border-right: 1px solid #1c2333 !important;
}
section[data-testid="stSidebar"] * { color: #cdd9e5 !important; }
section[data-testid="stSidebar"] .stRadio label { font-size: 13px !important; }

/* ── Métricas nativas Streamlit ── */
[data-testid="stMetric"] {
    background: #161b22;
    border: 1px solid #21262d;
    border-left: 3px solid #1976d2;
    border-radius: 10px;
    padding: 12px 16px !important;
}
[data-testid="stMetric"] label { color: #8b949e !important; font-size: 12px !important; }
[data-testid="stMetric"] [data-testid="stMetricValue"] { color: #e6edf3 !important; }

/* ── Tabs ── */
.stTabs [data-baseweb="tab-list"] {
    background: #161b22;
    border-radius: 10px;
    padding: 4px;
    border: 1px solid #21262d;
    gap: 4px;
}
.stTabs [data-baseweb="tab"] {
    border-radius: 8px !important;
    color: #8b949e !important;
    font-size: 13px !important;
    font-weight: 500 !important;
    padding: 8px 16px !important;
}
.stTabs [aria-selected="true"] {
    background: #21262d !important;
    color: #58a6ff !important;
}
.stTabs [data-baseweb="tab-panel"] { padding-top: 16px !important; }

/* ── Dataframe / tabelas ── */
.stDataFrame { border-radius: 10px !important; overflow: hidden; border: 1px solid #21262d !important; }
.stDataFrame thead { background: #161b22 !important; }

/* ── Inputs ── */
.stTextInput input, .stSelectbox select {
    background: #161b22 !important;
    border: 1px solid #30363d !important;
    border-radius: 8px !important;
    color: #e6edf3 !important;
    font-size: 13px !important;
}
.stTextInput input:focus, .stSelectbox select:focus {
    border-color: #58a6ff !important;
    box-shadow: 0 0 0 3px rgba(88,166,255,0.1) !important;
}

/* ── Botões ── */
.stButton button {
    background: #21262d !important;
    border: 1px solid #30363d !important;
    border-radius: 8px !important;
    color: #e6edf3 !important;
    font-size: 13px !important;
    font-weight: 500 !important;
    transition: all 0.15s ease !important;
}
.stButton button:hover {
    background: #2d333b !important;
    border-color: #58a6ff !important;
    color: #58a6ff !important;
}

/* ── Alertas ── */
.stAlert { border-radius: 10px !important; }
.stSuccess { background: rgba(63,185,80,0.08) !important; border-color: #3fb950 !important; }
.stWarning { background: rgba(255,166,87,0.08) !important; border-color: #ffa657 !important; }
.stError   { background: rgba(255,123,114,0.08) !important; border-color: #ff7b72 !important; }
.stInfo    { background: rgba(88,166,255,0.08)  !important; border-color: #58a6ff !important; }

/* ── Expanders ── */
.streamlit-expanderHeader {
    background: #161b22 !important;
    border: 1px solid #21262d !important;
    border-radius: 10px !important;
    font-size: 13px !important;
    font-weight: 600 !important;
}
.streamlit-expanderContent {
    background: #0d1117 !important;
    border: 1px solid #21262d !important;
    border-top: none !important;
    border-radius: 0 0 10px 10px !important;
}

/* ── Widgets nativos na área principal (Streamlit 1.5x) ──
   O config.toml força base="light" (textColor #1a1a2e) mas a área principal tem
   fundo escuro: rótulos de radio/select, expanders e captions ficavam com texto
   escuro sobre fundo escuro, ilegíveis em todas as páginas (achado 2026-12-01).
   Os seletores antigos (.streamlit-expanderHeader, .stCaption) não existem mais
   nesta versão do Streamlit — por isso usamos data-testid. Caixas de input
   (select/text) continuam claras de propósito: texto escuro nelas está correto. */
section.stMain [data-testid="stWidgetLabel"] p,
section.stMain [data-testid="stRadio"] [role="radiogroup"] label p,
section.stMain [data-testid="stCheckbox"] label p,
section.stMain [data-testid="stExpander"] summary,
section.stMain [data-testid="stExpander"] summary p,
section.stMain [data-testid="stExpanderDetails"],
section.stMain [data-testid="stExpanderDetails"] p {
    color: #c9d1d9 !important;
}
section.stMain [data-testid="stCaptionContainer"],
section.stMain [data-testid="stCaptionContainer"] p {
    color: #8b949e !important;
}
section.stMain [data-testid="stExpander"] summary,
section.stMain [data-testid="stExpander"] summary:hover,
section.stMain [data-testid="stExpander"] details[open] > summary {
    background: #161b22 !important;   /* aberto, o Streamlit pinta o cabeçalho de branco */
}
section.stMain [data-testid="stExpander"] details {
    background: #161b22 !important;
    border: 1px solid #21262d !important;
    border-radius: 10px !important;
}

/* ── Divisores ── */
hr { border-color: #21262d !important; margin: 8px 0 !important; }

/* ── Scrollbar ── */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: #0d1117; }
::-webkit-scrollbar-thumb { background: #30363d; border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: #58a6ff; }

/* ── Header principal ── */
h1 { color: #e6edf3 !important; font-weight: 700 !important; font-size: 22px !important; letter-spacing: -0.02em !important; }
h2, h3 { color: #c9d1d9 !important; font-weight: 600 !important; }

/* ── Caption / pequenos textos ── */
.stCaption, small, caption { color: #8b949e !important; font-size: 12px !important; }

/* ── Radio sidebar ── */
.stRadio [data-testid="stMarkdownContainer"] p {
    font-size: 14px !important;
    font-weight: 500 !important;
    padding: 6px 0 !important;
}
</style>
"""


def inject_css() -> None:
    st.markdown(_CSS, unsafe_allow_html=True)


def esc(value) -> str:
    """
    Escapa strings vindas da rede (hostname DHCP, SSID, vendor, domínio DPI...)
    antes de injetar em HTML cru. Esses valores são controlados por dispositivos
    de terceiros — sem isso, um hostname como `"><script>` ou até uma aspas solta
    quebra o card inteiro na tela (e pode executar JS no navegador do analista).
    """
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


# ------------------------------------------------------------------
# Componentes HTML
# ------------------------------------------------------------------

def metric_card(
    title: str,
    value: str,
    subtitle: str = "",
    icon: str = "📊",
    color: str = "#3b82f6",
    trend: str = "",
) -> str:
    # Escapa na fronteira do componente — protege qualquer chamador que esqueça
    # de escapar valores vindos de dados de rede (nome de dispositivo, SSID etc.)
    title, value, subtitle, icon, trend = esc(title), esc(value), esc(subtitle), esc(icon), esc(trend)
    trend_html = f'<span style="color:{color}; font-size:11px; font-weight:600; margin-left:6px;">{trend}</span>' if trend else ""
    return f"""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-left:3px solid {color};
     border-radius:12px; padding:16px 20px; margin:4px 0;
     box-shadow:0 2px 8px rgba(0,0,0,0.3); transition:transform 0.15s ease;"
     onmouseover="this.style.transform='translateY(-1px)'"
     onmouseout="this.style.transform='translateY(0)'">
  <div style="display:flex; align-items:flex-start; justify-content:space-between;">
    <div style="flex:1; min-width:0;">
      <div style="color:#8b949e; font-size:11px; font-weight:600;
           text-transform:uppercase; letter-spacing:0.08em; margin-bottom:6px;">{title}</div>
      <div style="color:#e6edf3; font-size:24px; font-weight:700; line-height:1.1;
           white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">{value}{trend_html}</div>
      <div style="color:#8b95a5; font-size:11px; margin-top:4px;">{subtitle}</div>
    </div>
    <div style="font-size:28px; opacity:0.35; margin-left:12px; flex-shrink:0;">{icon}</div>
  </div>
</div>
"""


def mini_stat(
    label: str, value: str, color: str = "#e6edf3", size: int = 20,
    border: bool = True, compact: bool = False,
) -> str:
    """
    Tile pequeno "label + valor" — o padrão mais repetido nas páginas
    (latência/RX/TX, CPU/memória/temperatura, download/upload...). Consolida
    variações que tinham deriva de padding/radius/tamanho de fonte entre páginas.
    `compact=True` para grids densos (ex: card de dispositivo numa lista longa).
    """
    label, value = esc(label), esc(value)
    border_css = "border:1px solid #21262d; " if border else ""
    radius   = 6 if compact else 8
    padding  = "6px 8px" if compact else "10px"
    lbl_size = 9 if compact else 10
    return f"""<div style="background:#0d1117; {border_css}border-radius:{radius}px; padding:{padding}; text-align:center;">
  <div style="color:#8b95a5; font-size:{lbl_size}px; text-transform:uppercase; letter-spacing:0.06em; margin-bottom:{2 if compact else 4}px;">{label}</div>
  <div style="color:{color}; font-size:{size}px; font-weight:700;">{value}</div>
</div>"""


def wan_card(
    interface: str,
    ip: str,
    status: bool,
    latency: str,
    uptime: str,
    rx: str,
    tx: str,
    lat_color: str = "#e6edf3",
    fresh_badge: str = "",
    availability: float | None = None,
    isp: str | None = None,
    loss_pct: float | None = None,
) -> str:
    interface, ip, uptime = esc(interface), esc(ip), esc(uptime)
    isp_html = f' <span style="color:#8b949e; font-weight:500;">· {esc(isp)}</span>' if isp else ""
    # Perda do UDM na última janela de 5 min fechada — o "Qualidade %" (sondas do
    # ping.ui.com) mostrava 99,9% na Brisanet com 2,9% de perda média em 24h.
    if loss_pct is None:
        loss_str, loss_color = "—", "#7d8798"
    else:
        loss_str = f"{loss_pct:.1f}%"
        loss_color = "#ff7b72" if loss_pct >= 5 else "#ffa657" if loss_pct >= 1 else "#3fb950"
    color  = "#3fb950" if status else "#ff7b72"
    badge  = "● ONLINE" if status else "✕ OFFLINE"
    bg     = "rgba(63,185,80,0.05)" if status else "rgba(255,123,114,0.05)"
    # Qualidade real do link (% de sondas de ping com sucesso) — distinto do status
    # up/down: um link pode estar "ok" e ainda perder pacote de forma real.
    if availability is None:
        avail_html = ""
    else:
        if availability < 95.0:
            avail_color = "#ff7b72"
        elif availability < 99.0:
            avail_color = "#ffa657"
        else:
            avail_color = "#7d8798"
        avail_html = (
            f'<div style="color:{avail_color}; font-size:11px;">'
            f'📶 Qualidade: {availability:.1f}%</div>'
        )
    return f"""
<div style="background:linear-gradient(135deg,#161b22 0%,{bg} 100%);
     border:1px solid #21262d; border-top:3px solid {color};
     border-radius:12px; padding:18px 20px; margin:4px 0;
     box-shadow:0 2px 8px rgba(0,0,0,0.3);">
  <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
    <div style="color:#e6edf3; font-size:16px; font-weight:700;">🌐 {interface}{isp_html}{fresh_badge}</div>
    <div style="background:rgba({('63,185,80' if status else '255,123,114')},0.15);
         color:{color}; border:1px solid {color};
         border-radius:20px; padding:3px 12px; font-size:11px; font-weight:700;
         letter-spacing:0.06em;">{badge}</div>
  </div>
  <div style="color:#58a6ff; font-size:18px; font-weight:700; margin-bottom:10px;
       font-family:monospace;">{ip}</div>
  <div style="display:grid; grid-template-columns:1fr 1fr 1fr 1fr; gap:8px;">
    {mini_stat("Latência", latency, lat_color, size=14)}
    {mini_stat("Perda 5 min", loss_str, loss_color, size=14)}
    {mini_stat("⬇ Download", rx, "#58a6ff", size=13)}
    {mini_stat("⬆ Upload", tx, "#3fb950", size=13)}
  </div>
  <div style="display:flex; justify-content:space-between; align-items:center; margin-top:8px;">
    <div style="color:#7d8798; font-size:11px;">⏱ Uptime: {uptime}</div>
    {avail_html}
  </div>
</div>
"""


def section_header(title: str, subtitle: str = "", icon: str = "") -> str:
    title, subtitle, icon = esc(title), esc(subtitle), esc(icon)
    icon_html = f'<span style="margin-right:10px;">{icon}</span>' if icon else ""
    sub_html  = f'<div style="color:#8b95a5; font-size:12px; margin-top:2px;">{subtitle}</div>' if subtitle else ""
    return f"""
<div style="margin:16px 0 12px; padding-bottom:10px; border-bottom:1px solid #21262d;">
  <div style="color:#c9d1d9; font-size:16px; font-weight:700;">{icon_html}{title}</div>
  {sub_html}
</div>
"""


def alert_card(
    title: str,
    message: str,
    severity: str = "warning",
) -> str:
    cfg = {
        "critical": ("#ff7b72", "rgba(255,123,114,0.08)", "🔴"),
        "warning":  ("#ffa657", "rgba(255,166,87,0.08)",  "🟠"),
        "info":     ("#58a6ff", "rgba(88,166,255,0.08)",  "🔵"),
        "success":  ("#3fb950", "rgba(63,185,80,0.08)",   "🟢"),
    }
    color, bg, emoji = cfg.get(severity, cfg["warning"])
    title, message = esc(title), esc(message)
    return f"""
<div style="background:{bg}; border:1px solid {color};
     border-left:4px solid {color}; border-radius:10px;
     padding:14px 18px; margin:6px 0;">
  <div style="color:{color}; font-size:13px; font-weight:700;">{emoji} {title}</div>
  <div style="color:#94a3b8; font-size:12px; margin-top:4px;">{message}</div>
</div>
"""


def signal_bar(rssi: int | None) -> str:
    if rssi is None:
        return '<span style="color:#7d8798;">—</span>'
    if rssi >= -50:
        color, label, bars = "#3fb950", "Excelente", 4
    elif rssi >= -65:
        color, label, bars = "#58a6ff", "Bom", 3
    elif rssi >= -80:
        color, label, bars = "#ffa657", "Regular", 2
    else:
        color, label, bars = "#ff7b72", "Fraco", 1
    filled = "▮" * bars
    empty  = "▯" * (4 - bars)
    return (
        f'<span style="color:{color}; font-size:12px;" title="{rssi} dBm — {label}">'
        f'{filled}<span style="color:#2d333b;">{empty}</span>'
        f' <span style="font-size:11px; color:#8b95a5;">{rssi} dBm</span></span>'
    )


def info_box(icon: str, title: str, description: str, color: str = "#58a6ff") -> str:
    """Card curto com ícone+título+descrição e faixa colorida no topo — usado em listas de exportação/ação."""
    icon, title, description = esc(icon), esc(title), esc(description)
    return f"""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-top:3px solid {color};
     border-radius:12px; padding:16px 18px; margin-bottom:8px;">
  <div style="color:{color}; font-size:13px; font-weight:700; margin-bottom:4px;">{icon} {title}</div>
  <div style="color:#8b95a5; font-size:11px;">{description}</div>
</div>
"""


def thin_bar(pct: int | float, color: str, bg: str = "#21262d", height: int = 4) -> str:
    """Barrinha de progresso fina sem label — usada em listas de ranking (violadores, categorias...)."""
    pct = max(0, min(100, pct))
    return (
        f'<div style="background:{bg}; border-radius:{height-1}px; height:{height}px; overflow:hidden;">'
        f'<div style="width:{pct:.0f}%; background:{color}; height:100%; border-radius:{height-1}px;"></div></div>'
    )


# ------------------------------------------------------------------
# Utilitários de formatação
# ------------------------------------------------------------------

def fmt_bytes(n: int | float | None) -> str:
    if n is None:
        return "—"
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    if math.isnan(n) or math.isinf(n):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def fmt_bytes_rate(n: int | float | None) -> str:
    if n is None:
        return "—"
    return f"{fmt_bytes(n)}/s"


def fmt_uptime(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    try:
        seconds = int(float(seconds))
    except (TypeError, ValueError):
        return "—"
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, _   = divmod(rem, 60)
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    parts.append(f"{m}m")
    return " ".join(parts)


# ------------------------------------------------------------------
# Utilitários de formatação de data e número
# ------------------------------------------------------------------

def format_datetime(dt: Optional[datetime], show_seconds: bool = False) -> str:
    """Formata datetime no padrão brasileiro, convertido para horário local: '24/05/2026 às 09:32'."""
    if dt is None:
        return "—"
    try:
        if isinstance(dt, str):
            dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
        dt = _to_local(dt)
        fmt = "%d/%m/%Y às %H:%M:%S" if show_seconds else "%d/%m/%Y às %H:%M"
        return dt.strftime(fmt)
    except (AttributeError, ValueError):
        return "—"


def format_number(n: Optional[float], decimals: int = 0) -> str:
    """Formata número com separador de milhar brasileiro: '14.305'."""
    if n is None:
        return "—"
    try:
        n = float(n)
        if math.isnan(n) or math.isinf(n):
            return "—"
        if decimals > 0:
            return f"{n:,.{decimals}f}".replace(",", "X").replace(".", ",").replace("X", ".")
        return f"{int(n):,}".replace(",", ".")
    except (TypeError, ValueError):
        return "—"


def latency_color(ms: Optional[float]) -> str:
    """Retorna cor semafórica baseada na latência em ms."""
    if ms is None:
        return "#484f58"
    try:
        ms = float(ms)
    except (TypeError, ValueError):
        return "#484f58"
    if ms < 20:
        return "#3fb950"   # verde — excelente
    if ms < 50:
        return "#ffa657"   # amarelo — aceitável
    return "#ff7b72"       # vermelho — alto


def freshness_badge(timestamp: Optional[datetime], warn_minutes: int = 5) -> str:
    """Retorna HTML badge de frescor dos dados. Vazio se dados são recentes."""
    if timestamp is None:
        return ""
    try:
        ts_utc  = timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp
        age_sec = (datetime.now(timezone.utc) - ts_utc).total_seconds()
        if age_sec > warn_minutes * 60:
            age_min = int(age_sec // 60)
            return (
                f'<span style="background:rgba(255,166,87,0.15); color:#ffa657; '
                f'border:1px solid #ffa657; border-radius:4px; padding:2px 8px; '
                f'font-size:10px; font-weight:600; margin-left:6px;">⚠️ dados há {age_min}min</span>'
            )
    except (TypeError, AttributeError):
        pass
    return ""


# ------------------------------------------------------------------
# Mapeamento de tipos de dispositivo
# ------------------------------------------------------------------

DEVICE_ICONS: dict[str, str] = {
    "phone":          "📱",
    "computer":       "💻",
    "tablet":         "📟",
    "gaming":         "🎮",
    "tv":             "📺",
    "iot":            "🏠",
    "printer":        "🖨️",
    "camera":         "📷",
    "network_device": "🔌",
    "infrastructure": "🔧",
    "unknown":        "❓",
}

DEVICE_COLORS: dict[str, str] = {
    "phone":          "#58a6ff",
    "computer":       "#3fb950",
    "tablet":         "#79c0ff",
    "gaming":         "#d2a8ff",
    "tv":             "#ffa657",
    "iot":            "#39d0d8",
    "printer":        "#f0883e",
    "camera":         "#ff7b72",
    "network_device": "#a5d6ff",
    "infrastructure": "#6e7681",
    "unknown":        "#484f58",
}


# ------------------------------------------------------------------
# Layout Plotly padrão
# ------------------------------------------------------------------

def show_plotly(fig) -> None:
    """
    Renderiza um gráfico Plotly SEM o tema do Streamlit.

    O config.toml usa base="light"; com o padrão theme="streamlit", o Streamlit
    injeta texto escuro (#1a1a2e) em título e legenda, que vence o layout.font de
    plotly_dark_layout() — títulos e legendas ficavam quase invisíveis no fundo
    escuro (medido em 2026-12-01: título rgb(26,26,46) com o tema; #c9d1d9 sem).
    Use SEMPRE este helper em vez de st.plotly_chart direto.
    """
    _apply_ptbr_dates(fig)
    st.plotly_chart(fig, width="stretch", theme=None)


# Formato de data pt-BR adaptativo ao zoom. Sem isso o Plotly escreve em inglês
# ("Nov 25", "Dec 1, 2026"). dtickrange em ms: <1 dia → hora; <1 mês → dia/mês.
_PTBR_DATE_STOPS = [
    {"dtickrange": [None, 60_000],                "value": "%H:%M:%S"},
    {"dtickrange": [60_000, 86_400_000],          "value": "%H:%M<br>%d/%m"},
    {"dtickrange": [86_400_000, "M1"],            "value": "%d/%m"},
    {"dtickrange": ["M1", "M12"],                 "value": "%m/%Y"},
    {"dtickrange": ["M12", None],                 "value": "%Y"},
]


def _is_datetime_seq(values) -> bool:
    import numpy as np
    if values is None or len(values) == 0:
        return False
    v = values[0]
    return isinstance(v, (datetime, np.datetime64)) or (
        hasattr(values, "dtype") and np.issubdtype(getattr(values, "dtype"), np.datetime64)
    )


def _apply_ptbr_dates(fig) -> None:
    """Aplica _PTBR_DATE_STOPS a cada eixo X de tempo que não define tickformat."""
    date_axes = set()
    for tr in fig.data:
        if _is_datetime_seq(getattr(tr, "x", None)):
            date_axes.add(getattr(tr, "xaxis", None) or "x")
    for ax in date_axes:
        name = "xaxis" if ax == "x" else "xaxis" + ax[1:]
        axis = fig.layout[name]
        if not axis.tickformat and not axis.tickformatstops:
            axis.tickformatstops = _PTBR_DATE_STOPS


def to_local(series):
    """Série de timestamps UTC naive (padrão do banco) → horário local naive, para gráficos."""
    import pandas as pd
    return (pd.to_datetime(series).dt.tz_localize("UTC")
            .dt.tz_convert(_LOCAL_TZ).dt.tz_localize(None))


def plotly_dark_layout() -> dict:
    return {
        "template":      "plotly_dark",
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor":  "rgba(0,0,0,0)",
        "font":          {"family": "Inter, system-ui, sans-serif", "color": "#c9d1d9"},
        "margin":        {"t": 50, "b": 30, "l": 20, "r": 20},
        "colorway":      ["#58a6ff", "#3fb950", "#ffa657", "#ff7b72", "#d2a8ff",
                          "#39d0d8", "#79c0ff", "#f0883e"],
    }
