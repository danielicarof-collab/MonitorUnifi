"""
Infrastructure page — AP stats, hardware health, speedtest, port stats, rogue APs.
"""
from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import (
    show_plotly,
    fmt_bytes_rate, fmt_uptime, fmt_bytes,
    metric_card, plotly_dark_layout, section_header, esc,
    mini_stat, _LOCAL_TZ,
)


# ------------------------------------------------------------------
# Cached data loaders
# ------------------------------------------------------------------

@st.cache_data(ttl=60, show_spinner=False)
def _load_ap_stats(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_latest_ap_stats()


@st.cache_data(ttl=300, show_spinner=False)
def _load_firewall_rules(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_firewall_rules()


@st.cache_data(ttl=300, show_spinner=False)
def _load_port_forwards(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_port_forwards()


@st.cache_data(ttl=60, show_spinner=False)
def _load_rogue_aps(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_rogue_aps()


@st.cache_data(ttl=60, show_spinner=False)
def _load_device_stats(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_latest_device_stat()


@st.cache_data(ttl=60, show_spinner=False)
def _load_device_history(_db: DatabaseManager, mac: str, hours: int) -> pd.DataFrame:
    return _db.get_device_stats(mac, hours=hours)


@st.cache_data(ttl=300, show_spinner=False)
def _load_speedtest_history(_db: DatabaseManager) -> pd.DataFrame:
    # 90 dias: speedtest é semanal — com 30 dias o gráfico tinha só 2-4 pontos
    return _db.get_speedtest_history(days=90)


@st.cache_data(ttl=60, show_spinner=False)
def _load_port_stats(_db: DatabaseManager, mac: str) -> pd.DataFrame:
    return _db.get_latest_port_stats(mac)


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _score(score) -> int | None:
    """NaN do pandas (dispositivo sem métrica de satisfação, ex: gateway) → None."""
    if score is None or pd.isna(score):
        return None
    return int(score)


def _satisfaction_color(score: int | None) -> str:
    score = _score(score)
    if score is None:
        return "#484f58"
    if score >= 80:
        return "#3fb950"
    if score >= 60:
        return "#ffa657"
    return "#ff7b72"


def _satisfaction_label(score: int | None) -> str:
    score = _score(score)
    if score is None:
        return "—"
    if score >= 80:
        return f"🟢 {score}%"
    if score >= 60:
        return f"🟡 {score}%"
    return f"🔴 {score}%"


def _temp_color(temp: float | None) -> str:
    if temp is None:
        return "#484f58"
    if temp < 55:
        return "#3fb950"
    if temp < 70:
        return "#ffa657"
    return "#ff7b72"


def _cpu_color(pct: float | None) -> str:
    if pct is None:
        return "#484f58"
    if pct < 60:
        return "#3fb950"
    if pct < 85:
        return "#ffa657"
    return "#ff7b72"


def _ap_card(row: pd.Series) -> str:
    name  = esc(row.get("name") or row.get("mac") or "AP")
    model = esc(row.get("model") or "—")
    ip    = row.get("ip") or "—"
    sat   = row.get("satisfaction")
    sat_color = _satisfaction_color(sat)
    sat_label = _satisfaction_label(sat)

    clients_total = _score(row.get("num_clients")) or 0
    clients_24g   = _score(row.get("num_clients_24g")) or 0
    clients_5g    = _score(row.get("num_clients_5g")) or 0
    clients_6g    = _score(row.get("num_clients_6g")) or 0

    tx_rate = fmt_bytes_rate(row.get("tx_bytes_rate"))
    rx_rate = fmt_bytes_rate(row.get("rx_bytes_rate"))
    uptime  = fmt_uptime(row.get("uptime_sec"))

    # NaN (gateway sem rádio) é truthy — normaliza antes do `if ch_x`
    ch_24g, ch_5g, ch_6g = (_score(row.get(k)) for k in ("channel_24g", "channel_5g", "channel_6g"))
    ch_str = ""
    if ch_24g:
        ch_str += f" 2.4GHz→ch{ch_24g}"
    if ch_5g:
        ch_str += f" 5GHz→ch{ch_5g}"
    if ch_6g:
        ch_str += f" 6GHz→ch{ch_6g}"

    return f"""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-left:4px solid {sat_color};
     border-radius:12px; padding:18px 22px; margin:6px 0;
     box-shadow:0 4px 12px rgba(0,0,0,0.4); transition:transform 0.15s ease;"
     onmouseover="this.style.transform='translateY(-1px)'"
     onmouseout="this.style.transform='translateY(0)'">
  <div style="display:flex; justify-content:space-between; align-items:flex-start;">
    <div>
      <div style="color:#e6edf3; font-size:16px; font-weight:700;">📡 {name}</div>
      <div style="color:#6b7280; font-size:12px; margin-top:2px;">
        {model} &nbsp;|&nbsp; <span style="font-family:monospace; color:#8b949e;">{ip}</span>
      </div>
    </div>
    <div style="text-align:right;">
      <div style="color:{sat_color}; font-size:18px; font-weight:700;">{sat_label}</div>
      <div style="color:#4b5563; font-size:10px; text-transform:uppercase; letter-spacing:0.06em;">satisfação</div>
    </div>
  </div>
  <div style="margin-top:12px; display:grid; grid-template-columns:1fr 1fr; gap:8px;">
    <div style="background:#0d1117; border:1px solid #21262d; border-radius:8px; padding:8px 12px;">
      <div style="color:#6b7280; font-size:10px; text-transform:uppercase; letter-spacing:0.06em; margin-bottom:4px;">Clientes</div>
      <div style="color:#58a6ff; font-size:20px; font-weight:700;">{clients_total}</div>
      <div style="color:#6b7280; font-size:11px;">
        2.4G: {clients_24g} &nbsp;|&nbsp; 5G: {clients_5g}{f" &nbsp;|&nbsp; 6G: {clients_6g}" if clients_6g else ""}
      </div>
    </div>
    <div style="background:#0d1117; border:1px solid #21262d; border-radius:8px; padding:8px 12px;">
      <div style="color:#6b7280; font-size:10px; text-transform:uppercase; letter-spacing:0.06em; margin-bottom:4px;">Throughput</div>
      <div style="color:#3fb950; font-size:13px; font-weight:600;">⬇ {rx_rate}</div>
      <div style="color:#ffa657; font-size:13px; font-weight:600;">⬆ {tx_rate}</div>
    </div>
  </div>
  <div style="margin-top:8px; color:#4b5563; font-size:11px;">
    ⏱ Uptime: <span style="color:#8b949e;">{uptime}</span>{f' &nbsp;|&nbsp; 📻 Canais: <span style="color:#8b949e;">{ch_str}</span>' if ch_str else ''}
  </div>
</div>
"""


# ------------------------------------------------------------------
# Hardware health section
# ------------------------------------------------------------------

def _render_hardware_health(dev_df: pd.DataFrame, db: DatabaseManager) -> None:
    st.markdown(section_header("Saúde do Hardware", "UDM-Pro / Switches — CPU, memória, temperatura", "🖥️"), unsafe_allow_html=True)

    if dev_df.empty:
        st.info(
            "Nenhum dado de hardware disponível.  "
            "Execute `python run.py collect-once` para coletar os dados."
        )
        return

    for _, row in dev_df.iterrows():
        name  = esc(row.get("device_name") or row.get("device_mac"))
        model = esc(row.get("device_model") or "—")
        mac   = row.get("device_mac", "")
        cpu   = row.get("cpu_pct")
        mem   = row.get("memory_pct")
        t_cpu = row.get("temp_cpu")
        t_brd = row.get("temp_board")
        t_phy = row.get("temp_phy")
        up    = row.get("uptime_sec")

        l1    = row.get("load_1min")
        l5    = row.get("load_5min")
        l15   = row.get("load_15min")

        cpu_str   = f"{cpu:.1f}%" if cpu is not None else "—"
        mem_str   = f"{mem:.1f}%" if mem is not None else "—"
        tcpu_str  = f"{t_cpu:.1f}°C" if t_cpu is not None else "—"
        tbrd_str  = f"{t_brd:.1f}°C" if t_brd is not None else "—"
        tphy_str  = f"{t_phy:.1f}°C" if t_phy is not None else "—"
        load_str  = (
            f"{l1:.2f} / {l5:.2f} / {l15:.2f}"
            if l1 is not None else "—"
        )

        cpu_c = _cpu_color(cpu)
        mem_c = _cpu_color(mem)
        tc_c  = _temp_color(t_cpu)
        tb_c  = _temp_color(t_brd)
        tp_c  = _temp_color(t_phy)

        st.markdown(f"""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-left:4px solid #58a6ff;
     border-radius:12px; padding:18px 22px; margin:6px 0 12px;
     box-shadow:0 4px 12px rgba(0,0,0,0.4);">
  <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:14px;">
    <div>
      <div style="color:#e6edf3; font-size:16px; font-weight:700;">🖥️ {name}</div>
      <div style="color:#6b7280; font-size:12px;">
        {model} &nbsp;|&nbsp;
        <span style="font-family:monospace; color:#8b949e;">{mac}</span>
        &nbsp;|&nbsp; ⏱ {fmt_uptime(up)}
      </div>
    </div>
  </div>
  <div style="display:grid; grid-template-columns:repeat(5,1fr); gap:10px;">
    {mini_stat("CPU", cpu_str, cpu_c, size=22)}
    {mini_stat("Memória", mem_str, mem_c, size=22)}
    {mini_stat("Temp CPU", tcpu_str, tc_c, size=22)}
    {mini_stat("Temp Board", tbrd_str, tb_c, size=22)}
    {mini_stat("Temp PHY", tphy_str, tp_c, size=22)}
  </div>
  <div style="margin-top:10px; background:#0d1117; border:1px solid #21262d; border-radius:8px; padding:8px 12px;">
    <span style="color:#6b7280; font-size:10px; text-transform:uppercase; letter-spacing:0.06em;">Load avg (1/5/15 min):</span>
    <span style="color:#d2a8ff; font-size:13px; font-weight:600; margin-left:8px;">{load_str}</span>
  </div>
</div>
""", unsafe_allow_html=True)

        # Historical chart for this device
        if mac:
            hours = st.select_slider(
                f"Histórico — {name}",
                options=[1, 3, 6, 12, 24, 48, 72],
                value=24,
                key=f"hw_hours_{mac}",
            )
            hist = _load_device_history(db, mac, hours)
            if not hist.empty and hist["cpu_pct"].notna().any():
                # Antes: um gráfico só com eixo duplo (% e °C). Agora dois gráficos:
                # CPU+memória (mesma unidade, um eixo) e temperatura com as faixas
                # de _temp_color() (55 °C atenção, 70 °C crítico).
                h = hist.copy()
                h["ts"] = (pd.to_datetime(h["timestamp"]).dt.tz_localize("UTC")
                           .dt.tz_convert(_LOCAL_TZ).dt.tz_localize(None))
                has_temp = h["temp_cpu"].notna().any()
                cols = st.columns([3, 2]) if has_temp else [st.container()]
                with cols[0]:
                    _hw_usage_chart(h, hours)
                if has_temp:
                    with cols[1]:
                        _hw_temp_chart(h, hours)


# Paleta validada (skill dataviz, modo escuro): CPU azul × memória laranja, ΔE 26
# sob protanopia; memória também tracejada (a cor não é o único canal).
_CPU_COLOR  = "#3f8fe8"
_MEM_COLOR  = "#d97b2b"
_TEMP_COLOR = "#3f8fe8"


def _hw_layout(title: str, hours: int) -> dict:
    layout = plotly_dark_layout()
    layout.update({
        "title":     {"text": title, "font": {"size": 13, "color": "#8b949e"}, "x": 0},
        "height":    260,
        "hovermode": "x unified",
        "xaxis":     {"gridcolor": "#1c2333",
                      "tickformat": "%H:%M" if hours <= 24 else "%H:%M<br>%d/%m",
                      "hoverformat": "%d/%m %H:%M"},
        "yaxis":     {"gridcolor": "#1c2333", "zerolinecolor": "#30363d"},
        "margin":    {"t": 44, "b": 30, "l": 50, "r": 20},
        "hoverlabel": {"bgcolor": "#161b22", "bordercolor": "#30363d", "font": {"color": "#e6edf3"}},
    })
    return layout


def _hw_usage_chart(h: pd.DataFrame, hours: int) -> None:
    fig = go.Figure()
    for col, label, color, dash in (
        ("cpu_pct",    "CPU",     _CPU_COLOR, "solid"),
        ("memory_pct", "Memória", _MEM_COLOR, "dash"),
    ):
        if h[col].notna().any():
            fig.add_trace(go.Scatter(
                x=h["ts"], y=h[col], name=label, mode="lines",
                line={"color": color, "width": 2, "dash": dash},
                hovertemplate=f"{label}: <b>%{{y:.0f}}%</b><extra></extra>",
            ))
    layout = _hw_layout(f"CPU e memória (%) — últimas {hours}h", hours)
    layout["yaxis"].update({"title": "%", "range": [0, 100]})
    layout["legend"] = {"orientation": "h", "y": 1.12, "x": 1, "xanchor": "right",
                        "font": {"color": "#c9d1d9", "size": 11}}
    fig.update_layout(**layout)
    show_plotly(fig)


def _hw_temp_chart(h: pd.DataFrame, hours: int) -> None:
    d = h.dropna(subset=["temp_cpu"])
    fig = go.Figure(go.Scatter(
        x=d["ts"], y=d["temp_cpu"], name="Temperatura CPU", mode="lines",
        line={"color": _TEMP_COLOR, "width": 2},
        hovertemplate="CPU: <b>%{y:.0f} °C</b><extra></extra>",
    ))
    top = max(80.0, float(d["temp_cpu"].max()) + 5)
    for level, color, label in ((55, "#ffa657", "⚠ atenção 55 °C"), (70, "#ff7b72", "✖ crítico 70 °C")):
        fig.add_hline(y=level, line={"color": color, "width": 1, "dash": "dash"},
                      annotation_text=label, annotation_position="top right",
                      annotation_font={"color": "#c9d1d9", "size": 11})
    layout = _hw_layout("Temperatura da CPU (°C)", hours)
    layout["yaxis"].update({"title": "°C", "range": [20, top]})
    layout["showlegend"] = False
    fig.update_layout(**layout)
    show_plotly(fig)


# ------------------------------------------------------------------
# Speedtest history section
# ------------------------------------------------------------------

def _render_speedtest(db: DatabaseManager) -> None:
    st.markdown(section_header("Speedtest ISP", "Velocidade e latência do link de internet", "🚀"), unsafe_allow_html=True)

    df = _load_speedtest_history(db)
    if df.empty:
        st.info("Nenhum resultado de speedtest disponível ainda.")
        return

    latest = df.iloc[-1]
    col1, col2, col3 = st.columns(3)
    with col1:
        dl = latest.get("download_mbps")
        st.markdown(
            metric_card("Download", f"{dl:.1f} Mbps" if dl else "—",
                        "Último speedtest", "⬇️", _DL_COLOR),
            unsafe_allow_html=True,
        )
    with col2:
        ul = latest.get("upload_mbps")
        st.markdown(
            metric_card("Upload", f"{ul:.1f} Mbps" if ul else "—",
                        "Último speedtest", "⬆️", _UL_COLOR),
            unsafe_allow_html=True,
        )
    with col3:
        ping = latest.get("ping_ms")
        st.markdown(
            metric_card("Ping", f"{ping:.0f} ms" if ping else "—",
                        "Último speedtest", "📡", _PING_COLOR),
            unsafe_allow_html=True,
        )

    if len(df) >= 2:
        plot_df = _speedtest_with_gaps(df)
        c1, c2 = st.columns([3, 2])
        with c1:
            _speedtest_speed_chart(plot_df)
        with c2:
            _speedtest_ping_chart(plot_df)


# Paleta validada (skill dataviz, modo escuro, superfície #0d1117): download
# verde-azulado × upload laranja, ΔE 12 sob protanopia (o verde #3fb950 com
# laranja dava 6,4 — zona de risco). Upload também é tracejado + rótulo direto,
# então a cor nunca é o único canal.
_DL_COLOR   = "#2f9e8f"
_UL_COLOR   = "#d97b2b"
_PING_COLOR = "#3f8fe8"
_SPEED_GAP  = pd.Timedelta(days=10)   # speedtest é semanal; buraco maior = sem medição


def _speedtest_with_gaps(df: pd.DataFrame) -> pd.DataFrame:
    """
    Converte para horário local e insere uma linha vazia onde há buraco > 10 dias,
    para o gráfico NÃO desenhar uma reta ligando medições separadas por semanas
    (ex: servidor fora do ar de 22/10 a 30/11 parecia uma medição contínua).
    """
    d = df.copy()
    d["ts"] = (pd.to_datetime(d["timestamp"]).dt.tz_localize("UTC")
               .dt.tz_convert(_LOCAL_TZ).dt.tz_localize(None))
    d = d.sort_values("ts").reset_index(drop=True)
    rows = []
    for i, r in d.iterrows():
        if i and r["ts"] - d.at[i - 1, "ts"] > _SPEED_GAP:
            rows.append({"ts": d.at[i - 1, "ts"] + (r["ts"] - d.at[i - 1, "ts"]) / 2})
        rows.append(r.to_dict())
    return pd.DataFrame(rows)


def _speedtest_layout(title: str) -> dict:
    layout = plotly_dark_layout()
    layout.update({
        "title":     {"text": title, "font": {"size": 13, "color": "#8b949e"}, "x": 0},
        "height":    280,
        "hovermode": "x unified",
        "xaxis":     {"gridcolor": "#1c2333", "tickformat": "%d/%m", "hoverformat": "%d/%m/%Y %H:%M"},
        "yaxis":     {"gridcolor": "#1c2333", "zerolinecolor": "#30363d", "rangemode": "tozero"},
        "margin":    {"t": 44, "b": 30, "l": 50, "r": 70},
        "hoverlabel": {"bgcolor": "#161b22", "bordercolor": "#30363d", "font": {"color": "#e6edf3"}},
    })
    return layout


def _speedtest_speed_chart(d: pd.DataFrame) -> None:
    fig = go.Figure()
    for col, label, color, dash in (
        ("download_mbps", "↓ Download", _DL_COLOR, "solid"),
        ("upload_mbps",   "↑ Upload",   _UL_COLOR, "dash"),
    ):
        fig.add_trace(go.Scatter(
            x=d["ts"], y=d[col], name=label, mode="lines+markers", connectgaps=False,
            line={"color": color, "width": 2, "dash": dash},
            marker={"size": 8, "color": color, "line": {"color": "#0d1117", "width": 2}},
            hovertemplate=f"{label}: <b>%{{y:.0f}} Mbps</b><extra></extra>",
        ))
        last = d.dropna(subset=[col]).iloc[-1]
        fig.add_annotation(   # rótulo direto no último ponto (texto em cor de texto)
            x=last["ts"], y=last[col], text=f"{label} {last[col]:.0f}",
            showarrow=False, xanchor="left", xshift=8,
            font={"color": "#c9d1d9", "size": 11},
        )
    layout = _speedtest_layout("Velocidade do speedtest (Mbps) — últimos 90 dias")
    layout["yaxis"]["title"] = "Mbps"
    layout["legend"] = {"orientation": "h", "y": 1.12, "x": 1, "xanchor": "right",
                        "font": {"color": "#c9d1d9", "size": 11}}
    fig.update_layout(**layout)
    show_plotly(fig)


def _speedtest_ping_chart(d: pd.DataFrame) -> None:
    fig = go.Figure(go.Scatter(
        x=d["ts"], y=d["ping_ms"], name="Ping", mode="lines+markers", connectgaps=False,
        line={"color": _PING_COLOR, "width": 2},
        marker={"size": 8, "color": _PING_COLOR, "line": {"color": "#0d1117", "width": 2}},
        hovertemplate="Ping: <b>%{y:.0f} ms</b><extra></extra>",
    ))
    layout = _speedtest_layout("Ping do speedtest (ms)")
    layout["yaxis"]["title"] = "ms"
    layout["showlegend"] = False
    fig.update_layout(**layout)
    show_plotly(fig)


# ------------------------------------------------------------------
# Port statistics section
# ------------------------------------------------------------------

def _render_port_stats(dev_df: pd.DataFrame, db: DatabaseManager) -> None:
    if dev_df.empty:
        return

    st.markdown(section_header("Estatísticas por Porta", "Tráfego, erros e PoE por interface", "🔌"), unsafe_allow_html=True)

    for _, row in dev_df.iterrows():
        mac  = row.get("device_mac", "")
        name = row.get("device_name") or mac
        if not mac:
            continue

        ports = _load_port_stats(db, mac)
        if ports.empty:
            continue

        total_errors = 0
        if "rx_errors" in ports.columns:
            total_errors += int(ports["rx_errors"].fillna(0).sum())
        if "tx_errors" in ports.columns:
            total_errors += int(ports["tx_errors"].fillna(0).sum())
        err_badge = f" ⚠️ {total_errors} erros" if total_errors else ""

        with st.expander(f"🔌 {name} — {len(ports)} portas{err_badge}", expanded=False):
            display = ports.copy()

            display["Status"]     = display["is_up"].apply(lambda u: "🟢 UP" if u else "🔴 DOWN")
            display["Velocidade"] = display["speed"].apply(lambda s: f"{s} Mbps" if s else "—")
            display["RX Total"]   = display["rx_bytes"].apply(fmt_bytes)
            display["TX Total"]   = display["tx_bytes"].apply(fmt_bytes)
            display["RX Rate"]    = display["rx_bytes_rate"].apply(fmt_bytes_rate)
            display["TX Rate"]    = display["tx_bytes_rate"].apply(fmt_bytes_rate)

            err_cols = []
            if display["rx_errors"].notna().any() or display["tx_errors"].notna().any():
                display["Erros RX"] = display["rx_errors"].fillna(0).astype(int)
                display["Erros TX"] = display["tx_errors"].fillna(0).astype(int)
                err_cols = ["Erros RX", "Erros TX"]

            poe_col = []
            if display["poe_power_w"].notna().any():
                display["PoE (W)"] = display["poe_power_w"].apply(
                    lambda v: f"{v:.1f}W" if v else "—"
                )
                poe_col = ["PoE (W)"]

            show_cols = (
                ["port_name", "Status", "Velocidade",
                 "RX Total", "TX Total", "RX Rate", "TX Rate"]
                + err_cols + poe_col
            )
            col_cfg: dict = {}
            if "Erros RX" in err_cols:
                col_cfg["Erros RX"] = st.column_config.NumberColumn("Erros RX", format="%d")
            if "Erros TX" in err_cols:
                col_cfg["Erros TX"] = st.column_config.NumberColumn("Erros TX", format="%d")
            st.dataframe(
                display[show_cols].rename(columns={"port_name": "Porta"}),
                width="stretch",
                hide_index=True,
                column_config=col_cfg or None,
            )


# ------------------------------------------------------------------
# AP cards section
# ------------------------------------------------------------------

def _render_ap_cards(ap_df: pd.DataFrame) -> None:
    st.markdown(section_header("Access Points", "Estatísticas de sinal, clientes e throughput", "📡"), unsafe_allow_html=True)

    if ap_df.empty:
        st.info(
            "Nenhuma estatística de AP disponível.  "
            "Execute `python run.py collect-once` para coletar dados dos dispositivos."
        )
        return

    col_a, col_b = st.columns(2)
    for i, (_, row) in enumerate(ap_df.iterrows()):
        col = col_a if i % 2 == 0 else col_b
        with col:
            st.markdown(_ap_card(row), unsafe_allow_html=True)


# ------------------------------------------------------------------
# Client distribution bar chart
# ------------------------------------------------------------------

def _render_client_distribution(ap_df: pd.DataFrame) -> None:
    if ap_df.empty or ap_df["num_clients"].sum() == 0:
        return

    st.markdown(section_header("Distribuição de Clientes por AP", "Clientes conectados por banda e AP", "👥"), unsafe_allow_html=True)

    df = ap_df.copy()
    df["AP"] = df["name"].fillna(df["mac"])
    df = df.sort_values("num_clients", ascending=False)

    fig = go.Figure()
    fig.add_trace(go.Bar(
        x=df["AP"], y=df["num_clients_24g"].fillna(0),
        name="2.4 GHz", marker_color="#ffa657",
    ))
    fig.add_trace(go.Bar(
        x=df["AP"], y=df["num_clients_5g"].fillna(0),
        name="5 GHz", marker_color="#58a6ff",
    ))
    if df["num_clients_6g"].sum() > 0:
        fig.add_trace(go.Bar(
            x=df["AP"], y=df["num_clients_6g"].fillna(0),
            name="6 GHz", marker_color="#d2a8ff",
        ))

    layout = plotly_dark_layout()
    layout.update({
        "title":   "Clientes por AP e Banda",
        "barmode": "stack",
        "height":  320,
        "xaxis":   {"title": "Access Point", "gridcolor": "#1e3a5f", "zerolinecolor": "#1e3a5f"},
        "yaxis":   {"title": "Clientes", "gridcolor": "#1e3a5f", "zerolinecolor": "#1e3a5f"},
        "legend":  {"orientation": "h", "y": 1.08},
    })
    fig.update_layout(**layout)
    show_plotly(fig)


# ------------------------------------------------------------------
# Firewall Rules section
# ------------------------------------------------------------------

def _render_firewall_rules(db: DatabaseManager) -> None:
    st.markdown(section_header("Regras de Firewall", "Políticas de segurança configuradas no UDM-Pro", "🛡️"), unsafe_allow_html=True)

    df = _load_firewall_rules(db)
    if df.empty:
        st.info("Nenhuma regra de firewall coletada ainda.")
        return

    total   = len(df)
    enabled = int(df["enabled"].sum()) if "enabled" in df.columns else total

    c1, c2 = st.columns(2)
    with c1:
        st.markdown(
            metric_card("Regras Total", str(total), "Firewall configurado", "🛡️", "#58a6ff"),
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            metric_card("Regras Ativas", str(enabled), f"{total - enabled} desativadas", "✅", "#3fb950"),
            unsafe_allow_html=True,
        )

    # Group by ruleset
    rulesets = df["ruleset"].dropna().unique().tolist()
    if not rulesets:
        rulesets = ["(sem grupo)"]

    tab_labels = sorted(rulesets) if rulesets else ["Todas"]
    tabs = st.tabs(tab_labels)
    for tab, ruleset in zip(tabs, tab_labels):
        with tab:
            subset = df[df["ruleset"] == ruleset].copy() if ruleset != "(sem grupo)" else df.copy()
            if subset.empty:
                st.caption("Nenhuma regra neste grupo.")
                continue

            subset["Status"]   = subset["enabled"].apply(lambda v: "✅ Ativa" if v else "⏸️ Desativada")
            subset["Ação"]     = subset["action"].str.upper().fillna("—")
            subset["Protocolo"]= subset["protocol"].fillna("all")
            subset["Origem"]   = subset["src_address"].fillna("any")
            subset["Destino"]  = subset["dst_address"].fillna("any")

            display_cols = ["rule_index", "name", "Status", "Ação", "Protocolo",
                            "Origem", "src_port", "Destino", "dst_port"]
            existing = [c for c in display_cols if c in subset.columns]
            st.dataframe(
                subset[existing].rename(columns={
                    "rule_index": "#",
                    "name":       "Nome",
                    "src_port":   "Porta Orig.",
                    "dst_port":   "Porta Dest.",
                }).fillna("—"),
                width="stretch",
                hide_index=True,
            )


# ------------------------------------------------------------------
# Port Forwards section
# ------------------------------------------------------------------

def _render_port_forwards(db: DatabaseManager) -> None:
    st.markdown(section_header("Port Forwarding", "Redirecionamento de portas configurado", "🔀"), unsafe_allow_html=True)

    df = _load_port_forwards(db)
    if df.empty:
        st.info("Nenhuma regra de port forwarding coletada ainda.")
        return

    total   = len(df)
    enabled = int(df["enabled"].sum()) if "enabled" in df.columns else total

    c1, c2 = st.columns(2)
    with c1:
        st.markdown(
            metric_card("Regras Total", str(total), "Port forwards", "🔀", "#ffa657"),
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            metric_card("Ativas", str(enabled), f"{total - enabled} desativadas", "✅", "#3fb950"),
            unsafe_allow_html=True,
        )

    display = df.copy()
    display["Status"]   = display["enabled"].apply(lambda v: "✅" if v else "⏸️")
    display["Log"]      = display["log"].apply(lambda v: "📝 Sim" if v else "—")
    display["Protocolo"]= display["proto"].fillna("tcp")

    st.dataframe(
        display[[
            "Status", "name", "Protocolo", "src_port",
            "fwd_ip", "fwd_port", "Log",
        ]].rename(columns={
            "name":     "Nome",
            "src_port": "Porta Externa",
            "fwd_ip":   "IP Interno",
            "fwd_port": "Porta Interna",
        }).fillna("—"),
        width="stretch",
        hide_index=True,
    )


# ------------------------------------------------------------------
# Main render
# ------------------------------------------------------------------

def render(db: DatabaseManager) -> None:
    st.markdown(
        """<div style="color:#e6edf3; font-size:22px; font-weight:700;
             padding-bottom:16px; border-bottom:1px solid #21262d; margin-bottom:4px;">
             🔧 Infraestrutura de Rede</div>""",
        unsafe_allow_html=True,
    )

    all_dev_df = _load_ap_stats(db)
    dev_df     = _load_device_stats(db)
    rogue_df   = _load_rogue_aps(db)

    # Separa dispositivos por papel na rede
    if not all_dev_df.empty and "device_role" in all_dev_df.columns:
        gw_df  = all_dev_df[all_dev_df["device_role"] == "gateway"]
        sw_df  = all_dev_df[all_dev_df["device_role"] == "switch"]
        ap_df  = all_dev_df[all_dev_df["device_role"].isin(["access_point", "network_device"])]
    else:
        # Fallback: detecta por modelo quando device_role ainda não foi migrado
        def _role_by_model(model: str) -> str:
            m = (model or "").upper()
            if any(m.startswith(p) for p in ("UDM", "USG", "UDR")):
                return "gateway"
            if any(m.startswith(p) for p in ("USW", "US-")):
                return "switch"
            return "access_point"

        if not all_dev_df.empty:
            all_dev_df = all_dev_df.copy()
            all_dev_df["device_role"] = all_dev_df["model"].apply(_role_by_model)
            gw_df = all_dev_df[all_dev_df["device_role"] == "gateway"]
            sw_df = all_dev_df[all_dev_df["device_role"] == "switch"]
            ap_df = all_dev_df[all_dev_df["device_role"] == "access_point"]
        else:
            gw_df = sw_df = ap_df = all_dev_df

    # KPI cards — conta só APs e switches reais, não o gateway
    total_managed = len(ap_df) + len(sw_df)
    # Clientes wireless dos APs (exclui contagem do gateway que inclui clientes wired)
    ap_clients = int(ap_df["num_clients"].sum()) if not ap_df.empty else 0
    gw_clients = int(gw_df["num_clients"].sum()) if not gw_df.empty else 0
    total_clients = ap_clients or gw_clients  # usa AP se disponível, senão gateway
    avg_sat_src = ap_df if not ap_df.empty else all_dev_df
    avg_sat = (
        int(avg_sat_src["satisfaction"].mean())
        if not avg_sat_src.empty and avg_sat_src["satisfaction"].notna().any()
        else None
    )

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(
            metric_card("Dispositivos UniFi", str(len(all_dev_df)),
                        f"{len(gw_df)} gateway · {len(sw_df)} switch · {len(ap_df)} AP",
                        "🔧", "#58a6ff"),
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            metric_card("Clientes Conectados", str(total_clients), "Total atual via APs", "👥", "#3fb950"),
            unsafe_allow_html=True,
        )
    with c3:
        sat_str   = f"{avg_sat}%" if avg_sat is not None else "—"
        sat_color = "#3fb950" if avg_sat and avg_sat >= 80 else "#ffa657" if avg_sat and avg_sat >= 60 else "#ff7b72"
        st.markdown(
            metric_card("Satisfação Média", sat_str, "Score UniFi (0–100)", "📊", sat_color),
            unsafe_allow_html=True,
        )

    st.divider()
    _render_hardware_health(dev_df, db)

    st.divider()
    _render_speedtest(db)

    st.divider()
    _render_port_stats(dev_df, db)

    # Gateway info card (se existir)
    if not gw_df.empty:
        st.divider()
        st.markdown(section_header("Gateway / Roteador", "Dispositivo principal de roteamento", "🌐"), unsafe_allow_html=True)
        for _, row in gw_df.iterrows():
            st.markdown(_ap_card(row), unsafe_allow_html=True)

    # Switches
    if not sw_df.empty:
        st.divider()
        st.markdown(section_header("Switches", "Dispositivos de camada 2", "🔗"), unsafe_allow_html=True)
        col_a, col_b = st.columns(2)
        for i, (_, row) in enumerate(sw_df.iterrows()):
            with (col_a if i % 2 == 0 else col_b):
                st.markdown(_ap_card(row), unsafe_allow_html=True)

    # APs
    if not ap_df.empty:
        st.divider()
        _render_ap_cards(ap_df)
        st.divider()
        _render_client_distribution(ap_df)
    elif all_dev_df.empty:
        st.divider()
        st.markdown(section_header("Access Points", "", "📡"), unsafe_allow_html=True)
        st.info(
            "Nenhuma estatística de AP disponível. "
            "Execute `python run.py collect-once` para coletar dados dos dispositivos."
        )

    st.divider()
    # APs Rogues são exibidos com detalhe na página de Segurança.
    # Aqui mostramos apenas um resumo rápido.
    n_rogue    = int(rogue_df["is_rogue"].sum()) if not rogue_df.empty and "is_rogue" in rogue_df.columns else 0
    n_neighbor = len(rogue_df) - n_rogue if not rogue_df.empty else 0
    if rogue_df.empty:
        rogue_summary = '<div style="background:rgba(63,185,80,0.08); border:1px solid #3fb950; border-radius:10px; padding:12px 16px; color:#3fb950; font-size:13px; font-weight:600;">✅ Nenhum AP rogue/vizinho detectado.</div>'
    else:
        rogue_summary = f"""
<div style="background:linear-gradient(135deg,#161b22,#1a2130); border:1px solid #21262d;
     border-radius:12px; padding:14px 18px;
     display:flex; justify-content:space-between; align-items:center;">
  <div>
    <div style="color:#c9d1d9; font-size:14px; font-weight:600; margin-bottom:4px;">
      📻 APs Vizinhos Detectados</div>
    <div style="color:#6b7280; font-size:12px;">
      ⚠️ <b style="color:#ff7b72;">{n_rogue}</b> rogue &nbsp;|&nbsp; 👁 <b style="color:#ffa657;">{n_neighbor}</b> vizinhos
    </div>
  </div>
  <div style="color:#4b5563; font-size:11px; text-align:right;">
    Detalhes completos<br>na página <b style="color:#58a6ff;">🛡️ Segurança</b>
  </div>
</div>"""
    st.markdown(rogue_summary, unsafe_allow_html=True)

    st.divider()
    _render_firewall_rules(db)

    st.divider()
    _render_port_forwards(db)
