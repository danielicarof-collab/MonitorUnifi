"""
Página "Qualidade WAN" — histórico horário de dashboard_stats.

Fonte: tabela dashboard_stats (coletada desde 2026-11-30 via aggregated-dashboard
v2 do UniFi OS 6.x; ver _collect_dashboard_stats_v2 em src/collector.py).
- Latência e perda são do WAN principal (WAN1).
- Tráfego por hora vem separado por WAN (WAN1 / WAN2).
- retries_rate não é exibido: a v2 não tem histórico horário dele (fica NULL).

Decisões de visualização (skill dataviz):
- Paleta das WANs validada com validate_palette.js no modo escuro (superfície
  #0d1117): WAN1 #3f8fe8, WAN2 #e07f2f — passa faixa de luminosidade, croma,
  separação para daltonismo (ΔE 25.8) e contraste.
- Sem eixo duplo: tráfego de cada WAN num gráfico próprio (o WAN2 é ~10.000x
  menor que o WAN1 e sumiria numa escala compartilhada).
- Limiares de perda (1% / 5%) usam as cores de status do tema e vêm com
  rótulo de texto — são os mesmos limiares do alerta wan:quality.
"""
from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import (
    show_plotly,
    _LOCAL_TZ,
    esc,
    to_local,
    fmt_bytes,
    latency_color,
    metric_card,
    plotly_dark_layout,
    section_header,
)

WAN1_COLOR = "#3f8fe8"
WAN2_COLOR = "#e07f2f"
WARN_COLOR = "#ffa657"   # status "atenção" do tema
CRIT_COLOR = "#ff7b72"   # status "crítico" do tema
GOOD_COLOR = "#3fb950"
GRID       = "#1c2333"
TEXT_MUTED = "#8b95a5"

LOSS_WARN_PCT = 1.0   # = disponibilidade < 99% no alerta wan:quality
LOSS_CRIT_PCT = 5.0   # = disponibilidade < 95%

PERIODS = {"24 horas": 24, "7 dias": 24 * 7, "30 dias": 24 * 30}


@st.cache_data(ttl=300, show_spinner=False)
def _load(_db: DatabaseManager, hours: int) -> pd.DataFrame:
    df = _db.get_dashboard_history(hours=hours)
    if df.empty:
        return df
    df = df.copy()
    df["ts"] = (
        pd.to_datetime(df["timestamp"])
        .dt.tz_localize("UTC")
        .dt.tz_convert(_LOCAL_TZ)
        .dt.tz_localize(None)
    )
    df["loss_pct"] = df["dropped_rate"] * 100
    return df


def _loss_color(pct: float | None) -> str:
    if pct is None or pd.isna(pct):
        return TEXT_MUTED
    if pct >= LOSS_CRIT_PCT:
        return CRIT_COLOR
    if pct >= LOSS_WARN_PCT:
        return WARN_COLOR
    return GOOD_COLOR


def _base_layout(title: str, height: int = 260) -> dict:
    layout = plotly_dark_layout()
    layout.update({
        "title":     {"text": title, "font": {"size": 13, "color": "#8b949e"}, "x": 0},
        "height":    height,
        "hovermode": "x unified",
        "xaxis":     {"gridcolor": GRID, "zerolinecolor": GRID, "tickformat": "%H:%M<br>%d/%m",
                      "showspikes": True, "spikemode": "across", "spikecolor": "#484f58",
                      "spikethickness": 1, "spikedash": "solid"},
        "yaxis":     {"gridcolor": GRID, "zerolinecolor": "#30363d"},
        "margin":    {"t": 44, "b": 30, "l": 50, "r": 20},
        "showlegend": False,
        "hoverlabel": {"bgcolor": "#161b22", "bordercolor": "#30363d",
                       "font": {"color": "#e6edf3"}},
    })
    return layout


# ── KPIs ──────────────────────────────────────────────────────────────────────

def _render_kpis(df: pd.DataFrame) -> None:
    lat_avg  = df["latency_avg"].mean()
    lat_max  = df["latency_max"].max()
    loss_avg = df["loss_pct"].mean()
    bad_hrs  = int((df["loss_pct"] >= LOSS_WARN_PCT).sum())
    w1_total = df["wan_rx_bytes"].sum() + df["wan_tx_bytes"].sum()
    w2_total = df["wan2_rx_bytes"].sum() + df["wan2_tx_bytes"].sum()

    def _ms(v) -> str:
        return "—" if pd.isna(v) else f"{v:.0f} ms"

    cols = st.columns(5)
    cards = [
        ("Latência média WAN1", _ms(lat_avg), f"pico {_ms(lat_max)}", "⏱️",
         latency_color(None if pd.isna(lat_avg) else lat_avg)),
        ("Perda média WAN1", "—" if pd.isna(loss_avg) else f"{loss_avg:.2f}%",
         f"atenção ≥{LOSS_WARN_PCT:.0f}% · crítico ≥{LOSS_CRIT_PCT:.0f}%", "📉",
         _loss_color(loss_avg)),
        ("Horas com perda", f"{bad_hrs} de {len(df)}", f"perda ≥{LOSS_WARN_PCT:.0f}% na hora",
         "⚠️", WARN_COLOR if bad_hrs else GOOD_COLOR),
        ("Tráfego WAN1", fmt_bytes(w1_total), "download + upload", "🌐", WAN1_COLOR),
        ("Tráfego WAN2", fmt_bytes(w2_total), "download + upload", "🌐", WAN2_COLOR),
    ]
    for col, (title, value, sub, icon, color) in zip(cols, cards):
        col.markdown(metric_card(title, value, sub, icon, color), unsafe_allow_html=True)


# ── Gráficos ──────────────────────────────────────────────────────────────────

def _render_latency(df: pd.DataFrame) -> None:
    d = df.dropna(subset=["latency_avg"])
    if d.empty:
        st.info("Sem dados de latência no período.")
        return
    fig = go.Figure()
    # Faixa mín–máx (contexto, recessiva) + média (marca principal, 2px)
    fig.add_trace(go.Scatter(
        x=d["ts"], y=d["latency_max"], mode="lines", line={"width": 0},
        hoverinfo="skip", showlegend=False,
    ))
    fig.add_trace(go.Scatter(
        x=d["ts"], y=d["latency_min"], mode="lines", line={"width": 0},
        fill="tonexty", fillcolor="rgba(63,143,232,0.16)",
        customdata=d[["latency_max"]].to_numpy(),
        hovertemplate="Faixa: %{y:.0f}–%{customdata[0]:.0f} ms<extra></extra>",
    ))
    fig.add_trace(go.Scatter(
        x=d["ts"], y=d["latency_avg"], mode="lines+markers",
        line={"color": WAN1_COLOR, "width": 2},
        marker={"size": 8, "color": WAN1_COLOR, "line": {"color": "#0d1117", "width": 2}},
        hovertemplate="Média: <b>%{y:.1f} ms</b><extra></extra>",
    ))
    layout = _base_layout("Latência WAN1 por hora — média (linha) e faixa mín–máx (sombra), ms")
    layout["yaxis"].update({"title": "ms", "rangemode": "tozero"})
    layout["xaxis"]["hoverformat"] = "%d/%m %H:00"
    fig.update_layout(**layout)
    show_plotly(fig)


def _render_loss(df: pd.DataFrame) -> None:
    d = df.dropna(subset=["loss_pct"])
    if d.empty:
        st.info("Sem dados de perda de pacotes no período.")
        return
    fig = go.Figure(go.Bar(
        x=d["ts"], y=d["loss_pct"],
        marker={"color": WAN1_COLOR, "cornerradius": 4},
        hovertemplate="Perda: <b>%{y:.2f}%</b><extra></extra>",
    ))
    y_top = max(float(d["loss_pct"].max()) * 1.15, LOSS_WARN_PCT * 1.4)
    for level, color, label in (
        (LOSS_WARN_PCT, WARN_COLOR, f"⚠ atenção {LOSS_WARN_PCT:.0f}%"),
        (LOSS_CRIT_PCT, CRIT_COLOR, f"✖ crítico {LOSS_CRIT_PCT:.0f}%"),
    ):
        if level <= y_top:
            fig.add_hline(
                y=level, line={"color": color, "width": 1, "dash": "dash"},
                annotation_text=label, annotation_position="top right",
                annotation_font={"color": "#c9d1d9", "size": 11},
            )
    layout = _base_layout("Perda de pacotes WAN1 por hora, %")
    layout["yaxis"].update({"title": "%", "range": [0, y_top]})
    layout["xaxis"]["hoverformat"] = "%d/%m %H:00"
    layout["bargap"] = 0.3
    fig.update_layout(**layout)
    show_plotly(fig)


def _unit(max_bytes: float) -> tuple[float, str]:
    for div, name in ((1024 ** 3, "GB"), (1024 ** 2, "MB"), (1024, "KB")):
        if max_bytes >= div:
            return div, name
    return 1, "B"


def _render_wan_traffic(df: pd.DataFrame, prefix: str, label: str, color: str) -> None:
    rx, tx = df[f"{prefix}_rx_bytes"], df[f"{prefix}_tx_bytes"]
    div, unit = _unit(float(max(rx.max(), tx.max(), 1)))
    fig = go.Figure()
    # Download para cima, upload espelhado para baixo — mesma cor (identidade
    # da WAN), upload mais claro; o hover mostra o valor absoluto.
    fig.add_trace(go.Bar(
        x=df["ts"], y=rx / div, name="↓ Download",
        marker={"color": color, "cornerradius": 4},
        hovertemplate=f"↓ Download: <b>%{{y:.2f}} {unit}</b><extra></extra>",
    ))
    fig.add_trace(go.Bar(
        x=df["ts"], y=-tx / div, name="↑ Upload",
        marker={"color": "rgba(0,0,0,0)", "cornerradius": 4,
                "line": {"color": color, "width": 1},
                "pattern": {"shape": "/", "fgcolor": color, "size": 6, "solidity": 0.45}},
        customdata=(tx / div).to_numpy(),
        hovertemplate=f"↑ Upload: <b>%{{customdata:.2f}} {unit}</b><extra></extra>",
    ))
    total = fmt_bytes(rx.sum() + tx.sum())
    layout = _base_layout(f"{label} — tráfego por hora ({unit}) · total {total}", height=240)
    layout.update({
        "barmode": "relative", "bargap": 0.3, "showlegend": True,
        "legend": {"orientation": "h", "y": 1.13, "x": 1, "xanchor": "right",
                   "font": {"color": "#c9d1d9", "size": 11}},
    })
    layout["yaxis"].update({"title": unit, "tickformat": ".1f"})
    layout["xaxis"]["hoverformat"] = "%d/%m %H:00"
    fig.update_layout(**layout)
    # Eixo Y sem sinal negativo: a metade de baixo é upload, não valor negativo
    vals, text = _mirror_ticks(float(rx.max()) / div, float(tx.max()) / div)
    fig.update_yaxes(tickvals=vals, ticktext=text)
    show_plotly(fig)


def _nice_step(span: float) -> float:
    """Passo 'redondo' (1/2/5 × 10^n) para ~2 marcas por lado do zero."""
    import math
    if span <= 0:
        return 1.0
    raw = span / 2
    mag = 10 ** math.floor(math.log10(raw))
    for m in (1, 2, 5, 10):
        if raw <= m * mag:
            return m * mag
    return 10 * mag


def _mirror_ticks(up_max: float, down_max: float) -> tuple[list[float], list[str]]:
    step = _nice_step(max(up_max, down_max))
    n_up = int(-(-up_max // step)) if up_max > 0 else 0
    n_dn = int(-(-down_max // step)) if down_max > 0 else 0
    vals = [-i * step for i in range(n_dn, 0, -1)] + [0.0] + [i * step for i in range(1, n_up + 1)]
    fmt = "{:.0f}" if step >= 1 else "{:.1f}"
    return vals, [fmt.format(abs(v)) for v in vals]


def _render_table(df: pd.DataFrame) -> None:
    table = pd.DataFrame({
        "Hora":              df["ts"].dt.strftime("%d/%m/%Y %H:00"),
        "Latência média (ms)": df["latency_avg"].round(1),
        "Latência mín (ms)": df["latency_min"],
        "Latência máx (ms)": df["latency_max"],
        "Perda (%)":         df["loss_pct"].round(2),
        "WAN1 download":     df["wan_rx_bytes"].map(fmt_bytes),
        "WAN1 upload":       df["wan_tx_bytes"].map(fmt_bytes),
        "WAN2 download":     df["wan2_rx_bytes"].map(fmt_bytes),
        "WAN2 upload":       df["wan2_tx_bytes"].map(fmt_bytes),
    }).iloc[::-1]
    with st.expander("📋 Ver tabela por hora"):
        st.dataframe(table, hide_index=True, width="stretch")
        raw = df.drop(columns=["ts", "retries_rate"], errors="ignore")
        st.download_button(
            "📥 Baixar CSV", raw.to_csv(index=False).encode("utf-8"),
            file_name="qualidade_wan.csv", mime="text/csv",
        )


# ── Estabilidade dos links (eventos do UDM) ──────────────────────────────────

_EVENT_LABELS = {
    "NETWORK_FAILED_OVER_TO_BACKUP_WAN":           ("🔀", "Failover para o link reserva", CRIT_COLOR),
    "NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY": ("🔀", "Failover momentâneo", WARN_COLOR),
    "NETWORK_RETURNED_FROM_BACKUP_WAN":            ("↩️", "Voltou ao link principal", GOOD_COLOR),
    "NETWORK_WAN_FAILED":                          ("🔴", "Link caiu", CRIT_COLOR),
    "NETWORK_WAN_FAILED_TEMPORARY":                ("🟠", "Queda curta", WARN_COLOR),
    "NETWORK_WAN_FAILED_MULTIPLE_TIMES":           ("🔁", "Quedas repetidas", WARN_COLOR),
    "NETWORK_WAN_RESTORED":                        ("🟢", "Link restabelecido", GOOD_COLOR),
    "ISP_PACKET_LOSS":                             ("📉", "Perda de pacotes na operadora", WARN_COLOR),
    "ISP_HIGH_LATENCY":                            ("🐢", "Latência alta na operadora", WARN_COLOR),
}


@st.cache_data(ttl=120, show_spinner=False)
def _load_events(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_wan_events(hours=24 * days)


def _fmt_dur(sec) -> str:
    if sec is None or pd.isna(sec):
        return "—"
    sec = int(sec)
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s_ = divmod(r, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}min"
    if m:
        return f"{m}min {s_}s"
    return f"{s_}s"


def _render_link_stability(db: DatabaseManager) -> None:
    days = 60
    st.markdown(section_header(
        "Estabilidade dos links",
        f"Quedas e failovers registrados pelo UDM nos últimos {days} dias",
        "🔀",
    ), unsafe_allow_html=True)
    ev = _load_events(db, days)
    if ev.empty:
        st.info("Nenhum evento de queda ou failover registrado no período.")
        return

    cols = st.columns(max(1, ev["wan_id"].nunique()))
    for col, (wan_id, g) in zip(cols, sorted(ev.groupby("wan_id"), key=lambda x: x[0] or "")):
        isp = g["isp_name"].dropna().iloc[-1] if g["isp_name"].notna().any() else wan_id
        k = g["key"]
        drops    = int(k.isin(["NETWORK_WAN_FAILED", "NETWORK_WAN_FAILED_TEMPORARY"]).sum())
        failover = int((k == "NETWORK_FAILED_OVER_TO_BACKUP_WAN").sum())
        loss     = int(k.isin(["ISP_PACKET_LOSS", "ISP_HIGH_LATENCY"]).sum())
        # Quedas longas às vezes só aparecem no evento de retorno do reserva
        # (15-16/11: 32h no Brisanet sem nenhum "restabelecido") — mostrar os dois.
        down_s   = g.loc[k == "NETWORK_WAN_RESTORED", "duration_s"].fillna(0).sum()
        backup_s = g.loc[k == "NETWORK_RETURNED_FROM_BACKUP_WAN", "duration_s"].fillna(0).sum()
        color    = WAN1_COLOR if wan_id == "WAN1" else WAN2_COLOR
        sub = f"{failover} failovers"
        if backup_s:
            sub += f" (no reserva {_fmt_dur(backup_s)})"
        sub += f" · quedas somam {_fmt_dur(down_s)} · {loss} alertas de perda/latência"
        col.markdown(metric_card(f"{isp} ({wan_id}) — quedas", str(drops), sub, "📶", color),
                     unsafe_allow_html=True)

    recent = ev.sort_values("timestamp", ascending=False).head(25).copy()
    recent["ts"] = to_local(recent["timestamp"])
    rows = []
    for _, r in recent.iterrows():
        icon, label, color = _EVENT_LABELS.get(r["key"], ("•", r["key"], TEXT_MUTED))
        dur = _fmt_dur(r["duration_s"]) if r["duration_s"] is not None and not pd.isna(r["duration_s"]) else ""
        rows.append(
            f'<div style="display:flex; gap:12px; padding:6px 10px; border-bottom:1px solid #21262d; font-size:13px;">'
            f'<span style="color:#8b949e; min-width:96px; font-family:monospace;">{r["ts"]:%d/%m %H:%M}</span>'
            f'<span style="min-width:22px;">{icon}</span>'
            f'<span style="color:#c9d1d9; min-width:120px;">{esc(r["isp_name"] or r["wan_id"] or "")}</span>'
            f'<span style="color:{color}; flex:1;">{esc(label)}</span>'
            f'<span style="color:#8b949e;">{esc(dur)}</span></div>'
        )
    with st.expander("📜 Últimos 25 eventos de link", expanded=False):
        st.markdown('<div style="background:#0d1117; border:1px solid #21262d; border-radius:8px;">'
                    + "".join(rows) + "</div>", unsafe_allow_html=True)


# ── Página ────────────────────────────────────────────────────────────────────

def render(db: DatabaseManager) -> None:
    st.markdown(section_header(
        "Qualidade WAN",
        "Latência, perda de pacotes e tráfego por hora — horas fechadas, horário local",
        "📶",
    ), unsafe_allow_html=True)

    period = st.radio("Período", list(PERIODS), horizontal=True,
                      label_visibility="collapsed", key="wanq_period")
    df = _load(db, PERIODS[period])

    if df.empty:
        st.info("Ainda não há histórico de qualidade WAN. O coletor grava uma linha "
                "por hora fechada; os primeiros dados aparecem em até 1 hora.")
        _render_link_stability(db)
        return

    first = df["ts"].min()
    if PERIODS[period] > 24 and (df["ts"].max() - first).total_seconds() < (PERIODS[period] - 2) * 3600:
        st.caption(f"Histórico disponível desde {first:%d/%m/%Y %H:00}. "
                   "O período escolhido será preenchido conforme a coleta avança.")

    _render_kpis(df)
    _render_latency(df)
    _render_loss(df)

    c1, c2 = st.columns(2)
    with c1:
        _render_wan_traffic(df, "wan", "WAN1", WAN1_COLOR)
    with c2:
        _render_wan_traffic(df, "wan2", "WAN2", WAN2_COLOR)

    _render_table(df)
    _render_link_stability(db)
    st.caption("Taxa de retransmissão Wi-Fi (retries) não aparece aqui: o UniFi OS 6.x "
               "só informa o valor do momento, sem histórico por hora.")
