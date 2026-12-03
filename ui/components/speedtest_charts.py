"""
Gráficos de speedtest compartilhados (Infraestrutura e Relatórios).

Antes cada página tinha sua cópia de um gráfico com eixo duplo (Mbps + ms).
Agora: velocidade e ping em gráficos separados, lacuna onde não houve medição,
horário local, datas pt-BR. Paleta validada com a skill dataviz.
"""
from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from ui.components.theme import metric_card, plotly_dark_layout, show_plotly, to_local

_WAN_ORDER = {"WAN": ("WAN1", 0), "WAN2": ("WAN2", 1)}


def render_speedtest_by_wan(df: pd.DataFrame, key: str = "") -> None:
    """
    Um bloco por link (WAN1, WAN2): último teste em cartões + gráficos de 90 dias.
    Os links nunca se misturam: o UDM testa os dois todo dia e as velocidades são
    de contratos diferentes.
    """
    if "interface" not in df.columns:
        df = df.assign(interface="WAN")
    ifaces = sorted(df["interface"].fillna("WAN").unique(),
                    key=lambda i: _WAN_ORDER.get(i, (i, 9))[1])
    for iface in ifaces:
        d = df[df["interface"].fillna("WAN") == iface].sort_values("timestamp")
        label = _WAN_ORDER.get(iface, (iface, 9))[0]
        isp = d["isp_name"].dropna().iloc[-1] if "isp_name" in d and d["isp_name"].notna().any() else None
        name = f"{label} · {isp}" if isp else label
        latest = d.iloc[-1]
        when = to_local(pd.Series([latest["timestamp"]])).iloc[0].strftime("%d/%m %H:%M")
        st.markdown(f"**{name}** — último teste {when}")
        cols = st.columns(3)
        for col, field, title, fmt, icon, color in (
            (cols[0], "download_mbps", "Download", "{:.0f} Mbps", "⬇️", _DL_COLOR),
            (cols[1], "upload_mbps",   "Upload",   "{:.0f} Mbps", "⬆️", _UL_COLOR),
            (cols[2], "ping_ms",       "Ping",     "{:.0f} ms",   "📡", _PING_COLOR),
        ):
            v = latest.get(field)
            with col:
                st.markdown(metric_card(title, fmt.format(v) if pd.notna(v) else "—",
                                        f"Último speedtest {label}", icon, color),
                            unsafe_allow_html=True)
        render_speedtest_charts(d, title_suffix=name)


def render_speedtest_charts(df: pd.DataFrame, title_suffix: str = "") -> None:
    """Velocidade (3/5) + ping (2/5) lado a lado, de UM link. Requer ≥2 medições."""
    if len(df) < 2:
        return
    plot_df = _speedtest_with_gaps(df)
    c1, c2 = st.columns([3, 2])
    with c1:
        _speedtest_speed_chart(plot_df, title_suffix)
    with c2:
        _speedtest_ping_chart(plot_df, title_suffix)


# Paleta validada (skill dataviz, modo escuro, superfície #0d1117): download
# verde-azulado × upload laranja, ΔE 12 sob protanopia (o verde #3fb950 com
# laranja dava 6,4 — zona de risco). Upload também é tracejado + rótulo direto,
# então a cor nunca é o único canal.
_DL_COLOR   = "#2f9e8f"
_UL_COLOR   = "#d97b2b"
_PING_COLOR = "#3f8fe8"
_SPEED_GAP  = pd.Timedelta(days=10)   # até out/26 era semanal, hoje é diário; buraco maior = sem medição


def _speedtest_with_gaps(df: pd.DataFrame) -> pd.DataFrame:
    """
    Converte para horário local e insere uma linha vazia onde há buraco > 10 dias,
    para o gráfico NÃO desenhar uma reta ligando medições separadas por semanas
    (ex: servidor fora do ar de 22/10 a 30/11 parecia uma medição contínua).
    """
    d = df.copy()
    d["ts"] = to_local(d["timestamp"])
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


def _speedtest_speed_chart(d: pd.DataFrame, suffix: str = "") -> None:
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
    layout = _speedtest_layout(f"Velocidade {suffix} (Mbps) — últimos 90 dias".replace("  ", " "))
    layout["yaxis"]["title"] = "Mbps"
    layout["legend"] = {"orientation": "h", "y": 1.12, "x": 1, "xanchor": "right",
                        "font": {"color": "#c9d1d9", "size": 11}}
    fig.update_layout(**layout)
    show_plotly(fig)


def _speedtest_ping_chart(d: pd.DataFrame, suffix: str = "") -> None:
    fig = go.Figure(go.Scatter(
        x=d["ts"], y=d["ping_ms"], name="Ping", mode="lines+markers", connectgaps=False,
        line={"color": _PING_COLOR, "width": 2},
        marker={"size": 8, "color": _PING_COLOR, "line": {"color": "#0d1117", "width": 2}},
        hovertemplate="Ping: <b>%{y:.0f} ms</b><extra></extra>",
    ))
    layout = _speedtest_layout(f"Ping {suffix} (ms)".replace("  ", " "))
    layout["yaxis"]["title"] = "ms"
    layout["showlegend"] = False
    fig.update_layout(**layout)
    show_plotly(fig)
