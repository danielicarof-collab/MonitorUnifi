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

from ui.components.theme import plotly_dark_layout, show_plotly, to_local


def render_speedtest_charts(df: pd.DataFrame) -> None:
    """Velocidade (3/5) + ping (2/5) lado a lado. Requer ≥2 medições."""
    if len(df) < 2:
        return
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
