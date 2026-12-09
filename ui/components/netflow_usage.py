"""
Uso por máquina — quem usa a internet, quanto e para onde (NetFlow/IPFIX do UDM).

Fonte: serviço unifi-netflow (src/netflow.py), tabelas netflow_client_minute/hour e
netflow_dest_hour. Diferente da tela Flows (amostra de ~50 conexões por minuto da API),
aqui o UDM manda 1 em N conexões inteiras e o valor é corrigido pela amostragem.
"""
from __future__ import annotations

import json
from datetime import datetime

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import (
    esc, fmt_bytes, metric_card, plotly_dark_layout, section_header, show_plotly, to_local,
)

PERIODS = {1: "Última 1h", 6: "Últimas 6h", 24: "Últimas 24h", 168: "Últimos 7 dias", 720: "Últimos 30 dias"}
GRID = "#21262d"


@st.cache_data(ttl=60, show_spinner=False)
def _clients(_db: DatabaseManager, hours: int) -> pd.DataFrame:
    return _db.get_netflow_clients(hours=hours)


@st.cache_data(ttl=60, show_spinner=False)
def _series(_db: DatabaseManager, hours: int) -> pd.DataFrame:
    return _db.get_netflow_series(hours=hours)


@st.cache_data(ttl=60, show_spinner=False)
def _dests(_db: DatabaseManager, hours: int, client_ip: str | None) -> pd.DataFrame:
    return _db.get_netflow_destinations(hours=hours, client_ip=client_ip)


@st.cache_data(ttl=300, show_spinner=False)
def _coverage(_db: DatabaseManager, hours: int) -> float | None:
    return _db.get_netflow_coverage(hours=hours)


def _status(db: DatabaseManager) -> dict:
    try:
        hb = json.loads(db.get_state("netflow_heartbeat") or "{}")
    except ValueError:
        hb = {}
    if hb.get("ts"):
        hb["age_min"] = (datetime.utcnow() - datetime.fromisoformat(hb["ts"])).total_seconds() / 60
    return hb


def _banner(text: str, color: str) -> None:
    st.markdown(
        f"""<div style="background:rgba(88,166,255,0.06); border:1px solid {color};
             border-left:3px solid {color}; border-radius:8px; padding:10px 14px;
             margin:10px 0; color:{color}; font-size:12px;">{text}</div>""",
        unsafe_allow_html=True,
    )


def _chart(df: pd.DataFrame, hours: int) -> None:
    if df.empty:
        st.info("Sem dados no período.")
        return
    bucket_s = 300 if hours <= 24 else 3600
    df = df.copy()
    df["ts"] = to_local(df["ts"])
    df["mbps"] = df["bytes"] * 8 / bucket_s / 1e6
    order = df.groupby("client")["bytes"].sum().sort_values(ascending=False).index.tolist()
    if "Outros" in order:
        order.remove("Outros")
        order.append("Outros")
    fig = go.Figure()
    for name in order:
        d = df[df["client"] == name].sort_values("ts")
        fig.add_trace(go.Scatter(
            x=d["ts"], y=d["mbps"], name=name, mode="lines", stackgroup="one",
            line={"width": 0.5, "color": "#6e7681" if name == "Outros" else None},
            hovertemplate=f"{esc(name)}: <b>%{{y:.1f}} Mbps</b><extra></extra>",
        ))
    layout = plotly_dark_layout()
    layout.update({
        "height": 320, "hovermode": "x unified",
        "title": {"text": f"Internet por máquina, Mbps (média de {bucket_s // 60} min, download + upload)",
                  "font": {"size": 13, "color": "#8b949e"}, "x": 0},
        "xaxis": {"gridcolor": GRID}, "yaxis": {"gridcolor": GRID, "title": "Mbps", "rangemode": "tozero"},
        "margin": {"t": 44, "b": 30, "l": 50, "r": 20},
        "legend": {"orientation": "h", "y": -0.18, "font": {"color": "#c9d1d9", "size": 11}},
        "hoverlabel": {"bgcolor": "#161b22", "bordercolor": "#30363d", "font": {"color": "#e6edf3"}},
    })
    fig.update_layout(**layout)
    show_plotly(fig)


def render(db: DatabaseManager) -> None:
    st.markdown(
        """<div style="color:#e6edf3; font-size:22px; font-weight:700;
             padding-bottom:16px; border-bottom:1px solid #21262d; margin-bottom:4px;">
             💻 Uso de internet por máquina</div>""",
        unsafe_allow_html=True,
    )

    hb = _status(db)
    if not hb:
        _banner("⚠️ O serviço NetFlow ainda não gravou dados. Confira <code>systemctl status "
                "unifi-netflow</code> e se o NetFlow do UDM aponta para este servidor (porta 2055).", "#e3b341")
        return
    sampling = hb.get("sampling")
    age = hb.get("age_min", 0)
    if age > 10:
        _banner(f"⚠️ Coletor NetFlow sem gravar há {int(age)} min — os números abaixo param no "
                "último registro.", "#ff7b72")
    if sampling and sampling > 8:
        _banner(f"⚠️ Amostragem atual: 1 em {sampling} conexões. Nesse modo a maioria das máquinas "
                "não aparece e os totais ficam imprecisos (a proteção de CPU pode ter reduzido; veja "
                "os alertas).", "#e3b341")
    _banner(f"Fonte: NetFlow do UDM, 1 em {sampling or '?'} conexões, valores corrigidos pela "
            "amostragem. Precisão: cerca de ±20% em janelas de minutos, melhor em horas. Mostra o "
            "IP de destino, não o nome do site (o nome aparece quando o UDM o viu na amostra da "
            "tela Flows). Só tráfego de internet; rede interna e VPN ficam de fora.", "#58a6ff")

    hours = st.selectbox("Período", list(PERIODS), index=2, format_func=PERIODS.get, key="nf_period")
    clients = _clients(db, hours)
    if clients.empty:
        st.info("Sem tráfego registrado no período.")
        return

    down, up = clients["bytes_down"].sum(), clients["bytes_up"].sum()
    cov = _coverage(db, min(hours, 168) if hours >= 2 else 24)
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(metric_card("Download", fmt_bytes(down), PERIODS[hours], "⬇️", "#58a6ff"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("Upload", fmt_bytes(up), PERIODS[hours], "⬆️", "#3fb950"), unsafe_allow_html=True)
    with c3:
        st.markdown(metric_card("Máquinas com tráfego", str(len(clients)), "com IP interno", "💻", "#e3b341"),
                    unsafe_allow_html=True)
    with c4:
        st.markdown(metric_card(
            "Conferência com a WAN", f"{cov:.0%}" if cov else "—",
            "NetFlow ÷ contador da WAN (horas fechadas)", "⚖️",
            "#3fb950" if cov and 0.8 <= cov <= 1.25 else "#e3b341"), unsafe_allow_html=True)

    _chart(_series(db, hours), hours)

    st.markdown(section_header("Ranking", "Quem mais usou a internet no período", "🏆"), unsafe_allow_html=True)
    total = clients["bytes_total"].sum() or 1
    wans = [c for c in clients.columns if c not in
            ("client", "client_ip", "client_mac", "bytes_down", "bytes_up", "bytes_total")]
    view = pd.DataFrame({
        "Máquina": clients["client"], "IP": clients["client_ip"],
        "Download": clients["bytes_down"].map(fmt_bytes), "Upload": clients["bytes_up"].map(fmt_bytes),
        "Total": clients["bytes_total"].map(fmt_bytes),
        "% do total": (clients["bytes_total"] / total * 100).round(1),
    })
    for w in wans:
        view[f"Pelo {w}"] = clients[w].map(fmt_bytes)
    st.dataframe(view, width="stretch", hide_index=True, height=min(420, 38 + 35 * len(view)),
                 column_config={"% do total": st.column_config.ProgressColumn(
                     "% do total", format="%.1f%%", min_value=0, max_value=100)})

    st.markdown(section_header("Para onde vai o tráfego", "Destinos (IP público e porta) com mais bytes", "🌐"),
                unsafe_allow_html=True)
    options = ["Todas as máquinas"] + [f"{n} ({ip})" for n, ip in zip(clients["client"].head(30),
                                                                     clients["client_ip"].head(30))]
    choice = st.selectbox("Máquina", options, key="nf_client")
    ip = None if choice == options[0] else choice.rsplit("(", 1)[1].rstrip(")")
    dests = _dests(db, hours, ip)
    if dests.empty:
        st.info("Sem destinos registrados (destinos com menos de 1 MB por hora são descartados).")
        return
    dv = pd.DataFrame({
        "Destino": dests["destination"], "IP": dests["remote_ip"],
        "Porta": dests["remote_port"].astype(str) + "/" + dests["protocol"],
        "Download": dests["bytes_down"].map(fmt_bytes), "Upload": dests["bytes_up"].map(fmt_bytes),
        "Total": dests["bytes_total"].map(fmt_bytes),
    })
    if ip is None:
        dv["Máquinas"] = dests["clients"]
    st.dataframe(dv, width="stretch", hide_index=True)
