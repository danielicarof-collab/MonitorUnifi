"""
Flows de Tráfego — amostra recente de sites/apps acessados e ações do firewall.

Fonte: endpoint NÃO-OFICIAL `traffic-flows` (ver docstrings em
src/api_client.py::get_traffic_flows e src/models.py::TrafficFlow). Mostra
uma AMOSTRA das últimas dezenas de flows por ciclo de coleta — não é um
histórico exaustivo (ver aviso na tela).
"""
from __future__ import annotations

import pandas as pd
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import (
    fmt_bytes, format_datetime, format_number, metric_card, section_header,
)


@st.cache_data(ttl=30, show_spinner=False)
def _load_recent_flows(_db: DatabaseManager, limit: int) -> pd.DataFrame:
    return _db.get_recent_flows(limit=limit)


@st.cache_data(ttl=30, show_spinner=False)
def _load_top_destinations(_db: DatabaseManager, hours: int) -> pd.DataFrame:
    return _db.get_top_traffic_destinations(hours=hours)


@st.cache_data(ttl=30, show_spinner=False)
def _load_top_apps(_db: DatabaseManager, hours: int) -> pd.DataFrame:
    return _db.get_top_traffic_apps(hours=hours)


@st.cache_data(ttl=30, show_spinner=False)
def _load_top_clients(_db: DatabaseManager, hours: int) -> pd.DataFrame:
    return _db.get_top_traffic_clients(hours=hours)


@st.cache_data(ttl=30, show_spinner=False)
def _load_action_summary(_db: DatabaseManager, hours: int) -> dict:
    return _db.get_flow_action_summary(hours=hours)


def _ranking_bars(df: pd.DataFrame, label_col: str, value_col: str, color: str) -> None:
    if df.empty:
        st.info("Sem dados na amostra ainda.")
        return
    max_val = df[value_col].max() or 1
    for _, row in df.iterrows():
        label = str(row[label_col])
        value = row[value_col]
        pct   = max(4, int(100 * value / max_val))
        st.markdown(
            f"""
<div style="margin:6px 0;">
  <div style="display:flex; justify-content:space-between; font-size:12px; margin-bottom:2px;">
    <span style="color:#c9d1d9; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:70%;">{label}</span>
    <span style="color:#8b949e; font-family:monospace;">{fmt_bytes(value)}</span>
  </div>
  <div style="background:#0d1117; border-radius:6px; height:8px; overflow:hidden;">
    <div style="background:{color}; width:{pct}%; height:100%; border-radius:6px;"></div>
  </div>
</div>
""",
            unsafe_allow_html=True,
        )


def render(db: DatabaseManager) -> None:
    st.markdown(
        """<div style="color:#e6edf3; font-size:22px; font-weight:700;
             padding-bottom:16px; border-bottom:1px solid #21262d; margin-bottom:4px;">
             🌊 Flows de Tráfego</div>""",
        unsafe_allow_html=True,
    )

    st.markdown(
        """<div style="background:rgba(227,179,65,0.08); border:1px solid #e3b341;
             border-left:3px solid #e3b341; border-radius:8px; padding:10px 14px;
             margin:10px 0; color:#e3b341; font-size:12px;">
             ⚠️ Amostra via API interna não-oficial do UniFi (mesma que alimenta a tela
             "Insights" do controller). Mostra os flows mais recentes vistos a cada ciclo
             de coleta (~1min) — não é um histórico completo/exaustivo. Para contagem
             total de bloqueios, veja a aba Segurança.</div>""",
        unsafe_allow_html=True,
    )

    hours = st.selectbox(
        "Janela de análise (amostra acumulada)",
        [1, 6, 24, 72, 168], index=2,
        format_func=lambda h: f"Últimas {h}h" if h < 48 else f"Últimos {h // 24} dias",
    )

    action_summary = _load_action_summary(db, hours)
    n_allowed = action_summary.get("allowed", 0)
    n_blocked = action_summary.get("blocked", 0)
    n_total   = n_allowed + n_blocked

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(metric_card("Flows na amostra", format_number(n_total), f"Últimas {hours}h", "🌊", "#58a6ff"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("Permitidos", format_number(n_allowed), "action=allowed", "✅", "#3fb950"), unsafe_allow_html=True)
    with c3:
        st.markdown(metric_card("Bloqueados", format_number(n_blocked), "action=blocked", "🚫", "#ff7b72"), unsafe_allow_html=True)

    st.divider()

    col_dest, col_app, col_client = st.columns(3)

    with col_dest:
        st.markdown(section_header("Top Destinos/Sites", "Domínio (ou IP) com mais bytes na amostra", "🌐"), unsafe_allow_html=True)
        _ranking_bars(_load_top_destinations(db, hours), "destination", "bytes_total", "#58a6ff")

    with col_app:
        st.markdown(section_header("Top Apps/Serviços", "Classificação de tráfego na amostra", "📦"), unsafe_allow_html=True)
        _ranking_bars(_load_top_apps(db, hours), "service", "bytes_total", "#3fb950")

    with col_client:
        st.markdown(section_header("Top Clientes", "Dispositivos com mais bytes na amostra", "💻"), unsafe_allow_html=True)
        _ranking_bars(_load_top_clients(db, hours), "client", "bytes_total", "#e3b341")

    st.divider()

    st.markdown(section_header("Flows Recentes", "Últimos 100 registros da amostra, mais novos primeiro", "📋"), unsafe_allow_html=True)
    recent_df = _load_recent_flows(db, 100)
    if recent_df.empty:
        st.info("Nenhum flow coletado ainda — aguarde o próximo ciclo do collector.")
        return

    view = recent_df.copy()
    view["timestamp"] = view["timestamp"].apply(lambda d: format_datetime(d))
    view["bytes_total"] = view["bytes_total"].apply(fmt_bytes)
    view["action"] = view["action"].map({"allowed": "✅ Allowed", "blocked": "🚫 Blocked"}).fillna(view["action"])
    view = view.rename(columns={
        "timestamp": "Horário", "client": "Cliente", "destination": "Destino",
        "service": "Serviço", "action": "Ação", "policy_name": "Regra",
        "bytes_total": "Bytes", "protocol": "Protocolo",
    })
    st.dataframe(view, use_container_width=True, hide_index=True, height=420)
