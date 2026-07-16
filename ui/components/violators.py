"""
Infratores — ranking de dispositivos que mais disparam bloqueios.
"""
from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import metric_card, plotly_dark_layout, section_header

_RULE_TYPE_LABELS = {
    "traffic_rule":  "🟠 Regra de Tráfego",
    "firewall_rule": "🔵 Firewall IP/Porta",
}


@st.cache_data(ttl=60, show_spinner=False)
def _load_violators(_db: DatabaseManager, days: int, limit: int) -> pd.DataFrame:
    return _db.get_top_violators(days=days, limit=limit)


@st.cache_data(ttl=60, show_spinner=False)
def _load_recent(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_recent_blocks(limit=500)


@st.cache_data(ttl=60, show_spinner=False)
def _load_by_category(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_blocks_by_category(days=days)


def render(db: DatabaseManager) -> None:
    st.markdown(
        """<div style="color:#e6edf3; font-size:22px; font-weight:700;
             padding-bottom:16px; border-bottom:1px solid #21262d; margin-bottom:4px;">
             🚫 Painel de Infratores</div>""",
        unsafe_allow_html=True,
    )

    # Filtros
    col_days, col_limit, _ = st.columns([1, 1, 2])
    days  = col_days.selectbox("Período", [7, 14, 30, 90], index=2, format_func=lambda x: f"Últimos {x} dias")
    limit = col_limit.selectbox("Top N", [5, 10, 20], index=1)

    df = _load_violators(db, days, limit)

    if df.empty:
        st.info("Nenhum bloqueio registrado no período selecionado.")
        return

    df["label"] = df.apply(lambda r: r["name"] or r["mac"] or "Desconhecido", axis=1)

    # KPIs
    total_blocks = int(df["total_blocks"].sum())
    max_blocks   = int(df["total_blocks"].max())
    n_devices    = len(df)

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(metric_card("Total de Bloqueios", str(total_blocks), f"Top {n_devices} infratores", "🚫", "#ff7b72"), unsafe_allow_html=True)
    with c2:
        worst = df.loc[df["total_blocks"].idxmax()]
        worst_name = worst.get("name") or worst.get("mac") or "—"
        st.markdown(metric_card("Maior Infrator", str(max_blocks), worst_name[:20], "🔴", "#ffa657"), unsafe_allow_html=True)
    with c3:
        avg = total_blocks // n_devices if n_devices > 0 else 0
        st.markdown(metric_card("Média por Dispositivo", str(avg), "Bloqueios / infrator", "📊", "#e3b341"), unsafe_allow_html=True)

    st.divider()

    # ------------------------------------------------------------------
    # Gráfico de barras horizontal
    # ------------------------------------------------------------------
    st.markdown(section_header(f"Top {limit} Infratores", f"Últimos {days} dias", "🏆"), unsafe_allow_html=True)

    df_sorted = df.sort_values("total_blocks", ascending=True)

    fig = go.Figure(go.Bar(
        x           = df_sorted["total_blocks"],
        y           = df_sorted["label"],
        orientation = "h",
        marker      = dict(
            color     = df_sorted["total_blocks"],
            colorscale= [[0.0, "#3d1a1a"], [0.4, "#8b2020"], [0.7, "#cc3030"], [1.0, "#ff4444"]],
            showscale = False,
            line      = dict(width=0),
        ),
        text         = df_sorted["total_blocks"],
        textposition = "outside",
        textfont     = {"color": "#c9d1d9", "size": 12},
        hovertemplate="<b>%{y}</b><br>%{x} bloqueios<extra></extra>",
    ))
    layout = plotly_dark_layout()
    layout.update({
        "height": max(280, len(df_sorted) * 42 + 80),
        "xaxis":  {"title": "Bloqueios", "gridcolor": "#21262d", "zerolinecolor": "#21262d"},
        "yaxis":  {"gridcolor": "rgba(0,0,0,0)", "tickfont": {"size": 12}},
        "margin": {"l": 10, "r": 70, "t": 20, "b": 30},
    })
    fig.update_layout(**layout)
    st.plotly_chart(fig, use_container_width=True)

    # ------------------------------------------------------------------
    # Tabela ranking detalhada
    # ------------------------------------------------------------------
    st.markdown(section_header("Ranking Detalhado", "", "📋"), unsafe_allow_html=True)

    display_df = df[["label", "mac", "ip", "total_blocks", "last_seen"]].rename(columns={
        "label":        "Dispositivo",
        "mac":          "MAC",
        "ip":           "Último IP",
        "total_blocks": "Bloqueios",
        "last_seen":    "Último Bloqueio",
    }).sort_values("Bloqueios", ascending=False)

    st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "Bloqueios": st.column_config.ProgressColumn(
                "Bloqueios", min_value=0, max_value=max_blocks, format="%d",
            ),
        },
    )

    st.divider()

    # ------------------------------------------------------------------
    # Categorias de conteúdo bloqueado
    # ------------------------------------------------------------------
    cat_df = _load_by_category(db, days)

    if not cat_df.empty:
        st.markdown(section_header("Bloqueios por Categoria de Conteúdo", "", "🗂️"), unsafe_allow_html=True)
        col_pie, col_cat = st.columns([1, 1])

        with col_pie:
            total_cat = cat_df["count"].sum()
            fig2 = go.Figure(go.Pie(
                labels       = cat_df["category"],
                values       = cat_df["count"],
                hole         = 0.55,
                textinfo     = "percent",
                textposition = "inside",
                insidetextorientation="radial",
                marker       = dict(
                    colors = ["#ff7b72", "#ffa657", "#e3b341", "#58a6ff", "#3fb950",
                              "#d2a8ff", "#39d0d8", "#f0883e", "#79c0ff", "#ff9e7a"],
                    line   = dict(color="#0d1117", width=2),
                ),
                hovertemplate="<b>%{label}</b><br>%{value} bloqueios (%{percent})<extra></extra>",
            ))
            fig2.add_annotation(
                text=f"<b>{total_cat}</b><br><span style='font-size:11px'>total</span>",
                x=0.5, y=0.5, showarrow=False,
                font=dict(size=18, color="#e6edf3"),
            )
            layout2 = plotly_dark_layout()
            layout2.update({"showlegend": False, "height": 320, "margin": {"t": 20, "b": 10, "l": 10, "r": 10}})
            fig2.update_layout(**layout2)
            st.plotly_chart(fig2, use_container_width=True)

        with col_cat:
            rows_html = ""
            for _, row in cat_df.iterrows():
                pct = row["count"] / total_cat * 100 if total_cat > 0 else 0
                rows_html += f"""
<div style="display:flex; align-items:center; gap:10px; padding:8px 0; border-bottom:1px solid #21262d;">
  <div style="flex:1; min-width:0;">
    <div style="display:flex; justify-content:space-between; margin-bottom:3px;">
      <span style="color:#c9d1d9; font-size:12px; font-weight:600; white-space:nowrap;
           overflow:hidden; text-overflow:ellipsis; max-width:160px;">{row['category'] or '(sem categoria)'}</span>
      <span style="color:#6b7280; font-size:11px; margin-left:8px; flex-shrink:0;">{row['count']} ({pct:.0f}%)</span>
    </div>
    <div style="background:#21262d; border-radius:3px; height:4px; overflow:hidden;">
      <div style="width:{int(pct)}%; background:#ff7b72; height:100%; border-radius:3px;"></div>
    </div>
  </div>
</div>
"""
            st.markdown(rows_html, unsafe_allow_html=True)

    st.divider()

    # ------------------------------------------------------------------
    # Feed de bloqueios recentes
    # ------------------------------------------------------------------
    st.markdown(section_header("Feed de Bloqueios Recentes", "", "📜"), unsafe_allow_html=True)

    recent_df = _load_recent(db)
    if recent_df.empty:
        st.info("Nenhum bloqueio recente encontrado.")
        return

    recent_df["rule_type"] = recent_df["rule_type"].map(lambda x: _RULE_TYPE_LABELS.get(x, x))

    col_mac, col_rule, _ = st.columns([2, 2, 2])
    with col_mac:
        all_macs = ["Todos"] + sorted(recent_df["client_mac"].dropna().unique().tolist())
        sel_mac  = st.selectbox("Filtrar por dispositivo", all_macs)
    with col_rule:
        all_types = ["Todos"] + sorted(recent_df["rule_type"].dropna().unique().tolist())
        sel_type  = st.selectbox("Filtrar por tipo de regra", all_types)

    if sel_mac  != "Todos": recent_df = recent_df[recent_df["client_mac"] == sel_mac]
    if sel_type != "Todos": recent_df = recent_df[recent_df["rule_type"] == sel_type]

    st.caption(f"Exibindo **{len(recent_df)}** registros.")

    st.dataframe(
        recent_df[["timestamp", "client_name", "client_ip", "rule_type", "category", "destination"]].rename(columns={
            "timestamp":   "Hora",
            "client_name": "Dispositivo",
            "client_ip":   "IP Origem",
            "rule_type":   "Tipo de Regra",
            "category":    "Categoria",
            "destination": "Destino",
        }),
        use_container_width=True,
        hide_index=True,
    )
