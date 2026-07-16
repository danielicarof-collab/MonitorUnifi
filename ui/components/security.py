"""
Segurança — ameaças IPS/IDS, dispositivos suspeitos, APs rogues.
"""
from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import (
    metric_card, plotly_dark_layout, section_header, alert_card,
    format_datetime, format_number,
)

_SEV_COLOR = {
    "critical": "#ff7b72",
    "high":     "#ffa657",
    "medium":   "#e3b341",
    "low":      "#58a6ff",
}
_SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}


@st.cache_data(ttl=60, show_spinner=False)
def _load_threats(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_threat_timeline(days=days)


@st.cache_data(ttl=60, show_spinner=False)
def _load_top_threats(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_top_threats(days=days, limit=20)


@st.cache_data(ttl=60, show_spinner=False)
def _load_block_timeline(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_block_timeline(days=days)


@st.cache_data(ttl=60, show_spinner=False)
def _load_suspicious(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_suspicious_clients()


@st.cache_data(ttl=60, show_spinner=False)
def _load_top_violators(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_top_violators(days=days, limit=10)


@st.cache_data(ttl=60, show_spinner=False)
def _load_recent_blocks(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_recent_blocks(limit=100)


@st.cache_data(ttl=60, show_spinner=False)
def _load_blocks_by_category(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_blocks_by_category(days=days)


@st.cache_data(ttl=120, show_spinner=False)
def _load_blocked_services(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_blocked_services(days=days)


@st.cache_data(ttl=120, show_spinner=False)
def _load_blocked_by_device(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_blocked_services_by_device(days=days, limit=12)


@st.cache_data(ttl=300, show_spinner=False)
def _load_dpi_summary(_db: DatabaseManager, days: int) -> pd.DataFrame:
    return _db.get_dpi_summary(days=days)


@st.cache_data(ttl=60, show_spinner=False)
def _load_rogue_aps(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_rogue_aps()


# Service color palette (consistent across charts)
_SVC_COLORS = {
    "Facebook / Instagram": "#1877F2",
    "YouTube / Google":     "#FF0000",
    "Fastly CDN":           "#FF4500",
    "Apple":                "#888888",
    "Cloudflare":           "#F48120",
    "LinkedIn":             "#0A66C2",
    "Akamai":               "#009BDE",
    "Google DNS":           "#4285F4",
    "Cloudflare DNS":       "#F48120",
    "GVT/Vivo Brasil":      "#8B0000",
    "Outros / Desconhecido":"#484f58",
}


def _render_blocked_services(db: DatabaseManager, days: int) -> None:
    from ui.components.theme import fmt_bytes

    st.markdown(
        section_header(
            "Serviços Bloqueados",
            f"Identificação de destinos por faixa de IP — últimos {days} dias",
            "🌐",
        ),
        unsafe_allow_html=True,
    )

    svc_df    = _load_blocked_services(db, days)
    dev_df    = _load_blocked_by_device(db, days)
    dpi_df    = _load_dpi_summary(db, days)
    has_dpi   = not dpi_df.empty

    if svc_df.empty:
        st.info("Nenhum bloqueio de conteúdo no período.")
        return

    # ── KPIs rápidos ──────────────────────────────────────────────────
    total_blocks = int(svc_df["blocks"].sum())
    top_svc      = svc_df.iloc[0]["service"] if not svc_df.empty else "—"
    top_blocks   = int(svc_df.iloc[0]["blocks"]) if not svc_df.empty else 0
    n_services   = len(svc_df[svc_df["service"] != "Outros"])

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown(
            metric_card("Total de Bloqueios", format_number(total_blocks),
                        f"conteúdo filtrado / {days}d", "🚫", "#ff7b72"),
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            metric_card("Serviço mais bloqueado", top_svc,
                        f"{format_number(top_blocks)} tentativas", "📌", "#ffa657"),
            unsafe_allow_html=True,
        )
    with c3:
        dpi_label = "Acumulando dados..." if not has_dpi else f"{len(dpi_df)} apps rastreados"
        dpi_color = "#4b5563" if not has_dpi else "#3fb950"
        st.markdown(
            metric_card("DPI — Aplicações", dpi_label,
                        "Deep Packet Inspection", "🔬", dpi_color),
            unsafe_allow_html=True,
        )

    # ── Gráficos: serviços + por dispositivo ──────────────────────────
    col_pie, col_dev = st.columns([1, 1])

    with col_pie:
        st.markdown(
            "<p style='color:#8b949e; font-size:12px; margin-bottom:4px;'>Bloqueios por serviço</p>",
            unsafe_allow_html=True,
        )
        colors = [_SVC_COLORS.get(s, "#484f58") for s in svc_df["service"]]
        fig_pie = go.Figure(go.Pie(
            labels=svc_df["service"],
            values=svc_df["blocks"],
            marker_colors=colors,
            hole=0.45,
            textinfo="percent+label",
            textfont={"size": 11, "color": "#e6edf3"},
            hovertemplate="<b>%{label}</b><br>%{value} bloqueios (%{percent})<extra></extra>",
            sort=True,
        ))
        layout_pie = plotly_dark_layout()
        layout_pie.update({
            "height": 320,
            "margin": {"t": 10, "b": 10, "l": 10, "r": 10},
            "showlegend": False,
        })
        fig_pie.update_layout(**layout_pie)
        st.plotly_chart(fig_pie, use_container_width=True)

    with col_dev:
        st.markdown(
            "<p style='color:#8b949e; font-size:12px; margin-bottom:4px;'>Top tentativas por dispositivo</p>",
            unsafe_allow_html=True,
        )
        if not dev_df.empty:
            # Shorten client names for display
            dev_df = dev_df.copy()
            dev_df["label"] = dev_df.apply(
                lambda r: f"{r['client_name'][:20]} → {r['service'][:18]}", axis=1
            )
            bar_colors = [_SVC_COLORS.get(s, "#484f58") for s in dev_df["service"]]
            fig_dev = go.Figure(go.Bar(
                x=dev_df["blocks"],
                y=dev_df["label"],
                orientation="h",
                marker_color=bar_colors,
                text=dev_df["blocks"].apply(format_number),
                textposition="outside",
                textfont={"color": "#8b949e", "size": 10},
                hovertemplate="<b>%{y}</b><br>%{x} bloqueios<extra></extra>",
            ))
            layout_dev = plotly_dark_layout()
            layout_dev.update({
                "height": 320,
                "xaxis": {"gridcolor": "#21262d", "title": ""},
                "yaxis": {"gridcolor": "#21262d", "tickfont": {"size": 10}},
                "margin": {"t": 10, "b": 10, "l": 10, "r": 60},
            })
            fig_dev.update_layout(**layout_dev)
            st.plotly_chart(fig_dev, use_container_width=True)

    # ── Tabela detalhada por serviço ───────────────────────────────────
    with st.expander("📋 Detalhamento por serviço", expanded=False):
        rows_html = ""
        for _, row in svc_df.iterrows():
            color  = _SVC_COLORS.get(row["service"], "#484f58")
            pct    = row["blocks"] / total_blocks * 100 if total_blocks else 0
            devs      = int(row["devices"])
            is_outros = row["service"] == "Outros / Desconhecido"
            devs_str  = "—" if is_outros else f'{devs} dispositivo{"s" if devs != 1 else ""}'
            rows_html += f"""
<div style="display:flex; justify-content:space-between; align-items:center;
     padding:9px 14px; background:#0d1117; border-radius:8px; margin:3px 0;
     border:1px solid #21262d; border-left:3px solid {color};">
  <div>
    <span style="color:#e6edf3; font-size:13px; font-weight:600;">{row['service']}</span>
    <span style="color:#4b5563; font-size:11px; margin-left:8px;">{row['category']}</span>
  </div>
  <div style="display:flex; gap:20px; align-items:center;">
    <span style="color:#8b949e; font-size:11px;">{devs_str}</span>
    <span style="color:{color}; font-size:13px; font-weight:700;">{format_number(int(row['blocks']))}</span>
    <span style="color:#4b5563; font-size:11px; width:38px; text-align:right;">{pct:.1f}%</span>
  </div>
</div>"""
        st.markdown(rows_html, unsafe_allow_html=True)

    # ── DPI — mostrar quando disponível, nota quando vazio ─────────────
    st.markdown(
        "<p style='color:#8b949e; font-size:12px; margin-top:16px; margin-bottom:4px;'>"
        "🔬 DPI — Aplicações por tráfego</p>",
        unsafe_allow_html=True,
    )
    if not has_dpi:
        st.markdown(
            """<div style="padding:14px 18px; background:#0d1117; border:1px solid #21262d;
                 border-left:3px solid #4b5563; border-radius:8px; color:#4b5563; font-size:12px;">
              ⏳ O DPI foi ativado recentemente e ainda está acumulando dados.<br>
              Em alguns dias aparecerão os nomes exatos dos aplicativos (ex: Facebook, YouTube, Netflix)
              com volume de tráfego por dispositivo.
            </div>""",
            unsafe_allow_html=True,
        )
    else:
        dpi_display = dpi_df.copy()
        dpi_display["Total"] = dpi_display["total_bytes"].apply(fmt_bytes)
        dpi_display = dpi_display.rename(columns={
            "application": "Aplicação",
            "category":    "Categoria",
            "devices":     "Dispositivos",
        })[["Aplicação", "Categoria", "Total", "Dispositivos"]]
        st.dataframe(dpi_display, use_container_width=True, hide_index=True)


def render(db: DatabaseManager) -> None:
    st.markdown(
        """<div style="color:#e6edf3; font-size:22px; font-weight:700;
             padding-bottom:16px; border-bottom:1px solid #21262d; margin-bottom:4px;">
             🛡️ Segurança & Ameaças</div>""",
        unsafe_allow_html=True,
    )

    # Janela de análise
    col_days, _ = st.columns([1, 3])
    with col_days:
        days = st.selectbox(
            "Janela de análise",
            [1, 3, 7, 14, 30], index=2,
            format_func=lambda x: f"Últimos {x} dias",
        )

    # Banner de alerta para suspeitos
    sus_df = _load_suspicious(db)
    if not sus_df.empty:
        st.markdown(
            alert_card(
                f"{len(sus_df)} dispositivo(s) marcado(s) como SUSPEITO",
                "Detectados por burst de bloqueios automáticos. Verifique a seção abaixo.",
                "critical",
            ),
            unsafe_allow_html=True,
        )

    # ------------------------------------------------------------------
    # KPI cards
    # ------------------------------------------------------------------
    block_df  = _load_block_timeline(db, days)
    threat_df = _load_threats(db, days)

    n_blocks  = len(block_df)
    n_threats = len(threat_df)
    n_crit    = int((threat_df["severity"] == "critical").sum()) if not threat_df.empty else 0
    n_sus     = len(sus_df)

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(metric_card("Bloqueios", str(n_blocks), f"Últimos {days} dias", "🚫", "#ff7b72"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("Ameaças IPS", str(n_threats), f"Últimos {days} dias", "⚠️", "#ffa657"), unsafe_allow_html=True)
    with c3:
        st.markdown(metric_card("Críticos", str(n_crit), "Severidade crítica", "🔴", "#ff7b72"), unsafe_allow_html=True)
    with c4:
        st.markdown(metric_card("Suspeitos", str(n_sus), "Dispositivos marcados", "🔍", "#e3b341"), unsafe_allow_html=True)

    st.divider()

    # ------------------------------------------------------------------
    # Timeline de bloqueios + ameaças
    # ------------------------------------------------------------------
    st.markdown(section_header("Timeline de Eventos", f"Últimos {days} dias por hora", "📈"), unsafe_allow_html=True)

    if block_df.empty and threat_df.empty:
        st.info("Nenhum evento de segurança no período selecionado.")
    else:
        def _hourly(df: pd.DataFrame, ts_col: str) -> pd.Series:
            if df.empty:
                return pd.Series(dtype=int)
            tmp = pd.to_datetime(df[ts_col]).dt.floor("h")
            return tmp.value_counts().sort_index()

        blocks_h  = _hourly(block_df,  "timestamp")
        threats_h = _hourly(threat_df, "timestamp")

        fig = go.Figure()
        if not blocks_h.empty:
            fig.add_trace(go.Bar(
                x=blocks_h.index, y=blocks_h.values,
                name="Bloqueios", marker_color="#58a6ff", opacity=0.85,
                hovertemplate="<b>%{x|%d/%m %H:%M}</b><br>Bloqueios: %{y}<extra></extra>",
            ))
        if not threats_h.empty:
            fig.add_trace(go.Bar(
                x=threats_h.index, y=threats_h.values,
                name="Ameaças IPS", marker_color="#ff7b72", opacity=0.85,
                hovertemplate="<b>%{x|%d/%m %H:%M}</b><br>Ameaças: %{y}<extra></extra>",
            ))
        layout = plotly_dark_layout()
        layout.update({
            "barmode": "group",
            "height":  300,
            "xaxis":   {"gridcolor": "#21262d", "zerolinecolor": "#21262d"},
            "yaxis":   {"title": "Eventos", "gridcolor": "#21262d", "zerolinecolor": "#21262d"},
            "legend":  {"orientation": "h", "y": 1.08},
            "margin":  {"t": 30, "b": 30, "l": 40, "r": 20},
        })
        fig.update_layout(**layout)
        st.plotly_chart(fig, use_container_width=True)

    st.divider()

    # ------------------------------------------------------------------
    # Top 10 infratores
    # ------------------------------------------------------------------
    st.markdown(section_header("Top 10 Infratores", f"Dispositivos com mais bloqueios nos últimos {days} dias", "🏆"), unsafe_allow_html=True)

    viol_df = _load_top_violators(db, days)
    if viol_df.empty:
        st.info("Nenhum bloqueio registrado no período.")
    else:
        for i, (_, row) in enumerate(viol_df.iterrows()):
            mac   = row.get("mac") or "—"
            name  = row.get("name") or mac
            ip    = row.get("ip") or "—"
            cnt   = int(row.get("total_blocks") or 0)
            last  = row.get("last_seen")
            last_str = format_datetime(last) if last else "—"
            bar_pct  = min(100, int(cnt / max(viol_df["total_blocks"]) * 100))
            rank_color = "#ff7b72" if i == 0 else ("#ffa657" if i < 3 else "#4b5563")
            st.markdown(f"""
<div style="display:flex; align-items:center; gap:12px; padding:10px 14px;
     background:#161b22; border:1px solid #21262d; border-left:3px solid {rank_color};
     border-radius:8px; margin:4px 0;">
  <div style="color:{rank_color}; font-size:16px; font-weight:800; width:28px; text-align:center;">#{i+1}</div>
  <div style="flex:1; min-width:0;">
    <div style="display:flex; justify-content:space-between; margin-bottom:4px;">
      <span style="color:#e6edf3; font-size:13px; font-weight:600;">{name}</span>
      <span style="color:{rank_color}; font-size:14px; font-weight:700;">{format_number(cnt)}</span>
    </div>
    <div style="display:flex; gap:12px; margin-bottom:6px;">
      <span style="color:#4b5563; font-size:11px; font-family:monospace;">{mac}</span>
      <span style="color:#6b7280; font-size:11px;">📍 {ip}</span>
      <span style="color:#4b5563; font-size:11px;">⏱ {last_str}</span>
    </div>
    <div style="background:#21262d; border-radius:3px; height:4px; overflow:hidden;">
      <div style="width:{bar_pct}%; background:{rank_color}; height:100%; border-radius:3px;"></div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)

    st.divider()

    # ------------------------------------------------------------------
    # Bloqueios recentes — tabela detalhada
    # ------------------------------------------------------------------
    st.markdown(section_header("Bloqueios Recentes", "Últimos 100 eventos de firewall", "📋"), unsafe_allow_html=True)

    recent_df = _load_recent_blocks(db)
    if not recent_df.empty:
        display_rb = recent_df.copy()
        display_rb["Data/Hora"]   = pd.to_datetime(display_rb["timestamp"], errors="coerce").apply(
            lambda d: format_datetime(d, show_seconds=True) if pd.notna(d) else "—"
        )
        display_rb["Dispositivo"] = display_rb["client_name"].fillna(display_rb["client_mac"]).fillna("—")
        display_rb["Destino"]     = display_rb["destination"].fillna("—")
        display_rb["Regra"]       = display_rb["rule_name"].fillna("—")
        display_rb["Tipo"]        = display_rb["rule_type"].fillna("—").apply(
            lambda t: "🔒 Firewall" if "firewall" in str(t).lower() else "🚦 Traffic"
        )
        display_rb["Categoria"]   = display_rb["category"].fillna("—")

        # Separador por tipo de regra
        tab_fw, tab_tr = st.tabs(["🔒 Regras de Firewall", "🚦 Traffic Rules"])
        fw_df = display_rb[display_rb["Tipo"].str.contains("Firewall")]
        tr_df = display_rb[display_rb["Tipo"].str.contains("Traffic")]

        for tab, df_sub in [(tab_fw, fw_df), (tab_tr, tr_df)]:
            with tab:
                if df_sub.empty:
                    st.info("Nenhum evento neste tipo.")
                else:
                    st.dataframe(
                        df_sub[["Data/Hora", "Dispositivo", "Destino", "Regra", "Categoria"]],
                        use_container_width=True, hide_index=True,
                    )
    else:
        st.info("Nenhum bloqueio registrado.")

    st.divider()

    # ------------------------------------------------------------------
    # Bloqueios por categoria
    # ------------------------------------------------------------------
    st.markdown(section_header("Bloqueios por Categoria", f"Últimos {days} dias", "🗂️"), unsafe_allow_html=True)

    cat_df = _load_blocks_by_category(db, days)
    if not cat_df.empty:
        total_cat = cat_df["count"].sum()
        fig_cat = go.Figure(go.Bar(
            x=cat_df["count"],
            y=cat_df["category"].fillna("Sem categoria"),
            orientation="h",
            marker_color="#58a6ff",
            text=[f"{v} ({v/total_cat*100:.0f}%)" for v in cat_df["count"]],
            textposition="outside",
            hovertemplate="<b>%{y}</b><br>%{x} bloqueios<extra></extra>",
        ))
        layout_cat = plotly_dark_layout()
        layout_cat.update({
            "height": max(200, len(cat_df) * 30),
            "xaxis": {"gridcolor": "#21262d", "title": "Bloqueios"},
            "yaxis": {"gridcolor": "#21262d", "tickfont": {"size": 11}},
            "margin": {"t": 20, "b": 20, "l": 140, "r": 80},
        })
        fig_cat.update_layout(**layout_cat)
        st.plotly_chart(fig_cat, use_container_width=True)
    else:
        st.info("Sem dados de categoria no período.")

    st.divider()

    # ------------------------------------------------------------------
    # Serviços bloqueados — IP→serviço + DPI
    # ------------------------------------------------------------------
    _render_blocked_services(db, days)

    st.divider()

    # ------------------------------------------------------------------
    # Distribuição por severidade
    # ------------------------------------------------------------------
    st.markdown(section_header("Distribuição por Severidade — Ameaças IPS", "", "🎯"), unsafe_allow_html=True)

    if not threat_df.empty:
        sev_order  = ["critical", "high", "medium", "low"]
        sev_counts = threat_df.groupby("severity").size().reindex(sev_order).dropna().astype(int)

        col_bars, col_detail = st.columns([2, 1])
        with col_bars:
            fig2 = go.Figure()
            for sev, count in sev_counts.items():
                color = _SEV_COLOR.get(sev, "#484f58")
                fig2.add_trace(go.Bar(
                    x=[sev.capitalize()], y=[count],
                    name=sev.capitalize(),
                    marker_color=color,
                    text=[str(count)], textposition="outside",
                    textfont={"color": color, "size": 14, "family": "Inter"},
                    hovertemplate=f"<b>{sev.capitalize()}</b><br>{count} ameaças<extra></extra>",
                ))
            layout2 = plotly_dark_layout()
            layout2.update({
                "showlegend": False,
                "height": 260,
                "xaxis": {"gridcolor": "#21262d", "zerolinecolor": "#21262d"},
                "yaxis": {"gridcolor": "#21262d", "zerolinecolor": "#21262d"},
                "margin": {"t": 20, "b": 30, "l": 20, "r": 20},
            })
            fig2.update_layout(**layout2)
            st.plotly_chart(fig2, use_container_width=True)

        with col_detail:
            rows_html = ""
            total_threats = sev_counts.sum()
            for sev, count in sev_counts.items():
                color = _SEV_COLOR.get(sev, "#484f58")
                emoji = _SEV_EMOJI.get(sev, "❓")
                pct   = count / total_threats * 100 if total_threats > 0 else 0
                rows_html += f"""
<div style="display:flex; justify-content:space-between; align-items:center;
     padding:10px 14px; background:#161b22; border:1px solid #21262d;
     border-left:3px solid {color}; border-radius:8px; margin:4px 0;">
  <span style="color:{color}; font-size:13px; font-weight:600;">{emoji} {sev.capitalize()}</span>
  <div style="text-align:right;">
    <span style="color:#e6edf3; font-size:16px; font-weight:700;">{count}</span>
    <span style="color:#4b5563; font-size:11px; margin-left:4px;">({pct:.0f}%)</span>
  </div>
</div>
"""
            st.markdown(rows_html, unsafe_allow_html=True)
    else:
        st.info("Nenhuma ameaça IPS/IDS registrada no período.")

    st.divider()

    # ------------------------------------------------------------------
    # Eventos recentes
    # ------------------------------------------------------------------
    st.markdown(section_header("Últimos Eventos de Ameaça", "", "📋"), unsafe_allow_html=True)

    top_df = _load_top_threats(db, days)
    if not top_df.empty:
        display = top_df.copy()
        display.insert(0, "Nível", display["severity"].map(lambda s: _SEV_EMOJI.get(s, "❓")))
        st.dataframe(
            display.rename(columns={
                "timestamp":   "Hora",
                "client_name": "Origem",
                "threat_type": "Tipo de Ameaça",
                "severity":    "Severidade",
                "description": "Descrição",
                "action":      "Ação",
            }),
            use_container_width=True,
            hide_index=True,
            column_config={
                "Nível":         st.column_config.TextColumn("", width="small"),
                "Hora":          st.column_config.TextColumn("Hora", width="medium"),
                "Severidade":    st.column_config.TextColumn("Severidade", width="small"),
            },
        )
    else:
        st.info("Nenhum evento de ameaça no período.")

    st.divider()

    # ------------------------------------------------------------------
    # Dispositivos suspeitos
    # ------------------------------------------------------------------
    st.markdown(section_header("Dispositivos Suspeitos", "Burst de bloqueios detectado pelo motor de auditoria", "🔍"), unsafe_allow_html=True)

    if sus_df.empty:
        st.markdown(
            '<div style="background:rgba(63,185,80,0.08); border:1px solid #3fb950; border-radius:10px; padding:14px 18px; color:#3fb950; font-size:13px; font-weight:600;">✅ Nenhum dispositivo suspeito detectado.</div>',
            unsafe_allow_html=True,
        )
    else:
        for _, row in sus_df.iterrows():
            ip_s    = row.get("ip") or "IP desconhecido"
            mac_s   = row.get("mac") or "—"
            name_s  = row.get("name") or mac_s
            blocks  = row.get("total_blocks") or 0
            reason  = row.get("reason") or "—"
            last_s  = str(row.get("last_seen") or "—")

            st.markdown(f"""
<div style="background:linear-gradient(135deg,#1a0d0d,#1f1318);
     border:1px solid #ff7b72; border-left:4px solid #ff7b72;
     border-radius:12px; padding:16px 20px; margin:6px 0;
     box-shadow:0 4px 16px rgba(255,123,114,0.1);">
  <div style="display:flex; justify-content:space-between; align-items:flex-start;">
    <div style="flex:1;">
      <div style="color:#ff7b72; font-size:15px; font-weight:700; margin-bottom:6px;">
        🔴 {name_s}
      </div>
      <div style="display:flex; gap:16px; margin-bottom:8px;">
        <span style="background:#21262d; color:#94a3b8; border-radius:6px;
               padding:3px 10px; font-size:11px; font-family:monospace;">{mac_s}</span>
        <span style="color:#6b7280; font-size:12px;">📍 {ip_s}</span>
      </div>
      <div style="color:#94a3b8; font-size:12px; background:#0d1117;
           border-radius:6px; padding:8px 12px; border-left:2px solid #ff7b72;">
        <b style="color:#ffa657;">Motivo:</b> {reason}
      </div>
      <div style="color:#4b5563; font-size:11px; margin-top:6px;">⏱ Último acesso: {last_s}</div>
    </div>
    <div style="text-align:center; margin-left:20px; flex-shrink:0;">
      <div style="color:#ff7b72; font-size:36px; font-weight:800; line-height:1;">{blocks}</div>
      <div style="color:#6b7280; font-size:11px;">bloqueios</div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)

    st.divider()

    # ------------------------------------------------------------------
    # Rogue APs
    # ------------------------------------------------------------------
    st.markdown(section_header("APs Vizinhos / Rogues", "Detectados pelos APs gerenciados", "📡"), unsafe_allow_html=True)

    rogue_df = _load_rogue_aps(db)
    if rogue_df.empty:
        st.markdown(
            '<div style="background:rgba(63,185,80,0.08); border:1px solid #3fb950; border-radius:10px; padding:14px 18px; color:#3fb950; font-size:13px; font-weight:600;">✅ Nenhum AP rogue/vizinho registrado.</div>',
            unsafe_allow_html=True,
        )
    else:
        n_rogue    = int(rogue_df["is_rogue"].sum()) if "is_rogue" in rogue_df.columns else 0
        n_neighbor = len(rogue_df) - n_rogue
        c1, c2 = st.columns(2)
        with c1:
            st.markdown(metric_card("APs Rogues", str(n_rogue), "Marcados como rogue", "⚠️", "#ff7b72"), unsafe_allow_html=True)
        with c2:
            st.markdown(metric_card("APs Vizinhos", str(n_neighbor), "Redes adjacentes detectadas", "📡", "#ffa657"), unsafe_allow_html=True)

        display = rogue_df.copy()
        display["Tipo"]        = display["is_rogue"].apply(lambda v: "⚠️ Rogue" if v else "👁 Vizinho")
        display["Sinal"]       = display["signal"].apply(lambda s: f"{s} dBm" if s is not None else "—")
        display["1ª Detecção"] = (
            pd.to_datetime(display["first_seen"], errors="coerce")
            .dt.tz_localize("UTC").dt.tz_convert("America/Fortaleza")
            .dt.strftime("%d/%m %H:%M")
        )
        display["Última Vez"] = (
            pd.to_datetime(display["last_seen"], errors="coerce")
            .dt.tz_localize("UTC").dt.tz_convert("America/Fortaleza")
            .dt.strftime("%d/%m %H:%M")
        )

        st.dataframe(
            display[["Tipo", "ssid", "bssid", "channel", "Sinal", "security", "1ª Detecção", "Última Vez"]].rename(columns={
                "ssid": "SSID", "bssid": "BSSID", "channel": "Canal", "security": "Segurança",
            }),
            use_container_width=True,
            hide_index=True,
        )
