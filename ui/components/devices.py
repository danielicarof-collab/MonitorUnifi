"""
Dispositivos — inventário online, histórico e classificação.
"""
from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from ui.components.theme import (
    DEVICE_COLORS, DEVICE_ICONS,
    fmt_bytes_rate, fmt_uptime, signal_bar,
    metric_card, plotly_dark_layout, section_header, format_datetime,
)

PAGE_SIZE = 25


# ------------------------------------------------------------------
# Loaders
# ------------------------------------------------------------------

@st.cache_data(ttl=30, show_spinner=False)
def _load_online(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_latest_client_snapshots(cutoff_minutes=10)


@st.cache_data(ttl=60, show_spinner=False)
def _load_all(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_all_clients()


@st.cache_data(ttl=60, show_spinner=False)
def _load_type_counts(_db: DatabaseManager) -> pd.DataFrame:
    return _db.get_device_type_counts()


# ------------------------------------------------------------------
# Card de dispositivo online
# ------------------------------------------------------------------

def _device_card(row: pd.Series) -> str:
    dtype   = row.get("device_type") or "unknown"
    icon    = DEVICE_ICONS.get(dtype, "❓")
    color   = DEVICE_COLORS.get(dtype, "#484f58")
    name    = row.get("name") or row.get("mac") or "Desconhecido"
    ip      = row.get("ip") or "—"
    is_wired= bool(row.get("is_wired"))
    band    = "Cabeado 🔌" if is_wired else (row.get("radio_band") or "Wi-Fi")
    essid   = row.get("essid") or ""
    signal  = row.get("signal")
    sat     = row.get("satisfaction")
    rx      = fmt_bytes_rate(row.get("rx_bytes_rate"))
    tx      = fmt_bytes_rate(row.get("tx_bytes_rate"))
    upt     = fmt_uptime(row.get("uptime_sec"))

    # Sinal
    if is_wired:
        sig_html = '<span style="color:#3fb950;">🔌 Cabeado</span>'
    elif signal is not None:
        if signal >= -50:
            sig_color, sig_label = "#3fb950", "Excelente"
        elif signal >= -65:
            sig_color, sig_label = "#58a6ff", "Bom"
        elif signal >= -80:
            sig_color, sig_label = "#ffa657", "Regular"
        else:
            sig_color, sig_label = "#ff7b72", "Fraco"
        sig_html = f'<span style="color:{sig_color};">{signal} dBm — {sig_label}</span>'
    else:
        sig_html = '<span style="color:#4b5563;">—</span>'

    # Satisfação
    if sat is not None:
        sat_color = "#3fb950" if sat >= 80 else ("#ffa657" if sat >= 60 else "#ff7b72")
        sat_html  = f'<span style="color:{sat_color}; font-weight:700;">{sat}%</span>'
    else:
        sat_html = '<span style="color:#4b5563;">—</span>'

    essid_html = f'<div style="color:#4b5563; font-size:11px; margin-top:2px;">📶 {essid}</div>' if essid else ""

    return f"""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-left:3px solid {color};
     border-radius:12px; padding:14px 16px; margin:4px 0;
     transition:transform 0.15s ease;"
     onmouseover="this.style.transform='translateY(-1px)'"
     onmouseout="this.style.transform='translateY(0)'">
  <div style="display:flex; justify-content:space-between; align-items:flex-start;">
    <div style="flex:1; min-width:0;">
      <div style="display:flex; align-items:center; gap:8px; margin-bottom:4px;">
        <span style="font-size:18px;">{icon}</span>
        <div>
          <div style="color:#e6edf3; font-size:14px; font-weight:700;
               white-space:nowrap; overflow:hidden; text-overflow:ellipsis;
               max-width:160px;" title="{name}">{name}</div>
          <div style="color:#4b5563; font-size:11px;">{dtype.capitalize()} · {ip}</div>
        </div>
      </div>
      {essid_html}
    </div>
    <div style="text-align:right; flex-shrink:0; margin-left:8px;">
      <div style="font-size:11px; margin-bottom:2px;">{sig_html}</div>
      <div style="color:#6b7280; font-size:11px;">Satisfação: {sat_html}</div>
    </div>
  </div>
  <div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:6px; margin-top:10px;">
    <div style="background:#0d1117; border-radius:6px; padding:6px 8px; text-align:center;">
      <div style="color:#4b5563; font-size:9px; text-transform:uppercase;">Rede</div>
      <div style="color:#8b949e; font-size:11px; font-weight:600; margin-top:1px;">{band}</div>
    </div>
    <div style="background:#0d1117; border-radius:6px; padding:6px 8px; text-align:center;">
      <div style="color:#4b5563; font-size:9px; text-transform:uppercase;">⬇ Download</div>
      <div style="color:#58a6ff; font-size:11px; font-weight:600; margin-top:1px;">{rx}</div>
    </div>
    <div style="background:#0d1117; border-radius:6px; padding:6px 8px; text-align:center;">
      <div style="color:#4b5563; font-size:9px; text-transform:uppercase;">⬆ Upload</div>
      <div style="color:#3fb950; font-size:11px; font-weight:600; margin-top:1px;">{tx}</div>
    </div>
  </div>
  <div style="color:#4b5563; font-size:10px; margin-top:6px;">⏱ {upt}</div>
</div>
"""


# ------------------------------------------------------------------
# Aba Online Agora
# ------------------------------------------------------------------

def _render_online_tab(snap_df: pd.DataFrame) -> None:
    if snap_df.empty:
        st.info("Nenhum snapshot disponível. Execute `python run.py collect-once` para iniciar.")
        return

    df = snap_df.copy()

    # Métricas de sinal
    wired    = df["is_wired"].sum() if "is_wired" in df.columns else 0
    wireless = df[~df["is_wired"].astype(bool)] if "is_wired" in df.columns else df
    sig      = wireless["signal"].dropna() if not wireless.empty else pd.Series([], dtype=float)

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        st.markdown(metric_card("Online", str(len(df)), "Dispositivos ativos", "📡", "#3fb950"), unsafe_allow_html=True)
    with c2:
        st.markdown(metric_card("🔌 Cabeados", str(int(wired)), "Wired", "🔌", "#a5d6ff"), unsafe_allow_html=True)
    with c3:
        excellent = int((sig >= -50).sum())
        st.markdown(metric_card("🟢 Excelente", str(excellent), "RSSI ≥ -50 dBm", "📶", "#3fb950"), unsafe_allow_html=True)
    with c4:
        good = int(((sig >= -65) & (sig < -50)).sum())
        st.markdown(metric_card("🔵 Bom", str(good), "-65 a -50 dBm", "📶", "#58a6ff"), unsafe_allow_html=True)
    with c5:
        weak = int((sig < -65).sum())
        st.markdown(metric_card("🟠 Regular/Fraco", str(weak), "< -65 dBm", "📶", "#ffa657"), unsafe_allow_html=True)

    st.divider()

    # Grade de cards
    st.markdown(f'<div style="color:#8b949e; font-size:12px; margin-bottom:8px;">{len(df)} dispositivos ativos nos últimos 10 min</div>', unsafe_allow_html=True)

    # Mostrar cards em grade de 3 colunas
    cols_per_row = 3
    rows = [df.iloc[i:i+cols_per_row] for i in range(0, len(df), cols_per_row)]
    for row_slice in rows:
        cols = st.columns(cols_per_row)
        for col, (_, dev_row) in zip(cols, row_slice.iterrows()):
            with col:
                st.markdown(_device_card(dev_row), unsafe_allow_html=True)


# ------------------------------------------------------------------
# Aba Todos os Dispositivos
# ------------------------------------------------------------------

def _render_all_tab(all_df: pd.DataFrame) -> None:
    if all_df.empty:
        st.info("Nenhum dispositivo cadastrado ainda.")
        return

    df = all_df.copy()

    # Filtros em linha
    col_search, col_type, col_sort, col_sus = st.columns([3, 2, 2, 1])
    with col_search:
        search = st.text_input("🔍 Buscar por nome, MAC, IP ou vendor", "", key="dev_search")
    with col_type:
        types = ["Todos"] + sorted(df["device_type"].dropna().unique().tolist())
        tipo  = st.selectbox("Filtrar por tipo", types, key="dev_type")
    with col_sort:
        sort_opts = {
            "Último acesso": ("last_seen", False),
            "Nome A→Z":      ("name", True),
            "Mais bloqueios": ("total_blocks", False),
            "Mais recentes":  ("first_seen", False),
        }
        sort_label = st.selectbox("Ordenar por", list(sort_opts.keys()), key="dev_sort")
        sort_col, sort_asc = sort_opts[sort_label]
    with col_sus:
        only_sus = st.checkbox("Suspeitos", key="dev_sus")

    # Aplicar filtros
    if search:
        mask = (
            df["name"].str.contains(search, case=False, na=False) |
            df["mac"].str.contains(search, case=False, na=False) |
            df["ip"].str.contains(search, case=False, na=False) |
            df["vendor"].str.contains(search, case=False, na=False)
        )
        df = df[mask]
    if tipo != "Todos":
        df = df[df["device_type"] == tipo]
    if only_sus:
        df = df[df["is_suspicious"] == True]

    # Ordenar
    if sort_col in df.columns:
        df = df.sort_values(sort_col, ascending=sort_asc, na_position="last")

    total_filtered = len(df)

    # Colunas de exibição
    df["Tipo"]          = df["device_type"].apply(lambda t: f"{DEVICE_ICONS.get(t or 'unknown','❓')} {(t or 'Desconhecido').capitalize()}")
    df["Nome"]          = df["name"].fillna(df["mac"])
    df["IP"]            = df["ip"].fillna("—")
    df["Vendor"]        = df["vendor"].fillna("—")
    df["OS / Família"]  = df.apply(lambda r: r.get("os_name") or r.get("dev_family") or "—", axis=1)
    df["Bloqueios"]     = df["total_blocks"].fillna(0).astype(int)
    df["Suspeito"]      = df["is_suspicious"].apply(lambda v: "⚠️ Sim" if v else "—")
    df["Último Acesso"] = (
        pd.to_datetime(df["last_seen"], errors="coerce")
        .dt.tz_localize("UTC").dt.tz_convert("America/Fortaleza")
        .dt.strftime("%d/%m/%Y %H:%M")
    )

    # Paginação
    total_pages = max(1, (total_filtered + PAGE_SIZE - 1) // PAGE_SIZE)
    if "dev_page" not in st.session_state or st.session_state.get("_dev_filter_changed"):
        st.session_state["dev_page"] = 1

    col_info, col_nav = st.columns([3, 1])
    with col_info:
        st.caption(f"**{total_filtered}** dispositivos de {len(all_df)} cadastrados — página **{st.session_state['dev_page']}** de **{total_pages}**")
    with col_nav:
        pg_cols = st.columns(3)
        with pg_cols[0]:
            if st.button("◀ Anterior", key="dev_prev", disabled=st.session_state["dev_page"] <= 1):
                st.session_state["dev_page"] -= 1
        with pg_cols[1]:
            st.markdown(
                f'<div style="text-align:center; color:#8b949e; font-size:12px; padding-top:6px;">'
                f'{st.session_state["dev_page"]}/{total_pages}</div>',
                unsafe_allow_html=True,
            )
        with pg_cols[2]:
            if st.button("Próxima ▶", key="dev_next", disabled=st.session_state["dev_page"] >= total_pages):
                st.session_state["dev_page"] += 1

    page    = st.session_state["dev_page"]
    start   = (page - 1) * PAGE_SIZE
    end     = start + PAGE_SIZE
    page_df = df.iloc[start:end]

    st.dataframe(
        page_df[["Tipo", "Nome", "mac", "IP", "Vendor", "OS / Família", "Bloqueios", "Suspeito", "Último Acesso"]].rename(columns={"mac": "MAC"}),
        use_container_width=True,
        hide_index=True,
        column_config={
            "Bloqueios": st.column_config.NumberColumn("Bloqueios", format="%d", width="small"),
            "Suspeito":  st.column_config.TextColumn("⚠️", width="small"),
            "IP":        st.column_config.TextColumn("IP", width="small"),
        },
    )


# ------------------------------------------------------------------
# Aba Classificação
# ------------------------------------------------------------------

def _render_classification_tab(type_df: pd.DataFrame, all_df: pd.DataFrame) -> None:
    if type_df.empty:
        st.info("Sem dados de classificação.")
        return

    df     = type_df.copy()
    df["device_type"] = df["device_type"].fillna("unknown")
    labels = df["device_type"].tolist()
    values = df["count"].tolist()
    colors = [DEVICE_COLORS.get(lbl, "#484f58") for lbl in labels]
    icons  = [DEVICE_ICONS.get(lbl, "❓") for lbl in labels]
    disp   = [f"{icons[i]} {lbl.capitalize()}" for i, lbl in enumerate(labels)]
    total  = sum(values)

    col_chart, col_info = st.columns([1, 1])

    with col_chart:
        fig = go.Figure(go.Pie(
            labels        = disp, values=values, hole=0.58,
            marker_colors = colors,
            textinfo      = "percent",
            textposition  = "inside",
            insidetextorientation="radial",
            hovertemplate = "<b>%{label}</b><br>%{value} dispositivos (%{percent})<extra></extra>",
        ))
        fig.add_annotation(
            text=f"<b>{total}</b><br><span style='font-size:11px'>dispositivos</span>",
            x=0.5, y=0.5, showarrow=False,
            font=dict(size=18, color="#e6edf3"),
        )
        layout = plotly_dark_layout()
        layout.update({
            "title": {"text": "Distribuição por Tipo", "font": {"size": 14}},
            "showlegend": False,
            "height": 340,
            "margin": {"t": 50, "b": 10, "l": 10, "r": 10},
        })
        fig.update_layout(**layout)
        st.plotly_chart(fig, use_container_width=True)

    with col_info:
        # Tabela com barras de progresso como texto
        rows_html = ""
        for i, (lbl, val) in enumerate(zip(labels, values)):
            pct   = val / total * 100 if total > 0 else 0
            color = colors[i]
            icon  = icons[i]
            bar_w = int(pct)
            rows_html += f"""
<div style="display:flex; align-items:center; gap:10px; padding:8px 0;
     border-bottom:1px solid #21262d;">
  <div style="font-size:18px; width:24px;">{icon}</div>
  <div style="flex:1; min-width:0;">
    <div style="display:flex; justify-content:space-between; margin-bottom:4px;">
      <span style="color:#e6edf3; font-size:12px; font-weight:600;">{lbl.capitalize()}</span>
      <span style="color:#8b949e; font-size:11px;">{val} ({pct:.1f}%)</span>
    </div>
    <div style="background:#21262d; border-radius:3px; height:5px; overflow:hidden;">
      <div style="width:{bar_w}%; background:{color}; height:100%; border-radius:3px;"></div>
    </div>
  </div>
</div>
"""
        st.markdown(rows_html, unsafe_allow_html=True)

    # Cobertura
    if not all_df.empty:
        unk = int(all_df["device_type"].isna().sum() + all_df["device_type"].isin(["unknown", ""]).sum())
        known = len(all_df) - unk
        pct_k = known / len(all_df) * 100 if len(all_df) > 0 else 0
        color = "#3fb950" if pct_k >= 80 else ("#ffa657" if pct_k >= 60 else "#ff7b72")
        st.divider()
        st.markdown(
            f"""
            <div style="background:#161b22; border:1px solid #21262d; border-radius:10px;
                 padding:14px 18px; display:flex; justify-content:space-between; align-items:center;">
              <div>
                <div style="color:#6b7280; font-size:11px; text-transform:uppercase;">Cobertura de Classificação</div>
                <div style="color:#8b949e; font-size:12px; margin-top:2px;">{known} de {len(all_df)} dispositivos identificados</div>
              </div>
              <div style="color:{color}; font-size:28px; font-weight:800;">{pct_k:.1f}%</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


# ------------------------------------------------------------------
# Render principal
# ------------------------------------------------------------------

def render(db: DatabaseManager) -> None:
    st.markdown(
        """<div style="color:#e6edf3; font-size:22px; font-weight:700;
             padding-bottom:16px; border-bottom:1px solid #21262d; margin-bottom:4px;">
             📡 Inventário de Dispositivos</div>""",
        unsafe_allow_html=True,
    )

    snap_df = _load_online(db)
    all_df  = _load_all(db)
    type_df = _load_type_counts(db)

    online_count = len(snap_df)
    all_count    = len(all_df)

    tab1, tab2, tab3 = st.tabs([
        f"📡 Online Agora ({online_count})",
        f"📋 Todos ({all_count})",
        "🗂️ Classificação",
    ])

    with tab1:
        _render_online_tab(snap_df)

    with tab2:
        _render_all_tab(all_df)

    with tab3:
        _render_classification_tab(type_df, all_df)
