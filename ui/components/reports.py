"""
Relatórios Gerenciais — exportação PDF e CSV.

O PDF inclui:
  - Capa com período e data de geração
  - Resumo executivo (KPIs)
  - Tabela de uptime WAN mensal
  - Top 10 Infratores
  - Top 10 Incidentes de Segurança
"""
from __future__ import annotations

import io
from datetime import datetime
from typing import Any, Dict

import matplotlib
matplotlib.use("Agg")  # non-interactive backend for server rendering
import matplotlib.pyplot as plt
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from fpdf import FPDF

from src.database_manager import DatabaseManager
from ui.components.theme import (
    alert_card, fmt_bytes, metric_card, plotly_dark_layout, section_header,
)


# ------------------------------------------------------------------
# PDF builder
# ------------------------------------------------------------------

class _ReportPDF(FPDF):
    """Custom FPDF subclass with header/footer and helper methods."""

    BRAND_COLOR   = (0,  82, 147)    # Ubiquiti-ish navy blue
    ACCENT_COLOR  = (0, 194, 120)    # green
    WARN_COLOR    = (220,  53,  69)  # red

    def __init__(self, title: str, period: str) -> None:
        super().__init__()
        self._title  = title
        self._period = period
        self.set_auto_page_break(auto=True, margin=15)

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_fill_color(*self.BRAND_COLOR)
        self.rect(0, 0, 210, 12, "F")
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 9)
        self.set_xy(10, 3)
        self.cell(0, 6, f"UniFi Intelligence Hub  |  {self._period}", align="L")
        self.set_xy(-50, 3)
        self.cell(40, 6, f"Pág. {self.page_no()}", align="R")
        self.set_text_color(0, 0, 0)
        self.ln(12)

    def footer(self) -> None:
        if self.page_no() == 1:
            return
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(150, 150, 150)
        self.cell(0, 8, f"Gerado em {datetime.utcnow().strftime('%d/%m/%Y %H:%M')} UTC", align="C")

    # ------------------------------------------------------------------
    # Cover page
    # ------------------------------------------------------------------

    def cover(self) -> None:
        self.add_page()
        # Background band
        self.set_fill_color(*self.BRAND_COLOR)
        self.rect(0, 0, 210, 80, "F")

        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 28)
        self.set_xy(0, 20)
        self.cell(210, 14, "UniFi Intelligence Hub", align="C")

        self.set_font("Helvetica", "", 16)
        self.set_xy(0, 38)
        self.cell(210, 10, "Relatório Gerencial de Rede", align="C")

        self.set_font("Helvetica", "B", 18)
        self.set_xy(0, 56)
        self.cell(210, 10, self._period, align="C")

        self.set_text_color(0, 0, 0)
        self.set_xy(0, 90)
        self.set_font("Helvetica", "", 11)
        self.multi_cell(
            210, 7,
            "Este relatório foi gerado automaticamente pelo UniFi Intelligence Hub.\n"
            "Ele consolida dados históricos coletados via API do UDM-Pro e apresenta\n"
            "métricas de disponibilidade, segurança e comportamento de usuários.",
            align="C",
        )

    # ------------------------------------------------------------------
    # Section heading
    # ------------------------------------------------------------------

    def section_title(self, text: str) -> None:
        self.set_fill_color(*self.BRAND_COLOR)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 12)
        self.cell(0, 9, f"  {text}", fill=True, ln=True)
        self.set_text_color(0, 0, 0)
        self.ln(3)

    # ------------------------------------------------------------------
    # KPI row
    # ------------------------------------------------------------------

    def kpi_row(self, items: list[tuple[str, str]]) -> None:
        col_w = 190 // len(items)
        for label, value in items:
            self.set_fill_color(240, 245, 255)
            self.set_font("Helvetica", "B", 16)
            self.cell(col_w, 14, value, border=1, align="C", fill=True)
        self.ln()
        for label, _ in items:
            self.set_font("Helvetica", "", 8)
            self.cell(col_w, 6, label, align="C")
        self.ln(10)

    # ------------------------------------------------------------------
    # Generic data table
    # ------------------------------------------------------------------

    def data_table(
        self,
        df: pd.DataFrame,
        col_widths: list[int] | None = None,
        max_rows: int = 30,
    ) -> None:
        if df.empty:
            self.set_font("Helvetica", "I", 10)
            self.cell(0, 8, "Nenhum dado disponível.", ln=True)
            return

        cols = list(df.columns)
        widths = col_widths or [190 // len(cols)] * len(cols)

        # Header row
        self.set_fill_color(*self.BRAND_COLOR)
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 8)
        for col, w in zip(cols, widths):
            self.cell(w, 7, str(col)[:22], border=1, align="C", fill=True)
        self.ln()

        # Data rows (alternating background)
        self.set_text_color(0, 0, 0)
        self.set_font("Helvetica", "", 8)
        for i, (_, row) in enumerate(df.head(max_rows).iterrows()):
            fill = i % 2 == 0
            if fill:
                self.set_fill_color(245, 248, 255)
            for val, w in zip(row, widths):
                cell_val = str(val) if pd.notna(val) else "—"
                self.cell(w, 6, cell_val[:25], border=1, fill=fill)
            self.ln()
        self.ln(4)

    # ------------------------------------------------------------------
    # Embedded matplotlib chart
    # ------------------------------------------------------------------

    def embed_chart(self, fig: Any, width_mm: int = 180) -> None:
        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=150, bbox_inches="tight")
        buf.seek(0)
        plt.close(fig)
        x = (210 - width_mm) / 2
        self.image(buf, x=x, w=width_mm)
        self.ln(4)


# ------------------------------------------------------------------
# Public generator function
# ------------------------------------------------------------------

def generate_pdf(
    db: DatabaseManager,
    year: int,
    month: int,
) -> bytes:
    import calendar
    period = f"{calendar.month_name[month]} {year}"
    pdf = _ReportPDF(title="Relatório Gerencial", period=period)

    # Cover
    pdf.cover()

    # -- Page 2: Executive Summary --
    pdf.add_page()
    pdf.section_title("1. Resumo Executivo")

    stats = db.get_summary_stats(days=30)
    wan   = db.get_wan_uptime_stats(year, month)

    uptime_str = f"{wan['uptime_pct']}%" if wan["uptime_pct"] is not None else "N/D"
    pdf.kpi_row([
        ("Disponibilidade WAN",        uptime_str),
        ("Bloqueios (30 dias)",        str(stats["total_blocks"])),
        ("Ameaças IPS/IDS (30 dias)",  str(stats["total_threats"])),
        ("Dispositivos Suspeitos",     str(stats["suspicious_devices"])),
    ])

    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(
        0, 6,
        f"Durante o mês de {period}, a rede registrou {stats['total_blocks']} tentativas de acesso "
        f"bloqueadas oriundas de {stats['unique_violators']} dispositivos distintos. "
        f"O sistema de detecção de ameaças (IPS/IDS) registrou {stats['total_threats']} eventos. "
        f"A disponibilidade do link WAN principal foi de {uptime_str}. "
        f"Há {stats.get('online_devices', 0)} dispositivo(s) online no momento da geração.",
        ln=True,
    )
    pdf.ln(4)

    # -- Device type breakdown --
    try:
        type_df = db.get_device_type_counts()
        if not type_df.empty:
            pdf.section_title("1b. Distribuição de Dispositivos por Tipo")
            type_df_display = type_df.copy()
            type_df_display.columns = ["Tipo de Dispositivo", "Quantidade"]
            type_df_display["Tipo de Dispositivo"] = type_df_display["Tipo de Dispositivo"].fillna("unknown")
            pdf.data_table(type_df_display, col_widths=[95, 95])
    except Exception:
        pass

    # -- WAN Uptime section --
    pdf.section_title("2. Disponibilidade WAN — Mês de Referência")

    uptime_table = pd.DataFrame([{
        "Mês":                    period,
        "Amostras Totais":        wan["total_samples"],
        "Amostras Online":        wan["up_samples"],
        "Disponibilidade (%)":    wan["uptime_pct"] or "N/D",
        "Latência Média (ms)":    wan["avg_latency_ms"] or "N/D",
    }])
    pdf.data_table(uptime_table, col_widths=[38, 35, 35, 42, 40])

    # Uptime gauge chart
    if wan["uptime_pct"] is not None:
        fig_g, ax = plt.subplots(figsize=(4, 2.5))
        ax.barh(["Uptime"], [wan["uptime_pct"]], color="#00cc66")
        ax.barh(["Uptime"], [100 - wan["uptime_pct"]], left=[wan["uptime_pct"]], color="#ffe0e0")
        ax.set_xlim(0, 100)
        ax.set_xlabel("Disponibilidade (%)")
        ax.set_title(f"Uptime WAN — {period}")
        for spine in ax.spines.values():
            spine.set_visible(False)
        pdf.embed_chart(fig_g, width_mm=130)

    # -- Top 10 Violators --
    pdf.add_page()
    pdf.section_title("3. Top 10 Infratores (Últimos 30 dias)")

    viol_df = db.get_top_violators(days=30, limit=10)
    if not viol_df.empty:
        display = viol_df[["name", "mac", "ip", "total_blocks", "last_seen"]].copy()
        display["name"] = display.apply(
            lambda r: r["name"] or r["mac"] or "Desconhecido", axis=1
        )
        display = display.rename(columns={
            "name":         "Dispositivo",
            "mac":          "MAC",
            "ip":           "Último IP",
            "total_blocks": "Bloqueios",
            "last_seen":    "Último Bloqueio",
        })
        pdf.data_table(display, col_widths=[50, 42, 30, 22, 46])

        # Bar chart
        fig_v, ax2 = plt.subplots(figsize=(7, max(3, len(display) * 0.4 + 1)))
        colors = ["#c0392b" if b >= display["Bloqueios"].max() * 0.8 else "#e67e22"
                  for b in display["Bloqueios"]]
        ax2.barh(display["Dispositivo"], display["Bloqueios"], color=colors)
        ax2.set_xlabel("Número de Bloqueios")
        ax2.set_title("Top 10 Infratores")
        ax2.invert_yaxis()
        for spine in ax2.spines.values():
            spine.set_visible(False)
        pdf.embed_chart(fig_v, width_mm=160)

    # -- Top 10 Threats --
    pdf.add_page()
    pdf.section_title("4. Top 10 Incidentes de Segurança (Últimos 30 dias)")

    threat_df = db.get_top_threats(days=30, limit=10)
    if not threat_df.empty:
        display_t = threat_df[["timestamp", "client_name", "threat_type", "severity", "action"]].copy()
        display_t["timestamp"] = (
            pd.to_datetime(display_t["timestamp"])
            .dt.tz_localize("UTC").dt.tz_convert("America/Fortaleza")
            .dt.strftime("%d/%m %H:%M")
        )
        display_t = display_t.rename(columns={
            "timestamp":   "Hora",
            "client_name": "Origem",
            "threat_type": "Tipo",
            "severity":    "Severidade",
            "action":      "Ação",
        })
        pdf.data_table(display_t, col_widths=[28, 45, 50, 28, 39])

    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(
        0, 8,
        f"Relatório gerado em {datetime.utcnow().strftime('%d/%m/%Y %H:%M')} UTC "
        "pelo UniFi Intelligence Hub.",
        ln=True, align="C",
    )

    return bytes(pdf.output())


# ------------------------------------------------------------------
# Streamlit page
# ------------------------------------------------------------------

def render(db: DatabaseManager) -> None:
    st.markdown(
        """<div style="color:#e6edf3; font-size:22px; font-weight:700;
             padding-bottom:16px; border-bottom:1px solid #21262d; margin-bottom:4px;">
             📊 Relatórios Gerenciais</div>""",
        unsafe_allow_html=True,
    )

    now = datetime.now()

    # ------------------------------------------------------------------
    # Período de referência
    # ------------------------------------------------------------------
    st.markdown(section_header("Período de Referência", "Selecione o mês e ano para o relatório PDF", "📅"), unsafe_allow_html=True)

    col_y, col_m, col_spacer = st.columns([1, 1, 2])
    year  = col_y.number_input("Ano",  min_value=2020, max_value=now.year, value=now.year)
    month = col_m.number_input("Mês",  min_value=1,    max_value=12,       value=now.month)

    st.divider()

    # ------------------------------------------------------------------
    # PDF export
    # ------------------------------------------------------------------
    st.markdown(section_header("Relatório PDF Gerencial", "Uptime WAN, Top 10 infratores, Top 10 ameaças e resumo executivo", "📄"), unsafe_allow_html=True)

    st.markdown(
        alert_card(
            "Relatório em formato profissional",
            "Inclui capa, métricas de disponibilidade, ranking de infratores, incidentes de segurança e gráficos.",
            "info",
        ),
        unsafe_allow_html=True,
    )

    if st.button("📥 Gerar Relatório PDF", type="primary"):
        with st.spinner("Gerando relatório PDF…"):
            try:
                pdf_bytes = generate_pdf(db, int(year), int(month))
                import calendar
                filename = f"unifi_report_{year}_{month:02d}.pdf"
                st.download_button(
                    label=f"📥 Baixar {filename}",
                    data=pdf_bytes,
                    file_name=filename,
                    mime="application/pdf",
                )
                st.markdown(
                    alert_card("PDF gerado com sucesso!", f"Clique no botão acima para baixar {filename}.", "success"),
                    unsafe_allow_html=True,
                )
            except Exception as exc:
                st.markdown(
                    alert_card("Erro ao gerar PDF", str(exc), "critical"),
                    unsafe_allow_html=True,
                )

    st.divider()

    # ------------------------------------------------------------------
    # CSV exports
    # ------------------------------------------------------------------
    st.markdown(section_header("Exportar Dados em CSV", "Dados brutos para análise externa", "🗂️"), unsafe_allow_html=True)

    col_a, col_b, col_c = st.columns(3)

    with col_a:
        st.markdown("""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-top:3px solid #ff7b72;
     border-radius:12px; padding:16px 18px; margin-bottom:8px;">
  <div style="color:#ff7b72; font-size:13px; font-weight:700; margin-bottom:4px;">🚫 Histórico de Bloqueios</div>
  <div style="color:#6b7280; font-size:11px;">Últimos 10.000 registros de bloqueio por regra de firewall/tráfego.</div>
</div>
""", unsafe_allow_html=True)
        if st.button("Exportar Bloqueios (CSV)", key="csv_bloqueios"):
            df = db.get_recent_blocks(limit=10_000)
            if df.empty:
                st.warning("Nenhum dado encontrado.")
            else:
                st.download_button(
                    "📥 Baixar bloqueios.csv",
                    data=df.to_csv(index=False).encode("utf-8"),
                    file_name=f"bloqueios_{now.strftime('%Y%m%d')}.csv",
                    mime="text/csv",
                )

    with col_b:
        st.markdown("""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-top:3px solid #ffa657;
     border-radius:12px; padding:16px 18px; margin-bottom:8px;">
  <div style="color:#ffa657; font-size:13px; font-weight:700; margin-bottom:4px;">⚠️ Eventos de Ameaça</div>
  <div style="color:#6b7280; font-size:11px;">Alertas IPS/IDS do último ano com tipo, severidade e ação tomada.</div>
</div>
""", unsafe_allow_html=True)
        if st.button("Exportar Ameaças (CSV)", key="csv_ameacas"):
            df = db.get_top_threats(days=365, limit=10_000)
            if df.empty:
                st.warning("Nenhum dado encontrado.")
            else:
                st.download_button(
                    "📥 Baixar ameacas.csv",
                    data=df.to_csv(index=False).encode("utf-8"),
                    file_name=f"ameacas_{now.strftime('%Y%m%d')}.csv",
                    mime="text/csv",
                )

    with col_c:
        period_days = st.selectbox("Período infratores", [7, 14, 30, 90, 365], index=2, format_func=lambda x: f"Últimos {x} dias")
        st.markdown("""
<div style="background:linear-gradient(135deg,#161b22 0%,#1a2130 100%);
     border:1px solid #21262d; border-top:3px solid #e3b341;
     border-radius:12px; padding:16px 18px; margin-bottom:8px;">
  <div style="color:#e3b341; font-size:13px; font-weight:700; margin-bottom:4px;">🏆 Ranking de Infratores</div>
  <div style="color:#6b7280; font-size:11px;">Top 500 dispositivos com mais bloqueios no período selecionado.</div>
</div>
""", unsafe_allow_html=True)
        if st.button("Exportar Infratores (CSV)", key="csv_infratores"):
            df = db.get_top_violators(days=period_days, limit=500)
            if df.empty:
                st.warning("Nenhum dado encontrado.")
            else:
                st.download_button(
                    "📥 Baixar infratores.csv",
                    data=df.to_csv(index=False).encode("utf-8"),
                    file_name=f"infratores_{now.strftime('%Y%m%d')}.csv",
                    mime="text/csv",
                )

    st.divider()

    # ------------------------------------------------------------------
    # Speedtest history
    # ------------------------------------------------------------------
    st.markdown(section_header("Histórico de Speedtest ISP", "Últimos resultados de velocidade e latência", "🚀"), unsafe_allow_html=True)

    speedtest_df = db.get_speedtest_history(days=90)
    if speedtest_df.empty:
        st.markdown(
            '<div style="background:rgba(88,166,255,0.08); border:1px solid #58a6ff; border-radius:10px; padding:14px 18px; color:#58a6ff; font-size:13px;">ℹ️ Nenhum resultado de speedtest disponível ainda.</div>',
            unsafe_allow_html=True,
        )
    else:
        latest = speedtest_df.iloc[-1]
        col_dl, col_ul, col_ping = st.columns(3)
        with col_dl:
            dl = latest.get("download_mbps")
            st.markdown(
                metric_card("Download", f"{dl:.1f} Mbps" if pd.notna(dl) else "—", "Último speedtest", "⬇️", "#3fb950"),
                unsafe_allow_html=True,
            )
        with col_ul:
            ul = latest.get("upload_mbps")
            st.markdown(
                metric_card("Upload", f"{ul:.1f} Mbps" if pd.notna(ul) else "—", "Último speedtest", "⬆️", "#ffa657"),
                unsafe_allow_html=True,
            )
        with col_ping:
            ping = latest.get("ping_ms")
            st.markdown(
                metric_card("Ping", f"{ping:.0f} ms" if pd.notna(ping) else "—", "Último speedtest", "📡", "#58a6ff"),
                unsafe_allow_html=True,
            )

        if len(speedtest_df) >= 2:
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=speedtest_df["timestamp"], y=speedtest_df["download_mbps"],
                name="Download Mbps", mode="lines+markers",
                line=dict(color="#3fb950", width=2),
                fill="tozeroy", fillcolor="rgba(63,185,80,0.08)",
            ))
            fig.add_trace(go.Scatter(
                x=speedtest_df["timestamp"], y=speedtest_df["upload_mbps"],
                name="Upload Mbps", mode="lines+markers",
                line=dict(color="#ffa657", width=2),
            ))
            fig.add_trace(go.Scatter(
                x=speedtest_df["timestamp"], y=speedtest_df["ping_ms"],
                name="Ping ms", mode="lines+markers",
                line=dict(color="#58a6ff", width=1, dash="dot"),
                yaxis="y2",
            ))
            layout = plotly_dark_layout()
            layout.update({
                "height": 300,
                "xaxis":  {"gridcolor": "#21262d", "zerolinecolor": "#21262d"},
                "yaxis":  {"title": "Mbps", "gridcolor": "#21262d", "zerolinecolor": "#21262d"},
                "yaxis2": {"title": "ms", "overlaying": "y", "side": "right", "showgrid": False},
                "legend": {"orientation": "h", "y": 1.08},
                "margin": {"t": 30, "b": 30, "l": 40, "r": 60},
            })
            fig.update_layout(**layout)
            st.plotly_chart(fig, use_container_width=True)

        if st.button("Exportar Speedtest (CSV)", key="csv_speedtest"):
            st.download_button(
                "📥 Baixar speedtest.csv",
                data=speedtest_df.to_csv(index=False).encode("utf-8"),
                file_name=f"speedtest_{now.strftime('%Y%m%d')}.csv",
                mime="text/csv",
            )

    st.divider()

    # ------------------------------------------------------------------
    # WAN Throughput history
    # ------------------------------------------------------------------
    st.markdown(section_header("Throughput WAN", "Volume de tráfego nas últimas 168 horas (7 dias)", "📈"), unsafe_allow_html=True)

    wan_df = db.get_wan_throughput_history(hours=168, interval="hourly")
    if wan_df.empty:
        st.markdown(
            '<div style="background:rgba(88,166,255,0.08); border:1px solid #58a6ff; border-radius:10px; padding:14px 18px; color:#58a6ff; font-size:13px;">ℹ️ Dados de throughput WAN ainda sendo coletados (requer alguns ciclos de coleta).</div>',
            unsafe_allow_html=True,
        )
    else:
        wan_df = wan_df.copy()
        wan_df["rx_gb"] = wan_df["rx_bytes"] / 1_073_741_824
        wan_df["tx_gb"] = wan_df["tx_bytes"] / 1_073_741_824

        fig = go.Figure()
        fig.add_trace(go.Bar(
            x=wan_df["timestamp"], y=wan_df["rx_gb"],
            name="Download (GB)", marker_color="#58a6ff", opacity=0.85,
            hovertemplate="<b>%{x|%d/%m %H:%M}</b><br>Download: %{y:.2f} GB<extra></extra>",
        ))
        fig.add_trace(go.Bar(
            x=wan_df["timestamp"], y=wan_df["tx_gb"],
            name="Upload (GB)", marker_color="#3fb950", opacity=0.85,
            hovertemplate="<b>%{x|%d/%m %H:%M}</b><br>Upload: %{y:.2f} GB<extra></extra>",
        ))
        layout = plotly_dark_layout()
        layout.update({
            "barmode": "group",
            "height":  300,
            "xaxis":   {"title": "Hora", "gridcolor": "#21262d", "zerolinecolor": "#21262d"},
            "yaxis":   {"title": "GB", "gridcolor": "#21262d", "zerolinecolor": "#21262d"},
            "legend":  {"orientation": "h", "y": 1.08},
            "margin":  {"t": 30, "b": 30, "l": 40, "r": 20},
        })
        fig.update_layout(**layout)
        st.plotly_chart(fig, use_container_width=True)

        if st.button("Exportar Throughput WAN (CSV)", key="csv_wan"):
            st.download_button(
                "📥 Baixar wan_throughput.csv",
                data=wan_df[["timestamp", "rx_bytes", "tx_bytes"]].to_csv(index=False).encode("utf-8"),
                file_name=f"wan_throughput_{now.strftime('%Y%m%d')}.csv",
                mime="text/csv",
            )

    st.divider()

    # ------------------------------------------------------------------
    # DPI top apps
    # ------------------------------------------------------------------
    st.markdown(section_header("DPI — Top Aplicações", "Consumo de tráfego por aplicação (Deep Packet Inspection)", "🔍"), unsafe_allow_html=True)

    dpi_days = st.selectbox("Período DPI", [7, 14, 30], index=2, format_func=lambda x: f"Últimos {x} dias", key="dpi_days")
    dpi_df = db.get_dpi_top_apps(days=dpi_days, limit=15)

    if dpi_df.empty:
        st.markdown(
            '<div style="background:rgba(88,166,255,0.08); border:1px solid #58a6ff; border-radius:10px; padding:14px 18px; color:#58a6ff; font-size:13px;">ℹ️ Dados DPI ainda não disponíveis. O DPI foi habilitado recentemente — aguarde alguns ciclos de coleta e recarregue a página.</div>',
            unsafe_allow_html=True,
        )
    else:
        cat_df = db.get_dpi_by_category(days=dpi_days)
        col_pie, col_table = st.columns([1, 1])

        with col_pie:
            if not cat_df.empty:
                fig_pie = go.Figure(go.Pie(
                    labels=cat_df["category"].fillna("Outros"),
                    values=cat_df["total_bytes"],
                    hole=0.45,
                    textinfo="percent+label",
                    hovertemplate="<b>%{label}</b><br>%{customdata}<extra></extra>",
                    customdata=[fmt_bytes(v) for v in cat_df["total_bytes"]],
                ))
                pie_layout = plotly_dark_layout()
                pie_layout.update({
                    "title":      "Tráfego por Categoria",
                    "height":     350,
                    "showlegend": False,
                    "margin":     {"t": 40, "b": 10, "l": 10, "r": 10},
                })
                fig_pie.update_layout(**pie_layout)
                st.plotly_chart(fig_pie, use_container_width=True)

        with col_table:
            display_dpi = dpi_df.copy()
            display_dpi["Download"]  = display_dpi["rx_bytes"].apply(fmt_bytes)
            display_dpi["Upload"]    = display_dpi["tx_bytes"].apply(fmt_bytes)
            display_dpi["Total"]     = display_dpi["total_bytes"].apply(fmt_bytes)
            st.dataframe(
                display_dpi[["application", "category", "Download", "Upload", "Total"]].rename(columns={
                    "application": "Aplicação",
                    "category":    "Categoria",
                }),
                use_container_width=True,
                hide_index=True,
            )

        if st.button("Exportar DPI (CSV)", key="csv_dpi"):
            st.download_button(
                "📥 Baixar dpi_apps.csv",
                data=dpi_df.to_csv(index=False).encode("utf-8"),
                file_name=f"dpi_{now.strftime('%Y%m%d')}.csv",
                mime="text/csv",
            )
