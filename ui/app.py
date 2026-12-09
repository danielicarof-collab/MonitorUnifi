"""
UniFi Intelligence Hub — Dashboard Streamlit
"""
from __future__ import annotations

import os
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

import streamlit as st
from loguru import logger

from src.database_manager import DatabaseManager
from ui.components import overview, violators, security, reports, devices, infrastructure, flows, wan_quality, kpis, netflow_usage
from ui.components.theme import inject_css

st.set_page_config(
    page_title="UniFi Intelligence Hub",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def _get_db() -> DatabaseManager:
    db_url = os.getenv("DB_URL", "sqlite:///./data/unifi_hub.db")
    db = DatabaseManager(db_url)
    db.initialize_schema()
    return db


def _sidebar(db: DatabaseManager) -> str:
    with st.sidebar:
        # Logo / Branding
        st.markdown(
            """
            <div style="text-align:center; padding:16px 0 12px;">
              <div style="font-size:11px; color:#7d8798; font-weight:600;
                   text-transform:uppercase; letter-spacing:0.15em; margin-bottom:4px;">
                FOMENTO DO BRASIL</div>
              <div style="font-size:26px; font-weight:800; color:#58a6ff;
                   letter-spacing:-0.02em; line-height:1;">UniFi</div>
              <div style="font-size:10px; color:#8b95a5; font-weight:600;
                   text-transform:uppercase; letter-spacing:0.14em; margin-top:2px;">
                Intelligence Hub</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # System status indicator
        try:
            stats = db.get_summary_stats(days=1)
            online = stats.get("online_devices", 0)
            status_color = "#3fb950" if online > 0 else "#ffa657"
            st.markdown(
                f"""
                <div style="background:#161b22; border:1px solid #21262d; border-radius:10px;
                     padding:10px 14px; margin:8px 0; text-align:center;">
                  <div style="display:flex; align-items:center; justify-content:center; gap:8px;">
                    <div style="width:8px; height:8px; background:{status_color};
                         border-radius:50%; box-shadow:0 0 6px {status_color};
                         animation: pulse 2s infinite;"></div>
                    <span style="color:#c9d1d9; font-size:12px; font-weight:600;">
                      {online} dispositivos online</span>
                  </div>
                </div>
                <style>
                @keyframes pulse {{
                  0%, 100% {{ opacity: 1; }}
                  50% {{ opacity: 0.4; }}
                }}
                </style>
                """,
                unsafe_allow_html=True,
            )
        except Exception as exc:
            logger.warning("Falha ao carregar status de dispositivos online: {}", exc)
            st.markdown(
                """
                <div style="background:#161b22; border:1px solid #ff7b72; border-radius:10px;
                     padding:10px 14px; margin:8px 0; text-align:center;">
                  <span style="color:#ff7b72; font-size:12px; font-weight:600;">
                    ⚠️ Erro ao consultar status</span>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.divider()

        # Navigation
        pages = {
            "🏠  Visão Geral":    "overview",
            "🎯  KPIs":           "kpis",
            "📡  Dispositivos":   "devices",
            "🖧  Infraestrutura": "infrastructure",
            "📶  Qualidade WAN":  "wan_quality",
            "🚫  Infratores":     "violators",
            "🛡️  Segurança":      "security",
            "💻  Uso por máquina": "netflow_usage",
            "🌊  Flows":          "flows",
            "📊  Relatórios":     "reports",
        }

        page = st.radio(
            "Navegação",
            options=list(pages.keys()),
            label_visibility="collapsed",
        )

        st.divider()

        # Refresh + info
        if st.button("🔄  Atualizar Dados", width="stretch"):
            st.cache_data.clear()
            st.rerun()

        # Collector status
        import sqlite3
        try:
            db_url = os.getenv("DB_URL", "sqlite:///./data/unifi_hub.db")
            db_path = db_url.replace("sqlite:///", "")
            conn = sqlite3.connect(db_path)
            row = conn.execute(
                "SELECT value FROM collection_state WHERE key='last_collection_ts'"
            ).fetchone()
            conn.close()
            if row:
                last_ts  = datetime.fromisoformat(row[0])
                age_sec  = (datetime.utcnow() - last_ts).total_seconds()
                if age_sec < 90:
                    coll_color = "#3fb950"
                    coll_label = "Collector ativo"
                elif age_sec < 300:
                    coll_color = "#ffa657"
                    coll_label = f"Há {int(age_sec//60)}min"
                else:
                    coll_color = "#ff7b72"
                    coll_label = "Collector parado"
            else:
                coll_color = "#ff7b72"
                coll_label = "Sem coleta"
        except Exception as exc:
            logger.warning("Falha ao carregar status do collector: {}", exc)
            coll_color = "#7d8798"
            coll_label = "Desconhecido"

        st.markdown(
            f"""
            <div style="background:#161b22; border:1px solid #21262d; border-radius:8px;
                 padding:8px 12px; margin:6px 0;">
              <div style="color:#7d8798; font-size:10px; text-transform:uppercase;
                   letter-spacing:0.08em; margin-bottom:3px;">STATUS</div>
              <div style="display:flex; align-items:center; gap:6px;">
                <div style="width:7px; height:7px; background:{coll_color};
                     border-radius:50%;"></div>
                <span style="color:#8b949e; font-size:12px;">{coll_label}</span>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.caption("v3.0 · UDM-Pro · Fomento")

    return page


def main() -> None:
    inject_css()
    db   = _get_db()
    page = _sidebar(db)

    if page.endswith("Visão Geral"):
        overview.render(db)
    elif page.endswith("KPIs"):
        kpis.render(db)
    elif page.endswith("Dispositivos"):
        devices.render(db)
    elif page.endswith("Infraestrutura"):
        infrastructure.render(db)
    elif page.endswith("Qualidade WAN"):
        wan_quality.render(db)
    elif page.endswith("Infratores"):
        violators.render(db)
    elif page.endswith("Segurança"):
        security.render(db)
    elif page.endswith("Uso por máquina"):
        netflow_usage.render(db)
    elif page.endswith("Flows"):
        flows.render(db)
    elif page.endswith("Relatórios"):
        reports.render(db)


if __name__ == "__main__":
    main()
