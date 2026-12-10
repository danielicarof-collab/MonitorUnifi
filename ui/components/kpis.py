"""
Página "KPIs": visão executiva para o board, a partir do histórico permanente
kpi_daily (src/kpi.py). Fórmulas e fontes: docs/KPIS.md.

Só dias fechados. Métrica sem dado suficiente aparece como "sem dados", nunca
como 0 ou 100%. Semáforo sempre acompanhado de texto (não depende só de cor).
"""
from __future__ import annotations

import json
import math
from datetime import date
from typing import Dict, NamedTuple, Optional

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.database_manager import DatabaseManager
from src.kpi import CONTRACT_STATE_KEY, KPI_START
from ui.components.theme import metric_card, plotly_dark_layout, section_header, show_plotly
from ui.components.wan_quality import CRIT_COLOR, GOOD_COLOR, GRID, TEXT_MUTED, WAN1_COLOR, WARN_COLOR


class Kpi(NamedTuple):
    label: str
    unit: str
    icon: str
    target: Optional[float] = None     # nível ideal; None = informativo, sem semáforo
    warn: Optional[float] = None       # limite aceitável (igual ao ideal quando a meta é única)
    higher_better: bool = True
    agg: str = "mean"                  # mean | sum | max
    dec: int = 1
    ratio: Optional[tuple] = None      # (soma, contagem): média ponderada por ocorrência


# Metas definidas pela diretoria em 2026-12-03 (ideal, limite aceitável).
BOARD: Dict[str, Kpi] = {
    "avail_internet":   Kpi("Uptime da internet", "%", "🌐", 99.99, 99.5, dec=2),
    "avail_wan1":       Kpi("Uptime {WAN}", "%", "📶", 99.99, 99.5, dec=2),
    "avail_wan2":       Kpi("Uptime {WAN2}", "%", "📶", 99.99, 99.5, dec=2),
    "switch":           Kpi("Tempo de comutação (queda direta)", "s", "🔀", 5, 15, False, dec=0, ratio=("switch_s", "switches")),
    "no_failover":      Kpi("Quedas sem o reserva assumir", "", "🚨", 0, 0, False, agg="sum", dec=0),
    "vpn_any":          Kpi("VPN: ao menos um túnel no ar", "%", "🔒", 99.99, 99.5, dec=2),
    "latency_wan1":     Kpi("Latência {WAN}", "ms", "⏱️", 30, 50, False),
    "latency_wan2":     Kpi("Latência {WAN2}", "ms", "⏱️", 30, 50, False),
    "jitter":           Kpi("Jitter", "ms", "〰️", 10, 10, False),
    "loss_wan1":        Kpi("Perda de pacotes {WAN}", "%", "📉", 0.1, 0.5, False, dec=2),
    "loss_wan2":        Kpi("Perda de pacotes {WAN2}", "%", "📉", 0.1, 0.5, False, dec=2),
    "mttr_wan1":        Kpi("MTTR {WAN}", "h", "🔧", 4, 4, False, dec=2, ratio=("repair_min_wan1", "repairs_wan1")),
    "mttr_wan2":        Kpi("MTTR {WAN2}", "h", "🔧", 4, 4, False, dec=2, ratio=("repair_min_wan2", "repairs_wan2")),
    "bw_pct_wan1":      Kpi("Uso de banda {WAN} no pico", "%", "📊", 70, 80, False, agg="max"),
    "bw_pct_wan2":      Kpi("Uso de banda {WAN2} no pico", "%", "📊", 70, 80, False, agg="max"),
}
CONTEXT: Dict[str, Kpi] = {
    "down_min_internet":  Kpi("Tempo sem internet", "min", "⏳", agg="sum", higher_better=False),
    "down_min_wan1":      Kpi("Tempo fora {WAN}", "min", "⏳", agg="sum", higher_better=False),
    "down_min_wan2":      Kpi("Tempo fora {WAN2}", "min", "⏳", agg="sum", higher_better=False),
    # Sem meta: depende do critério de SLA do UDM, não da comutação em si (src/kpi.py)
    "switch_degraded":    Kpi("Comutação com link degradado", "s", "🔀", higher_better=False, dec=0,
                              ratio=("switch_deg_s", "switches_deg")),
    "gw_reboots":         Kpi("Reinícios do gateway", "", "🔄", agg="sum", higher_better=False, dec=0),
    "incidents_internet": Kpi("Interrupções da internet", "", "⚡", agg="sum", higher_better=False, dec=0),
    "bw_p95_down_wan1":   Kpi("Download {WAN} no pico", "Mbps", "⬇️", agg="max"),
    "bw_p95_up_wan1":     Kpi("Upload {WAN} no pico", "Mbps", "⬆️", agg="max"),
    "bw_p95_down_wan2":   Kpi("Download {WAN2} no pico", "Mbps", "⬇️", agg="max"),
    "bw_p95_up_wan2":     Kpi("Upload {WAN2} no pico", "Mbps", "⬆️", agg="max"),
    "traffic_gb":         Kpi("Tráfego de internet", "GB", "📦", agg="sum", dec=0),
    "wifi_satisfaction":  Kpi("Qualidade do Wi-Fi", "/100", "📡", dec=0),
    "clients_peak":       Kpi("Pico de dispositivos", "", "💻", agg="max", dec=0),
    "blocks":             Kpi("Conexões bloqueadas", "", "🛡️", agg="sum", dec=0),
    "coverage":           Kpi("Cobertura do monitoramento", "%", "👁️"),
}
KPIS = {**BOARD, **CONTEXT}


def register_tunnels(df: pd.DataFrame) -> None:
    """Um indicador por túnel VPN: o agregado sozinho esconderia um túnel 100% fora."""
    for c in df.columns:
        if c.startswith("vpn:"):
            BOARD[c] = KPIS[c] = Kpi(f"Túnel {c[4:]}", "%", "🔒", 99.99, 99.5, dec=2)


def add_derived(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    for m, k in KPIS.items():
        if k.ratio and set(k.ratio) <= set(df):
            div = 60 if k.unit == "h" else 1
            df[m] = df[k.ratio[0]] / df[k.ratio[1]].where(df[k.ratio[1]] > 0) / div
    return df


# Só semana (segunda a domingo) ou mês: períodos nunca são somados entre si (decisão de 2026-12-03)
VIEWS = {"Mês a mês": "M", "Semana a semana": "W-SUN"}


@st.cache_data(ttl=300, show_spinner=False)
def _load(_db: DatabaseManager) -> pd.DataFrame:
    df = _db.get_kpi_daily()
    if df.empty:
        return df
    wide = df.pivot(index="day", columns="metric", values="value")
    wide.index = pd.to_datetime(wide.index)
    return add_derived(wide.sort_index())


@st.cache_data(ttl=300, show_spinner=False)
def _isp(_db: DatabaseManager) -> dict:
    return _db.get_wan_isp_names()


def _contract(db: DatabaseManager) -> dict:
    return json.loads(db.get_state(CONTRACT_STATE_KEY) or "{}")


def _label(k: Kpi, isp: dict) -> str:
    return k.label.replace("{WAN}", isp.get("WAN") or "WAN1").replace("{WAN2}", isp.get("WAN2") or "WAN2")


def aggregate(df: pd.DataFrame, metric: str) -> Optional[float]:
    if metric not in df or df[metric].notna().sum() == 0:
        return None
    k = KPIS[metric]
    if k.ratio:
        n = df[k.ratio[1]].sum()
        return float(df[k.ratio[0]].sum() / n / (60 if k.unit == "h" else 1)) if n else None
    return float(getattr(df[metric].dropna(), k.agg)())


def fmt(v: Optional[float], k: Kpi) -> str:
    if v is None or pd.isna(v):
        return "sem dados"
    if k.unit == "h" and 0 < v < 1:
        return f"{v * 60:.1f} min".replace(".", ",")
    # Disponibilidade trunca: 99,998% não pode virar "100%" havendo queda
    if k.unit == "%" and k.higher_better and v < 100:
        v = int(v * 10 ** k.dec + 1e-9) / 10 ** k.dec
    # Perda faz o inverso (arredonda para cima), para o número não contradizer o semáforo
    if k.unit == "%" and not k.higher_better:
        v = math.ceil(v * 10 ** k.dec - 1e-9) / 10 ** k.dec
    s = f"{v:,.{k.dec}f}".replace(",", "§").replace(".", ",").replace("§", ".")
    return f"{s}{k.unit}" if k.unit in ("%", "/100") else f"{s} {k.unit}".strip()


def status(v: Optional[float], k: Kpi) -> tuple[str, str]:
    if v is None:
        return "Sem dados", TEXT_MUTED
    if k.target is None:
        return "", WAN1_COLOR
    sign = 1 if k.higher_better else -1
    if sign * v >= sign * k.target:
        return ("✔ Na meta" if k.target == k.warn else "✔ Ideal"), GOOD_COLOR
    if sign * v >= sign * k.warn:
        return "⚠ Aceitável", WARN_COLOR
    return "✖ Fora da meta", CRIT_COLOR


def evaluate(cur: pd.DataFrame, m: str) -> tuple[Optional[float], str, str, str]:
    """(valor, situação, cor, ressalva). Com queda fora da conta o indicador nunca fica verde."""
    k, v = KPIS[m], aggregate(cur, m)
    txt, color = status(v, k)
    total = lambda c: int(cur[c].sum()) if c in cur else 0
    note = ""
    if m.startswith(("avail_", "mttr_")):
        # Queda da Vivo sem duração conhecida pode ter sido falta de internet
        n = total("unknown_" + ("wan1" if m == "avail_internet" else m.split("_")[1]))
        note = f"{n} queda(s) sem duração conhecida" if n else ""
    elif m == "switch" and total("no_failover"):
        note = f"{total('no_failover')} queda(s) sem o reserva assumir"
    # Indicador diário com dias sem dado no período não pode ficar verde
    days = int(cur[m].notna().sum()) if m in cur else 0
    if not k.ratio and v is not None and days < len(cur):
        miss = f"dados em {days} de {len(cur)} dia(s)"
        note = f"{note}; {miss}" if note else miss
    if note and txt.startswith("✔"):
        txt, color = "⚠ Incompleto", WARN_COLOR
    return v, txt, color, note


def target_text(k: Kpi) -> str:
    op = "≥" if k.higher_better else "≤"
    if k.target == k.warn:
        return f"meta {op} {fmt(k.target, k)}"
    return f"ideal {op} {fmt(k.target, k)}, limite {fmt(k.warn, k)}"


def _why_empty(m: str, k: Kpi, cur: pd.DataFrame) -> str:
    if k.ratio and k.ratio[1] in cur and cur[k.ratio[1]].notna().any():
        return "nenhuma ocorrência medida"
    return ""


def period_label(p: pd.Period, last: pd.Timestamp) -> str:
    start, end = max(p.start_time, pd.Timestamp(KPI_START)), p.end_time.normalize()
    name = f"{p.month:02d}/{p.year}" if p.freqstr.startswith("M") else f"{start:%d/%m} a {end:%d/%m/%Y}"
    return name + (" (parcial)" if last < end else "")


def split(df: pd.DataFrame, freq: str) -> Dict[str, pd.DataFrame]:
    """Um DataFrame por semana/mês, do mais recente ao mais antigo."""
    groups = sorted(df.groupby(df.index.to_period(freq)), key=lambda x: x[0], reverse=True)
    return {period_label(p, df.index.max()): g for p, g in groups}


def _delta(cur: pd.DataFrame, prev: pd.DataFrame, metric: str, k: Kpi) -> str:
    """Só compara quando os dois períodos têm a mesma quantidade de dias com dado."""
    if k.ratio or metric not in prev or prev[metric].notna().sum() != cur[metric].notna().sum():
        return ""
    a, b = aggregate(cur, metric), aggregate(prev, metric)
    if a is None or b is None:
        return ""
    d = a - b
    if abs(d) < 0.5 * 10 ** -k.dec:
        return "estável"
    arrow = "▲" if d > 0 else "▼"
    return f"{arrow} {abs(d):.{k.dec}f}".replace(".", ",") + " vs. anterior"


def _cards(cur: pd.DataFrame, prev: pd.DataFrame, isp: dict, kpis: Dict[str, Kpi]) -> None:
    items = list(kpis.items())
    for i in range(0, len(items), 4):
        for col, (m, k) in zip(st.columns(4), items[i:i + 4]):
            v, txt, color, note = evaluate(cur, m)
            parts = [txt, note]
            biggest = "repair_max_" + m.split("_")[-1]
            if m.startswith("mttr_") and v is not None and biggest in cur:
                parts.append("maior queda " + fmt(cur[biggest].max() / 60, k))
            if k.target is not None:
                parts.append(target_text(k))
            if v is None:
                parts.append(_why_empty(m, k, cur))
            if v is not None:
                n = int(cur[k.ratio[1]].sum()) if k.ratio else 0
                # dias faltando já vêm na ressalva de evaluate()
                parts += [_delta(cur, prev, m, k), f"{n} ocorrência(s)" if k.ratio else ""]
            col.markdown(metric_card(_label(k, isp), fmt(v, k), " · ".join(p for p in parts if p), k.icon, color),
                         unsafe_allow_html=True)


def _chart(df: pd.DataFrame, metric: str, isp: dict) -> None:
    k = KPIS[metric]
    if metric not in df or df[metric].notna().sum() == 0:
        st.info("Ainda sem dados deste indicador no período.")
        return
    s = df[metric].asfreq("D")       # dia sem dado vira buraco, não uma linha contínua
    fig = go.Figure()
    hover = f"%{{x|%d/%m/%Y}}: <b>%{{y:.{k.dec}f}} {k.unit}</b><extra></extra>"
    if k.agg == "sum":
        fig.add_trace(go.Bar(x=s.index, y=s, marker={"color": WAN1_COLOR, "cornerradius": 3}, hovertemplate=hover))
    else:
        fig.add_trace(go.Scatter(x=s.index, y=s, mode="lines+markers", connectgaps=False,
                                 line={"color": WAN1_COLOR, "width": 2}, marker={"size": 6}, hovertemplate=hover))
    if k.target is not None:
        fig.add_hline(y=k.target, line={"color": GOOD_COLOR, "width": 1, "dash": "dash"},
                      annotation_text=f"meta {fmt(k.target, k)}", annotation_position="bottom right",
                      annotation_font={"color": "#c9d1d9", "size": 11})
    layout = plotly_dark_layout()
    layout.update({"title": {"text": f"{_label(k, isp)} por dia", "font": {"size": 13, "color": "#8b949e"}, "x": 0},
                   "height": 300, "showlegend": False, "margin": {"t": 44, "b": 30, "l": 50, "r": 20},
                   "xaxis": {"gridcolor": GRID}, "yaxis": {"gridcolor": GRID, "title": k.unit}})
    fig.update_layout(**layout)
    show_plotly(fig)


def show_value(cur: pd.DataFrame, m: str) -> str:
    """Valor formatado; indicador por ocorrência sem nenhuma no período diz isso, não "sem dados"."""
    k, v = KPIS[m], aggregate(cur, m)
    if v is None and _why_empty(m, k, cur):
        return "sem ocorrência"
    return fmt(v, k)


def period_table(periods: Dict[str, pd.DataFrame], isp: dict) -> pd.DataFrame:
    rows = {}
    for label, g in periods.items():
        rows[label] = {}
        for m, k in KPIS.items():
            n = int(g[m].notna().sum()) if m in g else 0
            partial = not k.ratio and 0 < n < len(g)
            rows[label][_label(k, isp)] = show_value(g, m) + (f" ({n}d)" if partial else "")
    return pd.DataFrame(rows).rename_axis("Indicador").reset_index()


def render(db: DatabaseManager) -> None:
    st.markdown(section_header("KPIs", "Indicadores da rede para a diretoria (dias fechados, horário local)", "🎯"),
                unsafe_allow_html=True)
    df = _load(db)
    if df.empty:
        st.info("O histórico de KPIs ainda está vazio. O coletor o preenche ao iniciar e depois a cada hora.")
        return
    register_tunnels(df)
    isp = _isp(db)
    c1, c2 = st.columns([1, 2])
    view = c1.radio("Visão", list(VIEWS), horizontal=True, label_visibility="collapsed", key="kpi_view")
    periods = split(df, VIEWS[view])
    labels = list(periods)
    choice = c2.selectbox("Período", labels, key=f"kpi_period_{VIEWS[view]}", label_visibility="collapsed")
    cur = periods[choice]
    i = labels.index(choice) + 1
    prev = periods[labels[i]] if i < len(labels) else df.iloc[0:0]
    st.caption(f"Dias fechados de {cur.index.min():%d/%m/%Y} a {cur.index.max():%d/%m/%Y} ({len(cur)} dia(s)). "
               f"Amostra iniciada em {KPI_START:%d/%m/%Y}. Dados do UDM, exceto jitter.")
    if (date.today() - df.index.max().date()).days > 2:
        st.warning("Os KPIs não são atualizados há mais de 2 dias. Verifique o coletor.")

    states = [evaluate(cur, m)[1] for m in BOARD]
    ok, warn, bad = (sum(x[0] == c for x in states) for c in "✔⚠✖")
    st.markdown(f"**{ok} na meta ou ideal · {warn} aceitável · {bad} fora da meta · "
                f"{len(states) - ok - warn - bad} sem dados**")
    _cards(cur, prev, isp, BOARD)
    st.caption("Latência: o UDM pode testar destinos diferentes em cada link, então Vivo e Brisanet não são "
               "diretamente comparáveis. Uptime: margem de 1 a 2 minutos por mês, pela resolução dos eventos do UDM.")
    st.markdown(section_header("Contexto", "Volume e apoio à leitura, sem meta definida", "📎"), unsafe_allow_html=True)
    _cards(cur, prev, isp, CONTEXT)
    unknown = int(sum(cur[c].sum() for c in ("unknown_wan1", "unknown_wan2") if c in cur))
    if unknown:
        st.caption(f"⚠ {unknown} queda(s) de link no período sem horário de retorno registrado pelo UDM: "
                   "o tempo fora não entra na conta, e a disponibilidade real do link pode ser menor.")

    metric = st.selectbox("Evolução de", list(KPIS), format_func=lambda m: _label(KPIS[m], isp), key="kpi_metric")
    _chart(cur, metric, isp)

    st.markdown(section_header(view, "Cada coluna é um período independente. (Nd) = só N dias com dados", "🗓️"),
                unsafe_allow_html=True)
    table = period_table(periods, isp)
    st.dataframe(table, hide_index=True, width="stretch", height=36 * (len(table) + 1))
    # Import tardio: board_deck usa as definições desta página
    from ui.components.board_deck import build_deck
    c0, c1, c2 = st.columns(3)
    c0.download_button("📽️ Apresentação (PowerPoint)", build_deck(periods, choice, isp, _contract(db)), type="primary",
                       file_name=f"kpis_{cur.index.min():%Y-%m-%d}_{cur.index.max():%Y-%m-%d}.pptx",
                       mime="application/vnd.openxmlformats-officedocument.presentationml.presentation")
    c1.download_button("📥 Comparativo por período (CSV)", table.to_csv(index=False, sep=";").encode("utf-8-sig"),
                       file_name="kpis_por_periodo.csv", mime="text/csv")
    c2.download_button("📥 Dias do período escolhido (CSV)",
                       cur.to_csv(sep=";", decimal=",", date_format="%Y-%m-%d").encode("utf-8-sig"),
                       file_name="kpis_diario.csv", mime="text/csv")

    with st.expander("ℹ️ Como cada número é calculado"):
        st.markdown(
            "- **Uptime da internet**: % do tempo com internet. Conta como fora o tempo em que o link principal "
            "caiu e o reserva ainda não tinha assumido, ou em que os dois estavam fora, e os reinícios do gateway.\n"
            "- **Uptime por link**: eventos de queda e retorno registrados pelo UDM.\n"
            "- **Tempo de comutação (queda direta)**: do início da queda do link principal até o reserva "
            "assumir, segundo o UDM, quando o link cai de uma vez. Meta de 15 s.\n"
            "- **Comutação com link degradado**: o mesmo tempo, quando o UDM registrou perda de pacotes ou "
            "latência alta no link principal até 2 min antes da queda. O link segue de pé e o UDM só troca "
            "depois que o monitor de SLA falha por um tempo, então esse número reflete o critério configurado "
            "no UDM, não a velocidade da troca. Informativo, sem meta.\n"
            "- **Latência e perda por link**: médias horárias medidas pelo UDM. Os destinos de teste de cada link "
            "podem ser diferentes, então os dois links não são diretamente comparáveis.\n"
            "- **Jitter**: variação da latência, que prejudica chamadas e vídeo. É a única medida que não vem do UDM, que não a fornece. É medida pelo servidor, pelo link em uso.\n"
            "- **MTTR**: tempo médio até o link voltar, nas quedas com início e fim conhecidos.\n"
            "- **Uso de banda no pico**: percentil 95 por minuto, dias úteis das 8h às 18h, sobre a banda contratada; "
            "vale o maior entre download e upload, no pior dia do período.\n"
            "- **VPN**: % das leituras com o túnel conectado.\n"
            "- **Conexões bloqueadas**: bloqueios do firewall. É volume, não número de ataques.\n"
            "- **Cobertura do monitoramento**: % do dia em que o sistema coletou dados.\n\n"
            "Fórmulas completas em `docs/KPIS.md`.")
