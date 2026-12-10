"""
Apresentação PowerPoint dos KPIs de um período (mês ou semana) para o board.
Tabelas e gráficos nativos, editáveis no PowerPoint. Os números vêm das mesmas
funções da página (aggregate/fmt/status), então tela e slides nunca divergem.
"""
from __future__ import annotations

import io
from typing import Dict, List, Optional

import pandas as pd
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION
from pptx.enum.text import MSO_ANCHOR
from pptx.util import Inches, Pt

from src.kpi import KPI_START
from ui.components import kpis as K

INK, MUTED, DARK = RGBColor(0x1B, 0x26, 0x31), RGBColor(0x5A, 0x67, 0x72), RGBColor(0x12, 0x2B, 0x39)
WHITE, LIGHT = RGBColor(255, 255, 255), RGBColor(0xEE, 0xF3, 0xF5)
STATUS = {"✔": RGBColor(0x1E, 0x7B, 0x45), "⚠": RGBColor(0x9A, 0x62, 0x00), "✖": RGBColor(0xB4, 0x2B, 0x2B), "S": MUTED}
SERIES = (RGBColor(0x0F, 0x6E, 0x84), RGBColor(0xE0, 0x7F, 0x2F))

# (indicador, métrica da empresa, da WAN1, da WAN2)
MATRIX = (
    ("Uptime", "avail_internet", "avail_wan1", "avail_wan2"),
    ("Latência", None, "latency_wan1", "latency_wan2"),
    ("Jitter (link em uso)", "jitter", None, None),
    ("Perda de pacotes", None, "loss_wan1", "loss_wan2"),
    ("Uso de banda no pico", None, "bw_pct_wan1", "bw_pct_wan2"),
    ("MTTR", None, "mttr_wan1", "mttr_wan2"),
    ("Tempo de comutação (queda direta)", "switch", None, None),
    ("Quedas sem o reserva assumir", "no_failover", None, None),
)
MAX_PERIODS = 6      # períodos nos gráficos de evolução, para os rótulos continuarem legíveis


def _text(slide, x, y, w, h, lines: List[str], size=14, color=INK, bold=False) -> None:
    tf = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h)).text_frame
    tf.word_wrap = True
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(6)
        r = p.add_run()
        r.text, r.font.size, r.font.bold, r.font.color.rgb = line, Pt(size), bold, color


def _slide(prs, title: str):
    s = prs.slides.add_slide(prs.slide_layouts[5])       # "Title Only"
    t = s.shapes.title
    t.left, t.top, t.width, t.height = Inches(0.6), Inches(0.35), Inches(12.1), Inches(0.9)
    t.text_frame.text, t.text_frame.word_wrap = title, True
    t.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = t.text_frame.paragraphs[0]
    p.alignment = 1
    p.runs[0].font.size, p.runs[0].font.bold, p.runs[0].font.color.rgb = Pt(30), True, INK
    return s


def _cell(cell, text: str, color=INK, bold=False, fill=None, size=14) -> None:
    cell.text, cell.vertical_anchor = text, MSO_ANCHOR.MIDDLE
    cell.fill.solid()
    cell.fill.fore_color.rgb = fill or WHITE
    for r in cell.text_frame.paragraphs[0].runs:
        r.font.size, r.font.bold, r.font.color.rgb = Pt(size), bold, color


def _chart(slide, x, w, title: str, periods: Dict[str, pd.DataFrame], series: Dict[str, str], dec: int) -> None:
    labels = list(periods)[:MAX_PERIODS][::-1]
    data = CategoryChartData(number_format=f"0.{'0' * dec}" if dec else "0")
    data.categories = labels
    for name, metric in series.items():
        data.add_series(name, [K.aggregate(periods[l], metric) for l in labels])
    ch = slide.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(x), Inches(1.5), Inches(w), Inches(4.6), data).chart
    ch.has_title, ch.has_legend = True, len(series) > 1
    ch.chart_title.text_frame.text = title
    f = ch.chart_title.text_frame.paragraphs[0].runs[0].font
    f.size, f.bold, f.color.rgb = Pt(14), True, INK
    ch.font.size, ch.font.color.rgb = Pt(12), MUTED
    if ch.has_legend:
        ch.legend.position, ch.legend.include_in_layout = XL_LEGEND_POSITION.BOTTOM, False
    ch.value_axis.visible, ch.value_axis.has_major_gridlines = False, False
    ch.value_axis.minimum_scale = 0
    plot = ch.plots[0]
    plot.gap_width, plot.has_data_labels = 80, True
    plot.data_labels.position, plot.data_labels.font.size = XL_LABEL_POSITION.OUTSIDE_END, Pt(12)
    for s, c in zip(plot.series, SERIES):
        s.format.fill.solid()
        s.format.fill.fore_color.rgb = c


def _mbps(contract: dict, wan: str) -> str:
    down, up = contract.get(wan, (0, 0))
    if not down:
        return ""
    return f" {down:.0f}" + (f"/{up:.0f}" if up else "") + " Mbps"


def build_deck(periods: Dict[str, pd.DataFrame], choice: str, isp: dict, contract: dict) -> bytes:
    cur = periods[choice]
    w1, w2 = isp.get("WAN") or "WAN1", isp.get("WAN2") or "WAN2"
    val = lambda m: K.aggregate(cur, m)
    show = lambda m: K.fmt(val(m), K.KPIS[m])
    states = [K.evaluate(cur, m)[1][0] for m in K.BOARD]
    matrix = list(MATRIX) + [(k.label, m, None, None) for m, k in K.BOARD.items() if m.startswith("vpn")]
    bad, warn, ok = states.count("✖"), states.count("⚠"), states.count("✔")
    span = f"{cur.index.min():%d/%m/%Y} a {cur.index.max():%d/%m/%Y}"
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)

    s = _slide(prs, "Indicadores de conectividade")
    s.background.fill.solid()
    s.background.fill.fore_color.rgb = DARK
    s.shapes.title.top = Inches(2.2)
    s.shapes.title.text_frame.paragraphs[0].runs[0].font.size = Pt(44)
    s.shapes.title.text_frame.paragraphs[0].runs[0].font.color.rgb = WHITE
    _text(s, 0.6, 3.3, 12, 1.6, [f"Período: {choice}", f"Dias medidos: {span} ({len(cur)} dia(s))"], 20, WHITE)

    s = _slide(prs, f"{bad} indicador(es) fora da meta, {warn} no limite aceitável e {ok} no ideal")
    head = ["Indicador", "Empresa", w1 + _mbps(contract, "wan1"), w2 + _mbps(contract, "wan2"), "Ideal", "Limite"]
    tb = s.shapes.add_table(len(matrix) + 1, len(head), Inches(0.6), Inches(1.45), Inches(12.1), Inches(4.8)).table
    for c, (h, w) in enumerate(zip(head, (3.4, 1.7, 2.5, 2.5, 1.0, 1.0))):
        tb.columns[c].width = Inches(w)
        _cell(tb.cell(0, c), h, WHITE, True, DARK)
    for r, (name, *metrics) in enumerate(matrix, 1):
        fill = LIGHT if r % 2 == 0 else WHITE
        _cell(tb.cell(r, 0), name, INK, True, fill)
        for c, m in enumerate(metrics, 1):
            if m is None:
                _cell(tb.cell(r, c), "", MUTED, fill=fill)
                continue
            _, stt, _, note = K.evaluate(cur, m)
            days = int(cur[m].notna().sum()) if m in cur else 0
            part = f" ({days} de {len(cur)} d)" if not K.KPIS[m].ratio and days < len(cur) else ""
            txt = "sem ocorrência" if val(m) is None and K._why_empty(m, K.KPIS[m], cur) else (
                f"{stt[0]} {show(m)}{part}" if val(m) is not None else "sem dados")
            _cell(tb.cell(r, c), txt, STATUS.get(stt[0], INK), True, fill)
        k = K.KPIS[next(m for m in metrics if m)]
        op = "≥" if k.higher_better else "≤"
        _cell(tb.cell(r, 4), f"{op} {K.fmt(k.target, k)}", MUTED, fill=fill, size=12)
        _cell(tb.cell(r, 5), f"{op} {K.fmt(k.warn, k)}", MUTED, fill=fill, size=12)
    _text(s, 0.6, 6.5, 12.1, 0.6, ["✔ ideal ou na meta   ⚠ aceitável ou incompleto   ✖ fora da meta"], 12, MUTED)

    gap = K.evaluate(cur, "avail_internet")[3]
    s = _slide(prs, f"A empresa ficou {show('down_min_internet')} sem internet no período"
               + (f" (medição incompleta: {gap})" if gap else ""))
    _chart(s, 0.6, 7.4, "Minutos fora por período", periods,
           {w1: "down_min_wan1", w2: "down_min_wan2"}, 1)
    _text(s, 8.4, 1.7, 4.3, 4.6, [
        f"Uptime da internet: {show('avail_internet')}",
        f"Interrupções da internet: {show('incidents_internet')}",
        f"Comutação para o reserva: {K.show_value(cur, 'switch')} na queda direta, "
        f"{K.show_value(cur, 'switch_degraded')} com link degradado",
        f"Reinícios do gateway: {show('gw_reboots')}"], 18)

    s = _slide(prs, f"Perda de pacotes: {w1} {show('loss_wan1')} e {w2} {show('loss_wan2')}")
    _chart(s, 0.6, 5.9, "Perda de pacotes (%), limite 0,5%", periods, {w1: "loss_wan1", w2: "loss_wan2"}, 2)
    _chart(s, 6.8, 5.9, "Latência (ms), limite 50 ms", periods, {w1: "latency_wan1", w2: "latency_wan2"}, 1)

    s = _slide(prs, f"Uso de banda no pico: {w1} {show('bw_pct_wan1')} e {w2} {show('bw_pct_wan2')}")
    _chart(s, 0.6, 7.4, "Uso da banda contratada no pico (%), limite 80%", periods,
           {w1: "bw_pct_wan1", w2: "bw_pct_wan2"}, 1)
    _text(s, 8.4, 1.7, 4.3, 4.6, [
        f"{w1} no pico: {show('bw_p95_down_wan1')} de download e {show('bw_p95_up_wan1')} de upload",
        f"{w2} no pico: {show('bw_p95_down_wan2')} de download e {show('bw_p95_up_wan2')} de upload",
        f"{w2} é o link reserva: pouco uso é esperado",
        f"Tráfego total: {show('traffic_gb')}"], 16)

    s = _slide(prs, "Como os números são medidos")
    notes = [
        f"Amostra iniciada em {KPI_START:%d/%m/%Y}. Cada mês ou semana é calculado em separado.",
        "Fonte: UDM. Exceção: jitter, medido por sonda própria no servidor, pelo link em uso.",
        "Uptime e MTTR: eventos de queda e retorno registrados pelo UDM.",
        "Latência e perda: médias medidas pelo UDM. Os destinos de teste de cada link podem ser diferentes.",
        "Uso de banda: percentil 95 por minuto, dias úteis das 8h às 18h, sobre a banda contratada, no pior dia.",
        f"O monitoramento coletou dados em {show('coverage')} do período.",
    ]
    unknown = int(sum(cur[c].sum() for c in ("unknown_wan1", "unknown_wan2") if c in cur))
    if unknown:
        notes.append(f"{unknown} queda(s) sem horário de retorno registrado: o tempo fora não entra na conta.")
    _text(s, 0.6, 1.6, 12.1, 4.8, notes, 18)

    out = io.BytesIO()
    prs.save(out)
    return out.getvalue()
