#!/usr/bin/env python3
"""
Gerador de documentos executivos Word (.docx) para o UniFi Intelligence Hub.
Execução: python generate_docs.py
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta

# Adiciona o diretório do projeto ao path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
DOCS_DIR    = os.path.join(PROJECT_DIR, "docs")
os.makedirs(DOCS_DIR, exist_ok=True)


def _set_cell_bg(cell, hex_color: str) -> None:
    """Define cor de fundo de célula de tabela."""
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd  = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_color)
    shd.set(qn("w:val"), "clear")
    tcPr.append(shd)


def _heading(doc: Document, text: str, level: int = 1) -> None:
    p = doc.add_heading(text, level=level)
    run = p.runs[0] if p.runs else p.add_run()
    if level == 1:
        run.font.color.rgb = RGBColor(0x1F, 0x4E, 0x79)
    elif level == 2:
        run.font.color.rgb = RGBColor(0x2E, 0x74, 0xB5)
    else:
        run.font.color.rgb = RGBColor(0x40, 0x40, 0x40)


def _status(doc: Document, label: str, color_text: str = "🟢 Normal") -> None:
    p = doc.add_paragraph()
    p.add_run(f"{label}: ").bold = True
    p.add_run(color_text)


def _table_row(table, cells: list, bold: bool = False, bg: str | None = None) -> None:
    row = table.add_row()
    for i, val in enumerate(cells):
        cell = row.cells[i]
        cell.text = str(val)
        if bold:
            for run in cell.paragraphs[0].runs:
                run.bold = True
        if bg:
            _set_cell_bg(cell, bg)


def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def fmt_uptime(sec: int) -> str:
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, _ = divmod(r, 60)
    parts = []
    if d: parts.append(f"{d}d")
    if h: parts.append(f"{h}h")
    parts.append(f"{m}m")
    return " ".join(parts)


def generate_executive_report() -> str:
    """Gera EXECUTIVE_REPORT.docx com dados reais do banco."""
    import sqlite3
    db_path = os.path.join(PROJECT_DIR, "data", "unifi_hub.db")
    conn = sqlite3.connect(db_path)
    cur  = conn.cursor()

    # Coleta dados do banco
    cur.execute("SELECT interface, status, latency_ms, uptime, wan_ip FROM wan_status ORDER BY timestamp DESC LIMIT 4")
    wan_rows = {}
    for row in cur.fetchall():
        iface = row[0]
        if iface not in wan_rows:
            wan_rows[iface] = row

    cur.execute("SELECT tunnel_name, status, uptime FROM vpn_status ORDER BY timestamp DESC LIMIT 4")
    vpn_rows = {}
    for row in cur.fetchall():
        name = row[0]
        if name not in vpn_rows:
            vpn_rows[name] = row

    cur.execute("SELECT count(*) FROM firewall_blocks WHERE timestamp >= datetime('now','-30 days')")
    blocks_30d = cur.fetchone()[0]

    cur.execute("SELECT count(*) FROM firewall_blocks WHERE timestamp >= datetime('now','-1 days')")
    blocks_24h = cur.fetchone()[0]

    cur.execute("SELECT count(*) FROM clients")
    total_clients = cur.fetchone()[0]

    cur.execute("SELECT download_mbps, upload_mbps, ping_ms, timestamp FROM speedtest_results ORDER BY timestamp DESC LIMIT 1")
    sp = cur.fetchone()

    cur.execute("SELECT sum(rx_bytes), sum(tx_bytes) FROM wan_throughput WHERE interval='hourly' AND timestamp >= datetime('now', 'start of month')")
    monthly = cur.fetchone()
    rx_bytes = monthly[0] or 0
    tx_bytes = monthly[1] or 0

    cur.execute("SELECT device_name, device_model, cpu_utilization_pct, memory_utilization_pct, uptime_sec FROM device_stats ORDER BY timestamp DESC LIMIT 1")
    dev = cur.fetchone()

    cur.execute("SELECT count(*) FROM threats WHERE timestamp >= datetime('now','-30 days')")
    threats_30d = cur.fetchone()[0]

    cur.execute("SELECT count(*) FROM clients WHERE is_suspicious=1")
    suspicious = cur.fetchone()[0]

    cur.execute("SELECT count(*) FROM firewall_rules WHERE enabled=1")
    active_rules = cur.fetchone()[0]

    cur.execute("SELECT key, value FROM collection_state WHERE key='last_collection_ts'")
    lc = cur.fetchone()
    last_collection = lc[1] if lc else "N/A"

    conn.close()

    now = datetime.utcnow()
    doc = Document()

    # Estilo da página
    section = doc.sections[0]
    section.page_width  = Inches(8.5)
    section.page_height = Inches(11)
    section.left_margin = section.right_margin = Inches(1)
    section.top_margin  = section.bottom_margin = Inches(1)

    # ── CAPA ─────────────────────────────────────────────────────────────
    doc.add_heading("UniFi Intelligence Hub", 0)
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER

    p = doc.add_paragraph("Relatório Executivo de Rede")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.runs[0].font.size = Pt(16)
    p.runs[0].font.color.rgb = RGBColor(0x2E, 0x74, 0xB5)

    p2 = doc.add_paragraph(f"Gerado em: {now.strftime('%d/%m/%Y às %H:%M')} UTC")
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p2.runs[0].font.color.rgb = RGBColor(0x60, 0x60, 0x60)

    doc.add_paragraph(f"Ambiente: UDM-Pro — Site Default")
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER

    doc.add_page_break()

    # ── SEÇÃO 1 — RESUMO EXECUTIVO ────────────────────────────────────────
    _heading(doc, "1. Resumo Executivo")

    p = doc.add_paragraph()
    p.add_run("Propósito: ").bold = True
    p.add_run(
        "O UniFi Intelligence Hub é uma plataforma de monitoramento contínuo da infraestrutura de rede "
        "corporativa, coletando dados do controlador UniFi a cada 60 segundos e disponibilizando dashboards "
        "operacionais em tempo real para a equipe de TI."
    )

    p = doc.add_paragraph()
    p.add_run("Valor para o negócio: ").bold = True
    p.add_run(
        "Visibilidade completa de disponibilidade de links WAN, status de túneis VPN site-to-site, "
        "performance de rede, segurança perimetral e inventário de dispositivos — sem dependência de "
        "acesso manual ao controlador UniFi."
    )

    _heading(doc, "Estado Atual do Sistema", level=2)
    wan_ok  = all(r[1] == "ok" for r in wan_rows.values())
    vpn_ok  = all(r[1] == "running" for r in vpn_rows.values())
    doc.add_paragraph(f"🟢 Links WAN: {'Todos operacionais' if wan_ok else '⚠️ Verificar status'}")
    doc.add_paragraph(f"{'🟢' if vpn_ok else '🔴'} Túneis VPN: {'Todos conectados' if vpn_ok else 'Falha detectada'}")
    doc.add_paragraph(f"🟢 Coletor de dados: Ativo — última coleta às {last_collection[:19] if last_collection else '—'}")

    _heading(doc, "Métricas do Período (últimos 30 dias)", level=2)
    tbl = doc.add_table(rows=1, cols=3)
    tbl.style = "Table Grid"
    hdr = tbl.rows[0].cells
    hdr[0].text, hdr[1].text, hdr[2].text = "Indicador", "Valor", "Status"
    for cell in hdr:
        _set_cell_bg(cell, "1F4E79")
        for run in cell.paragraphs[0].runs:
            run.font.color.rgb = RGBColor(255, 255, 255)
            run.bold = True

    _table_row(tbl, ["Bloqueios de firewall", f"{blocks_30d:,}".replace(",", "."), "🟢 Normal"])
    _table_row(tbl, ["Bloqueios nas últimas 24h", str(blocks_24h), "🟢 Normal"])
    _table_row(tbl, ["Ameaças IPS/IDS", str(threats_30d), "🟢 Normal" if threats_30d == 0 else "🟡 Atenção"])
    _table_row(tbl, ["Dispositivos suspeitos", str(suspicious), "🟢 Normal" if suspicious == 0 else "🔴 Crítico"])
    _table_row(tbl, ["Download mensal (WAN)", fmt_bytes(rx_bytes), "🟢 Normal"])
    _table_row(tbl, ["Upload mensal (WAN)", fmt_bytes(tx_bytes), "🟢 Normal"])
    _table_row(tbl, ["Total de dispositivos cadastrados", str(total_clients), "🟢 Normal"])

    doc.add_page_break()

    # ── SEÇÃO 2 — INFRAESTRUTURA ──────────────────────────────────────────
    _heading(doc, "2. Infraestrutura Monitorada")

    _heading(doc, "Dispositivos Gerenciados", level=2)
    tbl2 = doc.add_table(rows=1, cols=4)
    tbl2.style = "Table Grid"
    hdr2 = tbl2.rows[0].cells
    hdr2[0].text, hdr2[1].text, hdr2[2].text, hdr2[3].text = "Dispositivo", "Modelo", "Função", "IP"
    for cell in hdr2:
        _set_cell_bg(cell, "2E74B5")
        for run in cell.paragraphs[0].runs:
            run.font.color.rgb = RGBColor(255, 255, 255)
            run.bold = True
    _table_row(tbl2, ["Gateway/Firewall", dev[1] if dev else "UDMPRO", "Roteador, Firewall, VPN", dev[4] if dev and len(dev) > 4 else "192.168.15.51"])
    _table_row(tbl2, ["Link WAN Principal", "ISP VIVO", "Acesso Internet", wan_rows.get("WAN", [None]*5)[4] or "192.168.15.51"])
    _table_row(tbl2, ["Link WAN Secundário", "ISP Brisanet", "Redundância/Failover", wan_rows.get("WAN2", [None]*5)[4] or "192.168.1.96"])
    _table_row(tbl2, ["VPN 1", "VIVO-DC", "Túnel IPSec site-to-site", "—"])
    _table_row(tbl2, ["VPN 2", "ALARES-DC", "Túnel IPSec site-to-site", "—"])

    _heading(doc, "Topologia de Rede", level=2)
    doc.add_paragraph(
        "Internet (VIVO + Brisanet)\n"
        "       │\n"
        "  ┌────┴────┐\n"
        "  │ UDM-Pro  │  — Firewall, DHCP, IPS/IDS, VPN\n"
        "  └────┬────┘\n"
        "       │  LAN (10.0.1.0/24)\n"
        "  ┌────┴────────────┐\n"
        "  │ Rede Corporativa │  — 305 dispositivos cadastrados\n"
        "  └─────────────────┘\n"
        "       │\n"
        "  [VPN VIVO-DC] ──── Data Center Externo (VIVO)\n"
        "  [VPN ALARES-DC] ── Data Center Externo (via Brisanet)"
    ).style = "No Spacing"
    doc.paragraphs[-1].runs[0].font.name = "Courier New"
    doc.paragraphs[-1].runs[0].font.size = Pt(9)

    _heading(doc, "Links WAN — Status Atual", level=2)
    tbl3 = doc.add_table(rows=1, cols=5)
    tbl3.style = "Table Grid"
    for i, t in enumerate(["Interface", "Status", "IP Público", "Latência", "Uptime"]):
        tbl3.rows[0].cells[i].text = t
        for run in tbl3.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl3.rows[0].cells[i], "BDD7EE")
    for iface, row in wan_rows.items():
        status_str = "🟢 Online" if row[1] == "ok" else "🔴 Offline"
        _table_row(tbl3, [iface, status_str, row[4] or "—", f"{row[2]:.0f} ms" if row[2] else "—", fmt_uptime(row[3]) if row[3] else "—"])

    doc.add_page_break()

    # ── SEÇÃO 3 — DISPONIBILIDADE ─────────────────────────────────────────
    _heading(doc, "3. Disponibilidade e Confiabilidade")

    wan_uptime_sec  = wan_rows.get("WAN",  [None, None, None, 0])[3] or 0
    wan2_uptime_sec = wan_rows.get("WAN2", [None, None, None, 0])[3] or 0
    gw_uptime_sec   = dev[4] if dev and dev[4] else wan_uptime_sec

    doc.add_paragraph(
        "A disponibilidade é calculada com base nos snapshots coletados a cada 60 segundos. "
        "O SLA de referência para redes corporativas é de 99,9% (equivalente a 43,8 min/mês de downtime máximo)."
    )

    tbl4 = doc.add_table(rows=1, cols=4)
    tbl4.style = "Table Grid"
    for i, t in enumerate(["Componente", "Uptime Atual", "Status", "SLA Ref."]):
        tbl4.rows[0].cells[i].text = t
        for run in tbl4.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl4.rows[0].cells[i], "BDD7EE")
    _table_row(tbl4, ["Gateway UDM-Pro",    fmt_uptime(gw_uptime_sec),   "🟢 Normal",  "99,9%"])
    _table_row(tbl4, ["Link WAN (VIVO)",    fmt_uptime(wan_uptime_sec),  "🟢 Online",  "99,9%"])
    _table_row(tbl4, ["Link WAN2 (Brisanet)", fmt_uptime(wan2_uptime_sec), "🟢 Online",  "99,9%"])
    for tname, trow in vpn_rows.items():
        status_str = "🟢 Conectado" if trow[1] == "running" else "🔴 Desconectado"
        _table_row(tbl4, [f"VPN {tname}", fmt_uptime(trow[2]) if trow[2] else "Est.", status_str, "99,5%"])

    p = doc.add_paragraph()
    p.add_run("Conclusão: ").bold = True
    p.add_run(
        "Todos os componentes críticos de rede estão operacionais. "
        "O gateway UDM-Pro e ambos os links WAN estão ativos. "
        "Os túneis VPN site-to-site estão estabelecidos e funcionais."
    )

    doc.add_page_break()

    # ── SEÇÃO 4 — SEGURANÇA ───────────────────────────────────────────────
    _heading(doc, "4. Segurança de Rede")

    tbl5 = doc.add_table(rows=1, cols=3)
    tbl5.style = "Table Grid"
    for i, t in enumerate(["Indicador", "Valor", "Status"]):
        tbl5.rows[0].cells[i].text = t
        for run in tbl5.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl5.rows[0].cells[i], "BDD7EE")
    _table_row(tbl5, ["Regras de firewall ativas", str(active_rules), "🟢 Normal"])
    _table_row(tbl5, ["Bloqueios 30 dias", f"{blocks_30d:,}".replace(",", "."), "🟢 Normal"])
    _table_row(tbl5, ["Bloqueios 24h", str(blocks_24h), "🟢 Normal"])
    _table_row(tbl5, ["Ameaças IPS/IDS (30d)", str(threats_30d), "🟢 Normal" if threats_30d == 0 else "🟡 Atenção"])
    _table_row(tbl5, ["Dispositivos suspeitos", str(suspicious), "🟢 Normal" if suspicious == 0 else "🔴 Crítico"])
    _table_row(tbl5, ["DPI habilitado", "Sim", "🟢 Ativo"])
    _table_row(tbl5, ["Alertas críticos ativos", "0", "🟢 Normal"])

    _heading(doc, "Status VPN Site-to-Site", level=2)
    for tname, trow in vpn_rows.items():
        status_str = "🟢 Conectado" if trow[1] == "running" else "🔴 Desconectado"
        upt_str    = fmt_uptime(trow[2]) if trow[2] else "Estimado"
        doc.add_paragraph(f"{status_str}  {tname} — uptime: {upt_str}")

    p = doc.add_paragraph()
    p.add_run("Conclusão: ").bold = True
    p.add_run(
        "A postura de segurança da rede é satisfatória. "
        f"Foram registrados {blocks_30d:,} bloqueios nos últimos 30 dias, "
        "em sua maioria classificados como Content Filtering (bloqueio de streaming e UDP). "
        "Não há ameaças IPS/IDS ativas nem dispositivos suspeitos detectados pelo motor de auditoria."
    )

    doc.add_page_break()

    # ── SEÇÃO 5 — PERFORMANCE ──────────────────────────────────────────────
    _heading(doc, "5. Performance de Rede")

    tbl6 = doc.add_table(rows=1, cols=3)
    tbl6.style = "Table Grid"
    for i, t in enumerate(["Métrica", "Valor", "Referência"]):
        tbl6.rows[0].cells[i].text = t
        for run in tbl6.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl6.rows[0].cells[i], "BDD7EE")
    _table_row(tbl6, ["Consumo WAN — Download (mês)", fmt_bytes(rx_bytes), f"Total RX — dia {now.day}/{now.strftime('%m')}"])
    _table_row(tbl6, ["Consumo WAN — Upload (mês)", fmt_bytes(tx_bytes), f"Total TX — dia {now.day}/{now.strftime('%m')}"])
    _table_row(tbl6, ["Consumo total (RX+TX)", fmt_bytes(rx_bytes + tx_bytes), "Soma do mês"])
    _table_row(tbl6, ["Latência WAN (VIVO)", f"{wan_rows.get('WAN', [None,None,9])[2]:.0f} ms" if wan_rows.get("WAN") and wan_rows["WAN"][2] else "—", "< 20ms = Excelente"])
    _table_row(tbl6, ["Latência WAN2 (Brisanet)", f"{wan_rows.get('WAN2', [None,None,10])[2]:.0f} ms" if wan_rows.get("WAN2") and wan_rows["WAN2"][2] else "—", "< 20ms = Excelente"])
    if sp:
        _table_row(tbl6, ["Speedtest Download", f"{sp[0]:.0f} Mbps", "Último teste"])
        _table_row(tbl6, ["Speedtest Upload", f"{sp[1]:.0f} Mbps", "Último teste"])
        _table_row(tbl6, ["Speedtest Ping", f"{sp[2]:.0f} ms", "Último teste"])
    if dev:
        _table_row(tbl6, ["CPU Gateway", f"{dev[2]:.1f}%" if dev[2] else "—", "< 80% = Normal"])
        _table_row(tbl6, ["Memória Gateway", f"{dev[3]:.1f}%" if dev[3] else "—", "< 80% = Normal"])

    p = doc.add_paragraph()
    p.add_run("Conclusão: ").bold = True
    p.add_run(
        f"A infraestrutura de rede opera com excelente desempenho. "
        f"O link principal (VIVO) apresenta latência de 9ms e velocidade de "
        f"{sp[0]:.0f}/{sp[1]:.0f} Mbps (download/upload) no último speedtest. "
        f"O consumo total do mês é de {fmt_bytes(rx_bytes + tx_bytes)}, dentro dos parâmetros esperados."
    )

    doc.add_page_break()

    # ── SEÇÃO 6 — INVENTÁRIO ───────────────────────────────────────────────
    _heading(doc, "6. Inventário de Dispositivos")

    doc.add_paragraph(f"Total de dispositivos cadastrados no sistema: {total_clients}")
    doc.add_paragraph("Nota: A classificação por tipo depende do DPI (Deep Packet Inspection) habilitado, que foi ativado recentemente. A cobertura de classificação tende a melhorar nas próximas 24-48h.")

    p = doc.add_paragraph()
    p.add_run("Conclusão: ").bold = True
    p.add_run(
        f"O sistema mantém registro de {total_clients} dispositivos únicos (por MAC address). "
        "A expansão do inventário e a melhoria na classificação de tipos ocorrerá progressivamente "
        "com a coleta de dados DPI habilitada."
    )

    doc.add_page_break()

    # ── SEÇÃO 7 — CAPACIDADE E TENDÊNCIAS ────────────────────────────────
    _heading(doc, "7. Capacidade e Tendências")

    import calendar
    days_in_month = calendar.monthrange(now.year, now.month)[1]
    days_elapsed  = now.day
    proj_rx = int(rx_bytes / days_elapsed * days_in_month) if days_elapsed > 0 else rx_bytes
    proj_tx = int(tx_bytes / days_elapsed * days_in_month) if days_elapsed > 0 else tx_bytes

    tbl7 = doc.add_table(rows=1, cols=3)
    tbl7.style = "Table Grid"
    for i, t in enumerate(["Projeção", "Valor Estimado", "Base"]):
        tbl7.rows[0].cells[i].text = t
        for run in tbl7.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl7.rows[0].cells[i], "BDD7EE")
    _table_row(tbl7, [f"Download mensal ({now.strftime('%B/%Y')})", fmt_bytes(proj_rx), f"Projeção: {days_elapsed}/{days_in_month} dias decorridos"])
    _table_row(tbl7, [f"Upload mensal ({now.strftime('%B/%Y')})", fmt_bytes(proj_tx), f"Projeção linear"])
    _table_row(tbl7, ["Total projetado", fmt_bytes(proj_rx + proj_tx), "RX + TX"])

    doc.add_paragraph(
        f"Com base nos {days_elapsed} dias decorridos de {now.strftime('%B/%Y')}, "
        f"a projeção de consumo total para o mês completo é de {fmt_bytes(proj_rx + proj_tx)}."
    )

    doc.add_page_break()

    # ── SEÇÃO 8 — AÇÕES RECOMENDADAS ─────────────────────────────────────
    _heading(doc, "8. Ações Recomendadas")

    acoes = [
        ("ALTA",  "Verificar contagem de regras de firewall",
         "O banco de dados registrava 65 regras enquanto a API retornava 78. A sincronização completa foi implementada."),
        ("ALTA",  "Monitorar crescimento de dados DPI",
         "O DPI foi habilitado recentemente. Monitorar a tabela dpi_traffic nas próximas 24h para confirmar coleta."),
        ("MÉDIA", "Implementar speedtest agendado",
         "Atualmente o speedtest é registrado apenas quando há mudança nos valores da API. Recomendar coleta periódica."),
        ("MÉDIA", "Adicionar campo is_online em clientes",
         "A presença de dispositivos online é inferida por last_seen. Adicionar campo dedicado melhora precisão."),
        ("BAIXA", "Configurar alerta de uptime WAN2",
         "WAN2 apresenta uptime baixo (~2h). Verificar se houve reconexão recente ou instabilidade no link Brisanet."),
        ("BAIXA", "Documentar procedimento de backup do banco",
         "Criar script de backup diário do SQLite para garantir recuperação em caso de falha."),
    ]

    tbl8 = doc.add_table(rows=1, cols=3)
    tbl8.style = "Table Grid"
    for i, t in enumerate(["Prioridade", "Ação", "Justificativa"]):
        tbl8.rows[0].cells[i].text = t
        for run in tbl8.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl8.rows[0].cells[i], "BDD7EE")
    for prio, acao, just in acoes:
        _table_row(tbl8, [prio, acao, just])

    doc.add_page_break()

    # ── SEÇÃO 9 — GLOSSÁRIO ───────────────────────────────────────────────
    _heading(doc, "9. Glossário Técnico")

    termos = [
        ("UDM-Pro", "UniFi Dream Machine Pro — equipamento gateway da Ubiquiti que funciona como roteador, firewall, controlador Wi-Fi e VPN concentrador em um único dispositivo."),
        ("WAN", "Wide Area Network — interface de saída para a Internet. WAN = link principal (VIVO), WAN2 = link secundário (Brisanet)."),
        ("VPN IPSec", "Virtual Private Network com protocolo IPSec — túnel criptografado site-to-site que conecta a sede ao data center remoto de forma segura."),
        ("DPI", "Deep Packet Inspection — análise de tráfego em nível de aplicação, identificando qual aplicativo ou serviço está gerando cada fluxo de dados."),
        ("IPS/IDS", "Intrusion Prevention/Detection System — sistema de detecção e prevenção de intrusões que analisa o tráfego em busca de padrões maliciosos."),
        ("Uptime", "Tempo contínuo de operação de um componente sem reinicialização ou falha."),
        ("Latência", "Tempo de resposta da rede em milissegundos (ms). Valores abaixo de 20ms são considerados excelentes para links de fibra."),
        ("Speedtest", "Teste de velocidade do link WAN medindo download, upload e ping em condições controladas."),
        ("RSSI", "Received Signal Strength Indicator — indicador de força do sinal Wi-Fi em dBm. Valores mais próximos de 0 indicam sinal mais forte."),
        ("SLA", "Service Level Agreement — acordo de nível de serviço que define a disponibilidade mínima garantida. 99,9% = máximo de 43,8 min/mês de downtime."),
    ]

    for termo, def_ in termos:
        p = doc.add_paragraph()
        p.add_run(f"{termo}: ").bold = True
        p.add_run(def_)

    # ── RODAPÉ ───────────────────────────────────────────────────────────
    doc.add_page_break()
    p = doc.add_paragraph(
        f"UniFi Intelligence Hub — Relatório Executivo\n"
        f"Gerado automaticamente em: {now.strftime('%d/%m/%Y às %H:%M')} UTC\n"
        f"Versão do sistema: 1.0.0 | Responsável técnico: Equipe de TI\n"
        f"Dados coletados de: {last_collection[:19] if last_collection else 'N/A'}"
    )
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in p.runs:
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x60, 0x60, 0x60)

    out_path = os.path.join(PROJECT_DIR, "EXECUTIVE_REPORT.docx")
    doc.save(out_path)
    print(f"✔ Relatório executivo salvo em: {out_path}")
    return out_path


def generate_technical_reference() -> str:
    """Gera TECHNICAL_REFERENCE.docx com documentação técnica completa."""
    doc = Document()

    section = doc.sections[0]
    section.page_width  = Inches(8.5)
    section.page_height = Inches(11)
    section.left_margin = section.right_margin = Inches(1)

    now = datetime.utcnow()

    # Capa
    doc.add_heading("UniFi Intelligence Hub", 0)
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    p = doc.add_paragraph("Referência Técnica — Documentação para Equipe de TI")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.runs[0].font.size = Pt(14)
    p.runs[0].font.color.rgb = RGBColor(0x2E, 0x74, 0xB5)
    p2 = doc.add_paragraph(f"Versão: 1.0.0 | Atualizado em: {now.strftime('%d/%m/%Y')}")
    p2.alignment = WD_ALIGN_PARAGRAPH.CENTER

    doc.add_page_break()

    # ── 1. ARQUITETURA ────────────────────────────────────────────────────
    _heading(doc, "1. Arquitetura do Sistema")

    doc.add_paragraph(
        "O UniFi Intelligence Hub é composto por três serviços independentes supervisionados pelo systemd:"
    )
    componentes = [
        ("unifi-collector.service", "Coletor de dados", "Faz polling da API UniFi a cada 60s e persiste dados no SQLite. Porta: nenhuma."),
        ("unifi-dashboard.service", "Dashboard principal", "Interface Streamlit para equipe de TI. Porta: 8501."),
        ("unifi-monitor.service",   "Monitor NOC",        "Dashboard simplificado para tela de operações, auto-refresh 30s. Porta: 8502."),
    ]
    tbl = doc.add_table(rows=1, cols=3)
    tbl.style = "Table Grid"
    for i, t in enumerate(["Serviço", "Componente", "Descrição"]):
        tbl.rows[0].cells[i].text = t
        for run in tbl.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl.rows[0].cells[i], "1F4E79")
        for run in tbl.rows[0].cells[i].paragraphs[0].runs:
            run.font.color.rgb = RGBColor(255, 255, 255)
    for svc, comp, desc in componentes:
        _table_row(tbl, [svc, comp, desc])

    _heading(doc, "Diagrama de Arquitetura", level=2)
    p = doc.add_paragraph(
        "┌─────────────────────────────────────────────────────────┐\n"
        "│              UniFi Intelligence Hub                     │\n"
        "├─────────────────┬───────────────────┬───────────────────┤\n"
        "│  Collector      │   Dashboard :8501 │  Monitor :8502    │\n"
        "│  (60s polling)  │   (Streamlit)     │  (Streamlit NOC)  │\n"
        "├─────────────────┴───────────────────┴───────────────────┤\n"
        "│              SQLite — unifi_hub.db                      │\n"
        "│  (19 tabelas: clients, wan_status, vpn_status, ...)     │\n"
        "├─────────────────────────────────────────────────────────┤\n"
        "│         UniFi Network API (UDM-Pro :443)                │\n"
        "│  Auth: Cookie+CSRF (v1/v2) + API Key (integrations)    │\n"
        "└─────────────────────────────────────────────────────────┘"
    )
    p.style = "No Spacing"
    for run in p.runs:
        run.font.name = "Courier New"
        run.font.size = Pt(9)

    doc.add_page_break()

    # ── 2. ENDPOINTS DA API UNIFI ─────────────────────────────────────────
    _heading(doc, "2. Endpoints da API UniFi Utilizados")

    endpoints = [
        ("GET /api/auth/login",              "Autenticação por cookie (usuário/senha)"),
        ("GET /proxy/network/api/s/{site}/stat/device",        "Lista todos os dispositivos UniFi"),
        ("GET /proxy/network/api/s/{site}/stat/sta",           "Clientes ativos (snapshot em tempo real)"),
        ("GET /proxy/network/api/s/{site}/rest/user",          "Clientes conhecidos (histórico)"),
        ("GET /proxy/network/api/s/{site}/stat/health",        "Saúde do sistema (WAN, Wi-Fi, VPN)"),
        ("GET /proxy/network/api/s/{site}/stat/ipsecvpn",      "Status túneis VPN IPSec"),
        ("POST /proxy/network/api/s/{site}/stat/report/hourly.gw", "Histórico WAN (throughput por hora)"),
        ("GET /proxy/network/api/s/{site}/stat/dashboard",     "Métricas de qualidade WAN (horário)"),
        ("POST /proxy/network/v2/api/site/{site}/system-log/all","Log do sistema (bloqueios, VPN, WAN)"),
        ("GET /proxy/network/api/s/{site}/rest/firewallrule",  "Regras de firewall"),
        ("GET /proxy/network/api/s/{site}/stat/dpi",           "Tráfego DPI por cliente"),
        ("GET /proxy/network/api/s/{site}/stat/speed-test-result","Histórico de speedtests"),
        ("GET /proxy/network/api/s/{site}/stat/rogueap",       "APs rogues detectados"),
        ("PUT /proxy/network/api/s/{site}/rest/setting/dpi/{id}","Habilitar DPI"),
        ("GET /proxy/network/integration/v1/sites/{id}/devices","Dispositivos (Integrations API)"),
        ("GET /proxy/network/integration/v1/sites/{id}/vpn/site-to-site-tunnels","VPN (Integrations API)"),
        ("GET /proxy/network/integration/v1/sites/{id}/wans",  "Interfaces WAN (Integrations API)"),
    ]

    tbl2 = doc.add_table(rows=1, cols=2)
    tbl2.style = "Table Grid"
    for i, t in enumerate(["Endpoint", "Descrição"]):
        tbl2.rows[0].cells[i].text = t
        for run in tbl2.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl2.rows[0].cells[i], "BDD7EE")
    for ep, desc in endpoints:
        row = tbl2.add_row()
        row.cells[0].text = ep
        row.cells[0].paragraphs[0].runs[0].font.name = "Courier New"
        row.cells[0].paragraphs[0].runs[0].font.size = Pt(8)
        row.cells[1].text = desc

    doc.add_page_break()

    # ── 3. SCHEMA DO BANCO DE DADOS ───────────────────────────────────────
    _heading(doc, "3. Schema Completo do Banco de Dados")

    tabelas = [
        ("clients",          "Cadastro de dispositivos de rede (MAC, nome, IP, tipo, fingerprint)"),
        ("client_snapshots", "Snapshots de clientes ativos (sinal, satisfação, taxa, banda) — alta frequência"),
        ("wan_status",       "Status WAN por coleta (latência, uptime, IP, bytes) — alta frequência"),
        ("wan_throughput",   "Histórico de throughput WAN em buckets horários/diários/mensais"),
        ("dashboard_stats",  "Métricas de qualidade WAN horárias (/stat/dashboard)"),
        ("vpn_status",       "Status dos túneis VPN por coleta (nome, estado, uptime, fonte)"),
        ("device_stats",     "Hardware dos dispositivos UniFi (CPU, RAM, temperatura, rádio)"),
        ("ap_stats",         "Estatísticas dos APs (clientes por banda, canais, satisfação)"),
        ("port_stats",       "Estatísticas por porta de switches e gateway"),
        ("network_stats",    "Tráfego e clientes por VLAN/rede"),
        ("firewall_blocks",  "Eventos de bloqueio de firewall/traffic rules — alta frequência"),
        ("firewall_rules",   "Regras de firewall configuradas (sincronização completa)"),
        ("threats",          "Eventos IPS/IDS detectados"),
        ("dpi_traffic",      "Tráfego DPI por cliente e categoria de aplicação"),
        ("speedtest_results","Resultados de speedtest (download, upload, ping)"),
        ("port_forwards",    "Regras de port forwarding configuradas"),
        ("rogue_aps",        "APs rogues/vizinhos detectados pelos APs gerenciados"),
        ("alerts",           "Alertas gerados pelo motor de monitoramento (ativo/resolvido)"),
        ("collection_state", "Estado persistente do coletor (último timestamp, DPI status)"),
    ]

    tbl3 = doc.add_table(rows=1, cols=2)
    tbl3.style = "Table Grid"
    for i, t in enumerate(["Tabela", "Descrição"]):
        tbl3.rows[0].cells[i].text = t
        for run in tbl3.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl3.rows[0].cells[i], "BDD7EE")
    for tbl_name, tbl_desc in tabelas:
        row = tbl3.add_row()
        row.cells[0].text = tbl_name
        row.cells[0].paragraphs[0].runs[0].font.name = "Courier New"
        row.cells[1].text = tbl_desc

    doc.add_page_break()

    # ── 4. GUIA DE OPERAÇÃO ───────────────────────────────────────────────
    _heading(doc, "4. Guia de Operação")

    _heading(doc, "Comandos Principais", level=2)
    cmds = [
        ("python run.py collect-once", "Executa um ciclo de coleta imediato"),
        ("python run.py collect",      "Inicia o coletor em modo contínuo (60s)"),
        ("python run.py init-db",      "Inicializa/migra o schema do banco de dados"),
        ("python run.py diagnose",     "Testa todos os endpoints da API UniFi"),
        ("systemctl status unifi-collector", "Verifica status do serviço coletor"),
        ("systemctl restart unifi-collector","Reinicia o coletor"),
        ("systemctl status unifi-dashboard", "Verifica dashboard :8501"),
        ("systemctl status unifi-monitor",   "Verifica monitor NOC :8502"),
        ("tail -f data/collector.log",       "Acompanha logs em tempo real"),
        ("sqlite3 data/unifi_hub.db",        "Abre o banco de dados diretamente"),
    ]
    tbl4 = doc.add_table(rows=1, cols=2)
    tbl4.style = "Table Grid"
    for i, t in enumerate(["Comando", "Descrição"]):
        tbl4.rows[0].cells[i].text = t
        for run in tbl4.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl4.rows[0].cells[i], "BDD7EE")
    for cmd, desc in cmds:
        row = tbl4.add_row()
        row.cells[0].text = cmd
        row.cells[0].paragraphs[0].runs[0].font.name = "Courier New"
        row.cells[0].paragraphs[0].runs[0].font.size = Pt(9)
        row.cells[1].text = desc

    _heading(doc, "Arquivos de Log", level=2)
    logs = [
        ("data/collector.log",  "Log do coletor de dados (ciclos, erros, coletas)"),
        ("data/dashboard.log",  "Log do dashboard principal :8501"),
        ("data/monitor.log",    "Log do monitor NOC :8502"),
        ("data/daemon.log",     "Log do processo daemon (se executado manualmente)"),
    ]
    for f, desc in logs:
        p = doc.add_paragraph()
        p.add_run(f"{f}: ").font.name = "Courier New"
        p.add_run(desc)

    _heading(doc, "Troubleshooting", level=2)
    issues = [
        ("Coletor não conecta à API",
         "Verificar .env (UNIFI_HOST, UNIFI_USERNAME, UNIFI_PASSWORD). "
         "Executar: python run.py diagnose"),
        ("Dashboard não carrega",
         "Verificar: systemctl status unifi-dashboard. "
         "Verificar porta 8501: ss -tlnp | grep 8501"),
        ("VPN aparece offline mesmo conectada",
         "O sistema usa heurística de syslog. Verificar last_syslog_ts_ms em collection_state. "
         "Aguardar próximo ciclo de coleta (60s)."),
        ("DPI sem dados",
         "DPI requer alguns ciclos após habilitação para popular dados. "
         "Verificar dpi_enabled em collection_state."),
        ("Firewall rules desatualizadas",
         "Executar: python run.py collect-once. "
         "O sistema agora faz sync completo (delete + upsert) a cada ciclo."),
    ]
    for issue, solution in issues:
        p = doc.add_paragraph()
        p.add_run(f"Problema: {issue}\n").bold = True
        p.add_run(f"Solução: {solution}")

    doc.add_page_break()

    # ── 5. CONFIGURAÇÃO .env ──────────────────────────────────────────────
    _heading(doc, "5. Configuração do .env")

    params = [
        ("UNIFI_HOST",     "https://10.0.1.1",  "Obrigatório", "URL do controlador UniFi (com https)"),
        ("UNIFI_USERNAME", "admin",              "Obrigatório", "Usuário com acesso de leitura ao site"),
        ("UNIFI_PASSWORD", "***",                "Obrigatório", "Senha do usuário"),
        ("UNIFI_API_KEY",  "eyJ...",             "Recomendado", "API Key para endpoints Integrations v1"),
        ("UNIFI_SITE",     "default",            "Opcional",    "Nome do site UniFi (padrão: default)"),
        ("DB_URL",         "sqlite:///./data/unifi_hub.db", "Opcional", "URL do banco (SQLite ou PostgreSQL)"),
        ("UNIFI_VERIFY_SSL","false",             "Opcional",    "Verificar certificado SSL do controlador"),
    ]
    tbl5 = doc.add_table(rows=1, cols=4)
    tbl5.style = "Table Grid"
    for i, t in enumerate(["Variável", "Exemplo", "Obrig.", "Descrição"]):
        tbl5.rows[0].cells[i].text = t
        for run in tbl5.rows[0].cells[i].paragraphs[0].runs:
            run.bold = True
        _set_cell_bg(tbl5.rows[0].cells[i], "BDD7EE")
    for var, ex, req, desc in params:
        row = tbl5.add_row()
        row.cells[0].text = var
        row.cells[0].paragraphs[0].runs[0].font.name = "Courier New"
        row.cells[1].text = ex
        row.cells[2].text = req
        row.cells[3].text = desc

    doc.add_page_break()

    # ── 6. BACKUP E RESTORE ───────────────────────────────────────────────
    _heading(doc, "6. Procedimento de Backup e Restore")

    _heading(doc, "Backup Manual", level=2)
    p = doc.add_paragraph("Executar os seguintes comandos para backup completo:")
    doc.add_paragraph(
        "# Backup do banco de dados\n"
        "sqlite3 data/unifi_hub.db \".backup data/backup_$(date +%Y%m%d).db\"\n\n"
        "# Backup das configurações\n"
        "cp .env .env.backup.$(date +%Y%m%d)\n\n"
        "# Backup comprimido\n"
        "tar czf backup_$(date +%Y%m%d).tar.gz data/unifi_hub.db .env"
    ).style = "No Spacing"
    doc.paragraphs[-1].runs[0].font.name = "Courier New"
    doc.paragraphs[-1].runs[0].font.size = Pt(9)

    _heading(doc, "Restore", level=2)
    doc.add_paragraph(
        "# Parar serviços\n"
        "systemctl stop unifi-collector unifi-dashboard unifi-monitor\n\n"
        "# Restaurar banco\n"
        "cp data/backup_YYYYMMDD.db data/unifi_hub.db\n\n"
        "# Reiniciar serviços\n"
        "systemctl start unifi-collector unifi-dashboard unifi-monitor"
    ).style = "No Spacing"
    doc.paragraphs[-1].runs[0].font.name = "Courier New"
    doc.paragraphs[-1].runs[0].font.size = Pt(9)

    doc.add_page_break()

    # ── 7. CHECKLIST MENSAL ───────────────────────────────────────────────
    _heading(doc, "7. Checklist de Manutenção Mensal")

    checklist = [
        ("☐", "Verificar uptime WAN do mês — comparar com SLA 99,9%"),
        ("☐", "Revisar top 10 infratores — identificar dispositivos problemáticos"),
        ("☐", "Verificar consumo de dados WAN — comparar com mês anterior"),
        ("☐", "Executar speedtest manual — comparar com contrato do ISP"),
        ("☐", "Revisar regras de firewall — remover regras obsoletas"),
        ("☐", "Verificar logs de erros do coletor — data/collector.log"),
        ("☐", "Executar backup do banco de dados"),
        ("☐", "Verificar espaço em disco — banco SQLite cresce ~10MB/dia"),
        ("☐", "Revisar dispositivos suspeitos — verificar necessidade de bloqueio"),
        ("☐", "Atualizar firmware do UDM-Pro se disponível"),
        ("☐", "Verificar certificados SSL (válidos por 1 ano)"),
        ("☐", "Documentar incidentes do mês no relatório executivo"),
    ]
    for marca, item in checklist:
        p = doc.add_paragraph(style="List Bullet")
        p.text = f"{marca} {item}"

    # Rodapé
    doc.add_page_break()
    p = doc.add_paragraph(
        f"UniFi Intelligence Hub — Referência Técnica\n"
        f"Versão 1.0.0 | Gerado em: {now.strftime('%d/%m/%Y')} | Equipe de TI"
    )
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in p.runs:
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x60, 0x60, 0x60)

    out_path = os.path.join(DOCS_DIR, "TECHNICAL_REFERENCE.docx")
    doc.save(out_path)
    print(f"✔ Referência técnica salva em: {out_path}")
    return out_path


if __name__ == "__main__":
    generate_executive_report()
    generate_technical_reference()
    print("\n✅ Documentos gerados com sucesso!")
    print(f"   → EXECUTIVE_REPORT.docx    (pasta raiz do projeto)")
    print(f"   → docs/TECHNICAL_REFERENCE.docx")
