"""
KPIs executivos diários (tabela kpi_daily). Fórmulas detalhadas em docs/KPIS.md.

Princípios:
- Só dias fechados (horário local). Sem dado suficiente → a métrica não é gravada
  (aparece como "sem dados"), nunca vira 0 nem 100%.
- Disponibilidade vem dos EVENTOS do UDM (wan_events), não de wan_status.status:
  em 2026-12-02 a Vivo caiu por 104 s e a coluna status continuou "ok".
- Idempotente: recalcular um dia sobrescreve as mesmas linhas.
"""
from __future__ import annotations

import json
from datetime import date, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from loguru import logger
from sqlalchemy import text

from src.models import KpiDaily

UTC_OFFSET = timedelta(hours=-3)   # America/Fortaleza, sem horário de verão
KPI_START = date(2026, 12, 1)      # decisão da diretoria: nada anterior entra na amostra
RECOMPUTE_DAYS = 10                # cobre retornos tardios; menor que a retenção mais curta (14 dias)
CONTRACT_STATE_KEY = "wan_contract_mbps"    # {"wan1": [down, up], ...}, gravado pelo coletor
MIN_COVERAGE_AVG = 50.0            # % do dia coletado para publicar médias
MIN_COVERAGE_SUM = 80.0            # idem para totais e picos (parcial subestima)

SWITCH_LIMIT_S = 15                # limite aceitável de comutação (diretoria)
# Comutação "com link degradado": o UDM viu perda/latência na WAN1 até 2 min antes da
# queda. Nesse caso o link segue fisicamente de pé e o UDM só troca depois que o
# monitor de SLA falha por um tempo (02/12: 59 s), enquanto na queda direta troca em
# segundos (11-25 s no histórico). Medidas separadas para a meta de 15 s valer só
# para o que o UDM consegue detectar na hora.
_DEGRADATION = {"ISP_PACKET_LOSS", "ISP_HIGH_LATENCY"}
DEGRADED_LOOKBACK_S = 120

Interval = Tuple[datetime, datetime]
# Até 10/12/2026 o coletor gravava na linha WAN, com o link caído, o uptime do GATEWAY
# (dias) e availability nula. Leitura legítima sem availability tem uptime pequeno.
_TRUSTED_UPTIME = "(availability IS NOT NULL OR uptime < 86400)"


def _dt(v: Any) -> datetime:
    return v if isinstance(v, datetime) else datetime.fromisoformat(str(v))


def merge(iv: List[Interval], gap_s: int = 0) -> List[Interval]:
    out: List[Interval] = []
    for s, e in sorted(iv):
        if out and (s - out[-1][1]).total_seconds() <= gap_s:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def intersect(a: List[Interval], b: List[Interval]) -> List[Interval]:
    return [(max(s1, s2), min(e1, e2)) for s1, e1 in a for s2, e2 in b
            if max(s1, s2) < min(e1, e2)]


def subtract(a: List[Interval], b: List[Interval]) -> List[Interval]:
    out = []
    for s, e in a:
        for bs, be in merge(b):
            if be <= s or bs >= e:
                continue
            if bs > s:
                out.append((s, bs))
            s = max(s, be)
        if s < e:
            out.append((s, e))
    return out


def seconds_in(iv: List[Interval], start: datetime, end: datetime) -> float:
    return sum((e - s).total_seconds() for s, e in intersect(merge(iv), [(start, end)]))


# O failover TEMPORARY conta como incidente, mas sem tempo: a DURATION dele repete a da
# queda anterior (31/10 151 s, 20/11 21 s, 21/11 22 s) e criaria queda fantasma.
_MOMENTARY = "NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY"
_CLOSING = {"NETWORK_WAN_RESTORED", "NETWORK_RETURNED_FROM_BACKUP_WAN", "NETWORK_WAN_FAILED_TEMPORARY", _MOMENTARY}
_OPENING = {"NETWORK_WAN_FAILED", "NETWORK_FAILED_OVER_TO_BACKUP_WAN"}


def build_outages(events: List[Dict[str, Any]], now: datetime, recovered_at=None,
                  down_readings: Optional[Dict[str, List[datetime]]] = None,
                  first_back=None) -> Dict[str, Any]:
    """
    Reconstrói as quedas a partir dos eventos do UDM.

    Eventos de fim trazem DURATION: queda = [timestamp - duração, timestamp]. O início
    recua até o evento de abertura (FAILED, FAILED_OVER ou failover TEMPORARY) e até a
    leitura "down" do coletor que o antecede: o UDM às vezes informa só a parte final
    (03/12: WAN2 "down" às 18:32:11, FAILED 18:32:52, RESTORED 18:34:04 com 21 s).
    Um evento de início sem fim, se for o último do link, vale até o retorno achado
    por `recovered_at(wan_id, ts)` ou até agora; se houver eventos posteriores, a
    duração é desconhecida: conta como incidente, sem somar tempo.
    O failover TEMPORARY sozinho vale até o uptime do link zerar na 1ª leitura seguinte
    (volta comprovada, até 10 min e antes do próximo evento); sem essa prova, é queda sem
    duração conhecida. Ele NÃO conta como o reserva ter assumido: em 10/12 o ping do hub
    perdeu 250-306 s nessas trocas, o que só bate com a internet fora a queda inteira.
    """
    down: Dict[str, List[Interval]] = {"WAN1": [], "WAN2": []}
    unknown: Dict[str, List[datetime]] = {"WAN1": [], "WAN2": []}
    backup: List[Interval] = []
    ongoing: List[Interval] = []
    readings = down_readings or {}
    by_wan = {w: sorted((e for e in events if e["wan_id"] == w), key=lambda e: e["timestamp"])
              for w in down}
    for wan, evs in by_wan.items():
        closes = [e for e in evs if e["key"] in _CLOSING and e["key"] != _MOMENTARY]
        links = [e for e in evs if e["key"] in _OPENING | _CLOSING]

        def next_event(ts):
            return min((x["timestamp"] for x in links if x["timestamp"] > ts), default=None)

        # 1) TEMPORARY: fantasma (repete a duração do retorno anterior) é descartado;
        #    com volta comprovada pelo uptime vira queda própria; o resto pode abrir a próxima.
        opener_ts = [e["timestamp"] for e in evs if e["key"] in _OPENING]
        for e in evs:
            if e["key"] != _MOMENTARY:
                continue
            ts, dur = e["timestamp"], e["duration_s"]
            if dur and any(c["duration_s"] == dur and timedelta(0) <= ts - c["timestamp"] <= timedelta(seconds=300)
                           for c in closes):
                continue
            nxt = next_event(ts)
            # 1ª leitura depois do evento: se o uptime não zerou, não há volta comprovada
            back = (first_back or recovered_at)(wan, ts) if (first_back or recovered_at) else None
            if back is not None and back <= ts:
                back = None
            raw_next = [c["timestamp"] - timedelta(seconds=c["duration_s"] or 0)
                        for c in closes if c["timestamp"] > ts]
            if back and back - ts <= timedelta(minutes=10) and (nxt is None or back <= nxt + timedelta(seconds=5)) \
                    and (not raw_next or back < min(raw_next)):
                down[wan].append((ts, back))
            else:
                opener_ts.append(ts)
        opener_ts.sort()

        # 2) Eventos de fim
        for e in closes:
            ts, dur = e["timestamp"], e["duration_s"] or 0
            start = ts - timedelta(seconds=dur)
            # Abertura do mesmo incidente: depois do fim anterior e até 3 min antes do início
            # calculado. Acima de 1 h o UDM trunca DURATION para horas cheias (47h49 → 47h):
            # a janela vai a 1 h, mas nunca antes do fim da queda anterior.
            lo = start - (timedelta(hours=1) if dur >= 3600 else timedelta(seconds=180))
            prev = [c["timestamp"] for c in closes if c["timestamp"] <= start]
            prev += [f for s0, f in down[wan] if f <= start]
            if prev:
                lo = max(lo, max(prev))
            start = min([t for t in opener_ts if lo < t <= start] or [start])
            down[wan].append((start, ts))

        # 3) Leituras "down" do coletor logo antes de uma queda adiantam o início
        if readings.get(wan):
            fixed = []
            for s0, f in merge(down[wan]):
                before = [t for t in readings[wan] if s0 - timedelta(seconds=180) <= t < s0
                          and not any(t < c["timestamp"] <= s0 for c in closes)]
                fixed.append((min(before), f) if before else (s0, f))
            down[wan] = fixed

        # 4) Aberturas sem fim. Aberturas seguidas sem fim entre elas (FAILED e, segundos
        #    depois, FAILED_OVER) são o mesmo incidente.
        groups: List[List[datetime]] = []
        for ts in [e["timestamp"] for e in evs if e["key"] in _OPENING]:
            if any(s0 - timedelta(seconds=180) <= ts <= f + timedelta(seconds=5) for s0, f in down[wan]):
                continue
            if groups and (ts - groups[-1][-1]).total_seconds() <= 180 and not any(
                    groups[-1][-1] < c["timestamp"] <= ts for c in closes):
                groups[-1].append(ts)
            else:
                groups.append([ts])
        for g in groups:
            first, last = g[0], g[-1]
            # Há evento posterior do mesmo link que não fecha este: fim desconhecido.
            # Não usar uptime aqui: ele pode refletir um reboot semanas depois.
            if any(x["timestamp"] > last for x in links) or any(
                    e["key"] == _MOMENTARY and e["timestamp"] > last for e in evs):
                unknown[wan].append(first)
                continue
            back = recovered_at(wan, first) if recovered_at else None
            down[wan].append((first, back or now))
            if not back:
                ongoing.append((first, now))
        # TEMPORARY sem prova de volta e fora de qualquer queda: incidente sem duração
        for ts in opener_ts:
            if ts in [e["timestamp"] for e in evs if e["key"] == _MOMENTARY] and not any(
                    s0 - timedelta(seconds=5) <= ts <= f + timedelta(seconds=5) for s0, f in down[wan]) \
                    and ts not in unknown[wan]:
                unknown[wan].append(ts)
        unknown[wan].sort()
        down[wan] = merge(down[wan])
    # Períodos em que o tráfego realmente saiu pelo link reserva
    for e in by_wan["WAN1"]:
        if e["key"] == "NETWORK_FAILED_OVER_TO_BACKUP_WAN":
            backup += [(e["timestamp"], f) for s, f in down["WAN1"]
                       if s - timedelta(seconds=180) <= e["timestamp"] < f]
    # Empresa sem internet = Vivo fora, menos o tempo no reserva com o reserva de pé
    internet = subtract(down["WAN1"], subtract(backup, down["WAN2"]))
    # Comutação: do início da queda até o reserva assumir. Só quando a duração do UDM
    # é exata (<1 h); acima disso o início é o próprio evento e daria 0.
    switch, switch_degraded = [], []
    for s, f in down["WAN1"]:
        fo = [e["timestamp"] for e in by_wan["WAN1"]
              if e["key"] == "NETWORK_FAILED_OVER_TO_BACKUP_WAN" and s < e["timestamp"] <= f]
        if fo and (f - s).total_seconds() < 3600:
            first = min(fo)
            degraded = any(e["key"] in _DEGRADATION
                           and s - timedelta(seconds=DEGRADED_LOOKBACK_S) <= e["timestamp"] <= first
                           for e in by_wan["WAN1"])
            (switch_degraded if degraded else switch).append((s, (first - s).total_seconds()))
    # Quedas do principal acima do limite de comutação em que o reserva nunca assumiu
    fo_all = [e["timestamp"] for e in by_wan["WAN1"] if e["key"] == "NETWORK_FAILED_OVER_TO_BACKUP_WAN"]
    no_failover = [s for s, f in down["WAN1"] if (f - s).total_seconds() > SWITCH_LIMIT_S
                   and not any(s <= t <= f + timedelta(seconds=60) for t in fo_all)]
    return {"down": down, "unknown": unknown, "internet": merge(internet), "switch": switch,
            "switch_degraded": switch_degraded, "no_failover": no_failover, "ongoing": ongoing}


def _bounds(day: date) -> Interval:
    s = datetime(day.year, day.month, day.day) - UTC_OFFSET
    return s, s + timedelta(days=1)


class KpiEngine:
    def __init__(self, db) -> None:
        self._engine = db._engine
        self._db = db

    def _rows(self, sql: str, **p):
        p = {k: v.strftime("%Y-%m-%d %H:%M:%S.%f") if isinstance(v, datetime) else v
             for k, v in p.items()}
        with self._engine.connect() as c:
            return c.execute(text(sql), p).fetchall()

    def _recovered_at(self, wan: str, ts: datetime) -> Optional[datetime]:
        """O uptime do link zera quando ele volta; acha a 1ª leitura com uptime pós-queda."""
        iface = "WAN" if wan == "WAN1" else "WAN2"
        for t, up in self._rows(
                "SELECT timestamp, uptime FROM wan_status WHERE interface=:i AND timestamp>:t "
                f"AND uptime IS NOT NULL AND {_TRUSTED_UPTIME} ORDER BY timestamp LIMIT 20000",
                i=iface, t=ts):
            back = _dt(t) - timedelta(seconds=int(up))
            if back > ts:
                return back
        return None

    def _first_back(self, wan: str, ts: datetime) -> Optional[datetime]:
        """Instante de volta dado pela 1ª leitura confiável após ts (pode ser <= ts: não zerou)."""
        r = self._rows("SELECT timestamp, uptime FROM wan_status WHERE interface=:i AND timestamp>:t "
                       f"AND uptime IS NOT NULL AND {_TRUSTED_UPTIME} ORDER BY timestamp LIMIT 1",
                       i="WAN" if wan == "WAN1" else "WAN2", t=ts)
        return _dt(r[0][0]) - timedelta(seconds=int(r[0][1])) if r else None

    def _outages(self, now: datetime) -> Tuple[Dict[str, Any], Optional[datetime]]:
        evs = [{"timestamp": _dt(t), "wan_id": w, "key": k, "duration_s": d} for t, w, k, d in
               self._rows("SELECT timestamp, wan_id, key, duration_s FROM wan_events ORDER BY timestamp")]
        first = evs[0]["timestamp"] if evs else None
        readings = {"WAN1": [], "WAN2": []}
        for t, i in self._rows("SELECT timestamp, interface FROM wan_status WHERE status='down' ORDER BY timestamp"):
            readings["WAN1" if i == "WAN" else "WAN2"].append(_dt(t))
        out = build_outages(evs, now, self._recovered_at, readings, self._first_back)
        # Reinício do gateway derruba tudo e não gera evento de link
        out["reboots"] = self._reboots()
        out["internet"] = merge(out["internet"] + out["reboots"])
        return out, first

    def _reboots(self) -> List[Interval]:
        """
        Reinícios do UDM pelo uptime em device_stats: da última leitura antes do boot (ou do
        boot, se o coletor estava cego havia >5 min) até a primeira WAN voltar.
        """
        rows = self._rows("SELECT timestamp, uptime_sec FROM device_stats WHERE device_model LIKE 'UDM%' "
                          "AND uptime_sec IS NOT NULL ORDER BY timestamp")
        out = []
        for (t0, u0), (t1, u1) in zip(rows, rows[1:]):
            if u1 >= u0:
                continue
            t0, boot = _dt(t0), _dt(t1) - timedelta(seconds=int(u1))
            backs = [_dt(t) - timedelta(seconds=int(u)) for t, u in self._rows(
                "SELECT timestamp, uptime FROM wan_status WHERE timestamp>=:b AND timestamp<:l AND uptime>0",
                b=boot, l=_dt(t1) + timedelta(minutes=30))]
            # Volta a até 20 s do boot = uptime do GATEWAY gravado na linha da WAN pelo
            # coletor antigo (até 10/12/2026), não a volta do link.
            back = min((b for b in backs if b > boot + timedelta(seconds=20)), default=_dt(t1))
            out.append((t0 if (boot - t0).total_seconds() <= 300 else boot, back))
        return out

    def compute_day(self, day: date, outages: Dict[str, Any], events_since: Optional[datetime]) -> Dict[str, float]:
        s, e = _bounds(day)
        m: Dict[str, float] = {}

        # Disponibilidade: só se houve coleta bem-sucedida DEPOIS do fim do dia, que é
        # quando o log de eventos do UDM daquele dia já foi lido por inteiro. Com o
        # coletor cego, "nenhum evento" significa desconhecido, não 100%.
        seen = self._rows("SELECT 1 FROM network_stats WHERE timestamp>=:e LIMIT 1", e=e)
        if seen and events_since and s >= events_since:
            m["gw_reboots"] = float(sum(s <= a < e for a, _ in outages["reboots"]))
            m["no_failover"] = float(sum(s <= t < e for t in outages["no_failover"]))
            spans = {"internet": outages["internet"], **{w.lower(): iv for w, iv in outages["down"].items()}}
            for name, iv in spans.items():
                sec = seconds_in(iv, s, e)
                m[f"avail_{name}"] = 100.0 * (1 - sec / 86400)
                m[f"down_min_{name}"] = sec / 60
                # Quedas a até 60 s uma da outra são o mesmo incidente; o intervalo não vira tempo fora
                m[f"incidents_{name}"] = float(sum(s <= a < e for a, _ in merge(iv, gap_s=60)))
            for w, ts in outages["unknown"].items():
                n = float(sum(s <= t < e for t in ts))
                m[f"unknown_{w.lower()}"] = n
                m[f"incidents_{w.lower()}"] += n
                # MTTR: duração total da queda lançada no dia em que começou
                # (quedas ainda em curso ficam fora até terminarem)
                groups = [g for g in merge(outages["down"][w], gap_s=60)
                          if s <= g[0] < e and not intersect([g], outages["ongoing"])]
                rep = [x for x in (seconds_in(outages["down"][w], *g) / 60 for g in groups) if x > 0]
                m[f"repair_max_{w.lower()}"] = max(rep, default=0.0)
                m[f"repair_min_{w.lower()}"] = sum(rep)
                m[f"repairs_{w.lower()}"] = float(len(rep))
            sw = [sec for t, sec in outages["switch"] if s <= t < e]
            m["switch_s"], m["switches"] = sum(sw), float(len(sw))
            sd = [sec for t, sec in outages.get("switch_degraded", []) if s <= t < e]
            m["switch_deg_s"], m["switches_deg"] = sum(sd), float(len(sd))

        # Cobertura do próprio monitoramento: blocos de 5 min com ao menos 1 coleta
        slots = {int((_dt(t) - s).total_seconds() // 300) for (t,) in self._rows(
            "SELECT timestamp FROM network_stats WHERE timestamp>=:s AND timestamp<:e", s=s, e=e)}
        cov = 100.0 * len(slots) / 288
        # Antes da 1ª linha guardada a retenção já apagou o bruto: desconhecido, não 0%
        first = self._rows("SELECT MIN(timestamp) FROM network_stats")[0][0]
        if first and s >= _dt(first):
            m["coverage"] = cov

        def put(name: str, value, min_cov: float) -> None:
            if value is not None and cov >= min_cov:
                m[name] = float(value)

        r = self._rows(
            "SELECT COUNT(latency_avg), AVG(latency_avg), AVG(dropped_rate)*100, COUNT(wan2_latency_avg), "
            "AVG(wan2_latency_avg), AVG(wan2_dropped_rate)*100, COUNT(*), "
            "SUM(COALESCE(wan_rx_bytes,0)+COALESCE(wan_tx_bytes,0)+COALESCE(wan2_rx_bytes,0)+COALESCE(wan2_tx_bytes,0)) "
            "FROM dashboard_stats WHERE timestamp>=:s AND timestamp<:e", s=s, e=e)[0]
        if r[0] >= 12:
            m["latency_wan1"] = float(r[1])
            if r[2] is not None:
                m["loss_wan1"] = float(r[2])
        if r[3] >= 12:
            m["latency_wan2"] = float(r[4])
            if r[5] is not None:
                m["loss_wan2"] = float(r[5])
        if r[6] >= 20:
            m["traffic_gb"] = float(r[7]) / 1e9

        self._vpn(s, e, m)
        self._probe(s, e, m)
        if day.weekday() < 5:
            self._bandwidth(s, m)

        put("wifi_satisfaction", self._rows(
            "SELECT AVG(satisfaction) FROM ap_stats WHERE device_role='access_point' AND satisfaction>=0 "
            "AND num_clients>0 AND timestamp>=:s AND timestamp<:e", s=s, e=e)[0][0], MIN_COVERAGE_AVG)
        put("clients_peak", self._rows(
            "SELECT MAX(num_clients) FROM network_stats WHERE timestamp>=:s AND timestamp<:e", s=s, e=e)[0][0],
            MIN_COVERAGE_SUM)
        put("blocks", self._rows(
            "SELECT COUNT(*) FROM firewall_blocks WHERE timestamp>=:s AND timestamp<:e", s=s, e=e)[0][0],
            MIN_COVERAGE_SUM)

        return m

    def _vpn(self, s: datetime, e: datetime, m: Dict[str, float]) -> None:
        """Só leituras reais (vpn_connections); as heurísticas antigas davam falso 'running'."""
        cycles: List[Tuple[datetime, Dict[str, bool]]] = []
        for t, name, st in self._rows(
                "SELECT timestamp, tunnel_name, status FROM vpn_status WHERE source='vpn_connections' "
                "AND timestamp>=:s AND timestamp<:e ORDER BY timestamp", s=s, e=e):
            t = _dt(t)
            if not cycles or (t - cycles[-1][0]).total_seconds() > 10:
                cycles.append((t, {}))
            cycles[-1][1][name] = st == "running"
        slots = {int((t - s).total_seconds() // 300) for t, _ in cycles}
        if 100.0 * len(slots) / 288 < MIN_COVERAGE_AVG:
            return
        m["vpn_any"] = 100.0 * sum(any(c.values()) for _, c in cycles) / len(cycles)
        for n in {n for _, c in cycles for n in c}:
            seen = [c[n] for _, c in cycles if n in c]
            m[f"vpn:{n}"] = 100.0 * sum(seen) / len(seen)

    def _probe(self, s: datetime, e: datetime, m: Dict[str, float]) -> None:
        rows = self._rows("SELECT timestamp, jitter_ms FROM net_probe "
                          "WHERE timestamp>=:s AND timestamp<:e AND jitter_ms IS NOT NULL", s=s, e=e)
        if len({r[0] for r in rows}) >= 1440 * MIN_COVERAGE_AVG / 100:
            m["jitter"] = sum(r[1] for r in rows) / len(rows)

    def _bandwidth(self, s: datetime, m: Dict[str, float]) -> None:
        """
        p95 da taxa por minuto de cada link, 08h-18h em dia útil, pela diferença dos
        contadores de bytes das portas do UDM-Pro. WAN1 = porta 9, WAN2 = porta 10 (SFP+):
        totais diários conferidos com os do UDM em 01 e 02/12/2026.
        """
        contract = json.loads(self._db.get_state(CONTRACT_STATE_KEY) or "{}")
        for wan, port in (("wan1", 9), ("wan2", 10)):
            rows = self._rows(
                "SELECT p.timestamp, p.rx_bytes, p.tx_bytes FROM port_stats p WHERE p.port_idx=:p AND p.device_mac IN "
                "(SELECT device_mac FROM device_stats WHERE device_model LIKE 'UDM%') "
                "AND p.timestamp>=:s AND p.timestamp<:e ORDER BY p.timestamp",
                p=port, s=s + timedelta(hours=8), e=s + timedelta(hours=18))
            rx, tx = [], []
            for (t0, r0, x0), (t1, r1, x1) in zip(rows, rows[1:]):
                dt = (_dt(t1) - _dt(t0)).total_seconds()
                if 20 <= dt <= 300 and r1 >= r0 and x1 >= x0:     # ignora buracos e contador zerado
                    rx.append((r1 - r0) * 8 / dt / 1e6)
                    tx.append((x1 - x0) * 8 / dt / 1e6)
            if len(rx) < 400:                                     # ~75% da janela de 10 h
                continue
            down, up = sorted(rx)[int(len(rx) * 0.95)], sorted(tx)[int(len(tx) * 0.95)]
            m[f"bw_p95_down_{wan}"], m[f"bw_p95_up_{wan}"] = down, up
            c_down, c_up = contract.get(wan, (0, 0))
            # Sentido sem capacidade informada fica fora da conta
            use = [v / c for v, c in ((down, c_down), (up, c_up)) if c]
            if use:
                m[f"bw_pct_{wan}"] = 100 * max(use)

    def _save(self, day: date, metrics: Dict[str, float]) -> None:
        with self._db._session() as sess:
            for k, v in metrics.items():
                sess.merge(KpiDaily(day=day.isoformat(), metric=k, value=v, updated_at=datetime.utcnow()))
            sess.commit()

    def update(self, now: Optional[datetime] = None) -> int:
        """Calcula os dias fechados pendentes + últimos RECOMPUTE_DAYS. Retorna nº de dias."""
        now = now or datetime.utcnow()
        yesterday = (now + UTC_OFFSET).date() - timedelta(days=1)
        last = self._rows("SELECT MAX(day) FROM kpi_daily")[0][0]
        if last:
            # Volta também ao 1º dia sem uptime publicado (coletor cego), agora que há eventos
            done = {r[0] for r in self._rows("SELECT day FROM kpi_daily WHERE metric='avail_internet'")}
            gap = KPI_START
            while gap < yesterday and gap.isoformat() in done:
                gap += timedelta(days=1)
            start = max(KPI_START, min(gap, yesterday - timedelta(days=RECOMPUTE_DAYS - 1)))
        else:
            start = KPI_START
        outages, since = self._outages(now)
        n, day = 0, start
        while day <= yesterday:
            self._save(day, self.compute_day(day, outages, since))
            n, day = n + 1, day + timedelta(days=1)
        logger.info("KPIs diários atualizados: {} dias ({} → {})", n, start, yesterday)
        return n


def update_kpis(db) -> None:
    """Entrada do agendador: um erro aqui nunca pode derrubar a coleta."""
    try:
        KpiEngine(db).update()
    except Exception as exc:
        logger.exception("Falha ao atualizar KPIs: {}", exc)
