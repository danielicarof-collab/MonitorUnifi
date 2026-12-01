"""
Teste de regressão: ingestão de eventos de link (INTERNET_AND_WAN) e alertas
de failover/instabilidade.

Contexto (2026-12-01): o coletor não lia a categoria INTERNET_AND_WAN do
system-log. Em 60 dias o UDM registrou 8 failovers Vivo→Brisanet (um deles de
32h, 15-16/11), rajadas de quedas de 20-45s e 48h de Brisanet fora — nada
disso gerou alerta. Este teste fixa o comportamento corrigido com eventos no
formato real da API (chaves com sufixo "_2", DURATION como "1d 8h" etc).

Cenários:
  1. Ingestão idempotente (mesmo evento 2x → 1 linha) e parse de DURATION/COUNT.
  2. Failover há 5 min, link principal ainda caído → crítico, sem "modem travado".
  3. Failover há 20 min → crítico COM recomendação de reiniciar o modem.
  4. Evento de retorno → alerta resolvido.
  5. Retorno SEM evento (faltou no log, visto em 13-15/11) mas link ok/≥99% há
     5+ min → alerta resolvido (não fica preso para sempre).
  7. Diagnóstico: modem não responde → 'travado'; responde → 'operadora'.
  8. Ping real no modem (127.0.0.1 responde, 192.0.2.1 não, sem config → None).
  6. Flapping: 4 incidentes em 30 min, cada um com 2 eventos no mesmo segundo
     → warning com "4 quedas" (não 8). 2 incidentes → sem alerta.

Usa SQLite temporário com schema novo (nunca o banco de produção).
Rodar: .venv/bin/python test_wan_failover_alerts.py
"""
from __future__ import annotations

import os
import tempfile
import time
import uuid
from datetime import datetime, timedelta

from src.audit_engine import AuditEngine
from src.collector import DataCollector
from src.database_manager import DatabaseManager
from src.models import Alert, WANStatus


def _ev(key, minutes_ago, wan="WAN1", isp="Vivo", **params):
    ts = int((time.time() - minutes_ago * 60) * 1000)
    p = {"WAN_ID": wan, "ISP_NAME": isp, "WAN_NAME": isp,
         "WAN_SUBNET": "192.168.15.51/24", "CONSOLE_NAME": {"id": "UDMFDB", "name": "UDMFDB"}}
    p.update(params)
    return {"id": str(uuid.uuid4()), "timestamp": ts, "key": key + "_2", "severity": "HIGH",
            "category": "INTERNET_AND_WAN", "parameters": p}


class _FakeAPI:
    def __init__(self):
        self.events = []

    def get_system_log(self, categories=None, page_size=500, page_num=1, ts_from=None, ts_to=None):
        if page_num > 1:
            return [], 0
        return [e for e in self.events if ts_from <= e["timestamp"] <= ts_to], len(self.events)


def _setup():
    os.environ.pop("MODEM_IPS", None)   # sem ping real nos cenários antigos
    path = os.path.join(tempfile.mkdtemp(), "t.db")
    db = DatabaseManager(f"sqlite:///{path}")
    db.initialize_schema()
    api = _FakeAPI()
    col = DataCollector(api=api, db=db, audit=AuditEngine(db), events_fetch_limit=10)
    return db, api, col


def _wan_status(db, iface, status, availability, minutes_ago_list):
    with db._session() as s:
        for m in minutes_ago_list:
            s.add(WANStatus(timestamp=datetime.utcnow() - timedelta(minutes=m), interface=iface,
                            status=status, availability=availability, latency_ms=50))
        s.commit()


def _active(db, prefix):
    with db._session() as s:
        return {a.source_key: a for a in s.query(Alert).filter(Alert.is_active.is_(True)).all()
                if a.source_key.startswith(prefix)}


def test_ingestion_idempotent_and_parsed():
    db, api, col = _setup()
    e = _ev("NETWORK_RETURNED_FROM_BACKUP_WAN", 60, DURATION="1d 8h",
            FAILOVER_WAN_ID="WAN2")
    e2 = _ev("NETWORK_WAN_FAILED_MULTIPLE_TIMES", 50, COUNT={"name": "5"})
    api.events = [e, e2]
    col._collect_wan_events()
    api.events = [e, e2]          # mesma resposta de novo (sobreposição do cursor)
    col._collect_wan_events()
    df = db.get_wan_events(hours=24)
    assert len(df) == 2, df
    row = df[df["key"] == "NETWORK_RETURNED_FROM_BACKUP_WAN"].iloc[0]
    assert row["duration_s"] == 32 * 3600, row["duration_s"]
    assert row["failover_wan_id"] == "WAN2"
    assert df[df["key"] == "NETWORK_WAN_FAILED_MULTIPLE_TIMES"].iloc[0]["count"] == 5


def _failover_scenario(minutes_ago):
    db, api, col = _setup()
    api.events = [
        _ev("NETWORK_WAN_FAILED", minutes_ago + 0.2, isp="Brisanet", wan="WAN2"),  # define nome do backup
        _ev("NETWORK_WAN_RESTORED", minutes_ago + 0.1, isp="Brisanet", wan="WAN2"),
        _ev("NETWORK_FAILED_OVER_TO_BACKUP_WAN", minutes_ago, FAILOVER_WAN_ID="WAN2"),
    ]
    col._collect_wan_events()
    _wan_status(db, "WAN", "error", 0.0, [0, 1, 2])   # principal ainda caído
    _wan_status(db, "WAN2", "ok", 100.0, [0])
    col._check_failover_alerts()
    return db, api, col


def test_failover_recent_is_critical_without_modem_hint():
    db, _, _ = _failover_scenario(5)
    a = _active(db, "wan:failover:")
    assert set(a) == {"wan:failover:WAN"}, a
    assert a["wan:failover:WAN"].severity == "critical"
    assert "Brisanet" in a["wan:failover:WAN"].title
    assert "travado" not in a["wan:failover:WAN"].message


def test_failover_long_recommends_modem_reboot():
    db, _, _ = _failover_scenario(20)
    msg = _active(db, "wan:failover:")["wan:failover:WAN"].message
    assert "travado" in msg and "reinicie" in msg, msg


def test_return_event_resolves():
    db, api, col = _failover_scenario(20)
    api.events.append(_ev("NETWORK_RETURNED_FROM_BACKUP_WAN", 1, FAILOVER_WAN_ID="WAN2", DURATION="19m"))
    col._collect_wan_events()
    col._check_failover_alerts()
    assert not _active(db, "wan:failover:"), "alerta deveria ter sido resolvido pelo evento de retorno"


def test_missing_return_event_resolves_via_live_status():
    db, api, col = _failover_scenario(30)
    assert _active(db, "wan:failover:")
    # link principal voltou (ok, 100%) há 6 min, mas o UDM não registrou o retorno
    _wan_status(db, "WAN", "ok", 100.0, [6, 5, 4, 3, 2, 1, 0])
    with db._session() as s:   # remove as leituras "error" mais recentes que o cenário inseriu
        s.query(WANStatus).filter(WANStatus.interface == "WAN", WANStatus.status == "error").delete()
        s.commit()
    col._check_failover_alerts()
    assert not _active(db, "wan:failover:"), "alerta ficou preso sem evento de retorno"


def test_flapping_counts_incidents_not_events():
    db, api, col = _setup()
    evs = []
    for m in (25, 18, 10, 3):     # 4 incidentes; cada um gera 2 eventos no mesmo instante
        evs += [_ev("NETWORK_WAN_FAILED_TEMPORARY", m, DURATION="21s"),
                _ev("NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY", m, DURATION="0s")]
    api.events = evs
    col._collect_wan_events()
    col._check_failover_alerts()
    a = _active(db, "wan:flapping:")
    assert set(a) == {"wan:flapping:WAN"}, a
    assert "4 quedas" in a["wan:flapping:WAN"].title, a["wan:flapping:WAN"].title


def test_two_incidents_is_not_flapping():
    db, api, col = _setup()
    api.events = [_ev("NETWORK_WAN_FAILED_TEMPORARY", m, DURATION="21s") for m in (20, 5)]
    col._collect_wan_events()
    col._check_failover_alerts()
    assert not _active(db, "wan:flapping:")


def test_diagnosis_modem_hung_vs_isp():
    for probe, must, must_not in ((False, "travado", "operadora (sinal"),
                                  (True, "na operadora", "travado"),
                                  (None, "reinicie", "Diagnóstico")):
        db, api, col = _setup()
        col._probe_modem = lambda iface, _p=probe: _p
        api.events = [_ev("NETWORK_FAILED_OVER_TO_BACKUP_WAN", 20, FAILOVER_WAN_ID="WAN2")]
        col._collect_wan_events()
        _wan_status(db, "WAN", "error", 0.0, [0])
        col._check_failover_alerts()
        msg = _active(db, "wan:failover:")["wan:failover:WAN"].message
        assert must in msg and must_not not in msg, (probe, msg)


def test_probe_modem_real_ping():
    _, _, col = _setup()
    os.environ["MODEM_IPS"] = "WAN=127.0.0.1,WAN2=192.0.2.1"
    try:
        assert col._probe_modem("WAN") is True
        assert col._probe_modem("WAN2") is False     # TEST-NET-1: nunca responde
        assert col._probe_modem("WAN9") is None      # não configurado
    finally:
        os.environ.pop("MODEM_IPS", None)


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"OK: {t.__name__}")
    print(f"{len(tests)} testes passaram")
