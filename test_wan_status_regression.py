"""
Teste de regressão para o bug crítico do item 52 do histórico do projeto:
WAN2 (Alares) e sua VPN eram reportados "online" mesmo com o link fisicamente
morto há dias, porque `_collect_wan_status` usava o uptime do GATEWAY
(sempre de pé) como fallback para decidir o status do WAN2. Corrigido em
2026-07-17 (commit 67b7e7c) mas nunca ganhou um teste automatizado — a
validação registrada na memória do projeto foi manual, contra uma cópia do
banco, numa sessão que não deixou nenhum arquivo de teste no repositório.

Este teste isola `DataCollector._collect_wan_status()` com um DatabaseManager
real apontando para um SQLite temporário (não o banco de produção) e uma API
falsa que devolve exatamente a forma de resposta observada em produção
quando o WAN2 está caído: `uptime_stats.WAN2` só tem `downtime`, nunca
`uptime`, mesmo com o gateway (`gw_system-stats.uptime`) de pé.

Rodar com pytest se disponível, ou direto:
    .venv/bin/python test_wan_status_regression.py
"""
from __future__ import annotations

import os
import tempfile

from src.collector import DataCollector
from src.database_manager import DatabaseManager
from src.audit_engine import AuditEngine


class _FakeAPI:
    """Só implementa o que _collect_wan_status usa."""

    def get_health(self):
        return [
            {
                "subsystem": "wan",
                "status": "ok",
                "gw_system-stats": {"uptime": 1_500_000},  # gateway de pé há ~17 dias
                "uptime_stats": {
                    # WAN1/Vivo up normalmente
                    "WAN": {"uptime": 900_000, "latency_average": 12},
                    # WAN2/Alares caído: só "downtime", nunca "uptime" (forma real da API)
                    "WAN2": {"downtime": 1_212_024, "monitors": [{"availability": 0.0}]},
                },
            },
            {"subsystem": "www", "latency": 15},
        ]

    def get_devices(self):
        return []


def _isolated_collector():
    tmp_dir = tempfile.mkdtemp(prefix="unifi_wan_test_")
    db_path = os.path.join(tmp_dir, "test.db")
    db = DatabaseManager(f"sqlite:///{db_path}")
    db.initialize_schema()
    audit = AuditEngine(db)
    collector = DataCollector(_FakeAPI(), db, audit)
    return collector, db


def test_wan2_down_is_never_masked_by_gateway_uptime():
    collector, db = _isolated_collector()
    collector._collect_wan_status()

    latest = db.get_latest_wan_status()
    by_iface = {row["interface"]: row for _, row in latest.iterrows()}

    assert "WAN2" in by_iface, "WAN2 deveria ter sido salvo mesmo estando down"
    assert by_iface["WAN2"]["status"] == "down", (
        f"REGRESSÃO DO ITEM 52: WAN2 sem 'uptime' na uptime_stats (só 'downtime') "
        f"deveria ser status='down', veio '{by_iface['WAN2']['status']}'. "
        f"Isso é o bug onde o uptime do gateway mascarava o link morto."
    )

    assert "WAN" in by_iface
    assert by_iface["WAN"]["status"] == "ok", "WAN1/Vivo deveria continuar 'ok' (não afetado pelo bug)"


class _FailoverAPI:
    """
    Forma real de 10/12/2026: Vivo (WAN) caindo e voltando, tráfego na Brisanet (WAN2).
    O subsistema "wan" descreve a WAN ATIVA (IP, latência, status "ok" da WAN2) e
    uptime_stats.WAN vem sem "uptime"; wan1/wan2 e last_wan_status do gateway são por link.
    """

    def __init__(self, last_wan_status=True, devices=True, wan_stats=None):
        self._lws, self._devices = last_wan_status, devices
        self._wan_stats = {} if wan_stats is None else wan_stats

    def get_health(self):
        return [
            {
                "subsystem": "wan", "status": "ok", "wan_ip": "203.0.113.4", "latency": 11,
                "rx_bytes-r": 288201, "tx_bytes-r": 542056,
                "gw_system-stats": {"uptime": 998_490},
                "uptime_stats": {
                    "WAN": self._wan_stats,
                    "WAN2": {"uptime": 600_293, "latency_average": 16, "availability": 100.0},
                },
            },
            {"subsystem": "www", "latency": 0},
        ]

    def get_devices(self):
        if not self._devices:
            return []
        dev = {"type": "udm",
               "wan1": {"ip": "192.0.2.51", "up": True, "latency": 52, "rx_bytes-r": 10, "tx_bytes-r": 20},
               "wan2": {"ip": "203.0.113.4", "up": True, "latency": 16, "rx_bytes-r": 288201}}
        if self._lws:
            dev["last_wan_status"] = {"WAN": "offline", "WAN2": "online"}
        return [dev]


def _collect(api):
    tmp_dir = tempfile.mkdtemp(prefix="unifi_wan_test_")
    db = DatabaseManager(f"sqlite:///{os.path.join(tmp_dir, 'test.db')}")
    db.initialize_schema()
    DataCollector(api, db, AuditEngine(db))._collect_wan_status()
    return {row["interface"]: row for _, row in db.get_latest_wan_status().iterrows()}


def test_wan1_down_does_not_inherit_active_wan2_data():
    w = _collect(_FailoverAPI())["WAN"]
    assert w["status"] == "down", f"Vivo fora deveria ser 'down', veio {w['status']!r}"
    assert w["wan_ip"] == "192.0.2.51", f"IP da Vivo trocado pelo da WAN ativa: {w['wan_ip']}"
    assert w["uptime"] is None or w["uptime"] != w["uptime"], "uptime do gateway não pode virar uptime do link"
    assert w["latency_ms"] is None or w["latency_ms"] != w["latency_ms"], "latência da WAN2 gravada na Vivo"
    assert w["rx_bytes"] == 10, "taxa da WAN ativa gravada na Vivo"


def test_wan1_down_by_downtime_without_last_wan_status():
    w = _collect(_FailoverAPI(last_wan_status=False, wan_stats={"downtime": 25}))["WAN"]
    assert w["status"] == "down" and w["wan_ip"] == "192.0.2.51"


def test_wan1_without_uptime_is_not_ok_by_gateway_uptime():
    w = _collect(_FailoverAPI(last_wan_status=False))["WAN"]
    assert w["status"] != "ok", "sem uptime do link nem estado do gateway, não pode ser 'ok'"
    assert w["wan_ip"] == "192.0.2.51"


def test_only_active_wan_data_is_never_attributed_to_wan1():
    # Sem nenhum dado por interface, o subsistema "wan" (WAN ativa) não vira dado da Vivo:
    # melhor não gravar (o alerta de dado velho avisa) do que gravar o IP da outra operadora.
    api = _FailoverAPI(last_wan_status=False, devices=False)
    api.get_health = lambda: [{"subsystem": "wan", "status": "ok", "wan_ip": "198.51.100.7",
                               "gw_system-stats": {"uptime": 5000}, "uptime_stats": {}}]
    assert "WAN" not in _collect(api)


def test_old_firmware_with_one_subsystem_per_wan():
    api = _FailoverAPI(last_wan_status=False, devices=False)
    api.get_health = lambda: [
        {"subsystem": "wan", "status": "ok", "wan_ip": "198.51.100.7", "latency": 30,
         "gw_system-stats": {"uptime": 5000}, "uptime_stats": {}},
        {"subsystem": "wan2", "status": "error", "wan_ip": "203.0.113.9"}]
    rows = _collect(api)
    assert (rows["WAN"]["status"], rows["WAN"]["wan_ip"]) == ("ok", "198.51.100.7")
    assert rows["WAN"]["uptime"] != 5000, "uptime do gateway não é uptime do link"
    assert (rows["WAN2"]["status"], rows["WAN2"]["wan_ip"]) == ("error", "203.0.113.9")


def test_wan1_offline_without_ip_and_without_stats_is_still_saved_down():
    api = _FailoverAPI()
    base = api.get_devices
    api.get_devices = lambda: [dict(base()[0], wan1={"up": True})]      # PPPoE caiu: sem IP
    w = _collect(api)["WAN"]
    assert w["status"] == "down"


def test_health_without_wan_subsystem_uses_gateway_state():
    api = _FailoverAPI()
    api.get_health = lambda: [{"subsystem": "www", "latency": 0}]
    w = _collect(api)["WAN"]
    assert (w["status"], w["wan_ip"]) == ("down", "192.0.2.51")


def test_wan1_port_without_link_is_down():
    api = _FailoverAPI(last_wan_status=False, wan_stats={"uptime": 400, "availability": 100.0})
    base = api.get_devices
    api.get_devices = lambda: [dict(base()[0], wan1={"ip": "192.0.2.51", "up": False})]
    assert _collect(api)["WAN"]["status"] == "down"


if __name__ == "__main__":
    test_wan2_down_is_never_masked_by_gateway_uptime()
    test_wan1_down_does_not_inherit_active_wan2_data()
    test_wan1_down_by_downtime_without_last_wan_status()
    test_wan1_without_uptime_is_not_ok_by_gateway_uptime()
    test_only_active_wan_data_is_never_attributed_to_wan1()
    test_old_firmware_with_one_subsystem_per_wan()
    test_wan1_offline_without_ip_and_without_stats_is_still_saved_down()
    test_health_without_wan_subsystem_uses_gateway_state()
    test_wan1_port_without_link_is_down()
    print("OK: 9 testes do status das WANs passaram")
    print("OK: WAN2 caído não é mais mascarado pelo uptime do gateway (regressão do item 52 coberta)")
