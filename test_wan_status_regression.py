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


if __name__ == "__main__":
    test_wan2_down_is_never_masked_by_gateway_uptime()
    print("OK: WAN2 caído não é mais mascarado pelo uptime do gateway (regressão do item 52 coberta)")
