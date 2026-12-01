"""
Teste: perda de pacotes por link WAN (gravação + alertas) e status real de VPN.

Contexto (2026-12-01): a Brisanet (WAN2) teve 77 de 287 janelas de 5 min com
perda >= 5% em 24h sem nenhum alerta — só existia alerta de perda em PORTA de
switch. E o status de VPN era deduzido (ALARES-DC "running" estando
DISCONNECTED). Fontes reais: aggregated-dashboard (avg_packet_loss_pct por
WAN) e v2 /vpn/connections.

Cenários:
  1. Janela em andamento é descartada; packet_loss_pct gravado em wan_status.
  2. Perda sustentada (média 30 min >= 3%) → atenção; >= 10% → crítico.
  3. Perda esporádica (1 janela ruim) → nada.
  4. Fechamento só após 1h limpa (histerese): 30 min limpos não fecham.
  5. Link caído → alertas de perda resolvidos (o alerta de queda cobre).
  6. Menos de 6 janelas → não abre nem fecha.
  7. VPN: CONNECTED/DISCONNECTED do /vpn/connections → running/down com nome real.

Usa SQLite temporário (nunca o banco de produção).
Rodar: .venv/bin/python test_wan_loss_alerts.py
"""
from __future__ import annotations

import os
import tempfile
import time
from datetime import datetime

from src.audit_engine import AuditEngine
from src.collector import DataCollector
from src.database_manager import DatabaseManager
from src.models import Alert, VPNStatus, WANStatus


class _FakeAPI:
    def __init__(self):
        self.loss = {"WAN": [], "WAN2": []}   # % por janela, mais antiga → mais nova
        self.conns = []
        self.nets = []

    def get_aggregated_dashboard(self, history_seconds=86400):
        now = int(time.time())
        cur = now - now % 300                  # início da janela em andamento
        groups = {}
        for g, losses in self.loss.items():
            n = len(losses)
            hist = [{"timestamp": (cur - (n - i) * 300) * 1000, "avg_packet_loss_pct": l}
                    for i, l in enumerate(losses)]
            hist.append({"timestamp": cur * 1000, "avg_packet_loss_pct": 99.0})  # parcial
            groups[g] = {"history": hist}
        return {"wan_activity": {
            "activity_by_network_group": groups,
            "network_groups": [{"name": "WAN", "isp_name": ["Vivo"]},
                               {"name": "WAN2", "isp_name": ["Brisanet"]}],
        }}

    # usados pela coleta de VPN
    def get_vpn_clients(self):
        return []

    def get_site_to_site_tunnels_integrations(self):
        return [{"name": "VIVO-DC"}, {"name": "ALARES-DC"}]

    def get_vpn_connections(self):
        return self.conns

    def get_site_vpn_networks(self):
        return self.nets


def _setup():
    path = os.path.join(tempfile.mkdtemp(), "t.db")
    db = DatabaseManager(f"sqlite:///{path}")
    db.initialize_schema()
    api = _FakeAPI()
    col = DataCollector(api=api, db=db, audit=AuditEngine(db), events_fetch_limit=10)
    return db, api, col


def _check(col, api, wan2_losses, wan2_status="ok"):
    api.loss = {"WAN": [0.0] * 12, "WAN2": wan2_losses}
    col._agg_dash_cache = None
    with col._db._session() as s:
        for iface, st in (("WAN", "ok"), ("WAN2", wan2_status)):
            s.add(WANStatus(timestamp=datetime.utcnow(), interface=iface, status=st))
        s.commit()
    col._check_wan_loss_alerts()


def _active(db):
    with db._session() as s:
        return {a.source_key: a.severity for a in s.query(Alert).filter(Alert.is_active.is_(True))
                if a.source_key.startswith("wan:loss")}


def test_partial_window_dropped_and_loss_saved():
    db, api, col = _setup()
    api.loss = {"WAN": [0.0, 0.5], "WAN2": [3.0, 6.7]}
    w = col._wan_loss_windows()
    assert [l for _, l in w["WAN2"]["windows"]] == [3.0, 6.7]      # 99% parcial fora
    assert w["WAN2"]["isp"] == "Brisanet"
    col._agg_dash_cache = None

    # health mínimo p/ _collect_wan_status gravar as duas WANs
    api.get_health = lambda: [{"subsystem": "wan", "status": "ok", "wan_ip": "1.1.1.1",
                               "uptime_stats": {"WAN": {"uptime": 10}, "WAN2": {"uptime": 10}}}]
    api.get_devices = lambda: []
    col._collect_wan_status()
    df = db.get_latest_wan_status().set_index("interface")
    assert df.loc["WAN2", "packet_loss_pct"] == 6.7
    assert df.loc["WAN", "packet_loss_pct"] == 0.5


def test_sustained_loss_warning_then_critical():
    db, api, col = _setup()
    _check(col, api, [0.0] * 6 + [4.0] * 6)
    assert _active(db) == {"wan:loss:WAN2": "warning"}
    _check(col, api, [0.0] * 6 + [12.0] * 6)
    assert _active(db) == {"wan:loss:WAN2": "warning", "wan:loss_crit:WAN2": "critical"}
    with db._session() as s:
        a = s.query(Alert).filter_by(source_key="wan:loss_crit:WAN2", is_active=True).one()
        assert "WAN2 (Brisanet)" in a.title and "12.0%" in a.message


def test_bad_window_count_triggers_warning():
    db, api, col = _setup()
    _check(col, api, [0.0] * 6 + [6.0, 0.0, 6.0, 0.0, 6.0, 0.0])   # média 3,0 / 3 ruins
    assert "wan:loss:WAN2" in _active(db)


def test_isolated_spike_no_alert():
    db, api, col = _setup()
    _check(col, api, [0.0] * 11 + [12.0])      # média 2% e só 1 janela ruim
    assert _active(db) == {}


def test_hysteresis_needs_one_clean_hour():
    db, api, col = _setup()
    _check(col, api, [0.0] * 6 + [12.0] * 6)
    _check(col, api, [12.0] * 6 + [0.0] * 6)   # 30 min limpos, mas 1h ainda suja
    assert set(_active(db)) == {"wan:loss:WAN2", "wan:loss_crit:WAN2"}
    _check(col, api, [0.0] * 12)               # 1h limpa
    assert _active(db) == {}


def test_link_down_resolves_loss_alerts():
    db, api, col = _setup()
    _check(col, api, [0.0] * 6 + [12.0] * 6)
    _check(col, api, [0.0] * 6 + [100.0] * 6, wan2_status="down")
    assert _active(db) == {}


def test_insufficient_windows_no_change():
    db, api, col = _setup()
    _check(col, api, [50.0] * 5)
    assert _active(db) == {}


def test_vpn_real_status():
    db, api, col = _setup()
    api.nets = [{"_id": "n1", "name": "VIVO-DC", "ipsec_peer_ip": "201.76.148.62"},
                {"_id": "n2", "name": "ALARES-DC", "ipsec_peer_ip": "201.76.148.62"}]
    api.conns = [{"network_id": "n1", "status": "CONNECTED", "assoc_time": int(time.time()) - 100,
                  "remote_ip": "201.76.148.62"},
                 {"network_id": "n2", "status": "DISCONNECTED"}]
    col._collect_vpn_status()
    with db._session() as s:
        rows = {r.tunnel_name: r for r in s.query(VPNStatus).all()}
    assert rows["VIVO-DC"].status == "running" and 95 <= rows["VIVO-DC"].uptime <= 120
    assert rows["ALARES-DC"].status == "down" and rows["ALARES-DC"].uptime is None
    assert {r.source for r in rows.values()} == {"vpn_connections"}


def test_renamed_tunnel_drops_out_and_alert_closes_silently():
    """ALARES-DC renomeado para Brisanet-DC no UDM: o nome velho sai da lista
    e o alerta dele fecha sem mandar "RESOLVIDO" (o túnel não voltou)."""
    from datetime import timedelta
    from src import notifier
    db, api, col = _setup()
    now = datetime.utcnow()
    with db._session() as s:
        s.add(VPNStatus(timestamp=now - timedelta(minutes=30), tunnel_name="ALARES-DC", status="down"))
        s.add(VPNStatus(timestamp=now, tunnel_name="Brisanet-DC", status="down"))
        s.add(VPNStatus(timestamp=now, tunnel_name="VIVO-DC", status="running"))
        s.add(Alert(source_key="vpn:ALARES-DC", severity="critical", category="vpn",
                    title="VPN ALARES-DC — Desconectada", message="x", is_active=True))
        s.commit()
    assert set(db.get_vpn_status()["tunnel_name"]) == {"Brisanet-DC", "VIVO-DC"}
    sent = []
    orig = notifier.notify_alert
    import src.database_manager as dm
    dm.notify_alert = lambda *a, **k: sent.append((a, k))
    try:
        col._check_vpn_alerts()
    finally:
        dm.notify_alert = orig
    with db._session() as s:
        active = {a.source_key for a in s.query(Alert).filter(Alert.is_active.is_(True))}
    assert active == {"vpn:Brisanet-DC"}
    assert not [x for x in sent if x[1].get("resolved")]           # nada de "RESOLVIDO"
    assert [x for x in sent if x[0][0] == "vpn:Brisanet-DC"]        # o alerta real sai


def test_dashboard_wan2_backfill_never_overwrites():
    db, _, _ = _setup()
    ts = datetime(2026, 12, 1, 10)
    assert db.insert_dashboard_stat({"timestamp": ts, "latency_avg": 52.0, "dropped_rate": 0.001})
    # hora já existe: só preenche WAN2 que está NULL
    assert not db.insert_dashboard_stat({"timestamp": ts, "latency_avg": 99.0,
                                         "wan2_latency_avg": 16.0, "wan2_dropped_rate": 0.029})
    assert not db.insert_dashboard_stat({"timestamp": ts, "wan2_dropped_rate": 0.5})
    r = db.get_dashboard_history(hours=24 * 3650).iloc[0]
    assert r["latency_avg"] == 52.0 and r["wan2_latency_avg"] == 16.0 and r["wan2_dropped_rate"] == 0.029


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"OK: {t.__name__}")
    print(f"{len(tests)} testes passaram")
