"""
Testes dos KPIs executivos (src/kpi.py). SQLite temporário, nunca o de produção.
Rodar: .venv/bin/python test_kpi.py
"""
import io
import os
import tempfile
from datetime import date, datetime, timedelta

from sqlalchemy import text

from src.database_manager import DatabaseManager
from src.kpi import KpiEngine, build_outages, seconds_in, subtract
from src.models import DeviceStat, KpiDaily, NetworkStat, WANStatus, VPNStatus, WanEvent

T = datetime(2026, 12, 2, 10, 45, 0)
S = lambda n: T + timedelta(seconds=n)
ev = lambda n, key, dur=None, wan="WAN1": {"timestamp": S(n), "wan_id": wan, "key": key, "duration_s": dur}
total = lambda iv: seconds_in(iv, T - timedelta(days=9), T + timedelta(days=9))


def test_failover_counts_only_the_switch_gap():
    o = build_outages([ev(60, "NETWORK_FAILED_OVER_TO_BACKUP_WAN"), ev(104, "NETWORK_WAN_RESTORED", 104),
                       ev(105, "NETWORK_RETURNED_FROM_BACKUP_WAN", 104),
                       ev(105, "NETWORK_WAN_FAILED_MULTIPLE_TIMES", 208)], S(9999))
    assert total(o["down"]["WAN1"]) == 105      # sem contar a mesma queda 2x
    assert len(o["down"]["WAN1"]) == 1
    assert total(o["internet"]) == 60           # só até o reserva assumir


def test_no_failover_is_full_outage_and_backup_down_counts():
    o = build_outages([ev(300, "NETWORK_WAN_RESTORED", 300)], S(9999))
    assert total(o["internet"]) == 300
    o = build_outages([ev(50, "NETWORK_FAILED_OVER_TO_BACKUP_WAN"), ev(300, "NETWORK_WAN_RESTORED", 300),
                       ev(200, "NETWORK_WAN_RESTORED", 100, "WAN2")], S(9999))
    assert total(o["internet"]) == 150          # 50 s de troca + 100 s com os dois fora


def test_wan2_alone_does_not_hit_internet():
    o = build_outages([ev(300, "NETWORK_WAN_RESTORED", 300, "WAN2")], S(9999))
    assert total(o["internet"]) == 0 and total(o["down"]["WAN2"]) == 300


def test_open_event():
    assert total(build_outages([ev(0, "NETWORK_WAN_FAILED")], S(500))["down"]["WAN1"]) == 500
    o = build_outages([ev(0, "NETWORK_WAN_FAILED")], S(500), lambda w, t: S(90))
    assert total(o["down"]["WAN1"]) == 90
    o = build_outages([ev(0, "NETWORK_WAN_FAILED"), ev(9000, "NETWORK_WAN_RESTORED", 10)], S(9999))
    assert o["unknown"]["WAN1"] == [T] and total(o["down"]["WAN1"]) == 10


def test_long_outage_duration_truncated_to_hours():
    end = 47 * 3600 + 2900                       # real 47h48, UDM informa 47h
    o = build_outages([ev(0, "NETWORK_WAN_FAILED", wan="WAN2"),
                       ev(end, "NETWORK_WAN_RESTORED", 47 * 3600, "WAN2")], S(999999))
    assert total(o["down"]["WAN2"]) == end and not o["unknown"]["WAN2"]


def test_lost_return_event_never_becomes_weeks_of_outage():
    # caso real 31/10: failover sem retorno e coletor cego por um mês
    o = build_outages([ev(0, "NETWORK_FAILED_OVER_TO_BACKUP_WAN"), ev(9000, "NETWORK_WAN_FAILED_TEMPORARY", 21)],
                      S(999999), lambda w, t: S(900000))
    assert total(o["down"]["WAN1"]) == 21 and o["unknown"]["WAN1"] == [T]


def test_subtract():
    assert subtract([(S(0), S(100))], [(S(10), S(20)), (S(50), S(60))]) == [
        (S(0), S(10)), (S(20), S(50)), (S(60), S(100))]


def test_update_persists_skips_partial_and_is_idempotent():
    with tempfile.TemporaryDirectory() as d:
        db = DatabaseManager("sqlite:///" + os.path.join(d, "t.db"))
        db.initialize_schema()
        day0 = datetime(2026, 12, 1, 3)          # 00:00 local de 01/12
        with db._session() as s:
            s.add(WanEvent(id="a", timestamp=day0 - timedelta(days=1), wan_id="WAN1", key="ISP_PACKET_LOSS"))
            s.add(WanEvent(id="b", timestamp=day0 + timedelta(hours=5), wan_id="WAN1",
                           key="NETWORK_WAN_RESTORED", duration_s=864))
            for i in range(288):                 # 01/12 completo
                t = day0 + timedelta(minutes=5 * i)
                s.add(NetworkStat(timestamp=t, network_name="Default", num_clients=i % 50))
                s.add(VPNStatus(timestamp=t, tunnel_name="A", status="running", source="vpn_connections"))
                s.add(VPNStatus(timestamp=t + timedelta(seconds=1), tunnel_name="B", status="down", source="vpn_connections"))
            for i in range(30):                  # 02/12 parcial
                s.add(NetworkStat(timestamp=day0 + timedelta(days=1, minutes=5 * i), network_name="Default", num_clients=9))
            s.commit()
        k, now = KpiEngine(db), day0 + timedelta(days=2, hours=1)
        k.update(now); k.update(now)
        with db._engine.connect() as c:
            r = {(a, b): v for a, b, v in c.execute(text("select day,metric,value from kpi_daily"))}
        assert abs(r["2026-12-01", "avail_wan1"] - 99.0) < 1e-6
        assert r["2026-12-01", "vpn_any"] == 100 and r["2026-12-01", "vpn:B"] == 0
        assert r["2026-12-01", "clients_peak"] == 49
        assert ("2026-12-02", "clients_peak") not in r and ("2026-12-02", "vpn_any") not in r
        assert max(d for d, _ in r) == "2026-12-02"   # o dia em andamento não entra
        assert ("2026-12-02", "avail_internet") not in r   # sem coleta depois do dia: não é 100%
        # coleta volta semanas depois, com o evento atrasado: o dia cego é refeito
        late = day0 + timedelta(days=40)
        with db._session() as s:
            s.add(WanEvent(id="c", timestamp=day0 + timedelta(days=1, hours=5), wan_id="WAN1",
                           key="NETWORK_WAN_RESTORED", duration_s=864))
            s.add(NetworkStat(timestamp=late, network_name="Default", num_clients=1))
            s.commit()
        k.update(late)
        with db._engine.connect() as c:
            r = {(a, b): v for a, b, v in c.execute(text("select day,metric,value from kpi_daily"))}
        assert abs(r["2026-12-02", "avail_internet"] - 99.0) < 1e-6
        # retenção não apaga o histórico de KPI
        n = len(r); db.apply_data_retention(days=0)
        with db._engine.connect() as c:
            assert c.execute(text("select count(*) from kpi_daily")).scalar() == n


def test_gateway_reboot_counts_as_outage():
    with tempfile.TemporaryDirectory() as d:
        db = DatabaseManager("sqlite:///" + os.path.join(d, "t.db"))
        db.initialize_schema()
        with db._session() as s:
            for n, up in ((0, 5000), (60, 5060), (240, 100), (300, 160)):      # boot em T+140
                s.add(DeviceStat(timestamp=S(n), device_mac="x", device_model="UDMPRO", uptime_sec=up))
            s.add(WANStatus(timestamp=S(240), interface="WAN", status="ok", uptime=40))   # WAN volta em T+200
            # leitura antiga contaminada: uptime do gateway gravado na WAN (boot T+140)
            s.add(WANStatus(timestamp=S(250), interface="WAN", status="ok", uptime=108))
            s.commit()
        assert KpiEngine(db)._reboots() == [(S(60), S(200))]


def test_missed_failover_and_phantom_duration():
    o = build_outages([ev(900, "NETWORK_WAN_RESTORED", 900)], S(9999))
    assert o["no_failover"] == [T] and o["switch"] == []
    o = build_outages([ev(22, "NETWORK_WAN_FAILED_TEMPORARY", 22),
                       ev(72, "NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY", 22)], S(9999))
    # o TEMPORARY fantasma (repete os 22 s) não soma tempo nem vira incidente; e não prova que o
    # reserva assumiu: a internet fica fora os 22 s, então é queda sem failover (coerente)
    assert total(o["down"]["WAN1"]) == 22 and not o["unknown"]["WAN1"]
    assert total(o["internet"]) == 22 and o["no_failover"] == [T]


def test_incomplete_is_never_green():
    import pandas as pd
    from ui.components import kpis as u
    df = u.add_derived(pd.DataFrame({"avail_wan1": [100.0], "unknown_wan1": [1.0], "switch_s": [3.0],
                                     "switches": [1.0], "no_failover": [1.0]}))
    assert u.evaluate(df, "avail_wan1")[1] == u.evaluate(df, "switch")[1] == "⚠ Incompleto"
    assert u.evaluate(df, "no_failover")[1][0] == "✖"


def test_switch_time():
    o = build_outages([ev(60, "NETWORK_FAILED_OVER_TO_BACKUP_WAN"), ev(104, "NETWORK_WAN_RESTORED", 104)], S(9999))
    assert o["switch"] == [(T, 60.0)]


def test_switch_split_direct_vs_degraded():
    # 02/12 real: perda às 07:45:16, queda calculada 07:45:19, failover 59 s depois → degradado
    deg = build_outages([ev(-3, "ISP_PACKET_LOSS"), ev(59, "NETWORK_FAILED_OVER_TO_BACKUP_WAN"),
                         ev(104, "NETWORK_WAN_RESTORED", 104)], S(9999))
    assert deg["switch"] == [] and deg["switch_degraded"] == [(T, 59.0)]
    # Perda de 10 min antes não torna degradada uma queda direta
    old = build_outages([ev(-600, "ISP_PACKET_LOSS"), ev(14, "NETWORK_FAILED_OVER_TO_BACKUP_WAN"),
                         ev(108, "NETWORK_WAN_RESTORED", 108)], S(9999))
    assert old["switch"] == [(T, 14.0)] and old["switch_degraded"] == []
    # Perda na WAN2 não conta para a WAN1
    other = build_outages([ev(-3, "ISP_PACKET_LOSS", wan="WAN2"), ev(14, "NETWORK_FAILED_OVER_TO_BACKUP_WAN"),
                           ev(108, "NETWORK_WAN_RESTORED", 108)], S(9999))
    assert other["switch"] == [(T, 14.0)] and other["switch_degraded"] == []


def test_probe_parse_and_jitter():
    from src.net_probe import jitter, parse
    out = ("64 bytes from 1.1.1.1: icmp_seq=1 ttl=5 time=10.0 ms\n64 bytes from 1.1.1.1: icmp_seq=2 ttl=5 time=14.0 ms\n"
           "64 bytes from 1.1.1.1: icmp_seq=4 ttl=5 time=90.0 ms\n4 packets transmitted, 3 received")
    assert parse(out) == {1: 10.0, 2: 14.0, 4: 90.0}
    assert jitter(parse(out)) == 4.0             # o salto sobre o pacote perdido não conta
    assert parse("") is None and parse("3 packets transmitted, 0 received") == {}


def test_ui_status_and_ratio():
    import pandas as pd
    from ui.components import kpis as u
    st = lambda m, v: u.status(v, u.KPIS[m])[0][0]
    assert [st("avail_wan1", v) for v in (99.995, 99.6, 99.4)] == list("✔⚠✖")
    assert [st("loss_wan1", v) for v in (0.05, 0.3, 0.6)] == list("✔⚠✖")
    assert [st("switch", v) for v in (4, 15, 59)] == list("✔⚠✖")
    assert [st("mttr_wan1", v) for v in (4, 4.1)] == list("✔✖")
    assert u.fmt(99.998, u.KPIS["avail_wan1"]) == "99,99%"
    assert u.fmt(0.1046, u.KPIS["loss_wan1"]) == "0,11%" and u.fmt(0.1, u.KPIS["loss_wan1"]) == "0,10%"
    df = u.add_derived(pd.DataFrame({"repair_min_wan1": [60.0, 0.0, 540.0], "repairs_wan1": [1.0, 0.0, 4.0],
                                     }))
    assert u.aggregate(df, "mttr_wan1") == 2.0   # 600 min / 5 quedas, não média das médias diárias


def test_periods_never_mix():
    import pandas as pd
    from ui.components import kpis as u
    df = pd.DataFrame({"avail_wan1": 100.0}, index=pd.date_range("2026-12-01", "2027-01-05"))
    w, m = u.split(df, "W-SUN"), u.split(df, "M")
    assert list(m) == ["01/2027 (parcial)", "12/2026"] and len(m["12/2026"]) == 31
    assert list(w)[-1] == "01/12 a 06/12/2026" and len(w["01/12 a 06/12/2026"]) == 6
    assert list(w)[0].endswith("(parcial)") and sum(map(len, w.values())) == len(df)


def test_contract_udm_first_env_fills_gap():
    import json
    from src.collector import DataCollector
    from src.kpi import CONTRACT_STATE_KEY
    saved = {}
    c = DataCollector.__new__(DataCollector)
    c._db = type("D", (), {"upsert_state": lambda self, k, v: saved.update({k: v})})()
    cap = lambda d, u: {"isp": {"capabilities": {"download_kilobits_per_second": d, "upload_kilobits_per_second": u}}}
    c._agg_dashboard = lambda: {"wan": {"wan_details": [{"network_group": "WAN", **cap(700000, 300000)},
                                                        {"network_group": "WAN2", **cap(0, 0)}]}}
    os.environ["KPI_WAN2_CONTRACT_DOWN_MBPS"] = "1000"
    c._collect_wan_contract()
    assert json.loads(saved[CONTRACT_STATE_KEY]) == {"wan1": [700, 300], "wan2": [1000, 0]}


def test_deck_matches_page():
    import io
    import pandas as pd
    from pptx import Presentation
    from ui.components import kpis as u
    from ui.components.board_deck import build_deck
    df = u.add_derived(pd.DataFrame({"avail_wan1": 99.9, "loss_wan2": 2.2, "repair_min_wan1": 0.0, "repairs_wan1": 0.0,
                                     "down_min_wan1": 1.0, "down_min_wan2": 2.0, "bw_pct_wan1": 9.0},
                                    index=pd.date_range("2026-12-01", periods=3)))
    per = u.split(df, "M")
    prs = Presentation(io.BytesIO(build_deck(per, list(per)[0], {}, {"wan1": [700, 300], "wan2": [1000, 0]})))
    cells = [c.text for sh in prs.slides[1].shapes if sh.has_table for r in sh.table.rows for c in r.cells]
    assert "⚠ 99,90%" in cells and "✖ 2,20%" in cells and "sem ocorrência" in cells
    assert "WAN1 700/300 Mbps" in cells and "WAN2 1000 Mbps" in cells


def test_outage_starts_at_opening_event_and_down_reading():
    # 03/12 real (WAN2): "down" às 18:32:11, FAILED 18:32:52, RESTORED 18:34:04 com 21 s
    evs = [ev(41, "NETWORK_WAN_FAILED", wan="WAN2"), ev(113, "NETWORK_WAN_RESTORED", 21, "WAN2")]
    assert total(build_outages(evs, S(9999))["down"]["WAN2"]) == 72
    o = build_outages(evs, S(9999), down_readings={"WAN2": [S(0), S(67)]})
    assert total(o["down"]["WAN2"]) == 113 and not o["unknown"]["WAN2"]
    # abertura de um incidente anterior (já fechado) não estica a queda seguinte
    o = build_outages([ev(0, "NETWORK_WAN_FAILED"), ev(30, "NETWORK_WAN_RESTORED", 30),
                       ev(100, "NETWORK_WAN_RESTORED", 20)], S(9999))
    assert total(o["down"]["WAN1"]) == 50


def test_truncated_outage_ignores_earlier_flap():
    # flap de 30 s em T, queda real de 1h05 começando em T+40min; UDM informa 3600 s
    start, end = 2400, 2400 + 3900
    o = build_outages([ev(0, "NETWORK_WAN_FAILED", wan="WAN2"), ev(30, "NETWORK_WAN_RESTORED", 30, "WAN2"),
                       ev(start, "NETWORK_WAN_FAILED", wan="WAN2"),
                       ev(end, "NETWORK_WAN_RESTORED", 3600, "WAN2")], S(99999))
    assert total(o["down"]["WAN2"]) == 30 + 3900


def test_temporary_failover_needs_proof_of_return():
    tmp = [ev(0, "NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY", 0)]
    # uptime do link zerou na leitura seguinte: queda até a volta
    o = build_outages(tmp, S(9999), first_back=lambda w, t: S(26))
    assert total(o["down"]["WAN1"]) == 26 and not o["unknown"]["WAN1"] and o["no_failover"] == [T]
    # uptime não zerou (link não caiu de fato) ou não há leitura: incidente sem duração
    for fb in (lambda w, t: S(-9000), None):
        o = build_outages(tmp, S(9999), first_back=fb)
        assert total(o["down"]["WAN1"]) == 0 and o["unknown"]["WAN1"] == [T]
    # TEMPORARY logo antes da queda é o início dela (10/12: 17:25:00 e RESTORED 17:25:59 com 30 s)
    o = build_outages([ev(0, "NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY", 30),
                       ev(59, "NETWORK_WAN_RESTORED", 30)], S(9999), first_back=lambda w, t: S(59))
    assert total(o["down"]["WAN1"]) == 59 and not o["unknown"]["WAN1"]


def test_failed_then_failover_without_return_is_one_outage():
    o = build_outages([ev(0, "NETWORK_WAN_FAILED"), ev(10, "NETWORK_FAILED_OVER_TO_BACKUP_WAN")],
                      S(9999), lambda w, t: S(300))
    assert total(o["down"]["WAN1"]) == 300 and not o["unknown"]["WAN1"]


def test_partial_days_and_unknown_never_green():
    import pandas as pd
    from ui.components import kpis as u
    idx = pd.date_range("2026-12-07", periods=7)
    df = u.add_derived(pd.DataFrame({"avail_internet": [100.0, 100.0] + [None] * 5,
                                     "down_min_internet": [0.0, 0.0] + [None] * 5}, index=idx))
    v, txt, _, note = u.evaluate(df, "avail_internet")
    assert txt == "⚠ Incompleto" and "2 de 7" in note
    one = u.add_derived(pd.DataFrame({"avail_internet": [100.0], "avail_wan1": [100.0], "unknown_wan1": [1.0]}))
    assert u.evaluate(one, "avail_internet")[1] == "⚠ Incompleto"


def test_deck_shows_missing_days():
    import pandas as pd
    from pptx import Presentation
    from ui.components import kpis as u
    from ui.components.board_deck import build_deck
    idx = pd.date_range("2026-12-07", periods=7)
    df = u.add_derived(pd.DataFrame({"avail_internet": [100.0, 100.0] + [None] * 5,
                                     "down_min_internet": [0.0, 0.0] + [None] * 5}, index=idx))
    per = u.split(df, "W-SUN")
    prs = Presentation(io.BytesIO(build_deck(per, list(per)[0], {}, {})))
    text = " | ".join(sh.text_frame.text if sh.has_text_frame else " ".join(c.text for r in sh.table.rows for c in r.cells)
                      for sl in prs.slides for sh in sl.shapes if sh.has_text_frame or sh.has_table)
    assert "✔ 100,00%" not in text and "2 de 7" in text and "medição incompleta" in text


def test_monthly_uptime_comes_from_kpis():
    with tempfile.TemporaryDirectory() as d:
        db = DatabaseManager("sqlite:///" + os.path.join(d, "t.db"))
        db.initialize_schema()
        with db._session() as x:
            for day, v1, vi in (("2026-12-01", 100.0, 100.0), ("2026-12-02", 99.88, 99.93)):
                x.add(KpiDaily(day=day, metric="avail_wan1", value=v1, updated_at=T))
                x.add(KpiDaily(day=day, metric="avail_internet", value=vi, updated_at=T))
            # leituras "ok" durante a queda não podem mais inflar o número
            x.add(WANStatus(timestamp=S(0), interface="WAN", status="ok", uptime=999999))
            x.commit()
        r = db.get_wan_uptime_stats(2026, 12)
        assert (r["uptime_pct"], r["internet_pct"], r["days_measured"]) == (99.94, 99.965, 2)


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("OK", n)
