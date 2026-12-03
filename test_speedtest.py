"""
Speedtest por WAN: o UDM testa as duas WANs e o campo uplink só traz o ÚLTIMO teste
(sempre com comment "WAN", mesmo quando foi a WAN2). O histórico v2 /speedtest diz a
WAN de cada teste. Rodar: .venv/bin/python test_speedtest.py
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
from datetime import datetime, timedelta

from src.collector import DataCollector
from src.database_manager import DatabaseManager

T0 = datetime(2026, 12, 3, 8, 35, 37)


def _ms(dt: datetime) -> int:
    return int((dt - datetime(1970, 1, 1)).total_seconds() * 1000)


class FakeApi:
    def __init__(self, results):
        self.results = results

    def get_speedtest_results(self):
        return self.results

    def get_aggregated_dashboard(self, history_seconds=86400):
        return {"wan": {"wan_details": [
            {"network_group": "WAN", "isp": {"name": "ISP-A"}},
            {"network_group": "WAN2", "isp": {"name": "ISP-B"}}]}}


def _collector(db, results):
    c = DataCollector.__new__(DataCollector)
    c._api, c._db = FakeApi(results), db
    return c


def _rows(path):
    return sqlite3.connect(path).execute(
        "select timestamp, interface, download_mbps, upload_mbps, ping_ms, isp_name "
        "from speedtest_results order by timestamp").fetchall()


UDM = [
    {"time": _ms(T0), "wan_networkgroup": "WAN", "download_mbps": 771, "upload_mbps": 382, "latency_ms": 11},
    {"time": _ms(T0 + timedelta(seconds=84)), "wan_networkgroup": "WAN2",
     "download_mbps": 795, "upload_mbps": 599, "latency_ms": 8},
    {"time": _ms(T0 - timedelta(days=1)), "wan_networkgroup": "WAN", "download_mbps": 0, "upload_mbps": 0,
     "latency_ms": 0},   # teste que falhou: não é medição
]


def test_each_test_keeps_its_wan_and_failures_are_skipped():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "t.db")
        db = DatabaseManager("sqlite:///" + path)
        db.initialize_schema()
        c = _collector(db, UDM)
        c._collect_speedtests()
        c._collect_speedtests()                      # idempotente
        rows = _rows(path)
        assert [(r[1], r[2], r[3], r[5]) for r in rows] == [
            ("WAN", 771, 382, "ISP-A"), ("WAN2", 795, 599, "ISP-B")], rows
        assert c._speedtest_v2_ok


def test_legacy_mislabeled_row_is_fixed_not_duplicated():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "t.db")
        db = DatabaseManager("sqlite:///" + path)
        db.initialize_schema()
        # caminho antigo: teste da WAN2 lido 6 h depois (coletor parado) e gravado como "WAN"
        db.insert_speedtest_result({"interface": "WAN", "download_mbps": 795.0, "upload_mbps": 599.0,
                                    "ping_ms": 8.0, "timestamp": T0 + timedelta(hours=6)})
        _collector(db, UDM)._collect_speedtests()
        rows = _rows(path)
        assert len(rows) == 2, rows
        assert rows[1][1] == "WAN2" and rows[1][0].startswith("2026-12-03 08:37:01"), rows


def test_same_speed_but_other_ping_is_another_test():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "t.db")
        db = DatabaseManager("sqlite:///" + path)
        db.initialize_schema()
        db.insert_speedtest_result({"interface": "WAN", "download_mbps": 795.0, "upload_mbps": 599.0,
                                    "ping_ms": 30.0, "timestamp": T0 + timedelta(hours=2)})
        _collector(db, UDM)._collect_speedtests()
        assert len(_rows(path)) == 3


def test_only_new_tests_are_processed():
    with tempfile.TemporaryDirectory() as d:
        db = DatabaseManager("sqlite:///" + os.path.join(d, "t.db"))
        db.initialize_schema()
        _collector(db, UDM)._collect_speedtests()
        assert int(db.get_state(DataCollector.SPEEDTEST_CURSOR_KEY)) == UDM[1]["time"]


def test_no_v2_endpoint_keeps_legacy_path():
    with tempfile.TemporaryDirectory() as d:
        db = DatabaseManager("sqlite:///" + os.path.join(d, "t.db"))
        db.initialize_schema()
        c = _collector(db, None)
        c._collect_speedtests()
        assert c._speedtest_v2_ok is False


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("OK", n)
