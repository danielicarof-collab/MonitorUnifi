"""
Coletor NetFlow/IPFIX (src/netflow.py) + proteção de CPU (collector._netflow_cpu_guard).
Pacotes IPFIX sintéticos; IPs de documentação (RFC 5737) e MACs de documentação (RFC 7042).
Rodar: .venv/bin/python test_netflow.py
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import struct
import tempfile
from datetime import datetime, timedelta

from src.collector import DataCollector
from src.database_manager import DatabaseManager
from src.models import DeviceStat
from src.netflow import FlowAggregator, IPFIXDecoder, prune_small_destinations

CLIENT, CLIENT_MAC = "10.99.0.5", "00:00:5e:00:53:05"
REMOTE = "203.0.113.10"
T0 = datetime(2026, 12, 3, 12, 0, 0)          # UTC

# Template de dados: mesmos elementos que o UDM manda (subconjunto)
DATA_TPL = [(1, 8), (2, 8), (4, 1), (7, 2), (8, 4), (10, 4), (11, 2), (12, 4), (14, 4), (56, 6),
            (152, 8), (153, 8)]
OPT_SAMPLING_TPL = [(302, 2), (309, 4), (310, 4)]          # selectorId, samplingSize, samplingPopulation
OPT_IFACE_TPL = [(10, 4), (82, 0xFFFF)]                     # ingressInterface, interfaceName (variável)


def _ms(dt: datetime) -> int:
    return int((dt - datetime(1970, 1, 1)).total_seconds() * 1000)


def _set(set_id: int, body: bytes) -> bytes:
    pad = (-len(body)) % 4
    return struct.pack(">HH", set_id, 4 + len(body) + pad) + body + b"\0" * pad


def _template(tid: int, fields, options: bool = False, scope: int = 1) -> bytes:
    head = struct.pack(">HHH", tid, len(fields), scope) if options else struct.pack(">HH", tid, len(fields))
    return _set(3 if options else 2, head + b"".join(struct.pack(">HH", f, n) for f, n in fields))


def _packet(*sets: bytes) -> bytes:
    body = b"".join(sets)
    return struct.pack(">HHIII", 10, 16 + len(body), 0, 1, 0) + body


def _flow(octets, src, dst, sport, dport, in_if, out_if, start, end, mac=CLIENT_MAC) -> bytes:
    return (struct.pack(">QQB", octets, 1, 6) + struct.pack(">H", sport)
            + ipaddress.ip_address(src).packed + struct.pack(">I", in_if) + struct.pack(">H", dport)
            + ipaddress.ip_address(dst).packed + struct.pack(">I", out_if)
            + bytes(int(x, 16) for x in mac.split(":"))
            + struct.pack(">QQ", _ms(start), _ms(end)))


def _iface(idx: int, name: str) -> bytes:
    return struct.pack(">I", idx) + bytes([len(name)]) + name.encode()


SETUP = _packet(
    _template(256, DATA_TPL),
    _template(257, OPT_SAMPLING_TPL, options=True),
    _template(258, OPT_IFACE_TPL, options=True),
    _set(257, struct.pack(">HII", 3, 1, 2)),                          # 1 em 2
    _set(258, _iface(4, "eth8") + _iface(3, "eth9") + _iface(25, "br0")),
)


def _db():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "t.db")
    db = DatabaseManager("sqlite:///" + path)
    db.initialize_schema()
    return db, path


def _feed(agg, dec, *packets):
    for p in packets:
        for rec in dec.parse(p, exporter="192.0.2.1"):
            agg.add(rec)


def _q(path, sql):
    return sqlite3.connect(path).execute(sql).fetchall()


def test_direction_sampling_wan_and_mac():
    db, path = _db()
    agg, dec = FlowAggregator(db), IPFIXDecoder()
    agg.wan_names = {"eth8": "WAN", "eth9": "WAN2"}
    end = T0 + timedelta(seconds=30)
    _feed(agg, dec, SETUP, _packet(_set(256,
          _flow(1000, REMOTE, CLIENT, 443, 50000, 4, 25, T0, end, mac="00:00:5e:00:53:99")  # download pela WAN
          + _flow(300, CLIENT, REMOTE, 50000, 443, 25, 3, T0, end))))                         # upload pela WAN2
    assert agg.sampling == 2
    agg.flush()
    rows = _q(path, "select wan, client_ip, client_mac, bytes_down, bytes_up from netflow_client_minute order by wan")
    # o MAC do download é o do roteador da operadora: o da máquina vem do upload
    assert rows == [("WAN", CLIENT, CLIENT_MAC, 2000, 0), ("WAN2", CLIENT, CLIENT_MAC, 0, 600)], rows
    dest = _q(path, "select remote_ip, remote_port, protocol, bytes_down, bytes_up from netflow_dest_hour order by bytes_down")
    assert dest == [(REMOTE, 443, 6, 0, 600), (REMOTE, 443, 6, 2000, 0)], dest
    assert json.loads(db.get_state("netflow_sampling")) == 2


def test_long_flow_is_spread_over_minutes_and_late_records_add_up():
    db, path = _db()
    agg, dec = FlowAggregator(db), IPFIXDecoder()
    start = T0 + timedelta(seconds=30)
    _feed(agg, dec, SETUP, _packet(_set(256, _flow(
        1200, REMOTE, CLIENT, 443, 50000, 4, 25, start, start + timedelta(seconds=120)))))
    agg.flush()
    # 120 s: 30 s no minuto 12:00, 60 s em 12:01, 30 s em 12:02 → 2400 bytes rateados 1:2:1
    got = _q(path, "select substr(minute, 12, 5), bytes_down from netflow_client_minute order by minute")
    assert got == [("12:00", 600), ("12:01", 1200), ("12:02", 600)], got
    # registro atrasado do mesmo minuto em outra gravação: soma, não substitui
    _feed(agg, dec, _packet(_set(256, _flow(50, REMOTE, CLIENT, 443, 50001, 4, 25,
                                            T0 + timedelta(seconds=70), T0 + timedelta(seconds=70)))))
    agg.flush()
    got = _q(path, "select bytes_down from netflow_client_minute where minute like '2026-12-03 12:01%'")
    assert got == [(1300,)], got
    assert _q(path, "select bytes_down from netflow_client_hour") == [(2500,)]


def test_no_sampling_factor_means_no_guess():
    db, path = _db()
    agg, dec = FlowAggregator(db), IPFIXDecoder()
    no_sampling = _packet(_template(256, DATA_TPL), _set(256, _flow(
        1000, REMOTE, CLIENT, 443, 50000, 4, 25, T0, T0)))
    _feed(agg, dec, no_sampling)
    agg.flush()
    assert agg.stats["sem_fator"] == 1
    assert _q(path, "select count(*) from netflow_client_minute") == [(0,)]


def test_data_before_template_and_lan_traffic_are_ignored():
    db, path = _db()
    agg, dec = FlowAggregator(db, sampling=2), IPFIXDecoder()
    _feed(agg, dec, _packet(_set(256, _flow(1000, REMOTE, CLIENT, 443, 1, 4, 25, T0, T0))))
    assert dec.unknown_template_sets == 1
    _feed(agg, dec, SETUP, _packet(_set(256,
          _flow(9999, "10.99.0.6", CLIENT, 445, 50000, 25, 25, T0, T0)           # LAN ↔ LAN
          + _flow(9999, "100.64.0.1", CLIENT, 443, 50000, 4, 25, T0, T0))))       # CGNAT: não é internet
    agg.flush()
    assert agg.stats["fora_da_wan"] == 2
    assert _q(path, "select count(*) from netflow_client_minute") == [(0,)]


def test_prune_only_small_destinations_of_closed_hours():
    db, path = _db()
    agg, dec = FlowAggregator(db), IPFIXDecoder()
    _feed(agg, dec, SETUP, _packet(_set(256,
          _flow(100, REMOTE, CLIENT, 53, 50000, 4, 25, T0, T0)
          + _flow(900_000, "203.0.113.20", CLIENT, 443, 50001, 4, 25, T0, T0)
          + _flow(100, "203.0.113.30", CLIENT, 53, 50002, 4, 25, T0 + timedelta(hours=2), T0 + timedelta(hours=2)))))
    agg.flush()
    n = prune_small_destinations(db, 1_000_000, T0 + timedelta(hours=1))
    left = _q(path, "select remote_ip from netflow_dest_hour order by remote_ip")
    assert n == 1 and left == [("203.0.113.20",), ("203.0.113.30",)], (n, left)


def test_queries_name_machines_and_compare_with_wan():
    db, path = _db()
    now = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    agg, dec = FlowAggregator(db), IPFIXDecoder()
    agg.wan_names = {"eth8": "WAN"}
    t = now - timedelta(hours=2)
    _feed(agg, dec, SETUP, _packet(_set(256,
          _flow(500_000, REMOTE, CLIENT, 443, 50000, 4, 25, t, t + timedelta(minutes=30))
          + _flow(100_000, CLIENT, REMOTE, 50000, 443, 25, 4, t, t + timedelta(minutes=30)))))
    agg.flush()
    con = sqlite3.connect(path)
    con.execute("insert into clients (mac, name, ip) values (?, 'Notebook Teste', ?)", (CLIENT_MAC, CLIENT))
    con.execute("insert into wan_throughput (timestamp, interval, rx_bytes, tx_bytes) values (?, 'hourly', 1000000, 200000)",
                (t.strftime("%Y-%m-%d %H:%M:%S.%f"),))
    con.commit()
    df = db.get_netflow_clients(hours=24)
    assert df.loc[0, "client"] == "Notebook Teste" and df.loc[0, "bytes_total"] == 1_200_000, df
    assert df.loc[0, "WAN"] == 1_200_000
    # registro gravado antes do mapa de links (wan = nome da interface) entra no mesmo link
    con.execute("insert into netflow_client_minute values (?, ?, 'eth8', NULL, 1000, 0)",
                ((now - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S.%f"), CLIENT))
    con.commit()
    db.upsert_state("wan_ifnames", json.dumps({"eth8": "WAN"}))
    df = db.get_netflow_clients(hours=24)
    assert df.loc[0, "WAN"] == 1_201_000 and "eth8" not in df.columns, df
    assert abs(db.get_netflow_coverage(hours=24) - 1.0) < 1e-9
    assert not db.get_netflow_series(hours=24).empty
    assert db.get_netflow_destinations(hours=24).loc[0, "remote_ip"] == REMOTE


class FakeApi:
    def __init__(self, rate=2):
        self.cfg = {"_id": "x", "enabled": True, "sampling_rate": rate}
        self.calls = 0

    def get_netflow_setting(self):
        self.calls += 1
        return dict(self.cfg)

    def set_netflow_sampling(self, rate):
        self.cfg["sampling_rate"] = rate
        return True


def _guard_setup(cpu_values):
    db, path = _db()
    now = datetime.utcnow()
    with db._session() as s:
        for i, v in enumerate(cpu_values):
            s.add(DeviceStat(device_mac="00:00:5e:00:53:01", device_name="GW", device_model="UDMPRO",
                             cpu_utilization_pct=v, timestamp=now - timedelta(minutes=i)))
        s.commit()
    c = DataCollector.__new__(DataCollector)
    c._db, c._api = db, FakeApi()
    return c, db


def _active(db):
    return [r[0] for r in _q(str(db._engine.url).replace("sqlite:///", ""),
                             "select source_key from alerts where is_active = 1")]


def test_cpu_guard_reduces_sampling_and_waits_for_manual_restore():
    c, db = _guard_setup([75] * 12)
    c._netflow_cpu_guard()
    assert c._api.cfg["sampling_rate"] == 512
    assert _active(db) == ["system:netflow_cpu"]
    # CPU voltou ao normal, mas não restaura sozinho
    c._nf_guard_next_check = 0
    c._netflow_cpu_guard()
    assert c._api.cfg["sampling_rate"] == 512 and _active(db) == ["system:netflow_cpu"]
    # alguém rodou `run.py netflow-sampling 2`: alerta fecha
    c._api.cfg["sampling_rate"] = 2
    c._nf_guard_next_check = 0
    c._netflow_cpu_guard()
    assert _active(db) == [] and not db.get_state("netflow_guard")


def test_cpu_guard_ignores_short_spikes_and_normal_load():
    c, _ = _guard_setup([95] * 5)          # poucas leituras
    c._netflow_cpu_guard()
    c2, _ = _guard_setup([30, 61, 25] * 4)  # picos isolados, média baixa
    c2._netflow_cpu_guard()
    assert c._api.cfg["sampling_rate"] == 2 and c2._api.cfg["sampling_rate"] == 2
    assert c._api.calls == 0 and c2._api.calls == 0      # nem consulta o UDM


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("OK", n)
