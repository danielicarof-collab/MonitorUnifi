"""
Coletor NetFlow/IPFIX do UDM: quem usa a internet, quanto e para onde.

O UDM exporta IPFIX (v10, módulo ipt_NETFLOW) para este servidor, UDP 2055. Este
serviço (`python run.py netflow`, unidade unifi-netflow.service) recebe os pacotes,
decodifica e grava resumos — não guarda registro bruto:

  netflow_client_minute  máquina × link × minuto   (7 dias)
  netflow_client_hour    máquina × link × hora     (180 dias)
  netflow_dest_hour      máquina × destino × hora  (14 dias, destinos pequenos podados)

Fatos verificados contra o equipamento em 2026-12-08 (ver docs/NETFLOW.md):
- Amostragem em modo "hash": o UDM escolhe 1 em N CONEXÕES e manda a conexão
  inteira. octetDeltaCount NÃO vem escalado; o fator N vem num registro de opções
  (samplingPopulation / samplingSize) e é aplicado aqui.
- Com N = 512 o total cobria 12–15% da WAN; com N = 2 (menor valor aceito, 1 é
  recusado com 400) bate com o contador da WAN ±20% em blocos de 2 min, CPU do
  UDM sem mudança perceptível.
- Conexões longas só são exportadas quando terminam ou por timeout: os bytes de
  cada registro são rateados pelos minutos entre flowStart e flowEnd, e somados
  (upsert) ao que já está gravado — registro atrasado cai no minuto certo.
- No download, o MAC do registro é o do roteador da operadora (registro de
  entrada), não o da máquina; o MAC da máquina vem dos registros de upload.
"""
from __future__ import annotations

import ipaddress
import json
import os
import signal
import socket
import struct
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

from loguru import logger
from sqlalchemy import text

# Elementos de informação IPFIX usados (IANA "IPFIX Information Elements")
IE_OCTETS, IE_PACKETS, IE_PROTO = 1, 2, 4
IE_SRC_PORT, IE_SRC_V4, IE_IN_IF = 7, 8, 10
IE_DST_PORT, IE_DST_V4, IE_OUT_IF = 11, 12, 14
IE_SRC_V6, IE_DST_V6 = 27, 28
IE_SRC_MAC, IE_DST_MAC = 56, 80
IE_IF_NAME = 82
IE_FLOW_START_MS, IE_FLOW_END_MS = 152, 153
IE_SAMPLING_SIZE, IE_SAMPLING_POPULATION = 309, 310
IE_SAMPLING_INTERVAL = 34   # forma antiga (NetFlow v9), por garantia

_IP_FIELDS = {IE_SRC_V4, IE_DST_V4, IE_SRC_V6, IE_DST_V6}
_MAC_FIELDS = {IE_SRC_MAC, IE_DST_MAC, 81}
_TEXT_FIELDS = {IE_IF_NAME, 83, 214}

STATE_SAMPLING = "netflow_sampling"
STATE_HEARTBEAT = "netflow_heartbeat"
STATE_IFMAP = "netflow_ifmap"
STATE_WAN_IFNAMES = "wan_ifnames"    # gravado pelo coletor principal: {"eth8": "WAN", ...}


class IPFIXDecoder:
    """Decodificador IPFIX (RFC 7011) mínimo: templates, templates de opções e dados."""

    def __init__(self) -> None:
        self._templates: Dict[Tuple[Any, int, int], List[Tuple[int, int]]] = {}
        self.unknown_template_sets = 0

    def parse(self, packet: bytes, exporter: Any = None) -> List[Dict[int, Any]]:
        if len(packet) < 16:
            return []
        version, length, _export_time, _seq, domain = struct.unpack(">HHIII", packet[:16])
        if version != 10:
            return []
        records: List[Dict[int, Any]] = []
        off, end = 16, min(length, len(packet))
        while off + 4 <= end:
            set_id, set_len = struct.unpack(">HH", packet[off:off + 4])
            if set_len < 4:
                break
            body = packet[off + 4:off + set_len]
            if set_id in (2, 3):
                self._read_templates(body, exporter, domain, options=(set_id == 3))
            elif set_id >= 256:
                tpl = self._templates.get((exporter, domain, set_id))
                if tpl is None:
                    self.unknown_template_sets += 1
                else:
                    records.extend(self._read_data(body, tpl))
            off += set_len
        return records

    def _read_templates(self, body: bytes, exporter: Any, domain: int, options: bool) -> None:
        off = 0
        while off + 4 <= len(body):
            tid, count = struct.unpack(">HH", body[off:off + 4])
            off += 4
            if options:
                off += 2            # scope field count; os campos de escopo vêm na lista normal
            if tid < 256:           # padding no fim do set
                break
            fields = []
            for _ in range(count):
                fid, flen = struct.unpack(">HH", body[off:off + 4])
                off += 4
                if fid & 0x8000:    # elemento de empresa: pula o número da empresa
                    off += 4
                    fid = -(fid & 0x7FFF)
                fields.append((fid, flen))
            self._templates[(exporter, domain, tid)] = fields

    @staticmethod
    def _read_data(body: bytes, tpl: List[Tuple[int, int]]) -> Iterable[Dict[int, Any]]:
        fixed = all(flen != 0xFFFF for _, flen in tpl)
        min_len = sum(flen for _, flen in tpl) if fixed else 1
        off = 0
        while off + min_len <= len(body) and min_len > 0:
            rec: Dict[int, Any] = {}
            try:
                for fid, flen in tpl:
                    if flen == 0xFFFF:  # tamanho variável
                        flen = body[off]
                        off += 1
                        if flen == 255:
                            flen = struct.unpack(">H", body[off:off + 2])[0]
                            off += 2
                    raw = body[off:off + flen]
                    if len(raw) < flen:
                        return
                    off += flen
                    rec[fid] = _decode(fid, raw)
            except (IndexError, struct.error):
                return
            yield rec


def _decode(fid: int, raw: bytes) -> Any:
    if fid in _IP_FIELDS:
        return str(ipaddress.ip_address(raw))
    if fid in _MAC_FIELDS:
        return ":".join(f"{b:02x}" for b in raw)
    if fid in _TEXT_FIELDS:
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    if len(raw) <= 8:
        return int.from_bytes(raw, "big")
    return raw.hex()


def _ts(dt: datetime) -> str:
    """Mesmo formato que o SQLAlchemy grava DateTime no SQLite (comparação de texto consistente)."""
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")


def _floor(dt: datetime, unit: str) -> datetime:
    return dt.replace(second=0, microsecond=0) if unit == "m" else dt.replace(minute=0, second=0, microsecond=0)


def _split(t0: float, t1: float, step: int) -> List[Tuple[datetime, float]]:
    """Fatias [início do bucket, fração do fluxo] para rateio uniforme entre t0 e t1 (epoch s)."""
    if t1 <= t0:
        b = datetime.utcfromtimestamp(t0 - t0 % step)
        return [(b, 1.0)]
    out, cur, span = [], t0, t1 - t0
    while cur < t1:
        start = cur - cur % step
        nxt = min(start + step, t1)
        out.append((datetime.utcfromtimestamp(start), (nxt - cur) / span))
        cur = nxt
    return out


# Faixas explícitas em vez de ipaddress.is_private/is_global: no Python 3.12 essas
# propriedades também marcam faixas de documentação (203.0.113.0/24...) como não públicas.
_LAN_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
_NOT_INTERNET = _LAN_NETS + [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fe80::/10", "ff00::/8")]


def _in(ip: str, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


def _is_private(ip: str) -> bool:
    """Máquina da rede interna (RFC 1918 / ULA)."""
    return _in(ip, _LAN_NETS)


def _is_public(ip: str) -> bool:
    """Endereço de internet: tudo que não é LAN, CGNAT, loopback, link-local ou multicast."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not _in(ip, _NOT_INTERNET)


class FlowAggregator:
    """
    Acumula registros IPFIX em buckets e grava somando ao que já existe no banco.

    Estado só em memória entre gravações (≤ flush_interval): se o serviço cair, perde
    no máximo esse intervalo; não há reprocessamento, então não duplica.
    """

    def __init__(self, db, sampling: Optional[int] = None) -> None:
        self._db = db
        self.sampling: Optional[int] = sampling
        self.if_index: Dict[int, str] = {}           # índice SNMP → nome (eth8, ppp1...)
        self.wan_names: Dict[str, str] = {}           # eth8 → WAN
        self.ip_mac: Dict[str, str] = {}
        self._minute: Dict[tuple, List[float]] = defaultdict(lambda: [0.0, 0.0])
        self._hour: Dict[tuple, List[float]] = defaultdict(lambda: [0.0, 0.0])
        self._dest: Dict[tuple, List[float]] = defaultdict(lambda: [0.0, 0.0])
        self.stats = defaultdict(int)

    # ---- entrada -------------------------------------------------------------------
    def add(self, rec: Dict[int, Any]) -> None:
        if IE_SAMPLING_POPULATION in rec or IE_SAMPLING_INTERVAL in rec:
            self._set_sampling(rec)
            return
        if IE_IF_NAME in rec and IE_IN_IF in rec and IE_OCTETS not in rec:
            self.if_index[rec[IE_IN_IF]] = rec[IE_IF_NAME]
            return
        if IE_OCTETS not in rec:
            return
        self.stats["records"] += 1
        if not self.sampling:
            self.stats["sem_fator"] += 1          # sem fator de amostragem ainda: não chuta
            return
        src, dst = rec.get(IE_SRC_V4) or rec.get(IE_SRC_V6), rec.get(IE_DST_V4) or rec.get(IE_DST_V6)
        if not src or not dst:
            return
        if _is_private(src) and _is_public(dst):
            client, remote, rport, iface, up = src, dst, rec.get(IE_DST_PORT, 0), rec.get(IE_OUT_IF), True
            mac = rec.get(IE_SRC_MAC)
            if mac:
                self.ip_mac[client] = mac
        elif _is_public(src) and _is_private(dst):
            client, remote, rport, iface, up = dst, src, rec.get(IE_SRC_PORT, 0), rec.get(IE_IN_IF), False
        else:
            self.stats["fora_da_wan"] += 1        # LAN↔LAN, VPN, multicast...
            return
        nbytes = rec[IE_OCTETS] * self.sampling
        t1 = rec.get(IE_FLOW_END_MS, time.time() * 1000) / 1000
        t0 = rec.get(IE_FLOW_START_MS, t1 * 1000) / 1000
        wan = self._wan(iface)
        proto = rec.get(IE_PROTO, 0)
        col = 1 if up else 0
        for bucket, frac in _split(t0, t1, 60):
            self._minute[(bucket, client, wan)][col] += nbytes * frac
        for bucket, frac in _split(t0, t1, 3600):
            self._hour[(bucket, client, wan)][col] += nbytes * frac
            self._dest[(bucket, client, remote, int(rport or 0), int(proto), wan)][col] += nbytes * frac
        self.stats["bytes"] += nbytes

    def _set_sampling(self, rec: Dict[int, Any]) -> None:
        if IE_SAMPLING_POPULATION in rec:
            size = rec.get(IE_SAMPLING_SIZE) or 1
            n = round(rec[IE_SAMPLING_POPULATION] / size)
        else:
            n = rec[IE_SAMPLING_INTERVAL]
        n = max(1, int(n))
        if n != self.sampling:
            logger.info("NetFlow: fator de amostragem do UDM = 1 em {}", n)
            self.sampling = n
            self._db.upsert_state(STATE_SAMPLING, str(n))

    def _wan(self, iface: Optional[int]) -> str:
        name = self.if_index.get(iface, f"if{iface}" if iface is not None else "?")
        return self.wan_names.get(name, name)[:16]

    # ---- saída ---------------------------------------------------------------------
    def flush(self) -> Dict[str, int]:
        minute, hour, dest = self._minute, self._hour, self._dest
        self._minute, self._hour, self._dest = (defaultdict(lambda: [0.0, 0.0]) for _ in range(3))
        mac = self.ip_mac
        rows_m = [dict(minute=_ts(k[0]), client_ip=k[1], wan=k[2], client_mac=mac.get(k[1]),
                       bytes_down=round(v[0]), bytes_up=round(v[1])) for k, v in minute.items()]
        rows_h = [dict(hour=_ts(k[0]), client_ip=k[1], wan=k[2], client_mac=mac.get(k[1]),
                       bytes_down=round(v[0]), bytes_up=round(v[1])) for k, v in hour.items()]
        rows_d = [dict(hour=_ts(k[0]), client_ip=k[1], remote_ip=k[2], remote_port=k[3], protocol=k[4],
                       wan=k[5], bytes_down=round(v[0]), bytes_up=round(v[1])) for k, v in dest.items()]
        add = ("ON CONFLICT({pk}) DO UPDATE SET bytes_down = bytes_down + excluded.bytes_down, "
               "bytes_up = bytes_up + excluded.bytes_up")
        mac_upd = ", client_mac = COALESCE(excluded.client_mac, client_mac)"
        with self._db._engine.begin() as conn:
            if rows_m:
                conn.execute(text(
                    "INSERT INTO netflow_client_minute (minute, client_ip, wan, client_mac, bytes_down, bytes_up) "
                    "VALUES (:minute, :client_ip, :wan, :client_mac, :bytes_down, :bytes_up) "
                    + add.format(pk="minute, client_ip, wan") + mac_upd), rows_m)
            if rows_h:
                conn.execute(text(
                    "INSERT INTO netflow_client_hour (hour, client_ip, wan, client_mac, bytes_down, bytes_up) "
                    "VALUES (:hour, :client_ip, :wan, :client_mac, :bytes_down, :bytes_up) "
                    + add.format(pk="hour, client_ip, wan") + mac_upd), rows_h)
            if rows_d:
                conn.execute(text(
                    "INSERT INTO netflow_dest_hour (hour, client_ip, remote_ip, remote_port, protocol, wan, "
                    "bytes_down, bytes_up) VALUES (:hour, :client_ip, :remote_ip, :remote_port, :protocol, "
                    ":wan, :bytes_down, :bytes_up) "
                    + add.format(pk="hour, client_ip, remote_ip, remote_port, protocol, wan")), rows_d)
        return {"minuto": len(rows_m), "hora": len(rows_h), "destino": len(rows_d)}


def prune_small_destinations(db, min_bytes: int, older_than: datetime) -> int:
    """Apaga destinos de horas já fechadas que somaram menos de min_bytes (DNS, telemetria...)."""
    with db._engine.begin() as conn:
        res = conn.execute(text(
            "DELETE FROM netflow_dest_hour WHERE hour < :t AND bytes_down + bytes_up < :n"),
            {"t": _ts(older_than), "n": min_bytes})
        return res.rowcount or 0


def _load_wan_names(db) -> Dict[str, str]:
    try:
        return json.loads(db.get_state(STATE_WAN_IFNAMES) or "{}")
    except ValueError:
        return {}


def run_service(db, port: int = 2055, bind: str = "0.0.0.0", flush_s: int = 60,
                allowed_exporters: Optional[set] = None) -> None:
    """Laço do serviço: recebe UDP, agrega, grava a cada flush_s. Para com SIGTERM/SIGINT."""
    min_dest = int(os.getenv("NETFLOW_DEST_MIN_BYTES", str(1_000_000)))
    saved = db.get_state(STATE_SAMPLING)
    agg = FlowAggregator(db, sampling=int(saved) if saved and saved.isdigit() else None)
    try:
        agg.if_index = {int(k): v for k, v in json.loads(db.get_state(STATE_IFMAP) or "{}").items()}
    except ValueError:
        pass
    agg.wan_names = _load_wan_names(db)
    decoder = IPFIXDecoder()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.bind((bind, port))
    sock.settimeout(1.0)
    logger.info("NetFlow: escutando UDP {}:{} (exportadores aceitos: {}; fator salvo: {})",
                bind, port, ", ".join(sorted(allowed_exporters)) if allowed_exporters else "qualquer",
                agg.sampling or "nenhum")

    stop = {"flag": False}

    def _handle(*_):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)

    next_flush = time.time() + flush_s
    next_prune = time.time() + 300
    packets, last_packet = 0, None
    while not stop["flag"]:
        try:
            data, (addr, _p) = sock.recvfrom(65535)
            if allowed_exporters and addr not in allowed_exporters:
                agg.stats["exportador_recusado"] += 1
            else:
                packets += 1
                last_packet = datetime.utcnow()
                for rec in decoder.parse(data, exporter=addr):
                    agg.add(rec)
        except socket.timeout:
            pass
        except Exception as exc:          # pacote malformado não derruba o serviço
            logger.warning("NetFlow: pacote ignorado: {!r}", exc)
        if time.time() >= next_flush or stop["flag"]:
            try:
                rows = agg.flush()
                db.upsert_state(STATE_HEARTBEAT, json.dumps({
                    "ts": datetime.utcnow().isoformat(timespec="seconds"), "packets": packets,
                    "last_packet": last_packet.isoformat(timespec="seconds") if last_packet else None,
                    "records": agg.stats["records"], "sampling": agg.sampling,
                    "sem_fator": agg.stats["sem_fator"], "fora_da_wan": agg.stats["fora_da_wan"],
                    "templates_desconhecidos": decoder.unknown_template_sets}))
                db.upsert_state(STATE_IFMAP, json.dumps(agg.if_index))
                agg.wan_names = _load_wan_names(db)
                logger.debug("NetFlow: {} pacotes, {} registros, gravado {}", packets,
                             agg.stats["records"], rows)
                packets = 0
                agg.stats.clear()
                decoder.unknown_template_sets = 0
            except Exception as exc:
                logger.exception("NetFlow: falha ao gravar (dados do intervalo perdidos): {}", exc)
            next_flush = time.time() + flush_s
        if time.time() >= next_prune:
            try:
                n = prune_small_destinations(db, min_dest, _floor(datetime.utcnow(), "h") - timedelta(hours=1))
                if n:
                    logger.debug("NetFlow: {} destinos pequenos podados", n)
            except Exception as exc:
                logger.warning("NetFlow: poda de destinos falhou: {}", exc)
            next_prune = time.time() + 3600
    sock.close()
    logger.info("NetFlow: serviço parado.")
