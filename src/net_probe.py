"""
Sonda de jitter: o UDM não fornece essa medida (nenhum endpoint consultado em
2026-12-03 a traz), então o servidor a mede pelo link em uso, 1 ping/s.

Roda numa thread do coletor, separada do ciclo, para continuar medindo mesmo
se a API do UDM travar. Todos os outros KPIs vêm do UDM.
"""
from __future__ import annotations

import re
import subprocess
import threading
import time
from datetime import datetime
from typing import Dict, Optional

from loguru import logger

from src.models import NetProbe

TARGETS = ("1.1.1.1", "9.9.9.9")
ROUND = 58
_RE = re.compile(r"icmp_seq=(\d+) .*time=([\d.]+) ms")


def parse(out: str) -> Optional[Dict[int, float]]:
    """seq → RTT. None se o ping nem rodou (sem resumo): falha da sonda, não da rede."""
    if "packets transmitted" not in out:
        return None
    return {int(s): float(t) for s, t in _RE.findall(out)}


def jitter(rtts: Dict[int, float]) -> Optional[float]:
    d = [abs(rtts[i] - rtts[i - 1]) for i in rtts if i - 1 in rtts]
    return sum(d) / len(d) if d else None


def _ping(target: str, count: int) -> subprocess.Popen:
    return subprocess.Popen(["ping", "-n", "-c", str(count), "-i", "1", "-W", "1", target],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})


def probe_round(db, seconds: int = ROUND) -> None:
    started = datetime.utcnow()
    procs = {t: _ping(t, seconds) for t in TARGETS}
    res = {}
    for t, p in procs.items():
        try:
            res[t] = parse(p.communicate(timeout=seconds + 15)[0])
        except subprocess.TimeoutExpired:
            p.kill(); p.communicate()
            res[t] = None
    with db._session() as sess:
        for t, r in res.items():
            if r is None:
                logger.warning("Sonda: ping para {} não executou", t)
                continue
            sess.add(NetProbe(timestamp=started, target=t, sent=seconds, received=len(r),
                              rtt_avg_ms=sum(r.values()) / len(r) if r else None,
                              jitter_ms=jitter(r)))
        sess.commit()


def start(db) -> threading.Thread:
    def loop() -> None:
        while True:
            t0 = time.monotonic()
            try:
                probe_round(db)
            except Exception as exc:
                logger.warning("Sonda de rede falhou: {}", exc)
            time.sleep(max(0.0 if time.monotonic() - t0 >= 5 else 30, 60 - (time.monotonic() - t0)))
    th = threading.Thread(target=loop, name="net-probe", daemon=True)
    th.start()
    logger.info("Sonda de jitter iniciada: {}", TARGETS)
    return th
