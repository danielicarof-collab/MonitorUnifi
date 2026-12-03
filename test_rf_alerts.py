"""
Alerta de interferência RF: média de 30 min + histerese (abre > 20%, fecha depois de
30 min seguidos abaixo de 15%).
A regra antiga usava a última leitura e abria/fechava ~350 vezes por dia.
Rodar: .venv/bin/python test_rf_alerts.py
"""
from __future__ import annotations

import os
import tempfile
from datetime import datetime, timedelta

import src.audit_engine as ae
from src.audit_engine import AuditEngine
from src.database_manager import DatabaseManager
from src.models import Alert, DeviceStat

MAC = "00:00:5e:00:53:01"   # faixa de documentação (RFC 7042)
NOW = datetime(2026, 12, 3, 12, 0)


class _Clock(datetime):
    now_value = NOW

    @classmethod
    def utcnow(cls):
        return cls.now_value


def _engine(db):
    e = AuditEngine.__new__(AuditEngine)
    e._db = db
    return e


def _feed(db, values, end, band="tx_retries_pct_24g"):
    """Uma leitura por minuto terminando em `end`, a mais antiga primeiro."""
    with db._session() as s:
        for i, v in enumerate(values):
            s.add(DeviceStat(device_mac=MAC, device_name="AP-TEST",
                             timestamp=end - timedelta(minutes=len(values) - 1 - i), **{band: v}))
        s.commit()


def _open(db):
    with db._session() as s:
        return [a.message for a in s.query(Alert).filter(Alert.is_active.is_(True)).all()]


def _count(db):
    with db._session() as s:
        return s.query(Alert).count()


def _run(fn):
    old = ae.datetime
    ae.datetime = _Clock
    try:
        with tempfile.TemporaryDirectory() as d:
            db = DatabaseManager("sqlite:///" + os.path.join(d, "t.db"))
            db.initialize_schema()
            fn(db)
    finally:
        ae.datetime = old


def test_flapping_reading_does_not_open():
    def body(db):
        _feed(db, [5, 35] * 15, NOW)          # instantâneo cruza 20% a cada minuto, média 20
        _engine(db)._detect_rf_interference()
        assert _open(db) == []
    _run(body)


def test_sustained_high_opens_once_and_hysteresis_holds():
    def body(db):
        e = _engine(db)
        _feed(db, [30] * 30, NOW)
        e._detect_rf_interference()
        assert len(_open(db)) == 1 and "2.4GHz 30%" in _open(db)[0], _open(db)
        # 30 min depois a média caiu para 17%: abaixo de 20 mas acima de 15 → continua aberto
        _Clock.now_value = NOW + timedelta(minutes=30)
        _feed(db, [17] * 30, _Clock.now_value)
        e._detect_rf_interference()
        assert len(_open(db)) == 1 and _count(db) == 1
        # média caiu para 10%: ainda não fecha (precisa de 30 min seguidos abaixo de 15%)
        _Clock.now_value = NOW + timedelta(minutes=60)
        _feed(db, [10] * 30, _Clock.now_value)
        e._detect_rf_interference()
        assert len(_open(db)) == 1
        # 20 min depois volta a subir: zera a contagem e continua o MESMO alerta
        _Clock.now_value = NOW + timedelta(minutes=80)
        _feed(db, [40] * 20, _Clock.now_value)
        e._detect_rf_interference()
        assert len(_open(db)) == 1 and _count(db) == 1
        # 30 min abaixo de novo: só fecha quando completa os 30 min seguidos
        for minutes, closed in ((110, False), (139, False), (140, True)):
            _Clock.now_value = NOW + timedelta(minutes=minutes)
            _feed(db, [5] * 30, _Clock.now_value)
            e._detect_rf_interference()
            assert (_open(db) == []) is closed, (minutes, _open(db))
        assert _count(db) == 1
        _Clock.now_value = NOW
    _run(body)


def test_few_samples_keep_state():
    def body(db):
        e = _engine(db)
        _feed(db, [90] * 5, NOW)               # poucas leituras: não abre
        e._detect_rf_interference()
        assert _open(db) == []
        _feed(db, [30] * 25, NOW - timedelta(minutes=5))
        e._detect_rf_interference()
        assert len(_open(db)) == 1
        # AP reiniciou: só 3 leituras nos últimos 30 min, todas baixas → mantém aberto
        _Clock.now_value = NOW + timedelta(minutes=40)
        _feed(db, [2, 2, 2], _Clock.now_value)
        e._detect_rf_interference()
        assert len(_open(db)) == 1
        # nenhuma leitura na janela → fecha
        _Clock.now_value = NOW + timedelta(minutes=120)
        e._detect_rf_interference()
        assert _open(db) == []
        _Clock.now_value = NOW
    _run(body)


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("OK", n)
