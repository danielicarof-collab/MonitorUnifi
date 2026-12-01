"""
Teste das notificações externas (src/notifier.py) sem rede: requests.post é
interceptado e o envio em thread roda de forma síncrona.

Cobre: política de severidade, ausência de canal, formato Telegram/Teams,
escape de HTML, falha de rede sem exceção, limite antienxurrada, e a
integração com o motor de alertas (notifica 1x na criação, nada nos ciclos
seguintes com o alerta ainda ativo, e 1x na resolução).

Rodar: .venv/bin/python test_notifier.py
"""
from __future__ import annotations

import os
import tempfile

import src.notifier as N

_ENV_KEYS = ["NOTIFY_TELEGRAM_BOT_TOKEN", "NOTIFY_TELEGRAM_CHAT_ID", "NOTIFY_TEAMS_WEBHOOK_URL",
             "NOTIFY_MIN_SEVERITY", "NOTIFY_WARNING_CATEGORIES", "NOTIFY_ON_RESOLVE"]


class _SyncThread:
    def __init__(self, target, args=(), daemon=None, name=None):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


class _Resp:
    def __init__(self, code=200):
        self.status_code, self.text = code, "ok"


def _setup(telegram=True, teams=True, fail=False):
    for k in _ENV_KEYS:
        os.environ.pop(k, None)
    if telegram:
        os.environ["NOTIFY_TELEGRAM_BOT_TOKEN"] = "123:SEGREDO"
        os.environ["NOTIFY_TELEGRAM_CHAT_ID"] = "-100999"
    if teams:
        os.environ["NOTIFY_TEAMS_WEBHOOK_URL"] = "https://example.invalid/webhook"
    calls = []

    def fake_post(url, json=None, timeout=None):
        calls.append((url, json))
        if fail:
            raise ConnectionError("rede fora")
        return _Resp()

    N.requests.post = fake_post
    N.threading.Thread = _SyncThread
    N._sent.clear()
    return calls


def test_policy():
    _setup()
    assert N.should_notify("critical", "security")
    assert N.should_notify("warning", "wan") and N.should_notify("warning", "vpn")
    assert not N.should_notify("warning", "security")
    assert not N.should_notify("info", "wan")


def test_no_channel_sends_nothing():
    calls = _setup(telegram=False, teams=False)
    N.notify_alert("wan:failover:WAN", "critical", "wan", "t", "m")
    assert calls == []


def test_payloads_and_escaping():
    calls = _setup()
    N.notify_alert("wan:failover:WAN", "critical", "wan", "Failover: Vivo <fora>", "msg & detalhe",
                   entity_label="WAN WAN")
    assert len(calls) == 2, calls
    tg = next(j for u, j in calls if "telegram" in u)
    assert tg["chat_id"] == "-100999" and tg["parse_mode"] == "HTML"
    assert "&lt;fora&gt;" in tg["text"] and "&amp;" in tg["text"] and "CRÍTICO" in tg["text"]
    tm = next(j for u, j in calls if "example.invalid" in u)
    card = tm["attachments"][0]["content"]
    assert tm["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["type"] == "AdaptiveCard" and "Vivo <fora>" in card["body"][0]["text"]


def test_resolved_message():
    calls = _setup(teams=False)
    N.notify_alert("wan:failover:WAN", "critical", "wan", "Failover", "m", resolved=True)
    assert "RESOLVIDO" in calls[0][1]["text"] and "✅" in calls[0][1]["text"]


def test_network_failure_never_raises():
    _setup(fail=True)
    N.notify_alert("wan:failover:WAN", "critical", "wan", "t", "m")   # não pode lançar


def test_rate_limit():
    calls = _setup(teams=False)
    for i in range(N._RATE_MAX + 5):
        N.notify_alert(f"k{i}", "critical", "wan", "t", "m")
    assert len(calls) == N._RATE_MAX, len(calls)


def test_alert_engine_integration():
    from src.database_manager import DatabaseManager
    calls = _setup(teams=False)
    db = DatabaseManager(f"sqlite:///{os.path.join(tempfile.mkdtemp(), 't.db')}")
    db.initialize_schema()
    db.upsert_alert("wan:failover:WAN", "critical", "wan", "Failover: Vivo fora", "m1")
    db.upsert_alert("wan:failover:WAN", "critical", "wan", "Failover: Vivo fora", "m1")  # próximo ciclo
    db.upsert_alert("wan:failover:WAN", "critical", "wan", "Failover: Vivo fora", "m2 (atualizada)")
    assert len(calls) == 1, f"esperava 1 envio na criação, houve {len(calls)}"
    db.resolve_stale_alerts_by_prefix("wan:failover:", set())
    assert len(calls) == 2 and "RESOLVIDO" in calls[1][1]["text"]
    db.upsert_alert("security:x", "warning", "security", "ruído", "m")   # fora da política
    assert len(calls) == 2


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"OK: {t.__name__}")
    print(f"{len(tests)} testes passaram")
