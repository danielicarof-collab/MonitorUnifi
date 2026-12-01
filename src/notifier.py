"""
Notificações externas de alertas — Telegram e Microsoft Teams.

Disparadas pelo motor de alertas (database_manager.upsert_alert / resolve_*):
uma mensagem quando o alerta NASCE e outra quando é RESOLVIDO. Enquanto o
alerta continua ativo nos ciclos seguintes, nada é reenviado (upsert_alert só
sinaliza criação uma vez por incidente).

Configuração (.env) — cada canal só liga se a credencial existir:
  NOTIFY_TELEGRAM_BOT_TOKEN   token do bot (@BotFather)
  NOTIFY_TELEGRAM_CHAT_ID     id do chat/grupo que recebe (grupo: número negativo)
  NOTIFY_TEAMS_WEBHOOK_URL    URL do webhook do canal (app "Workflows" do Teams:
                              "Postar em um canal quando uma solicitação de
                              webhook for recebida"; o Incoming Webhook antigo
                              também aceita o mesmo formato)
  NOTIFY_MIN_SEVERITY         critical (padrão) | warning | info
  NOTIFY_WARNING_CATEGORIES   categorias cujos WARNINGS também notificam,
                              mesmo com MIN_SEVERITY=critical (padrão: wan,vpn)
  NOTIFY_ON_RESOLVE           true (padrão) — avisa quando o alerta é resolvido

Garantias:
  - nunca lança exceção nem bloqueia o ciclo de coleta (envio em thread, 10s timeout);
  - limite antienxurrada: no máx. 20 mensagens por 10 min (excedente é descartado
    e registrado em log);
  - credenciais nunca aparecem em log.
"""
from __future__ import annotations

import html
import os
import threading
import time
from collections import deque
from typing import Deque, Dict, List, Optional

import requests
from loguru import logger

_SEV_RANK = {"info": 0, "warning": 1, "critical": 2}
_SEV_ICON = {"critical": "🔴", "warning": "🟠", "info": "🔵"}
_SEV_LABEL = {"critical": "CRÍTICO", "warning": "ATENÇÃO", "info": "INFO"}
_RATE_MAX, _RATE_WINDOW_S = 20, 600
_sent: Deque[float] = deque()
_lock = threading.Lock()


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def channels() -> List[str]:
    """Canais configurados (sem expor credenciais)."""
    out = []
    if _env("NOTIFY_TELEGRAM_BOT_TOKEN") and _env("NOTIFY_TELEGRAM_CHAT_ID"):
        out.append("telegram")
    if _env("NOTIFY_TEAMS_WEBHOOK_URL"):
        out.append("teams")
    return out


def should_notify(severity: str, category: str) -> bool:
    sev = (severity or "info").lower()
    if _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(_env("NOTIFY_MIN_SEVERITY", "critical").lower(), 2):
        return True
    warn_cats = {c.strip().lower() for c in _env("NOTIFY_WARNING_CATEGORIES", "wan,vpn").split(",") if c.strip()}
    return sev == "warning" and (category or "").lower() in warn_cats


def _rate_ok() -> bool:
    now = time.time()
    with _lock:
        while _sent and now - _sent[0] > _RATE_WINDOW_S:
            _sent.popleft()
        if len(_sent) >= _RATE_MAX:
            return False
        _sent.append(now)
        return True


def _telegram(text_html: str) -> None:
    token, chat = _env("NOTIFY_TELEGRAM_BOT_TOKEN"), _env("NOTIFY_TELEGRAM_CHAT_ID")
    r = requests.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={"chat_id": chat, "text": text_html, "parse_mode": "HTML",
              "disable_web_page_preview": True},
        timeout=10,
    )
    if r.status_code != 200:
        # corpo da resposta do Telegram não contém o token; a URL contém — não logar a URL
        raise RuntimeError(f"Telegram HTTP {r.status_code}: {r.text[:200]}")


def _teams(title: str, body: str, color: str, facts: Dict[str, str]) -> None:
    card = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "msteams": {"width": "Full"},
                "body": [
                    {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium",
                     "wrap": True, "color": color},
                    {"type": "TextBlock", "text": body, "wrap": True},
                    {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in facts.items()]},
                ],
            },
        }],
    }
    r = requests.post(_env("NOTIFY_TEAMS_WEBHOOK_URL"), json=card, timeout=10)
    if r.status_code not in (200, 202):
        raise RuntimeError(f"Teams HTTP {r.status_code}: {r.text[:200]}")


def _deliver(title: str, body: str, severity: str, facts: Dict[str, str], resolved: bool) -> Dict[str, str]:
    """Envia para todos os canais configurados. Retorna {canal: 'ok' | erro}."""
    result: Dict[str, str] = {}
    icon = "✅" if resolved else _SEV_ICON.get(severity, "•")
    label = "RESOLVIDO" if resolved else _SEV_LABEL.get(severity, severity.upper())
    head = f"{icon} [{label}] {title}"
    for ch in channels():
        try:
            if ch == "telegram":
                lines = [f"<b>{html.escape(head)}</b>", html.escape(body)]
                lines += [f"<i>{html.escape(k)}:</i> {html.escape(v)}" for k, v in facts.items()]
                _telegram("\n".join(lines))
            elif ch == "teams":
                color = "Good" if resolved else ("Attention" if severity == "critical" else "Warning")
                _teams(head, body, color, facts)
            result[ch] = "ok"
        except Exception as exc:  # nunca propagar: notificação não pode derrubar o coletor
            result[ch] = str(exc)[:200]
            logger.warning("Notificação {} falhou: {}", ch, str(exc)[:200])
    return result


def notify_alert(source_key: str, severity: str, category: str, title: str,
                 message: str, resolved: bool = False, entity_label: Optional[str] = None) -> None:
    """Dispara a notificação em segundo plano, se houver canal e a política permitir."""
    try:
        if not channels() or not should_notify(severity, category):
            return
        if resolved and _env("NOTIFY_ON_RESOLVE", "true").lower() not in ("1", "true", "yes"):
            return
        if not _rate_ok():
            logger.warning("Notificação descartada (limite de {} msgs/{} min): {}",
                           _RATE_MAX, _RATE_WINDOW_S // 60, source_key)
            return
        facts = {"Categoria": category or "—", "Origem": source_key}
        if entity_label:
            facts["Afetado"] = entity_label
        facts["Hora"] = time.strftime("%d/%m/%Y %H:%M")
        body = "O alerta foi encerrado: a condição não está mais presente." if resolved else (message or "")
        threading.Thread(target=_deliver, args=(title, body, (severity or "info").lower(), facts, resolved),
                         daemon=True, name=f"notify:{source_key}").start()
    except Exception as exc:
        logger.warning("Falha ao preparar notificação {}: {}", source_key, exc)


def send_test() -> Dict[str, str]:
    """Envio síncrono de teste (comando `run.py notify-test`)."""
    if not channels():
        return {"erro": "nenhum canal configurado no .env (NOTIFY_TELEGRAM_* / NOTIFY_TEAMS_WEBHOOK_URL)"}
    return _deliver(
        "Teste de notificação — UniFi Intelligence Hub",
        "Se você recebeu esta mensagem, o canal está configurado corretamente.",
        "info", {"Hora": time.strftime("%d/%m/%Y %H:%M")}, resolved=False,
    )
