"""
Integração opcional com TomTicket — abre chamado automaticamente quando o
motor de alertas gera um alerta cuja severidade atinge o limiar configurado.

API oficial TomTicket v2.0 (Bearer token):
  POST https://api.tomticket.com/v2.0/ticket/new  (form-data)
  Docs: https://tomticket.tomticket.com/kb/chamados-api/criar-chamado

Desabilitado por padrão (TOMTICKET_ENABLED=false) — não faz nenhuma chamada
de rede até ser explicitamente habilitado e configurado no .env.
"""
import os
import time
from typing import Dict

import requests
from loguru import logger

_TICKET_URL = "https://api.tomticket.com/v2.0/ticket/new"

# Não reabrir chamado para o mesmo alerta (source_key) antes deste intervalo,
# mesmo que o alerta continue ativo em ciclos de coleta subsequentes.
_MIN_REOPEN_INTERVAL_SEC = 3600

_SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}
_PRIORITY_BY_SEVERITY = {"info": 1, "warning": 2, "critical": 4}

_last_ticket_at: Dict[str, float] = {}


def _enabled() -> bool:
    return os.getenv("TOMTICKET_ENABLED", "false").strip().lower() in ("1", "true", "yes")


def _min_severity() -> str:
    return os.getenv("TOMTICKET_MIN_SEVERITY", "critical").strip().lower()


def maybe_open_ticket(source_key: str, severity: str, category: str, title: str, message: str) -> None:
    """
    Abre um chamado no TomTicket se a integração estiver habilitada e a
    severidade do alerta atingir o limiar configurado (TOMTICKET_MIN_SEVERITY).

    Nunca lança exceção — uma falha nesta integração não pode derrubar o
    ciclo de coleta/alertas do collector.
    """
    if not _enabled():
        return
    try:
        min_sev = _min_severity()
        if _SEVERITY_RANK.get(severity.lower(), 0) < _SEVERITY_RANK.get(min_sev, 2):
            return

        now  = time.time()
        last = _last_ticket_at.get(source_key)
        if last and (now - last) < _MIN_REOPEN_INTERVAL_SEC:
            return

        token         = os.getenv("TOMTICKET_API_TOKEN", "").strip()
        customer_id   = os.getenv("TOMTICKET_CUSTOMER_ID", "").strip()
        customer_type = os.getenv("TOMTICKET_CUSTOMER_ID_TYPE", "E").strip() or "E"
        department_id = os.getenv("TOMTICKET_DEPARTMENT_ID", "").strip()
        category_id   = os.getenv("TOMTICKET_CATEGORY_ID", "").strip()

        if not (token and customer_id and department_id):
            logger.warning(
                "TOMTICKET_ENABLED=true mas TOMTICKET_API_TOKEN/CUSTOMER_ID/DEPARTMENT_ID "
                "não configurados — chamado não aberto para '{}'.", title,
            )
            return

        data = {
            "customer_id":      customer_id,
            "customer_id_type": customer_type,
            "department_id":    department_id,
            "subject":          f"[UniFi Hub] {title}",
            "message":          message,
            "priority":         _PRIORITY_BY_SEVERITY.get(severity.lower(), 2),
        }
        if category_id:
            data["category_id"] = category_id

        resp = requests.post(
            _TICKET_URL,
            headers={"Authorization": f"Bearer {token}"},
            data=data,
            timeout=15,
        )
        try:
            body = resp.json()
        except ValueError:
            body = {}

        if resp.status_code == 200 and not body.get("error"):
            _last_ticket_at[source_key] = now
            logger.warning("🎫 Chamado TomTicket aberto para alerta '{}': {}", source_key, title)
        else:
            logger.error(
                "Falha ao abrir chamado TomTicket para '{}': HTTP {} — {}",
                source_key, resp.status_code, body.get("message") or resp.text[:200],
            )
    except requests.RequestException as exc:
        logger.error("Erro de rede ao abrir chamado TomTicket para '{}': {}", source_key, exc)
    except Exception as exc:
        logger.error("Erro inesperado na integração TomTicket para '{}': {}", source_key, exc)
