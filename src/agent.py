"""
Agente de análise autônoma da rede — gera briefings via Claude Haiku.

Estratégia de custo mínimo:
  1. Pré-agrega todos os dados em Python (sem linhas brutas para o LLM)
  2. Só chama a API se: anomalia detectada OU último insight > 6h
  3. Pula chamada se contexto idêntico ao último insight (hash SHA-256)
  4. Usa claude-haiku-4-5 com max_tokens=150
  5. Roda a cada hora (não a cada 60s)
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from loguru import logger

from src.database_manager import DatabaseManager

# Modelo mais barato disponível — $0.0008 por 1K tokens de input
_MODEL        = "claude-haiku-4-5-20251001"
_MAX_TOKENS   = 250    # resposta máxima: ~4 frases completas
_SYSTEM_PROMPT = (
    "Você é um analista de redes corporativas. "
    "Responda SOMENTE com texto simples em PT-BR, sem markdown, sem negrito, sem asteriscos, sem títulos, sem bullet points. "
    "Escreva no máximo 3 frases curtas. "
    "Destaque apenas anomalias ou situações que exijam ação. "
    "Se tudo estiver normal, diga brevemente que a rede está estável."
)

# Limiares de anomalia — se qualquer um for excedido, chama o LLM imediatamente
_ANOMALY_THRESHOLDS = {
    "blocks_1h":     20,   # > 20 bloqueios em 1h = anômalo
    "cpu_pct":       85,   # > 85% CPU = anômalo
    "temp_cpu":      70,   # > 70°C = anômalo
    "latency_ms":    50,   # > 50ms latência média = anômalo
    "new_devices":   3,    # > 3 dispositivos novos em 24h = anômalo
}


def _context_hash(ctx: Dict[str, Any]) -> str:
    """SHA-256 truncado do contexto — para deduplicação."""
    raw = json.dumps(ctx, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _detect_anomalies(ctx: Dict[str, Any]) -> list[str]:
    """Retorna lista de anomalias detectadas no contexto."""
    anomalies: list[str] = []

    # WAN down ou degradada
    for iface, info in ctx.get("wan", {}).items():
        if info.get("status") not in ("ok", None):
            anomalies.append(f"WAN {iface} degradada: {info['status']}")
        lat = info.get("latency_ms")
        if lat and lat > _ANOMALY_THRESHOLDS["latency_ms"]:
            anomalies.append(f"Latência alta em {iface}: {lat}ms")

    # VPN down
    for tunnel, status in ctx.get("vpn", {}).items():
        if status not in ("running", "ok", "unknown"):
            anomalies.append(f"VPN {tunnel}: {status}")

    # Bloqueios em pico
    if ctx.get("blocks_1h", 0) > _ANOMALY_THRESHOLDS["blocks_1h"]:
        anomalies.append(f"Pico de bloqueios: {ctx['blocks_1h']} na última hora")

    # Hardware sobrecarregado
    gw = ctx.get("gateway", {})
    if gw.get("cpu_pct", 0) > _ANOMALY_THRESHOLDS["cpu_pct"]:
        anomalies.append(f"CPU gateway alto: {gw['cpu_pct']}%")
    if gw.get("temp_cpu") and gw["temp_cpu"] > _ANOMALY_THRESHOLDS["temp_cpu"]:
        anomalies.append(f"Temperatura CPU: {gw['temp_cpu']}°C")

    # Novos dispositivos suspeitos
    new_dev = ctx.get("devices", {}).get("new_24h", 0)
    if new_dev > _ANOMALY_THRESHOLDS["new_devices"]:
        anomalies.append(f"{new_dev} novos dispositivos nas últimas 24h")

    # Latência média
    avg_lat = ctx.get("latency_avg_ms")
    if avg_lat and avg_lat > _ANOMALY_THRESHOLDS["latency_ms"]:
        anomalies.append(f"Latência média da rede: {avg_lat}ms")

    return anomalies


def _build_prompt(ctx: Dict[str, Any], anomalies: list[str]) -> str:
    """Constrói o prompt de usuário com contexto compacto."""
    lines = [f"Horário: {ctx['ts']}"]

    # WAN
    for iface, info in ctx.get("wan", {}).items():
        lat = info.get("latency_ms")
        up  = info.get("uptime_h")
        lines.append(
            f"{iface}: {info.get('status', '?')}"
            + (f", {lat}ms" if lat else "")
            + (f", uptime {up}h" if up else "")
        )

    # VPN
    vpn_parts = [f"{t}:{s}" for t, s in ctx.get("vpn", {}).items()]
    if vpn_parts:
        lines.append("VPN: " + ", ".join(vpn_parts))

    # Dispositivos
    dev = ctx.get("devices", {})
    lines.append(
        f"Dispositivos: {dev.get('online', 0)} online / {dev.get('total', 0)} total"
        + (f", {dev['new_24h']} novos" if dev.get("new_24h") else "")
    )

    # Bloqueios
    lines.append(f"Bloqueios: {ctx.get('blocks_1h', 0)}/1h, {ctx.get('blocks_24h', 0)}/24h")

    # Top violador
    tv = ctx.get("top_violator")
    if tv:
        lines.append(f"Top infrator: {tv['name']} ({tv['blocks']} bloqueios/24h)")

    # Gateway
    gw = ctx.get("gateway", {})
    if gw:
        lines.append(
            f"Gateway CPU: {gw.get('cpu_pct', '?')}%"
            + (f", {gw['temp_cpu']}°C" if gw.get("temp_cpu") else "")
        )

    # Anomalias detectadas
    if anomalies:
        lines.append("⚠️ Anomalias: " + "; ".join(anomalies))

    return "\n".join(lines)


def _derive_statuses(ctx: Dict[str, Any]) -> tuple[str, str]:
    """Retorna (wan_status, vpn_status) como 'ok'|'degraded'|'down'."""
    wan_ok = all(
        info.get("status") in ("ok", None)
        for info in ctx.get("wan", {}).values()
    )
    vpn_ok = all(
        s in ("running", "ok", "unknown")
        for s in ctx.get("vpn", {}).values()
    )
    return ("ok" if wan_ok else "degraded"), ("ok" if vpn_ok else "degraded")


def run_analysis(db: DatabaseManager) -> Optional[str]:
    """
    Executa um ciclo de análise.

    Retorna o texto do insight gerado, ou None se foi pulado
    (dados sem mudanças ou API key não configurada).
    """
    api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        logger.debug("Agent: ANTHROPIC_API_KEY não configurada — análise pulada.")
        return None

    try:
        import anthropic
    except ImportError:
        logger.warning("Agent: pacote 'anthropic' não instalado — análise pulada.")
        return None

    ctx       = db.build_network_context()
    c_hash    = _context_hash(ctx)
    last_hash = db.get_last_insight_context_hash()
    anomalies = _detect_anomalies(ctx)

    # Pula se contexto idêntico E sem anomalias (dados estáticos, nada a relatar)
    if c_hash == last_hash and not anomalies:
        logger.debug("Agent: contexto sem mudanças e sem anomalias — pulando chamada LLM.")
        return None

    trigger = "anomaly" if anomalies else "periodic"
    prompt  = _build_prompt(ctx, anomalies)

    logger.info(
        "Agent: chamando LLM ({}) — trigger={}, anomalias={}",
        _MODEL, trigger, len(anomalies),
    )

    try:
        client = anthropic.Anthropic(api_key=api_key)
        response = client.messages.create(
            model      = _MODEL,
            max_tokens = _MAX_TOKENS,
            system     = _SYSTEM_PROMPT,
            messages   = [{"role": "user", "content": prompt}],
        )
        insight_text = response.content[0].text.strip()
        tokens_used  = response.usage.input_tokens + response.usage.output_tokens
        wan_st, vpn_st = _derive_statuses(ctx)

        db.save_agent_insight(
            insight_text = insight_text,
            context_hash = c_hash,
            trigger      = trigger,
            tokens_used  = tokens_used,
            model        = _MODEL,
            blocks_1h    = ctx.get("blocks_1h", 0),
            wan_status   = wan_st,
            vpn_status   = vpn_st,
        )
        logger.info(
            "Agent: insight salvo — {} tokens usados (trigger={})",
            tokens_used, trigger,
        )
        return insight_text

    except Exception as exc:
        logger.warning("Agent: erro na chamada LLM — {}", exc)
        return None
