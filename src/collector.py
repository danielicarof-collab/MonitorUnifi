"""
Data Collector — polls the UniFi API and persists everything to the database.

Pipeline por ciclo de coleta:
  1. Sync client registry (MAC → nome/hostname/IP/vendor).
  2. Snapshot WAN status (latência, uptime, bytes).
  3. Coleta eventos de segurança:
       → Primeiro tenta system-log v2 (firmware 8.x+ / UniFi OS 3.x+)
       → Fallback para /stat/event v1 (firmware legado)
  4. Snapshot DPI por cliente.
  5. AuditEngine (detecção de dispositivos suspeitos).

Coleta incremental: o system-log usa timestampFrom para buscar apenas
eventos novos desde a última execução. Na primeira execução importa
todo o histórico disponível (pode ser 12k+ eventos).
"""
from __future__ import annotations

import re
import json
import os
import signal
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import schedule
from loguru import logger
from sqlalchemy import text as sql_text

from src.api_client import UniFiAPIClient
from src.audit_engine import AuditEngine
from src.database_manager import DatabaseManager
from src import agent as _agent
from src.kpi import CONTRACT_STATE_KEY, update_kpis
from src import net_probe

# ── regex para parsear mensagem do system-log ─────────────────────────
# Formato: "DEVICE_NAME MAC_SUFFIX was blocked from accessing DST_IP[:PORT]
#           by the RULE_NAME [firewall|traffic] rule"
_BLOCK_RE = re.compile(
    r"(?P<device>.+?)\s+"
    r"(?P<mac_suffix>[0-9a-f]{2}(?::[0-9a-f]{2}){1,5})\s+"
    r"was blocked from accessing\s+"
    r"(?P<dst>[\d.a-fA-F:]+)"
    r"(?::(?P<port>\d+))?"
    r"\s+by\s+the\s+(?P<rule>.+?)(?:\s+(?:firewall|traffic)\s+rule)?\.?$",
    re.IGNORECASE,
)

# Mapeamento nível system-log → severidade interna
_LEVEL_TO_SEV: Dict[str, str] = {
    "error":    "high",
    "critical": "critical",
    "warn":     "medium",
    "warning":  "medium",
    "info":     "low",
    "debug":    "low",
}


class DataCollector:
    def __init__(
        self,
        api: UniFiAPIClient,
        db: DatabaseManager,
        audit: AuditEngine,
        events_fetch_limit: int = 3000,
    ) -> None:
        self._api    = api
        self._db     = db
        self._audit  = audit
        self._limit  = events_fetch_limit
        self._client_map: Dict[str, str] = {}   # mac → display name cache

    # ------------------------------------------------------------------
    # Entry points
    # ------------------------------------------------------------------

    def _try_enable_dpi_once(self) -> None:
        """Tenta habilitar DPI e atualiza categorias DPI na primeira execução."""
        try:
            ok = self._api.enable_dpi()
            if ok:
                self._db.upsert_state("dpi_enabled", "true")
        except Exception as exc:
            logger.debug("DPI enable attempt failed (non-critical): {}", exc)
        # Atualiza mapeamento de categorias DPI da API oficial
        self._api.get_dpi_categories()
        self._api.get_dpi_applications()

    def collect_once(self) -> None:
        """Executa um ciclo completo de coleta."""
        logger.info("▶ Collection cycle starting at {}", datetime.utcnow().isoformat())
        try:
            self._api.discover_site()
            self._sync_clients()
            self._collect_client_snapshots()
            self._collect_wan_status()
            self._collect_wan_events()
            self._collect_wan_throughput()
            self._collect_dashboard_stats()
            self._collect_wan_contract()
            self._collect_speedtests()
            self._collect_device_statistics()
            self._collect_port_stats()
            self._collect_network_statistics()
            self._collect_vpn_status()
            self._process_events()
            self._collect_dpi()
            self._collect_traffic_flows()
            self._collect_ap_stats()
            self._collect_rogue_aps()
            self._collect_firewall_rules()
            self._collect_port_forwards()
            self._audit.run()
            self._check_and_generate_alerts()
        except Exception as exc:
            logger.exception("Unhandled error in collection cycle: {}", exc)
        self._db.upsert_state("last_collection_ts", datetime.utcnow().isoformat())
        logger.info("✔ Collection cycle complete")

    def run_continuous(self, interval_seconds: int = 60) -> None:
        """Executa continuamente até SIGINT/SIGTERM."""
        self._try_enable_dpi_once()
        self.collect_once()
        schedule.every(interval_seconds).seconds.do(self.collect_once)
        # Agente de análise: a cada hora (minimiza tokens/custo)
        schedule.every(1).hours.do(_agent.run_analysis, self._db)
        # Retenção de dados: uma vez por dia
        schedule.every().day.at("03:00").do(self._db.apply_data_retention, days=90)
        # KPIs executivos: histórico permanente por dia fechado (src/kpi.py)
        update_kpis(self._db)
        net_probe.start(self._db)
        schedule.every(1).hours.do(update_kpis, self._db)
        # VACUUM semanal (domingo, depois da retenção) — SQLite não devolve espaço em
        # disco após DELETE sem VACUUM; banco só crescia mesmo com retenção ativa
        # (achado da auditoria de 2026-09-04, banco em 1,1GB).
        schedule.every().sunday.at("04:00").do(self._db.vacuum_database)
        # Speedtest semanal: toda segunda às 06:00
        schedule.every().monday.at("06:00").do(self._trigger_speedtest)
        # Se speedtest não rodou nos últimos 7 dias, agendar para daqui 5min
        self._schedule_speedtest_if_stale()
        logger.info(
            "Scheduler started — polling every {}s.  Ctrl+C to stop.",
            interval_seconds,
        )

        stop = {"flag": False}

        def _handle(signum, frame):  # noqa: ANN001
            logger.info("Shutdown signal — stopping collector.")
            stop["flag"] = True

        signal.signal(signal.SIGINT,  _handle)
        signal.signal(signal.SIGTERM, _handle)

        while not stop["flag"]:
            schedule.run_pending()
            time.sleep(1)

        self._api.logout()
        logger.info("Collector stopped cleanly.")

    # ------------------------------------------------------------------
    # Step 1: Sync client registry
    # ------------------------------------------------------------------

    def _sync_clients(self) -> None:
        clients = self._api.get_known_clients()
        active  = self._api.get_active_clients()

        active_macs: set = set()
        merged: Dict[str, Dict] = {}
        for c in clients:
            mac = c.get("mac", "").lower()
            if mac:
                merged[mac] = c
        for c in active:
            mac = c.get("mac", "").lower()
            if mac:
                merged.setdefault(mac, {}).update(c)
                active_macs.add(mac)

        for mac, data in merged.items():
            # Enrich data with device fingerprint before upsert
            data["device_type"] = AuditEngine.infer_device_type(
                dev_cat  = data.get("dev_cat", ""),
                vendor   = data.get("oui", ""),
                hostname = data.get("hostname", ""),
                os_name  = data.get("os_name", ""),
            )
            data["os_name"]    = data.get("os_name") or data.get("os_class")
            data["dev_family"] = data.get("dev_family") or data.get("dev_cat")
            # Only update last_seen for currently active clients
            data["_is_active"] = mac in active_macs
            self._db.upsert_client(data)

        self._client_map = self._db.get_all_clients_map()
        logger.debug("Client registry synced: {} devices", len(merged))

    # ------------------------------------------------------------------
    # Step 2: WAN status snapshot
    # ------------------------------------------------------------------

    def _collect_wan_status(self) -> None:
        health_data = self._api.get_health()
        devices     = self._api.get_devices()
        ts = datetime.utcnow()

        # ── Pré-extrair dados chave do subsistema "wan" da health API ──────
        # O firmware 10.3.58 retorna APENAS um subsistema "wan" (não "wan2").
        # Dados de WAN2 ficam em uptime_stats.WAN2 dentro do mesmo subsistema.
        # gw_system-stats.uptime é o uptime do gateway (UDM-Pro), disponível
        # sempre que o subsistema "wan" estiver presente.
        wan_sub = next(
            (s for s in health_data if s.get("subsystem", "").lower() == "wan"), {}
        )
        www_sub = next(
            (s for s in health_data if s.get("subsystem", "").lower() == "www"), {}
        )
        uptime_stats = wan_sub.get("uptime_stats") or {}
        gw_sys       = wan_sub.get("gw_system-stats") or {}

        # Uptime do gateway (UDM-Pro) — fallback quando uptime_stats.<WAN> ausente
        try:
            gw_uptime = int(gw_sys.get("uptime") or 0) or None
        except (TypeError, ValueError):
            gw_uptime = None

        logger.info(
            "WAN health: gw_uptime={}s, uptime_stats keys={}, www_latency={}ms",
            gw_uptime,
            list(uptime_stats.keys()),
            www_sub.get("latency"),
        )

        # Build supplemental data from /stat/device wan1/wan2 fields
        # wan1/wan2 do gateway são POR INTERFACE. Já o subsistema "wan" da health API
        # descreve a WAN ATIVA: com a Vivo fora (10/12/2026) ele trazia IP, latência e
        # status "ok" da Brisanet, e o coletor gravava isso como se fosse a Vivo.
        device_wan: Dict[str, Dict] = {}
        link_state: Dict[str, str] = {}   # last_wan_status: {"WAN": "online", ...}
        for dev in devices:
            for iface_key, label in (("wan1", "WAN"), ("wan2", "WAN2")):
                wan_data = dev.get(iface_key)
                if isinstance(wan_data, dict) and wan_data:
                    device_wan[label] = wan_data
            lws = dev.get("last_wan_status")
            if isinstance(lws, dict):
                link_state.update({k: str(v).lower() for k, v in lws.items() if v})

        saved_ifaces: set = set()
        try:
            loss_by_iface = {
                k: v["windows"][-1][1] for k, v in self._wan_loss_windows().items() if v["windows"]
            }
        except Exception as exc:
            logger.warning("Perda de pacotes por WAN indisponível: {}", exc)
            loss_by_iface = {}

        # ── Processar cada interface WAN ───────────────────────────────────
        for iface_label in ("WAN", "WAN2"):
            # Encontrar subsistema da health API (firmware antigo pode ter "wan2")
            sub_key  = iface_label.lower()
            sub_data = next(
                (s for s in health_data if s.get("subsystem", "").lower() == sub_key),
                wan_sub if iface_label == "WAN" else {},
            )
            dev_wan = device_wan.get(iface_label, {})

            # Uptime/downtime do link — usa a fonte por-interface (uptime_stats.<IFACE>).
            # gw_uptime (uptime do GATEWAY) nunca entra: o gateway continua de pé com o link
            # caído (WAN2/Alares em 2026-07-17; Vivo em 2026-12-10 aparecia "ok").
            iface_stats    = uptime_stats.get(iface_label) or {}
            iface_uptime   = iface_stats.get("uptime")
            iface_downtime = iface_stats.get("downtime")
            has_iface_data = iface_uptime is not None or iface_downtime is not None
            # % de sondas de ping bem-sucedidas na janela de monitoramento — sinal de
            # QUALIDADE, distinto do status up/down. Um link pode ter status='ok' (uptime
            # presente) e ainda assim estar perdendo pacote/instável — foi assim que o WAN2
            # apareceu "ok" com só 93,5% de disponibilidade real (achado de 2026-09-04).
            try:
                availability = float(iface_stats["availability"]) if iface_stats.get("availability") is not None else None
            except (TypeError, ValueError):
                availability = None

            state = link_state.get(iface_label)   # "online" / "offline" / None
            # Link fora: estado do gateway, cabo/porta sem link, ou uptime_stats só com downtime.
            link_down = ((state is not None and state != "online") or dev_wan.get("up") is False
                         or (not iface_uptime and iface_downtime is not None))

            # Fontes por interface primeiro. O subsistema "wan" descreve a WAN ATIVA; só vale
            # como dado da interface em firmware que separa "wan"/"wan2" em subsistemas.
            own = has_iface_data or bool(dev_wan) or state is not None
            per_iface_sub = any(x.get("subsystem", "").lower() == "wan2" for x in health_data)
            if not per_iface_sub and iface_label == "WAN":
                sub_data = {}
            if not own and not sub_data:
                continue  # interface sem nenhum dado (não configurada/adotada)
            latency = (
                iface_stats.get("latency_average")
                or dev_wan.get("latency")
                or dev_wan.get("latency_ms")
                or (None if own else sub_data.get("latency"))
            )
            wan_ip = dev_wan.get("ip") or dev_wan.get("wan_ip") or (None if own else sub_data.get("wan_ip"))

            if link_down:
                status, wan_uptime, latency = "down", None, None
            elif iface_uptime:
                status, wan_uptime = "ok", iface_uptime
            elif not own:
                # Firmware antigo com subsistema próprio por interface ("wan" e "wan2").
                # O uptime do gateway nunca vira uptime do link.
                wan_uptime = None
                status = sub_data.get("status") or "unknown"
            else:
                wan_uptime = None
                status = "ok" if state == "online" else "unknown"

            logger.info(
                "WAN {}: status={} uptime={}s latency={}ms ip={} availability={}",
                iface_label, status, wan_uptime, latency, wan_ip, availability,
            )

            self._db.insert_wan_status({
                "interface":    iface_label,
                "status":       status,
                "uptime":       wan_uptime,
                "latency":      latency,
                "rx_bytes":     dev_wan.get("rx_bytes-r") if dev_wan else sub_data.get("rx_bytes-r"),
                "tx_bytes":     dev_wan.get("tx_bytes-r") if dev_wan else sub_data.get("tx_bytes-r"),
                "wan_ip":       wan_ip,
                "availability": availability,
                "packet_loss_pct": loss_by_iface.get(iface_label),
                "timestamp": ts,
            })
            saved_ifaces.add(iface_label)

        logger.info("WAN status snapshot salvo: {}", saved_ifaces)

    # ------------------------------------------------------------------
    # Step 3: Security events — system-log v2 com fallback para v1
    # ------------------------------------------------------------------

    def _process_events(self) -> None:
        """
        Tenta coletar eventos de segurança via system-log (v2).
        Se o endpoint não existir (firmware antigo), usa /stat/event (v1).
        """
        new_blocks = 0

        # ── Tentativa principal: system-log v2 ────────────────────────
        syslog_blocks = self._collect_from_system_log()
        if syslog_blocks is not None:
            new_blocks = syslog_blocks
        else:
            # ── Fallback: /stat/event v1 + /stat/alarm ────────────────
            new_blocks, new_threats = self._collect_from_stat_event()
            logger.info(
                "Events processed (v1) — {} new blocks, {} new threats",
                new_blocks, new_threats,
            )
            return

        logger.info(
            "Events processed (system-log) — {} new firewall blocks", new_blocks
        )

    def _collect_from_system_log(self) -> Optional[int]:
        """
        Coleta eventos do system-log v2 com paginação por cursor de timestamp.

        O servidor ignora pageNum/offset — sempre retorna os eventos mais recentes.
        Paginamos recuando o cursor timestampTo: a cada página usamos o timestamp
        do evento mais antigo como limite superior da próxima requisição.

        Retorna o número de novos registros inseridos,
        ou None se o endpoint não estiver disponível (firmware antigo).
        """
        last_ts_raw  = self._db.get_last_event_timestamp()  # bruto (s ou ms)
        is_first_run = last_ts_raw is None

        # Margem retroativa: 5 s ou 5 000 ms para não perder eventos no limite
        if last_ts_raw is not None:
            margin  = 5_000 if last_ts_raw > 1_000_000_000_000 else 5
            ts_from = last_ts_raw - margin
        else:
            ts_from = None

        page_size     = 500
        total_new     = 0
        newest_ts_raw = last_ts_raw or 0
        cursor_ts_to: Optional[int] = None  # None = sem limite (mais recentes)
        page_count    = 0
        MAX_PAGES     = 300                  # 300 × 500 = 150 000 eventos máx.

        if is_first_run:
            logger.info("Primeira coleta via system-log — importando histórico completo…")

        while page_count < MAX_PAGES:
            events, raw_total = self._api.get_system_log(
                categories=["SECURITY"],
                page_size=page_size,
                page_num=1,          # mantemos por compatibilidade; servidor ignora
                ts_from=ts_from,
                ts_to=cursor_ts_to,
            )

            # Primeira página vazia = endpoint inexistente → sinaliza fallback v1
            if page_count == 0 and not events:
                return None

            if page_count == 0 and events:
                logger.debug("system-log — chaves do evento: {}", list(events[0].keys()))
                if is_first_run:
                    logger.info(
                        "system-log — {} eventos disponíveis. "
                        "Importando em páginas de {} eventos…",
                        raw_total, page_size,
                    )

            if not events:
                break  # sem mais eventos neste intervalo

            # ── Processa página ──────────────────────────────────────────
            oldest_raw_in_page: Optional[int] = None
            parsed_batch: List[Dict[str, Any]] = []

            for event in events:
                parsed = self._parse_syslog_block(event)
                if parsed:
                    parsed_batch.append(parsed)

                raw_ts = self._extract_raw_ts(event)
                if raw_ts:
                    if raw_ts > newest_ts_raw:
                        newest_ts_raw = raw_ts
                    if oldest_raw_in_page is None or raw_ts < oldest_raw_in_page:
                        oldest_raw_in_page = raw_ts

            new_in_page = self._db.batch_insert_firewall_blocks(parsed_batch)
            total_new  += new_in_page
            page_count += 1

            logger.info(
                "system-log página {} — {} eventos, {} novos (acumulado: {})",
                page_count, len(events), new_in_page, total_new,
            )

            # Página incompleta = última disponível neste intervalo → encerra
            if len(events) < page_size:
                break

            # Avança cursor para antes do evento mais antigo desta página
            if oldest_raw_in_page is not None:
                cursor_ts_to = oldest_raw_in_page - 1
            else:
                break

        # Persiste cursor para a próxima coleta incremental
        if newest_ts_raw > (last_ts_raw or 0):
            self._db.set_last_event_timestamp(newest_ts_raw)

        return total_new

    def _extract_raw_ts(self, event: Dict[str, Any]) -> Optional[int]:
        """
        Retorna o timestamp BRUTO do evento como inteiro, sem converter entre
        segundos e milissegundos — preserva o formato nativo do servidor para
        uso direto como cursor de paginação (timestampTo).
        """
        for key in ("timestamp", "time", "ts"):
            v = event.get(key)
            if isinstance(v, (int, float)) and v > 0:
                return int(v)
        # Fallback: ISO 8601 → segundos Unix
        for key in ("datetime", "created_at", "date"):
            v = event.get(key)
            if isinstance(v, str) and v:
                try:
                    dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
                    return int(dt.timestamp())
                except ValueError:
                    pass
        return None

    def _raw_ts_to_datetime(self, raw_ts: int) -> datetime:
        """
        Converte timestamp bruto (segundos ou milissegundos) para datetime UTC.
        Auto-detecta: > 10^12 → ms; caso contrário → segundos.
        """
        if raw_ts > 1_000_000_000_000:
            return datetime.fromtimestamp(raw_ts / 1000, tz=timezone.utc).replace(tzinfo=None)
        return datetime.fromtimestamp(raw_ts, tz=timezone.utc).replace(tzinfo=None)

    def _extract_event_ts_ms(self, event: Dict[str, Any]) -> Optional[int]:
        """Legado — mantido para compatibilidade. Use _extract_raw_ts() + _raw_ts_to_datetime()."""
        raw = self._extract_raw_ts(event)
        if raw is None:
            return None
        # Normaliza para ms
        return raw if raw > 1_000_000_000_000 else raw * 1000

    def _parse_syslog_block(
        self, event: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        Converte um evento do system-log v2 no formato interno de FirewallBlock.

        Estrutura real (UniFi OS 5.x / Network 9+):
          - message_raw  : template com variáveis "{CHAVE_MAIÚSCULA}"
          - parameters   : dict onde cada chave é uma variável do template,
                           e cada valor é {"id": "...", "name": "..."}
              SRC_CLIENT → {"id": "MAC", "ip": "10.x.x.x", "name": "Dispositivo"}
              DST_IP     → {"id": "95.100.93.235", "name": "95.100.93.235"}
              TRIGGER    → {"id": "uuid", "name": "Block Stream"}
          - target       : NOME de uma chave em parameters (ex: "TRIGGER"), NÃO um IP
          - severity     : "MEDIUM" / "HIGH" / "LOW" / "CRITICAL"  (maiúsculo)
          - type         : "CONTENT_FILTERING_AND_RESTRICTIONS" → categoria
        """
        # ── ID de deduplicação ────────────────────────────────────────
        raw_id = (
            event.get("id")
            or event.get("_id")
            or event.get("uuid")
            or event.get("eventId")
        )
        if not raw_id:
            return None

        # ── Timestamp ─────────────────────────────────────────────────
        raw_ts = self._extract_raw_ts(event)
        ts = self._raw_ts_to_datetime(raw_ts) if raw_ts else datetime.utcnow()

        # ── Template de mensagem (não preenchido ainda) ───────────────
        message_template = (
            event.get("message_raw")
            or event.get("message")
            or event.get("msg")
            or event.get("title_raw")
            or ""
        )

        # ── Severidade (system-log v2 usa maiúsculo) ──────────────────
        raw_sev = str(event.get("severity") or event.get("level") or "MEDIUM").upper()
        _SEV_MAP = {
            "LOW": "low", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical",
            "INFO": "low", "WARN": "medium", "WARNING": "medium", "ERROR": "high",
        }
        severity = _SEV_MAP.get(raw_sev, "medium")

        # ── Parameters: dict de template-variables UPPERCASE ──────────
        # Cada valor é {"id": "identificador", "name": "nome legível", ...}
        params: Dict[str, Any] = event.get("parameters") or {}

        # Fonte — SRC_CLIENT: id=MAC, ip=IP, name=nome do dispositivo
        src_client = params.get("SRC_CLIENT") or {}
        if isinstance(src_client, dict):
            src_ip: Optional[str] = src_client.get("ip") or src_client.get("ipAddr")
            _mac_id = str(src_client.get("id") or "")
            src_mac_raw: Optional[str] = _mac_id if ":" in _mac_id else None
            param_client_name: Optional[str] = (
                src_client.get("name") or src_client.get("hostname")
            )
        else:
            src_ip = None
            src_mac_raw = None
            param_client_name = None

        # Destino — DST_IP: id=endereço IP de destino
        dst_ip: Optional[str] = None
        for _dst_key in ("DST_IP", "DESTINATION", "DEST_IP", "TARGET_IP", "DST"):
            _dst_obj = params.get(_dst_key)
            if isinstance(_dst_obj, dict):
                _ip_val = _dst_obj.get("id") or _dst_obj.get("name")
                if _ip_val:
                    dst_ip = str(_ip_val)
                    break

        # Porta de destino — DST_PORT
        dst_port_raw: Optional[Any] = None
        for _port_key in ("DST_PORT", "DESTINATION_PORT", "PORT"):
            _port_obj = params.get(_port_key)
            if _port_obj:
                dst_port_raw = (
                    _port_obj.get("id") if isinstance(_port_obj, dict) else _port_obj
                )
                break

        # Regra / política — TRIGGER: name=nome da regra que disparou o bloqueio
        rule_name: Optional[str] = None
        for _rule_key in ("TRIGGER", "RULE", "POLICY", "FIREWALL_RULE",
                          "CONTENT_FILTER", "ACCESS_CONTROL"):
            _rule_obj = params.get(_rule_key)
            if isinstance(_rule_obj, dict) and _rule_obj.get("name"):
                rule_name = _rule_obj["name"]
                break

        # Protocolo — PROTOCOL
        protocol: Optional[Any] = None
        _proto_obj = params.get("PROTOCOL") or params.get("IP_PROTOCOL")
        if _proto_obj:
            protocol = (
                _proto_obj.get("name") if isinstance(_proto_obj, dict) else str(_proto_obj)
            )

        # ── Preenche template com valores reais dos parameters ────────
        # "{SRC_CLIENT} was blocked..." → "Galaxy-A14-5G was blocked..."
        message = message_template
        for _pkey, _pval in params.items():
            _display = (
                (_pval.get("name") or _pval.get("id") or _pkey)
                if isinstance(_pval, dict)
                else str(_pval)
            )
            message = message.replace("{" + _pkey + "}", str(_display))

        # ── Fallback: campos camelCase no nível raiz (firmware antigo) ──
        if not src_ip:
            src_ip = (
                event.get("srcIp") or event.get("src_ip")
                or event.get("sourceIp") or event.get("clientIp")
            )
        if not src_mac_raw:
            src_mac_raw = (
                event.get("srcMac") or event.get("src_mac")
                or event.get("sourceMac") or event.get("deviceMac")
            )
            _src_field = event.get("source")
            if isinstance(_src_field, dict):
                src_ip      = src_ip      or _src_field.get("ip")
                src_mac_raw = src_mac_raw or _src_field.get("mac")
        if not dst_ip:
            dst_ip = (
                event.get("dstIp") or event.get("dst_ip")
                or event.get("destinationIp")
            )
            _dst_field = event.get("destination")
            if isinstance(_dst_field, dict):
                dst_ip = dst_ip or _dst_field.get("ip")
        if not rule_name:
            rule_name = (
                event.get("ruleName") or event.get("rule_name")
                or event.get("policy")
            )
        # IDS/IPS intrusion events have no named rule — assign a synthetic label
        if not rule_name and "intrusion" in (message or "").lower():
            rule_name = "IDS/IPS Detection"
        if not protocol:
            protocol = (
                event.get("protocol") or event.get("proto")
                or event.get("ipProtocol")
            )
        if isinstance(protocol, int):
            protocol = {6: "tcp", 17: "udp", 1: "icmp"}.get(protocol, str(protocol))

        # ── Normalização ──────────────────────────────────────────────
        src_mac  = src_mac_raw.lower() if isinstance(src_mac_raw, str) else None
        dst_port = int(dst_port_raw) if dst_port_raw else None

        # ── Nome do cliente ───────────────────────────────────────────
        # Prefere nome do parameters["SRC_CLIENT"]["name"] sobre lookup de MAC
        client_name = param_client_name or self._resolve_client_name(src_mac, src_ip)

        # ── Tipo de regra e categoria ─────────────────────────────────
        rule_type = AuditEngine.classify_rule_type_syslog(event, rule_name or "")
        category  = AuditEngine.extract_category_syslog(event, rule_name or "", message)

        return {
            "raw_event_id": str(raw_id),
            "timestamp":    ts,
            "client_mac":   src_mac,
            "client_ip":    src_ip,
            "client_name":  client_name,
            "rule_name":    rule_name,
            "rule_type":    rule_type,
            "destination":  dst_ip,
            "dst_port":     dst_port,
            "protocol":     str(protocol).lower() if protocol else None,
            "category":     category,
            "severity":     severity,
            "raw_message":  message[:500] if message else None,
            "source":       "system_log",
        }

    # ------------------------------------------------------------------
    # Fallback: coleta via /stat/event v1 (firmware legado)
    # ------------------------------------------------------------------

    def _collect_from_stat_event(self) -> Tuple[int, int]:
        """Coleta via /stat/event e /stat/alarm (firmware ≤ 7.x)."""
        events = self._api.get_events(limit=self._limit)
        alarms = self._api.get_alarms()

        new_blocks  = 0
        new_threats = 0

        for event in events:
            key = event.get("key", "")
            if UniFiAPIClient.is_block_event(key):
                if self._persist_block_v1(event):
                    new_blocks += 1
            elif UniFiAPIClient.is_threat_event(key):
                if self._persist_threat_v1(event):
                    new_threats += 1

        for alarm in alarms:
            if self._persist_threat_v1(alarm, from_alarm=True):
                new_threats += 1

        return new_blocks, new_threats

    def _persist_block_v1(self, event: Dict[str, Any]) -> bool:
        raw_id = event.get("_id")
        if not raw_id:
            return False

        mac  = (event.get("src_mac") or event.get("client_mac") or "").lower() or None
        ip   = event.get("src") or event.get("client_ip")
        name = self._resolve_client_name(mac, ip)

        return self._db.insert_firewall_block({
            "raw_event_id": raw_id,
            "timestamp":    self._parse_timestamp(event),
            "client_mac":   mac,
            "client_ip":    ip,
            "client_name":  name,
            "rule_name":    event.get("rule_name") or event.get("name"),
            "rule_type":    AuditEngine.classify_rule_type(event),
            "destination":  event.get("dst") or event.get("dest_ip"),
            "dst_port":     event.get("dst_port") or event.get("dstport"),
            "protocol":     self._proto_str(event.get("proto")),
            "category":     AuditEngine.extract_category(event),
            "severity":     AuditEngine.extract_severity(event),
            "raw_message":  event.get("msg", "")[:500] if event.get("msg") else None,
            "source":       "stat_event",
        })

    def _persist_threat_v1(
        self, event: Dict[str, Any], from_alarm: bool = False
    ) -> bool:
        raw_id = event.get("_id")
        if not raw_id:
            return False

        mac  = (event.get("src_mac") or event.get("client_mac") or "").lower() or None
        ip   = event.get("src") or event.get("client_ip")
        name = self._resolve_client_name(mac, ip)

        return self._db.insert_threat({
            "raw_event_id": raw_id,
            "timestamp":    self._parse_timestamp(event),
            "client_mac":   mac,
            "client_ip":    ip,
            "client_name":  name,
            "threat_type":  event.get("threat_type") or event.get("key") or "IPS",
            "severity":     AuditEngine.extract_severity(event),
            "description":  event.get("msg") or event.get("message"),
            "action_taken": event.get("action") or event.get("action_taken"),
        })

    # ------------------------------------------------------------------
    # Step 2b: Client snapshots (radio/wired stats per active client)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_wireless_device(c: dict) -> bool:
        """
        Detecta se um cliente é wireless usando múltiplas heurísticas.

        Prioridade:
          1. Campos diretos de RF (signal, radio, ap_mac) — mais confiável
          2. Tipo v1 da Integrations API (_v1_type == 'WIRELESS')
          3. Hostname pattern — fallback quando firmware reporta tudo como wired
        """
        # 1. Campos de rádio
        if (c.get("signal") is not None
                or c.get("radio") or c.get("radio_proto")
                or c.get("ap_mac")):
            return True
        # 2. Tipo v1
        if c.get("_v1_type") == "WIRELESS":
            return True
        # 3. Hostname heurístico — o firmware UDM-Pro marca tudo como wired
        hostname = (c.get("hostname") or c.get("name") or "").lower()
        vendor   = (c.get("oui") or "").lower()
        from src.audit_engine import AuditEngine
        dtype = AuditEngine.infer_device_type(hostname=hostname, vendor=vendor)
        return dtype in ("phone", "tablet")

    def _collect_client_snapshots(self) -> None:
        active = self._api.get_active_clients()
        records = []
        wired_skipped = 0
        _RADIO_MAP = {"ng": "2.4 GHz", "na": "5 GHz", "6e": "6 GHz"}
        for c in active:
            mac = (c.get("mac") or "").lower()
            if not mac:
                continue
            is_wireless = self._is_wireless_device(c)
            if not is_wireless:
                wired_skipped += 1
                continue
            radio_raw = c.get("radio", "")
            radio_band = _RADIO_MAP.get(radio_raw, radio_raw or "Wi-Fi")
            tx_rate_kbps = c.get("tx_rate")
            rx_rate_kbps = c.get("rx_rate")
            records.append({
                "client_mac":    mac,
                "signal":        c.get("signal"),
                "noise":         c.get("noise"),
                "tx_rate":       (tx_rate_kbps / 1000) if tx_rate_kbps else None,
                "rx_rate":       (rx_rate_kbps / 1000) if rx_rate_kbps else None,
                "satisfaction":  c.get("satisfaction"),
                "tx_bytes_rate": c.get("tx_bytes-r"),
                "rx_bytes_rate": c.get("rx_bytes-r"),
                "ap_mac":        (c.get("ap_mac") or "").lower() or None,
                "radio_band":    radio_band,
                "channel":       c.get("channel"),
                "essid":         c.get("essid"),
                "is_wired":      False,
                "uptime_sec":    c.get("uptime"),
            })
        logger.info(
            "Client snapshots: {} wireless salvas, {} cabeados ignorados (total API: {})",
            len(records), wired_skipped, len(active),
        )
        if records:
            self._db.insert_client_snapshots(records)

    # ------------------------------------------------------------------
    # Step 5b: AP stats snapshot
    # ------------------------------------------------------------------

    def _collect_ap_stats(self) -> None:
        devices = self._api.get_devices()
        ts = datetime.utcnow()
        count = 0
        for dev in devices:
            mac = (dev.get("mac") or "").lower()
            if not mac:
                continue
            model      = dev.get("model") or ""
            dev_role   = AuditEngine.classify_unifi_model(model)

            radio_stats = dev.get("radio_table_stats") or dev.get("radio_table") or []
            clients_24g = clients_5g = clients_6g = 0
            channel_24g = channel_5g = channel_6g = None
            for radio in radio_stats:
                # "name" é o slot físico do rádio (wifi0/wifi1/wifi2); a banda real
                # (ng/na/6e) vem no campo "radio" — bug descoberto com os U7 Pro Max.
                band = radio.get("radio") or radio.get("name", "")
                n_sta = radio.get("num_sta") or radio.get("user-num_sta", 0)
                ch = radio.get("channel")
                if band == "ng":
                    clients_24g = n_sta
                    channel_24g = ch
                elif band == "na":
                    clients_5g = n_sta
                    channel_5g = ch
                elif band in ("6e", "6g"):
                    clients_6g = n_sta
                    channel_6g = ch
            self._db.insert_ap_stat({
                "timestamp":       ts,
                "mac":             mac,
                "name":            dev.get("name") or dev.get("hostname"),
                "model":           model,
                "ip":              dev.get("ip"),
                "device_role":     dev_role,
                "num_clients":     dev.get("num_sta", 0),
                "num_clients_24g": clients_24g,
                "num_clients_5g":  clients_5g,
                "num_clients_6g":  clients_6g,
                "tx_bytes_rate":   dev.get("tx_bytes-r"),
                "rx_bytes_rate":   dev.get("rx_bytes-r"),
                "satisfaction":    dev.get("satisfaction"),
                "uptime_sec":      dev.get("uptime"),
                "channel_24g":     channel_24g,
                "channel_5g":      channel_5g,
                "channel_6g":      channel_6g,
            })
            count += 1
        logger.debug("AP/device stats saved: {} devices", count)

    # ------------------------------------------------------------------
    # Step 5c: Rogue AP scan
    # ------------------------------------------------------------------

    def _get_legit_wifi_bssids_ssids(self) -> Tuple[set, set, Dict[str, str]]:
        """BSSIDs, SSIDs e nomes de AP legítimos, derivados dos vap_table dos APs gerenciados pelo controller."""
        legit_bssids: set = set()
        legit_ssids: set = set()
        ap_name_by_mac: Dict[str, str] = {}
        try:
            for dev in self._api.get_devices():
                ap_mac = (dev.get("mac") or "").lower()
                if ap_mac and dev.get("name"):
                    ap_name_by_mac[ap_mac] = dev["name"]
                for vap in (dev.get("vap_table") or []):
                    bssid = (vap.get("bssid") or "").lower()
                    essid = vap.get("essid")
                    if bssid:
                        legit_bssids.add(bssid)
                    if essid:
                        legit_ssids.add(essid)
        except Exception as exc:
            logger.debug("Erro ao carregar BSSIDs/SSIDs legítimos: {}", exc)
        return legit_bssids, legit_ssids, ap_name_by_mac

    def _collect_rogue_aps(self) -> None:
        rogue_list = self._api.get_rogue_aps()
        legit_bssids, legit_ssids, ap_name_by_mac = self._get_legit_wifi_bssids_ssids()

        # O controller reporta uma leitura por AP gerenciado que detectou o mesmo BSSID —
        # agrupamos para poder comparar sinal entre APs (triangulação física).
        by_bssid: Dict[str, List[Dict]] = {}
        for r in rogue_list:
            bssid = (r.get("bssid") or r.get("mac") or "").lower()
            if not bssid:
                continue
            by_bssid.setdefault(bssid, []).append(r)

        spoofed = []
        for bssid, entries in by_bssid.items():
            ssid = next((e.get("essid") or e.get("ssid") for e in entries if (e.get("essid") or e.get("ssid"))), None)
            is_rogue_flag = any(bool(e.get("is_rogue")) for e in entries)
            # sinal em dBm (campo "signal") é o valor comparável — "rssi" aqui é uma métrica
            # relativa (signal - noise floor), não deve ser usada como se fosse dBm
            strongest = max(entries, key=lambda e: (e.get("signal") if e.get("signal") is not None else -999))

            self._db.upsert_rogue_ap({
                "bssid":    bssid,
                "ssid":     ssid,
                "channel":  strongest.get("channel"),
                "signal":   strongest.get("signal"),
                "security": strongest.get("security") or strongest.get("security_proto"),
                "is_rogue": is_rogue_flag,
                "ap_mac":   (strongest.get("ap_mac") or "").lower() or None,
            })

            is_spoof = bool(ssid and legit_ssids and ssid in legit_ssids and bssid not in legit_bssids)

            if is_rogue_flag or is_spoof:
                for e in entries:
                    ap_mac = (e.get("ap_mac") or "").lower()
                    if not ap_mac:
                        continue
                    self._db.upsert_rogue_ap_sighting(
                        bssid   = bssid,
                        ap_mac  = ap_mac,
                        ap_name = ap_name_by_mac.get(ap_mac, ap_mac),
                        signal  = e.get("signal"),
                    )

            if is_spoof:
                per_ap = sorted(
                    (
                        (ap_name_by_mac.get((e.get("ap_mac") or "").lower(), e.get("ap_mac")), e.get("signal"))
                        for e in entries if e.get("ap_mac") and e.get("signal") is not None
                    ),
                    key=lambda x: x[1], reverse=True,
                )
                spoofed.append((ssid, bssid, per_ap))

        evil_twin_prefix = "security:evil_twin:"
        active_evil_twin_keys = set()
        for ssid, bssid, per_ap in spoofed:
            key = f"{evil_twin_prefix}{bssid}"
            active_evil_twin_keys.add(key)
            if per_ap:
                cmp_str = " | ".join(f"{name}: {sig}dBm" for name, sig in per_ap)
                message = (
                    f"BSSID não reconhecido transmitindo SSID corporativa \"{ssid}\": "
                    f"{cmp_str} → mais forte em {per_ap[0][0]}."
                )
            else:
                message = f"BSSID não reconhecido ({bssid}) transmitindo SSID corporativa \"{ssid}\"."
            self._db.upsert_alert(
                source_key   = key,
                severity     = "critical",
                category     = "security",
                title        = f"Possível evil twin — SSID \"{ssid}\"",
                message      = message,
                entity       = f"rogue_bssid:{bssid}",
                entity_label = f"{ssid} ({bssid})",
            )
        self._db.resolve_stale_alerts_by_prefix(evil_twin_prefix, active_evil_twin_keys)

        if rogue_list:
            logger.debug("Rogue APs updated: {} bssids ({} spoofed)", len(by_bssid), len(spoofed))

    # ------------------------------------------------------------------
    # Step 4: DPI traffic snapshot
    # ------------------------------------------------------------------

    def _collect_traffic_flows(self) -> None:
        """
        Coleta a amostra de flows recentes (cliente, destino/domínio,
        app/serviço, allow/blocked) via endpoint não-oficial `traffic-flows`.

        Ver docstring de `UniFiAPIClient.get_traffic_flows` e do modelo
        `TrafficFlow` para as limitações conhecidas (sem paginação real,
        sem filtro de tempo, amostra de ~50 flows mais recentes por ciclo).
        """
        try:
            flows = self._api.get_traffic_flows()
        except Exception as exc:
            logger.debug("Traffic flows: erro não-crítico ao coletar: {}", exc)
            return
        if not flows:
            return

        records: List[Dict] = []
        for f in flows:
            flow_id = f.get("id")
            start_ms = f.get("flow_start_time")
            if not flow_id or not start_ms:
                continue
            source      = f.get("source") or {}
            destination = f.get("destination") or {}
            in_net      = f.get("in") or {}
            out_net     = f.get("out") or {}
            traffic     = f.get("traffic_data") or {}
            policies    = f.get("policies") or []
            domains     = destination.get("domains") or []

            records.append({
                "flow_id":       str(flow_id),
                "timestamp":     datetime.utcfromtimestamp(start_ms / 1000),
                "duration_ms":   f.get("duration_milliseconds"),
                "client_mac":    (source.get("mac") or source.get("id") or "").lower() or None,
                "client_name":   source.get("client_name") or source.get("host_name"),
                "client_ip":     source.get("ip"),
                "network_name":  source.get("network_name") or in_net.get("network_name"),
                "wan_name":      out_net.get("network_name"),
                "dst_ip":        destination.get("ip"),
                "dst_domain":    domains[0] if domains else None,
                "dst_port":      destination.get("port"),
                "protocol":      f.get("protocol"),
                "service":       f.get("service"),
                "action":        f.get("action"),
                "policy_name":   policies[0].get("name") if policies else None,
                "bytes_total":   traffic.get("bytes_total", 0),
                "packets_total": traffic.get("packets_total", 0),
            })

        if records:
            inserted = self._db.batch_insert_traffic_flows(records)
            if inserted:
                logger.info("Traffic flows: {} novos (amostra de {} recebidos)", inserted, len(flows))

    _DPI_V2_STATE_KEY = "dpi_v2_last_hour_ms"
    _DPI_V2_BACKFILL_HOURS = 24
    _DPI_V2_MAX_HOURS_PER_CYCLE = 6

    def _collect_dpi(self) -> None:
        """
        DPI por cliente/app. Fonte primária: v2 /traffic (UniFi OS 6.x); o legado
        /stat/dpi só é usado se a v2 falhar. No UDM-Pro 6.0.19 o legado responde
        [{}] e a tabela dpi_traffic ficou vazia sem nenhum log (bug 2026-09-16).
        """
        try:
            if self._collect_dpi_v2():
                return
        except Exception as exc:
            logger.warning("DPI v2 falhou, tentando legado /stat/dpi: {}", exc)

        dpi_data = [d for d in (self._api.get_dpi_stats() or []) if d and d.get("mac")]
        if not dpi_data:
            logger.warning(
                "DPI: nenhuma fonte retornou dados (v2 /traffic indisponível e "
                "/stat/dpi vazio). Verifique DPI em UniFi → Settings → Traffic Management."
            )
            return

        records: List[Dict] = []

        for client_dpi in dpi_data:
            mac = (client_dpi.get("mac") or "").lower()
            if not mac:
                continue

            for cat_entry in client_dpi.get("by_cat", []):
                cat_id = cat_entry.get("cat", 0)
                records.append({
                    "client_mac":  mac,
                    "category":    UniFiAPIClient.dpi_category_name(cat_id),
                    "application": "",
                    "rx_bytes":    cat_entry.get("rx_bytes", 0),
                    "tx_bytes":    cat_entry.get("tx_bytes", 0),
                })

            for app_entry in client_dpi.get("by_app", []):
                cat_id = app_entry.get("cat", 0)
                records.append({
                    "client_mac":  mac,
                    "category":    UniFiAPIClient.dpi_category_name(cat_id),
                    "application": app_entry.get("app", ""),
                    "rx_bytes":    app_entry.get("rx_bytes", 0),
                    "tx_bytes":    app_entry.get("tx_bytes", 0),
                })

        if records:
            self._db.insert_dpi_snapshot(records)
            logger.info("DPI snapshot saved: {} entries para {} dispositivos",
                        len(records), len(dpi_data))

    def _collect_dpi_v2(self) -> bool:
        """
        Grava DPI em buckets de 1h FECHADOS (timestamp = início da hora, UTC) via
        v2 /traffic. Cursor em collection_state[_DPI_V2_STATE_KEY]; backfill de até
        24h; no máx. 6 horas por ciclo. Re-gravar uma hora é idempotente (a hora é
        substituída). Retorna False se a v2 não respondeu (caller tenta o legado).
        """
        H = 3_600_000
        now_ms = int(time.time() * 1000)
        # 5 min de folga após virar a hora para o UDM consolidar o bucket
        last_closed_end = ((now_ms - 5 * 60_000) // H) * H
        floor = last_closed_end - self._DPI_V2_BACKFILL_HOURS * H

        raw = self._db.get_state(self._DPI_V2_STATE_KEY)
        try:
            cursor = int(raw) if raw else floor
        except ValueError:
            cursor = floor
        cursor = max(cursor, floor)
        if cursor >= last_closed_end:
            return True  # em dia

        # Catálogo de nomes de app: sem ele, gravaríamos "App x:y" para sempre
        if not UniFiAPIClient.has_dpi_app_catalog() and not self._api.get_dpi_applications():
            logger.warning("DPI v2: catálogo de apps indisponível — adiando coleta")
            return True

        hours_done = 0
        while cursor < last_closed_end and hours_done < self._DPI_V2_MAX_HOURS_PER_CYCLE:
            data = self._api.get_traffic_by_app(cursor, cursor + H)
            if data is None:
                return hours_done > 0
            records: List[Dict] = []
            for entry in data.get("client_usage_by_app") or []:
                mac = ((entry.get("client") or {}).get("mac") or "").lower()
                if not mac:
                    continue
                for u in entry.get("usage_by_app") or []:
                    cat_id, app_id = u.get("category"), u.get("application")
                    records.append({
                        "client_mac":  mac,
                        "category":    UniFiAPIClient.dpi_category_name(cat_id) if cat_id is not None else "Unknown",
                        "application": UniFiAPIClient.dpi_app_name(cat_id, app_id) if app_id is not None else "",
                        "rx_bytes":    int(u.get("bytes_received") or 0),
                        "tx_bytes":    int(u.get("bytes_transmitted") or 0),
                    })
            bucket_ts = datetime.utcfromtimestamp(cursor / 1000)
            self._db.insert_dpi_snapshot(records, timestamp=bucket_ts)
            self._db.upsert_state(self._DPI_V2_STATE_KEY, str(cursor + H))
            logger.info("DPI v2 [{} UTC]: {} entradas, {} clientes",
                        bucket_ts.strftime("%Y-%m-%d %H:00"), len(records),
                        len(data.get("client_usage_by_app") or []))
            cursor += H
            hours_done += 1
        return True

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    def _resolve_client_name(
        self, mac: Optional[str], ip: Optional[str]
    ) -> Optional[str]:
        if mac:
            return self._client_map.get(mac.lower())
        return None

    def _parse_timestamp(self, event: Dict[str, Any]) -> datetime:
        raw = event.get("datetime") or event.get("time")
        if not raw:
            return datetime.utcnow()
        try:
            if isinstance(raw, (int, float)):
                return datetime.fromtimestamp(raw, tz=timezone.utc).replace(tzinfo=None)
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OSError):
            return datetime.utcnow()

    @staticmethod
    def _proto_str(proto: Any) -> Optional[str]:
        mapping = {"6": "tcp", "17": "udp", "1": "icmp"}
        if proto is None:
            return None
        return mapping.get(str(proto), str(proto))

    # ------------------------------------------------------------------
    # Device statistics — CPU, memory, temperature, speedtest
    # Reads from /stat/device (legacy API — no API Key needed)
    # ------------------------------------------------------------------

    def _collect_device_statistics(self) -> None:
        """
        Coleta CPU, memória, temperatura e uptime de todos os dispositivos UniFi
        a partir do endpoint legado /stat/device.

        Campos extraídos do JSON:
          sys_stats.cpu        → cpu_utilization_pct
          sys_stats.mem        → memory_utilization_pct
          temperatures[]       → temp_cpu, temp_board, temp_phy
          uplink.xput_down     → speedtest download (Mbps)
          uplink.xput_up       → speedtest upload  (Mbps)
          uplink.speedtest_ping→ speedtest ping    (ms)
        """
        devices = self._api.get_devices()
        if not devices:
            logger.debug("Nenhum dispositivo disponível para coleta de estatísticas")
            return
        self._save_wan_ifnames(devices)

        ts = datetime.utcnow()
        speedtest_records: List[Dict] = []

        # Enriquecer com dados da Integrations API (load averages, UUID de dispositivo)
        # macAddress vem com ':' na API legacy e pode vir com '-' ou ':' na integrations
        integ_stats: Dict[str, Dict] = {}
        try:
            integ_devices = self._api.get_devices_integrations()
            for idev in integ_devices:
                raw_mac = idev.get("macAddress") or ""
                imac = raw_mac.lower().replace("-", ":").replace(".", ":")
                iuuid = idev.get("id")
                if imac and iuuid:
                    stats = self._api.get_device_statistics_latest(iuuid)
                    if stats:
                        integ_stats[imac] = stats
        except Exception as exc:
            logger.debug("Integrations device stats indisponível: {}", exc)

        for dev in devices:
            mac = (dev.get("mac") or "").lower()
            if not mac:
                continue

            # ── CPU / memória ────────────────────────────────────────────
            # UniFi Network API uses "system-stats" (with hyphen) as the key
            sys_stats = dev.get("system-stats") or dev.get("sys_stats") or {}
            cpu_pct = None
            mem_pct = None
            try:
                raw_cpu = sys_stats.get("cpu")
                raw_mem = sys_stats.get("mem")
                if raw_cpu is not None:
                    cpu_pct = float(raw_cpu)
                if raw_mem is not None:
                    mem_pct = float(raw_mem)
            except (TypeError, ValueError):
                pass

            # ── Temperatura ──────────────────────────────────────────────
            temp_cpu = temp_board = temp_phy = None
            for t in dev.get("temperatures") or []:
                t_type = str(t.get("type", "")).lower()
                t_val  = t.get("value")
                if t_val is None:
                    continue
                try:
                    t_val = float(t_val)
                except (TypeError, ValueError):
                    continue
                if t_type == "cpu":
                    temp_cpu = t_val
                elif t_type == "board":
                    # UniFi names: "Local" and "PHY" are both board-type
                    t_name = str(t.get("name", "")).lower()
                    if "phy" in t_name:
                        temp_phy = t_val
                    else:
                        temp_board = t_val

            # ── Rádio: TX retries por banda ──────────────────────────────
            tx_retries_24g = tx_retries_5g = tx_retries_6g = None
            freq_24g = freq_5g = freq_6g = None
            for radio in dev.get("radio_table_stats") or []:
                # "name" é o slot físico (wifi0/wifi1/wifi2); a banda real vem em "radio".
                band = radio.get("radio") or radio.get("name", "")
                # tx_retries is a running counter; use satisfaction as quality proxy
                retries = radio.get("tx_retries")
                tx_pkts = radio.get("tx_packets") or radio.get("tx_pkts")
                if retries and tx_pkts and tx_pkts > 0:
                    pct = round(retries / tx_pkts * 100, 2)
                else:
                    pct = None
                freq = radio.get("current_freq") or radio.get("freq")
                try:
                    freq = float(freq) / 1000 if freq and float(freq) > 1000 else (float(freq) if freq else None)
                except (TypeError, ValueError):
                    freq = None
                if band == "ng":
                    tx_retries_24g, freq_24g = pct, freq
                elif band == "na":
                    tx_retries_5g, freq_5g = pct, freq
                elif band in ("6e", "6g"):
                    tx_retries_6g, freq_6g = pct, freq

            # ── Speedtest (embedded in uplink) ───────────────────────────
            uplink = dev.get("uplink") or {}
            sp_down = uplink.get("xput_down")   # Mbps float
            sp_up   = uplink.get("xput_up")     # Mbps float
            sp_ping = uplink.get("speedtest_ping") or uplink.get("latency")
            # O uplink traz só o ÚLTIMO teste, de qualquer WAN (comment diz "WAN" mesmo
            # quando foi a WAN2). Caminho de reserva: só vale sem o histórico v2.
            sp_if = (dev.get("speedtest-status") or {}).get("interface_name")
            sp_wan = "WAN2" if sp_if and sp_if == (dev.get("wan2") or {}).get("ifname") else "WAN"
            if (sp_down or sp_up) and not self._speedtest_v2_ok:
                speedtest_records.append({
                    "interface":     sp_wan,
                    "ping_ms":       float(sp_ping) if sp_ping else None,
                    "download_mbps": float(sp_down) if sp_down else None,
                    "upload_mbps":   float(sp_up)   if sp_up   else None,
                    "wan_ip":        uplink.get("ip") if sp_wan == "WAN" else None,
                    "timestamp":     ts,
                })

            # Enriquecer com dados da Integrations API quando disponível
            istats = integ_stats.get(mac) or {}
            if istats:
                if cpu_pct is None and istats.get("cpuUtilizationPct") is not None:
                    cpu_pct = float(istats["cpuUtilizationPct"])
                if mem_pct is None and istats.get("memoryUtilizationPct") is not None:
                    mem_pct = float(istats["memoryUtilizationPct"])

            uptime = dev.get("uptime")
            if not uptime and istats.get("uptimeSec"):
                uptime = istats["uptimeSec"]

            last_hb: Optional[datetime] = None
            raw_hb = istats.get("lastHeartbeatAt")
            if raw_hb:
                try:
                    last_hb = datetime.fromisoformat(
                        str(raw_hb).replace("Z", "+00:00")
                    ).replace(tzinfo=None)
                except (ValueError, AttributeError):
                    pass

            self._db.insert_device_stat({
                "device_mac":            mac,
                "device_name":           dev.get("name") or dev.get("hostname"),
                "device_model":          dev.get("model"),
                "device_ip":             dev.get("ip"),
                "cpu_utilization_pct":   cpu_pct,
                "memory_utilization_pct": mem_pct,
                "load_average_1min":     istats.get("loadAverage1Min"),
                "load_average_5min":     istats.get("loadAverage5Min"),
                "load_average_15min":    istats.get("loadAverage15Min"),
                "uptime_sec":            uptime,
                "last_heartbeat_at":     last_hb,
                "temp_cpu":              temp_cpu,
                "temp_board":            temp_board,
                "temp_phy":              temp_phy,
                "tx_retries_pct_24g":    tx_retries_24g,
                "tx_retries_pct_5g":     tx_retries_5g,
                "tx_retries_pct_6g":     tx_retries_6g,
                "frequency_24g":         freq_24g,
                "frequency_5g":          freq_5g,
                "frequency_6g":          freq_6g,
                "tx_rate_bps":           istats.get("uplink", {}).get("txRateBps") or dev.get("tx_bytes-r"),
                "rx_rate_bps":           istats.get("uplink", {}).get("rxRateBps") or dev.get("rx_bytes-r"),
                "timestamp":             ts,
            })

        logger.debug("Device statistics snapshot saved for {} devices", len(devices))

        # Persist speedtest only when new values differ from last known result
        if speedtest_records:
            last = self._db.get_latest_speedtest()
            latest = speedtest_records[0]
            if (
                last is None
                or last.get("download_mbps") != latest.get("download_mbps")
                or last.get("upload_mbps")   != latest.get("upload_mbps")
            ):
                self._db.insert_speedtest_result(latest)
                logger.info(
                    "Speedtest result: ↓{:.1f} Mbps  ↑{:.1f} Mbps  ping {:.0f} ms",
                    latest.get("download_mbps") or 0,
                    latest.get("upload_mbps")   or 0,
                    latest.get("ping_ms")        or 0,
                )

    # ------------------------------------------------------------------
    # Port statistics — per-port rx/tx bytes, errors, drops
    # ------------------------------------------------------------------

    def _collect_port_stats(self) -> None:
        """
        Coleta estatísticas por porta de todos os dispositivos UniFi
        (switches, gateways) a partir do campo port_table em /stat/device.
        """
        devices = self._api.get_devices()
        if not devices:
            return

        for dev in devices:
            mac = (dev.get("mac") or "").lower()
            if not mac:
                continue
            port_table = dev.get("port_table") or []
            if not port_table:
                continue

            records: List[Dict] = []
            for port in port_table:
                port_idx = port.get("port_idx") or port.get("ifindex")
                if port_idx is None:
                    continue

                # PoE power: may be in mW or W depending on firmware
                poe_raw = port.get("poe_power")
                poe_w: Optional[float] = None
                if poe_raw is not None:
                    try:
                        poe_w = float(poe_raw)
                        if poe_w > 500:   # likely in mW
                            poe_w /= 1000
                    except (TypeError, ValueError):
                        pass

                records.append({
                    "device_mac":   mac,
                    "port_idx":     int(port_idx),
                    "port_name":    port.get("name") or port.get("ifname"),
                    "speed":        port.get("speed"),
                    "is_up":        bool(port.get("up", False)),
                    "rx_bytes":     port.get("rx_bytes"),
                    "tx_bytes":     port.get("tx_bytes"),
                    "rx_bytes_rate": port.get("rx_bytes-r"),
                    "tx_bytes_rate": port.get("tx_bytes-r"),
                    "rx_errors":    port.get("rx_errors"),
                    "tx_errors":    port.get("tx_errors"),
                    "rx_dropped":   port.get("rx_dropped"),
                    "tx_dropped":   port.get("tx_dropped"),
                    "rx_multicast": port.get("rx_multicast"),
                    "poe_power_w":  poe_w,
                })

            if records:
                self._db.insert_port_stats(records)

        logger.debug("Port stats collected for {} devices", len(devices))

    # ------------------------------------------------------------------
    # Network statistics — per-VLAN client count and traffic
    # ------------------------------------------------------------------

    def _collect_network_statistics(self) -> None:
        """
        Coleta estatísticas de tráfego e clientes para todas as redes configuradas.
        Usa Integrations API se disponível; cai para /rest/networkconf (legado, sem tráfego).

        Para a contagem de clientes: quando a Integrations API não retorna num_clients
        (firmware antigo ou permissão insuficiente), conta diretamente de /stat/sta
        agrupando clientes por networkconf_id / network name.
        """
        networks = self._api.get_networks()
        if not networks:
            logger.debug("Nenhuma rede disponível")
            return

        # Conta clientes ativos por rede a partir de /stat/sta (fallback confiável)
        # Integrations API às vezes retorna num_clients=0 mesmo com clientes online.
        active_clients = self._api.get_active_clients()
        clients_by_id:   Dict[str, int] = {}  # networkconf_id → count
        clients_by_name: Dict[str, int] = {}  # network name   → count
        for c in active_clients:
            nid  = c.get("networkconf_id") or c.get("vlanconf_id")
            nname = c.get("network") or c.get("essid")
            if nid:
                clients_by_id[nid] = clients_by_id.get(nid, 0) + 1
            if nname:
                clients_by_name[nname] = clients_by_name.get(nname, 0) + 1

        ts = datetime.utcnow()
        for network in networks:
            network_name = network.get("name")
            if not network_name:
                continue

            # Prefere o num_clients da Integrations API; se for 0 ou ausente,
            # usa contagem direta de /stat/sta
            api_count = network.get("num_clients") or 0
            if not api_count:
                nid = network.get("_id") or network.get("id")
                api_count = (
                    clients_by_id.get(nid, 0) if nid else 0
                ) or clients_by_name.get(network_name, 0)

            self._db.insert_network_stat({
                "network_name":   network_name,
                "network_id":     network.get("_id") or network.get("id"),
                "ip_subnet":      network.get("ip_subnet") or network.get("networkconf"),
                "num_clients":    api_count,
                "up_bytes":       network.get("up_bytes", 0),
                "down_bytes":     network.get("down_bytes", 0),
                "up_bytes_rate":  network.get("up_bytes_rate"),
                "down_bytes_rate": network.get("down_bytes_rate"),
                "timestamp":      ts,
            })

        logger.info(
            "Network stats: {} redes, clientes por rede: {}",
            len(networks),
            {k: v for k, v in clients_by_name.items() if v > 0} or clients_by_id,
        )

    # ------------------------------------------------------------------
    # WAN Throughput History (/stat/report/hourly.gw)
    # ------------------------------------------------------------------

    def _collect_wan_throughput(self) -> None:
        """
        Coleta histórico de throughput WAN via /stat/report/hourly.gw.

        Busca desde o início do mês atual para acumular dados precisos de
        uso mensal. A deduplicação no DB garante que buckets repetidos sejam
        ignorados. Também coleta o bucket mensal (/stat/report/monthly.gw)
        para exibição rápida de totais mensais.
        """
        import time as _time

        now_utc   = datetime.utcnow()
        end_ms    = int(_time.time() * 1000)
        # Início do mês atual em UTC (ms)
        month_start = datetime(now_utc.year, now_utc.month, 1)
        start_ms  = int(month_start.timestamp()) * 1000

        def _parse_buckets(raw_list: List[Dict], interval: str) -> None:
            records: List[Dict] = []
            for b in (raw_list or []):
                raw_ts = b.get("time") or b.get("timestamp")
                if raw_ts is None:
                    continue
                try:
                    ts_sec = int(raw_ts)
                    if ts_sec > 1_000_000_000_000:
                        ts_sec = ts_sec // 1000
                    ts = datetime.utcfromtimestamp(ts_sec)
                except (TypeError, ValueError):
                    continue
                records.append({
                    "timestamp":  ts,
                    "rx_bytes":   int(b.get("wan-rx_bytes") or b.get("rx_bytes") or 0),
                    "tx_bytes":   int(b.get("wan-tx_bytes") or b.get("tx_bytes") or 0),
                    "rx_dropped": int(b.get("wan-rx_dropped") or 0),
                    "tx_dropped": int(b.get("wan-tx_dropped") or 0),
                })
            if records:
                inserted = self._db.insert_wan_throughput(records, interval=interval)
                logger.info("WAN throughput [{}]: {} buckets, {} novos", interval, len(records), inserted)

        # Hourly: mês inteiro (deduplicação ignora os que já existem)
        hourly = self._api.get_gateway_report("hourly", start_ts=start_ms, end_ts=end_ms)
        if not hourly:
            # UniFi OS 6.x (UDM-Pro 6.0.19): todos os /stat/report/*.gw respondem []
            # — wan_throughput ficou congelada desde 2026-10-22. Fonte alternativa:
            # wan_activity do aggregated-dashboard (v2). monthly/daily legados são
            # pulados porque também vêm vazios nesse firmware.
            try:
                self._collect_wan_throughput_v2()
            except Exception as exc:
                logger.warning("WAN throughput v2 falhou: {}", exc)
            return
        _parse_buckets(hourly, "hourly")

        # Monthly: bucket único do mês corrente (para totais rápidos)
        monthly = self._api.get_gateway_report("monthly", start_ts=start_ms, end_ts=end_ms)
        _parse_buckets(monthly, "monthly")

        # Daily: últimos 7 dias — resolução diária para gráficos de tendência
        daily_start_ms = (end_ms - 7 * 86400 * 1000)
        daily = self._api.get_gateway_report("daily", start_ts=daily_start_ms, end_ts=end_ms)
        _parse_buckets(daily, "daily")

    def _agg_dashboard(self) -> Optional[Dict[str, Any]]:
        """aggregated-dashboard (24h), cacheado por 50s: uma chamada por ciclo serve
        status WAN (perda), throughput, dashboard_stats e o alerta de perda."""
        now = time.time()
        cache = getattr(self, "_agg_dash_cache", None)
        if cache and now - cache[0] < 50:
            return cache[1]
        dash = self._api.get_aggregated_dashboard(history_seconds=86400)
        self._agg_dash_cache = (now, dash)
        return dash

    def _wan_loss_windows(self) -> Dict[str, Dict[str, Any]]:
        """
        Perda de pacotes por WAN, medida pelo próprio UDM em janelas de 5 min.
        Retorna {"WAN"/"WAN2": {"isp": str|None, "windows": [(epoch_s, loss_pct), ...]}}
        só com janelas FECHADAS, em ordem cronológica. A janela em andamento é
        descartada: parcial, distorce (ex.: 12% com 3 min de dados, 2026-12-01).
        """
        dash = self._agg_dashboard() or {}
        wa = dash.get("wan_activity") or {}
        isp_by_group = {
            g.get("name"): ", ".join(g.get("isp_name") or []) or None
            for g in (wa.get("network_groups") or []) if isinstance(g, dict)
        }
        now = time.time()
        out: Dict[str, Dict[str, Any]] = {}
        for gname, grp in (wa.get("activity_by_network_group") or {}).items():
            wins = []
            for b in (grp or {}).get("history") or []:
                if b.get("timestamp") is None or b.get("avg_packet_loss_pct") is None:
                    continue
                t = int(b["timestamp"])
                t = t // 1000 if t > 1_000_000_000_000 else t
                if t + 300 <= now:
                    wins.append((t, float(b["avg_packet_loss_pct"])))
            wins.sort()
            out[gname] = {"isp": isp_by_group.get(gname), "windows": wins}
        return out

    def _wan_activity_hourly(self) -> Dict[int, Dict[str, Dict[str, Any]]]:
        """
        Agrega aggregated-dashboard → wan_activity (buckets de 5min, ~24h) em horas
        COMPLETAS (UTC). Retorna {hora_epoch_s: {grupo("WAN"/"WAN2"): agg}} onde agg =
        rx/tx (bytes), lat_avgs/lat_min/lat_max, loss_pcts.

        ATENÇÃO: avg_rx_rate_bps/avg_tx_rate_bps são BYTES/s apesar do nome (validado
        2026-12-01: soma×passo bate <5% com o total DPI). Resposta cacheada por 50s
        para servir throughput e dashboard_stats com uma única chamada por ciclo.
        """
        H = 3600
        dash = self._agg_dashboard()
        groups = (((dash or {}).get("wan_activity") or {}).get("activity_by_network_group") or {})

        def _sec(v: Any) -> int:
            v = int(v)
            return v // 1000 if v > 1_000_000_000_000 else v

        acc: Dict[int, Dict[str, Dict[str, Any]]] = {}
        all_ts: List[int] = []
        for gname, grp in groups.items():
            hist = sorted((b for b in (grp or {}).get("history") or [] if b.get("timestamp") is not None),
                          key=lambda x: x["timestamp"])
            for i, b in enumerate(hist):
                ts_s = _sec(b["timestamp"])
                step = 300
                if i + 1 < len(hist):
                    d = _sec(hist[i + 1]["timestamp"]) - ts_s
                    if 0 < d <= 900:
                        step = d
                all_ts.append(ts_s)
                g = acc.setdefault(ts_s // H * H, {}).setdefault(gname, {
                    "rx": 0.0, "tx": 0.0, "lat_avgs": [], "lat_min": None,
                    "lat_max": None, "loss_pcts": [],
                })
                g["rx"] += float(b.get("avg_rx_rate_bps") or 0) * step
                g["tx"] += float(b.get("avg_tx_rate_bps") or 0) * step
                if b.get("avg_latency_ms") is not None:
                    g["lat_avgs"].append(float(b["avg_latency_ms"]))
                if b.get("min_latency_ms") is not None:
                    v = float(b["min_latency_ms"])
                    g["lat_min"] = v if g["lat_min"] is None else min(g["lat_min"], v)
                if b.get("max_latency_ms") is not None:
                    v = float(b["max_latency_ms"])
                    g["lat_max"] = v if g["lat_max"] is None else max(g["lat_max"], v)
                if b.get("avg_packet_loss_pct") is not None:
                    g["loss_pcts"].append(float(b["avg_packet_loss_pct"]))
        if not all_ts:
            logger.warning("aggregated-dashboard sem wan_activity — throughput/dashboard_stats não coletados")
            return {}
        first_full = -(-min(all_ts) // H) * H        # primeira hora com início coberto
        last_full_end = (max(all_ts) + 300) // H * H  # fim da última hora fechada
        return {h: v for h, v in acc.items() if first_full <= h and h + H <= last_full_end}

    def _collect_wan_throughput_v2(self) -> None:
        """Throughput horário (WAN + WAN2, bytes) via _wan_activity_hourly(); dedupe no DB."""
        hours = self._wan_activity_hourly()
        records = [{
            "timestamp": datetime.utcfromtimestamp(h),
            "rx_bytes":  int(sum(g["rx"] for g in grps.values())),
            "tx_bytes":  int(sum(g["tx"] for g in grps.values())),
        } for h, grps in sorted(hours.items())]
        if records:
            inserted = self._db.insert_wan_throughput(records, interval="hourly")
            if inserted:
                logger.info("WAN throughput v2 [hourly]: {} horas, {} novas", len(records), inserted)

    _speedtest_v2_ok = False
    SPEEDTEST_CURSOR_KEY = "speedtest_v2_last_ms"

    def _collect_speedtests(self) -> None:
        """
        Todos os speedtests do UDM, cada um com a sua WAN (o UDM testa as duas todo dia,
        Vivo e Brisanet com ~1 min de diferença). Teste que falhou vem 0/0/0: não é
        medição de velocidade e fica fora. Só processa o que é mais novo que o cursor;
        na primeira vez percorre o histórico inteiro e corrige as linhas antigas.
        """
        try:
            self._sync_speedtests()
        except Exception as exc:
            logger.warning("Speedtests do UDM não lidos: {}", exc)

    def _sync_speedtests(self) -> None:
        results = self._api.get_speedtest_results()
        self._speedtest_v2_ok = results is not None
        if not results:
            return
        try:
            cursor = int(self._db.get_state(self.SPEEDTEST_CURSOR_KEY) or 0)
        except ValueError:
            cursor = 0
        new = sorted((r for r in results if int(r.get("time") or 0) > cursor),
                     key=lambda r: r["time"])
        if not new:
            return
        details = ((self._agg_dashboard() or {}).get("wan") or {}).get("wan_details") or []
        isp = {w.get("network_group"): (w.get("isp") or {}).get("name") for w in details}
        counts: Dict[str, int] = {}
        for r in new:
            wan = r.get("wan_networkgroup")
            down, up = r.get("download_mbps"), r.get("upload_mbps")
            if wan in ("WAN", "WAN2") and (down or up):
                outcome = self._db.upsert_speedtest_result({
                    "timestamp":     datetime.utcfromtimestamp(r["time"] / 1000),
                    "interface":     wan,
                    "ping_ms":       float(r["latency_ms"]) if r.get("latency_ms") else None,
                    "download_mbps": float(down) if down else None,
                    "upload_mbps":   float(up) if up else None,
                    "isp_name":      isp.get(wan),
                })
                counts[outcome] = counts.get(outcome, 0) + 1
            cursor = max(cursor, int(r["time"]))
        self._db.upsert_state(self.SPEEDTEST_CURSOR_KEY, str(cursor))
        if counts.get("inserted") or counts.get("fixed"):
            logger.info("Speedtests do UDM: {} novos, {} corrigidos",
                        counts.get("inserted", 0), counts.get("fixed", 0))

    def _collect_wan_contract(self) -> None:
        """
        Banda contratada por link (Mbps), base do KPI de uso de banda. Vale o cadastro do
        UDM; sentido sem cadastro lá usa KPI_WAN{1,2}_CONTRACT_{DOWN,UP}_MBPS do .env (0 = não informado).
        """
        try:
            details = ((self._agg_dashboard() or {}).get("wan") or {}).get("wan_details") or []
            if not details:
                return
            contract = {}
            for key, group in (("wan1", "WAN"), ("wan2", "WAN2")):
                cap = next(((w.get("isp") or {}).get("capabilities") or {}
                            for w in details if w.get("network_group") == group), {})
                contract[key] = [
                    (cap.get(f"{field}_kilobits_per_second") or 0) / 1000
                    or float(os.getenv(f"KPI_{key.upper()}_CONTRACT_{env}_MBPS") or 0)
                    for field, env in (("download", "DOWN"), ("upload", "UP"))]
            self._db.upsert_state(CONTRACT_STATE_KEY, json.dumps(contract))
        except Exception as exc:
            logger.warning("Banda contratada não lida: {}", exc)

    def _collect_dashboard_stats_v2(self) -> None:
        """
        dashboard_stats a partir de wan_activity (UniFi OS 6.x, /stat/dashboard vazio).
        Latência e perda vêm do WAN principal ("WAN"); dropped_rate = perda média de
        pacotes como fração 0-1. retries_rate fica NULL: o widget wifi_tx_retries da v2
        é só um retrato instantâneo por AP, sem histórico horário — gravar o valor de
        agora em horas passadas seria dado inventado.
        """
        inserted = 0
        hours = self._wan_activity_hourly()
        for h, grps in sorted(hours.items()):
            w1, w2 = grps.get("WAN") or {}, grps.get("WAN2") or {}
            lat = w1.get("lat_avgs") or []
            loss = w1.get("loss_pcts") or []
            lat2 = w2.get("lat_avgs") or []
            loss2 = w2.get("loss_pcts") or []
            if self._db.insert_dashboard_stat({
                "timestamp":     datetime.utcfromtimestamp(h),
                "wan_rx_bytes":  int(w1.get("rx") or 0),
                "wan_tx_bytes":  int(w1.get("tx") or 0),
                "wan2_rx_bytes": int(w2.get("rx") or 0),
                "wan2_tx_bytes": int(w2.get("tx") or 0),
                "latency_avg":   round(sum(lat) / len(lat), 1) if lat else None,
                "latency_min":   w1.get("lat_min"),
                "latency_max":   w1.get("lat_max"),
                "dropped_rate":  round(sum(loss) / len(loss) / 100, 4) if loss else None,
                "retries_rate":  None,
                "wan2_latency_avg":  round(sum(lat2) / len(lat2), 1) if lat2 else None,
                "wan2_latency_min":  w2.get("lat_min"),
                "wan2_latency_max":  w2.get("lat_max"),
                "wan2_dropped_rate": round(sum(loss2) / len(loss2) / 100, 4) if loss2 else None,
            }):
                inserted += 1
        if inserted:
            logger.info("Dashboard stats v2: {} horas, {} novas", len(hours), inserted)

    # ------------------------------------------------------------------
    # Dashboard Stats (/stat/dashboard — hourly WAN quality metrics)
    # ------------------------------------------------------------------

    def _collect_dashboard_stats(self) -> None:
        """
        Coleta métricas de qualidade WAN em resolução horária via /stat/dashboard.

        Endpoint retorna ~25 buckets com: wan-rx_bytes, wan-tx_bytes,
        wan2-rx_bytes, wan2-tx_bytes, latency_avg/min/max, dropped_rate_avg,
        retries_rate_avg. Deduplicado por timestamp no DB.
        """
        buckets = self._api.get_dashboard_stats()
        if not buckets:
            # UniFi OS 6.x (UDM-Pro 6.0.19): /stat/dashboard responde [] — tabela ficou
            # sem nenhuma linha. Fonte alternativa: aggregated-dashboard (v2).
            try:
                self._collect_dashboard_stats_v2()
            except Exception as exc:
                logger.warning("Dashboard stats v2 falhou: {}", exc)
            return

        inserted = 0
        for b in buckets:
            raw_ts = b.get("time") or b.get("timestamp")
            if raw_ts is None:
                continue
            try:
                ts_sec = int(raw_ts)
                if ts_sec > 1_000_000_000_000:
                    ts_sec //= 1000
                ts = datetime.utcfromtimestamp(ts_sec)
            except (TypeError, ValueError):
                continue

            ok = self._db.insert_dashboard_stat({
                "timestamp":     ts,
                "wan_rx_bytes":  int(b.get("wan-rx_bytes") or 0),
                "wan_tx_bytes":  int(b.get("wan-tx_bytes") or 0),
                "wan2_rx_bytes": int(b.get("wan2-rx_bytes") or 0),
                "wan2_tx_bytes": int(b.get("wan2-tx_bytes") or 0),
                "latency_avg":   b.get("latency_avg"),
                "latency_min":   b.get("latency_min"),
                "latency_max":   b.get("latency_max"),
                "dropped_rate":  b.get("dropped_rate_avg"),
                "retries_rate":  b.get("retries_rate_avg"),
            })
            if ok:
                inserted += 1

        logger.info(
            "Dashboard stats: {} buckets processados, {} novos inseridos",
            len(buckets), inserted,
        )

    # ------------------------------------------------------------------
    # Firewall Rules (/rest/firewallrule)
    # ------------------------------------------------------------------

    def _collect_firewall_rules(self) -> None:
        """
        Sincronização completa das regras de firewall.
        Insere novas, atualiza existentes e remove regras deletadas do UniFi.
        """
        rules = self._api.get_firewall_rules()
        if not rules:
            logger.info("Firewall rules: endpoint /rest/firewallrule sem dados (vazio ou 404)")
            return
        upserted, deleted = self._db.sync_firewall_rules(rules)
        enabled = sum(1 for r in rules if r.get("enabled", True))
        logger.info(
            "Firewall rules: {} regras ({} ativas){}", upserted, enabled,
            f" — {deleted} removidas" if deleted else "",
        )

    # ------------------------------------------------------------------
    # Port Forwards (/list/portforward)
    # ------------------------------------------------------------------

    def _collect_port_forwards(self) -> None:
        """
        Coleta regras de port forwarding configuradas.
        """
        rules = self._api.get_port_forwards()
        if not rules:
            logger.info("Port forwards: nenhuma regra encontrada (v1 + legado)")
            return
        for rule in rules:
            self._db.upsert_port_forward(rule)
        enabled = sum(1 for r in rules if r.get("enabled", True))
        logger.info("Port forwards: {} regras ({} ativas)", len(rules), enabled)

    # ------------------------------------------------------------------
    # VPN status — remote user sessions + site-to-site tunnels
    # ------------------------------------------------------------------

    def _collect_vpn_status(self) -> None:
        """
        Coleta status de VPN de todas as fontes disponíveis, em ordem de prioridade:
          1. /stat/remoteuservpn  — sessões de usuário remoto (OpenVPN/L2TP)
          2. /stat/ipsecvpn       — túneis IPSec site-to-site (legacy v1, cookie auth)
          3. system-log VPN       — eventos de conexão/desconexão de túneis (firmware 8.x+)
          4. /stat/device         — campos VPN embarcados no gateway (fallback final)
        """
        ts = datetime.utcnow()
        records: List[Dict] = []

        # ── 1. Sessões de usuário remoto ──────────────────────────────
        sessions = self._api.get_vpn_clients()
        for s in sessions:
            name = (
                s.get("name") or s.get("username")
                or s.get("real_ip") or "Remote User"
            )
            records.append({
                "tunnel_name": name,
                "status":      "running",
                "remote_ip":   s.get("real_ip") or s.get("remote_ip"),
                "uptime":      s.get("uptime") or s.get("connected_at"),
            })
        if sessions:
            logger.debug("VPN: {} sessões de usuário remoto", len(sessions))

        # ── 2. Túneis site-to-site — Integrations API (com uptime real) ──────
        # Endpoint oficial Network API 10.3.58: GET /v1/sites/{siteId}/vpn/site-to-site-tunnels
        # Retorna campos: name, status (CONNECTED/DISCONNECTED), uptimeSec, remoteIp, wanId
        integ_tunnels_raw = self._api.get_site_to_site_tunnels_integrations()
        # Lista de nomes de túneis CONFIGURADOS (fonte estável — não depende de
        # histórico de eventos do syslog). Usada mais abaixo como registro
        # autoritativo de quais túneis precisam de uma linha a cada ciclo, mesmo
        # quando não há evento novo de connect/disconnect na janela do syslog —
        # bug corrigido em 2026-09-04 (ALARES-DC ficou 23 dias sem nenhuma linha
        # gravada em vpn_status porque nenhum evento dele aparecia mais na janela).
        configured_tunnel_names = {
            t.get("name") for t in (integ_tunnels_raw or []) if t.get("name")
        }
        integ_tunnels = integ_tunnels_raw
        # Esta versão do endpoint retorna apenas configuração (sem status/uptimeSec).
        # Só usar os dados se houver campos de status reais — caso contrário cair
        # no fallback de syslog que é mais preciso para esta versão do firmware.
        if integ_tunnels is not None and not any(
            t.get("status") or t.get("uptimeSec") or t.get("remoteIp")
            for t in integ_tunnels
        ):
            logger.debug(
                "VPN: integrations API retornou apenas configuração (sem status) "
                "— usando syslog heurística"
            )
            integ_tunnels = None
        if integ_tunnels is not None:
            for t in integ_tunnels:
                raw_status = str(t.get("status") or "").upper()
                running = raw_status in ("CONNECTED", "UP", "ACTIVE")
                uptime_val = t.get("uptimeSec") or t.get("uptime")
                try:
                    uptime_sec: Optional[int] = int(uptime_val) if uptime_val is not None else None
                except (TypeError, ValueError):
                    uptime_sec = None
                records.append({
                    "tunnel_name": t.get("name") or t.get("id") or "VPN Tunnel",
                    "status":      "running" if running else "down",
                    "remote_ip":   t.get("remoteIp") or t.get("remote_ip"),
                    "uptime":      uptime_sec,
                    "source":      "integrations_api",
                })
            logger.info(
                "VPN: {} túneis via Integrations API /vpn/site-to-site-tunnels",
                len(integ_tunnels),
            )

        # ── 2b. Estado REAL dos túneis — v2 /vpn/connections ─────────────
        # Fonte autoritativa (a mesma da tela de VPN do UniFi). Antes dela o
        # status era DEDUZIDO (idade de evento no syslog / WAN do túnel ok) e
        # marcava ALARES-DC como "running" com o túnel DISCONNECTED — bug
        # corrigido em 2026-12-01. As heurísticas abaixo ficam só de fallback.
        got_real_conn = False
        if integ_tunnels is None:
            conns = self._api.get_vpn_connections()
            if conns:
                nets = self._api.get_site_vpn_networks()
                if nets:
                    self._vpn_net_map = {
                        n["_id"]: {"name": n.get("name"), "peer": n.get("ipsec_peer_ip")}
                        for n in nets if n.get("_id")
                    }
                net_map: Dict[str, Dict] = getattr(self, "_vpn_net_map", {}) or {}
                now_s = int(time.time())
                for c in conns:
                    meta = net_map.get(c.get("network_id") or "", {})
                    up = str(c.get("status") or "").upper() == "CONNECTED"
                    assoc = c.get("assoc_time")
                    try:
                        uptime_c: Optional[int] = (
                            max(0, now_s - int(assoc)) if up and assoc else None
                        )
                    except (TypeError, ValueError):
                        uptime_c = None
                    records.append({
                        "tunnel_name": meta.get("name") or c.get("network_id") or "VPN Tunnel",
                        "status":      "running" if up else "down",
                        "remote_ip":   c.get("remote_ip") or meta.get("peer"),
                        "uptime":      uptime_c,
                        "source":      "vpn_connections",
                    })
                got_real_conn = True
                logger.info(
                    "VPN: {}/{} túneis conectados via v2 /vpn/connections (estado real)",
                    sum(1 for r in records if r.get("source") == "vpn_connections"
                        and r["status"] == "running"),
                    len(conns),
                )

        # ── 3. Túneis site-to-site — legado (/stat/ipsecvpn) ──────────────
        # Só consulta se a Integrations API não retornou dados (firmware antigo)
        got_legacy_s2s = False
        if integ_tunnels is None and not got_real_conn:
            s2s_list = self._api.get_site_to_site_vpn()
            for t in s2s_list:
                raw_status = str(t.get("status") or "").upper()
                if raw_status in ("CONNECTED", "UP", "ACTIVE"):
                    running = True
                elif raw_status in ("DISCONNECTED", "DOWN", "INACTIVE"):
                    running = False
                else:
                    running = bool(
                        t.get("running") or t.get("is_up") or t.get("established")
                    )
                uptime_val = t.get("uptime") or t.get("uptimeSec")
                try:
                    uptime_sec = int(uptime_val) if uptime_val is not None else None
                except (TypeError, ValueError):
                    uptime_sec = None
                tname = (
                    t.get("name") or t.get("_id")
                    or t.get("remoteHost") or t.get("remote_gateway") or "IPSec"
                )
                remote = (
                    t.get("remoteHost") or t.get("remote_gateway")
                    or t.get("peer_ip") or t.get("remote_host")
                )
                records.append({
                    "tunnel_name": tname,
                    "status":      "running" if running else "down",
                    "remote_ip":   remote,
                    "uptime":      uptime_sec,
                    "source":      "ipsecvpn",
                })
            if s2s_list:
                got_legacy_s2s = True
                logger.info("VPN: {} túneis site-to-site via /stat/ipsecvpn", len(s2s_list))

        # ── 4. System-log VPN + /stat/health (fallback final) ────────────────
        # Usado apenas quando nem a Integrations API nem /stat/ipsecvpn retornaram dados.
        # Formato dos eventos (Network 10.3.58 / firmware 5.0.16):
        #   event: "VPN_SITE_TO_SITE_CONNECTED" | "VPN_SITE_TO_SITE_DISCONNECTED"
        #   parameters.NETWORK.name  → nome do túnel (ex: "VIVO-DC")
        #   parameters.REMOTE_IP.name → IP remoto
        #   parameters.WAN_ID.name   → interface WAN usada
        #
        # O syslog só armazena eventos não-reconhecidos (status=NEW). Eventos
        # de reconexão são purgados rapidamente → não refletem estado ATUAL.
        # Por isso usamos o syslog apenas para descobrir nomes/IPs dos túneis
        # e o /stat/health para confirmar o estado operacional corrente.
        if integ_tunnels is None and not got_legacy_s2s and not got_real_conn:
            import time as _time

            # Status real do WAN (coletado neste mesmo ciclo, antes da VPN) — usado
            # abaixo para confirmar o estado operacional corrente do túnel, como já
            # dizia o comentário acima. Sem isso, a heurística de idade do syslog
            # assumia "reconectado" só por ter passado tempo desde o DISCONNECTED,
            # mesmo com o link físico (ex: WAN2/Alares) comprovadamente caído —
            # bug crítico corrigido em 2026-07-17.
            _WAN_ID_TO_IFACE = {"WAN1": "WAN", "WAN": "WAN", "WAN2": "WAN2"}
            wan_status_df = self._db.get_latest_wan_status()
            wan_status_map: Dict[str, str] = {}
            if not wan_status_df.empty:
                for _, wrow in wan_status_df.iterrows():
                    wan_status_map[wrow["interface"]] = str(wrow.get("status", "")).lower()
            vpn_events = self._api.get_vpn_syslog_events(page_size=200)

            # Extrair metadados dos túneis (nome, IP remoto, WAN) do syslog
            tunnel_meta: Dict[str, Dict] = {}
            for ev in vpn_events:
                params  = ev.get("parameters") or {}
                network = params.get("NETWORK") or {}
                tname   = network.get("name")
                if not tname:
                    continue
                if tname not in tunnel_meta:
                    tunnel_meta[tname] = {
                        "remote_ip": (params.get("REMOTE_IP") or {}).get("name"),
                        "wan":       (params.get("WAN_ID")    or {}).get("name"),
                        "vpn_type":  network.get("vpn_type", "ipsec-vpn"),
                    }

            # ── Mapa persistido tunnel_name → WAN, aprendido de eventos passados ──
            # O system-log do UDM-Pro guarda só uma janela curta/rotativa de eventos
            # (confirmado ao vivo em 2026-09-04: categoria VPN só tinha 7 eventos,
            # todos de VIVO-DC, nenhum de ALARES-DC — mesmo a janela cobrindo de
            # 21/07 até hoje, o último DISCONNECTED de ALARES-DC em 12/08 já não
            # está mais lá). Sem isso, um túnel "quieto" (sem novo connect/disconnect)
            # simplesmente sumia de tunnel_meta e nenhuma linha nova era gravada pra
            # ele — nunca mais, mesmo que o WAN por trás dele volte a ficar saudável.
            # Bug real corrigido aqui: ALARES-DC ficou 23 dias sem nenhuma linha em
            # vpn_status, com o alerta crítico preso sem confirmação nem resolução.
            import json as _json
            try:
                wan_map: Dict[str, str] = _json.loads(
                    self._db.get_state("vpn_tunnel_wan_map") or "{}"
                )
            except (ValueError, TypeError):
                wan_map = {}
            for _tname, _meta in tunnel_meta.items():
                if _meta.get("wan"):
                    wan_map[_tname] = _meta["wan"]

            # Túneis configurados (Integrations API) sem evento na janela do syslog:
            # ainda precisam de uma linha a cada ciclo — avaliados abaixo só pelo
            # status do WAN (persistido ou aprendido agora), nunca pela heurística
            # de idade de evento (não existe idade quando não há evento nenhum).
            for _tname in configured_tunnel_names:
                if _tname not in tunnel_meta:
                    tunnel_meta[_tname] = {
                        "remote_ip":       None,
                        "wan":             wan_map.get(_tname),
                        "vpn_type":        "ipsec-vpn",
                        "no_recent_event": True,
                    }

            self._db.upsert_state("vpn_tunnel_wan_map", _json.dumps(wan_map))

            if tunnel_meta:
                from datetime import datetime as _dt

                def _parse_ts(ev: Dict) -> float:
                    raw = ev.get("time") or ev.get("timestamp")
                    if raw:
                        try:
                            ts = float(raw)
                            return ts / 1000 if ts > 4_102_444_800 else ts
                        except (ValueError, TypeError):
                            pass
                    raw = ev.get("datetime") or ev.get("date")
                    if raw:
                        try:
                            return _dt.fromisoformat(
                                str(raw).replace("Z", "+00:00")
                            ).timestamp()
                        except (ValueError, TypeError):
                            pass
                    return 0.0

                # Agrupar eventos por túnel: timestamp + tipo do evento mais recente.
                # É crítico rastrear o tipo porque:
                #   - Eventos DISCONNECTED ficam no syslog (não auto-acknowledged)
                #   - Eventos CONNECTED são purgados rapidamente pelo firmware
                # Portanto o evento mais recente pode ser DISCONNECTED mesmo que o
                # túnel já tenha reconectado. Mas se o mais recente FOR CONNECTED,
                # é prova positiva de que está online.
                tunnel_latest_ts:  Dict[str, float] = {}
                tunnel_latest_ev:  Dict[str, str]   = {}
                for ev in vpn_events:
                    params  = ev.get("parameters") or {}
                    network = params.get("NETWORK") or {}
                    tname   = network.get("name")
                    if not tname:
                        continue
                    ev_ts = _parse_ts(ev)
                    if ev_ts > tunnel_latest_ts.get(tname, 0.0):
                        tunnel_latest_ts[tname] = ev_ts
                        tunnel_latest_ev[tname] = str(
                            ev.get("event") or ev.get("key") or ""
                        ).upper()

                now_ts = _time.time()
                online_count = 0
                for tname, meta in tunnel_meta.items():
                    if meta.get("no_recent_event"):
                        # Sem NENHUM evento de connect/disconnect na janela do syslog
                        # — a heurística de idade não se aplica (não há idade). Único
                        # sinal confiável que resta: o status do WAN que sustenta o
                        # túnel (persistido em wan_map, ou 'unknown' se ainda não foi
                        # aprendido). Nunca assume "online" sem essa confirmação
                        # positiva — foi exatamente a falta disso que travou o
                        # alerta de ALARES-DC por 23 dias.
                        wan_iface = _WAN_ID_TO_IFACE.get((meta.get("wan") or "").upper())
                        wan_state = wan_status_map.get(wan_iface) if wan_iface else None
                        if wan_state == "ok":
                            vpn_ok, uptime_est, src = True, None, "wan_fallback_no_syslog"
                        elif wan_state == "down":
                            vpn_ok, uptime_est, src = False, None, "wan_fallback_no_syslog"
                        else:
                            vpn_ok, uptime_est, src = False, None, "wan_fallback_unknown"
                        logger.info(
                            "VPN: túnel '{}' sem evento no syslog (janela curta do "
                            "UDM-Pro) — status do WAN '{}'={} → {}",
                            tname, meta.get("wan") or "?", wan_state,
                            "online" if vpn_ok else "offline",
                        )
                        records.append({
                            "tunnel_name": tname,
                            "status":      "running" if vpn_ok else "down",
                            "remote_ip":   meta["remote_ip"],
                            "uptime":      uptime_est,
                            "source":      src,
                        })
                        if vpn_ok:
                            online_count += 1
                        continue

                    latest_ts = tunnel_latest_ts.get(tname, 0.0)
                    latest_ev = tunnel_latest_ev.get(tname, "")
                    age_sec   = (now_ts - latest_ts) if latest_ts else 0.0
                    age_hours = age_sec / 3600

                    # ATENÇÃO: "CONNECTED" é substring de "DISCONNECTED",
                    # então is_disconnected deve ser avaliado primeiro.
                    is_disconnected = "DISCONNECTED" in latest_ev
                    is_connected    = not is_disconnected and "CONNECTED" in latest_ev

                    if is_connected:
                        # Prova positiva: evento CONNECTED ainda no syslog → online
                        vpn_ok     = True
                        uptime_est = int(age_sec) if age_sec > 0 else None
                    elif is_disconnected:
                        # Evento DISCONNECTED presente. Se muito recente (<30 min): assume
                        # ainda offline (reconexão em andamento). Se mais antigo (>30 min):
                        # firmware já teria registrado o CONNECTED se o túnel não tivesse
                        # reconectado, então assume online. Threshold conservador era 2h,
                        # reduzido para 30 min: IPSec retenta a cada poucos minutos,
                        # então 30 min sem reconexão é falha real, não transiente.
                        vpn_ok     = age_hours > 0.5
                        uptime_est = int(age_sec) if vpn_ok and age_sec > 0 else None
                    else:
                        # Evento de tipo desconhecido: mesma heurística de tempo
                        vpn_ok     = age_hours > 0.5
                        uptime_est = int(age_sec) if vpn_ok and age_sec > 0 else None

                    # ── Confirmação via /stat/health (estado operacional corrente) ──
                    # Se o WAN usado por este túnel está confirmadamente caído, o túnel
                    # não pode estar rodando — não importa a idade do evento de syslog.
                    wan_iface = _WAN_ID_TO_IFACE.get((meta.get("wan") or "").upper())
                    if wan_iface and wan_status_map.get(wan_iface) == "down":
                        if vpn_ok:
                            logger.info(
                                "VPN: túnel '{}' — heurística de syslog indicava online, "
                                "mas WAN {} está confirmadamente down → forçando offline",
                                tname, wan_iface,
                            )
                        vpn_ok     = False
                        uptime_est = None

                    records.append({
                        "tunnel_name": tname,
                        "status":      "running" if vpn_ok else "down",
                        "remote_ip":   meta["remote_ip"],
                        "uptime":      uptime_est,
                        "source":      "syslog_heuristic",
                    })
                    if vpn_ok:
                        online_count += 1
                    logger.info(
                        "VPN: túnel '{}' — último evento '{}' {:.1f}h atrás → {} (uptime est. {}s)",
                        tname,
                        latest_ev or "?",
                        age_hours,
                        "online" if vpn_ok else "offline",
                        uptime_est,
                    )

                logger.info(
                    "VPN: {}/{} túneis online via syslog heurística",
                    online_count, len(tunnel_meta),
                )

        # ── 4. Dados de VPN embarcados no device (gateway) ────────────
        if not records:
            devices = self._api.get_devices()
            for dev in devices:
                dev_name = dev.get("name") or dev.get("mac")
                # Logar todas as chaves VPN/IPSec para diagnóstico
                vpn_keys_found = [
                    k for k in dev.keys()
                    if "vpn" in k.lower() or "ipsec" in k.lower()
                ]
                if vpn_keys_found:
                    logger.debug("VPN: device '{}' tem chaves: {}", dev_name, vpn_keys_found)
                for vpn_key in (
                    "vpn_link_table", "ipsec_link_table",
                    "vpn_table",       "ipsec_table",
                    "vpn_peer_table",  "ipsec_peer_table",
                ):
                    vpn_data = dev.get(vpn_key)
                    if not isinstance(vpn_data, list) or not vpn_data:
                        continue
                    logger.info(
                        "VPN: device '{}' → campo '{}' com {} entradas",
                        dev_name, vpn_key, len(vpn_data),
                    )
                    for t in vpn_data:
                        running = bool(
                            t.get("running") or t.get("established")
                            or t.get("connected") or t.get("is_up")
                        )
                        uptime_val2 = t.get("uptime")
                        try:
                            uptime_sec2: Optional[int] = (
                                int(uptime_val2) if uptime_val2 is not None else None
                            )
                        except (TypeError, ValueError):
                            uptime_sec2 = None
                        records.append({
                            "tunnel_name": (
                                t.get("name") or t.get("peer_name")
                                or t.get("remote_gateway") or "VPN Tunnel"
                            ),
                            "status":    "running" if running else "down",
                            "remote_ip": t.get("remote_gateway") or t.get("peer_ip"),
                            "uptime":    uptime_sec2,
                            "source":    "device_stat",
                        })
                    break

        if records:
            running_count = sum(1 for r in records if r["status"] == "running")
            self._db.insert_vpn_statuses(records, ts)
            logger.info("VPN: {}/{} túneis/sessões online", running_count, len(records))
        else:
            logger.warning("VPN: nenhum dado encontrado em nenhuma fonte")

    # ------------------------------------------------------------------
    # Alert generation — roda ao final de cada ciclo
    # ------------------------------------------------------------------

    def _trigger_speedtest(self) -> None:
        """Solicita ao UDM-Pro que execute um speedtest via API legada."""
        try:
            resp = self._api._request("POST", "/cmd/devmgr", json={"cmd": "speedtest"})
            logger.info("Speedtest solicitado: {}", resp)
        except Exception as exc:
            logger.debug("Falha ao solicitar speedtest (não crítico): {}", exc)

    def _schedule_speedtest_if_stale(self) -> None:
        """Se o speedtest não foi executado nos últimos 7 dias, agenda um em 5 minutos."""
        try:
            last = self._db.get_latest_speedtest()
            if not last or not last.get("timestamp"):
                schedule.every(5).minutes.do(self._trigger_speedtest).tag("speedtest_once")
                return
            age_days = (datetime.utcnow() - last["timestamp"]).days
            if age_days >= 7:
                schedule.every(5).minutes.do(self._trigger_speedtest).tag("speedtest_once")
                logger.info("Speedtest agendado para 5min (último há {} dias)", age_days)
        except Exception as exc:
            logger.debug("Erro ao verificar speedtest: {}", exc)

    def _check_and_generate_alerts(self) -> None:
        """Compara o estado atual com os dados do DB e gera/resolve alertas."""
        # Cada checagem isolada: antes, um único try engolia a exceção em nível
        # DEBUG — se a checagem de VPN quebrasse, as de WAN/segurança/saúde do
        # coletor simplesmente não rodavam, sem nenhum rastro no log.
        for check in (
            self._check_vpn_alerts,
            self._check_wan_alerts,
            self._check_failover_alerts,
            self._check_security_alerts,
            self._check_performance_alerts,
            self._check_packet_loss_alerts,
            self._check_wan_loss_alerts,
            self._check_collector_health,
            self._check_netflow,
        ):
            try:
                check()
            except Exception as exc:
                logger.exception("Falha na checagem de alertas {}: {}", check.__name__, exc)

    def _check_performance_alerts(self) -> None:
        """
        Queda de performance na experiência Wi-Fi (não confundir com link down).
        Usa o satisfaction score (0-100) que o próprio UniFi calcula a partir de
        retries, latência do ar e taxa de erro — média das últimas 3 leituras
        (~3min) para não reagir a um blip isolado.
        """
        ap_df = self._db.get_latest_ap_stats()
        if ap_df.empty:
            return
        for _, row in ap_df.iterrows():
            if row.get("device_role") != "access_point":
                continue
            mac  = row.get("mac")
            name = row.get("name") or mac
            key  = f"perf:ap_satisfaction:{mac}"
            avg_sat = self._db.get_recent_ap_satisfaction(mac, samples=3)
            if avg_sat is None:
                continue
            if avg_sat < 70:
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "critical",
                    category     = "performance",
                    title        = f"Queda de performance Wi-Fi — {name} ({avg_sat:.0f}/100)",
                    message      = (
                        f"Satisfaction score médio de {name} caiu para {avg_sat:.0f}/100 "
                        "nas últimas leituras (interferência, congestionamento ou retries altos)."
                    ),
                    entity       = mac,
                    entity_label = name,
                )
            elif avg_sat < 85:
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "warning",
                    category     = "performance",
                    title        = f"Performance Wi-Fi degradada — {name} ({avg_sat:.0f}/100)",
                    message      = (
                        f"Satisfaction score médio de {name} está em {avg_sat:.0f}/100 "
                        "— abaixo do normal. Monitorar."
                    ),
                    entity       = mac,
                    entity_label = name,
                )
            else:
                self._db.resolve_alert(key)

    def _check_vpn_alerts(self) -> None:
        vpn_df = self._db.get_vpn_status()
        if vpn_df.empty:
            return
        # Túnel que sumiu do UDM (renomeado/removido): fecha o alerta dele em
        # silêncio — "RESOLVIDO" no Telegram seria falso, o túnel não voltou.
        self._db.resolve_stale_alerts_by_prefix(
            "vpn:", {f"vpn:{n}" for n in vpn_df["tunnel_name"].dropna()}, notify=False,
        )
        for _, row in vpn_df.iterrows():
            name       = row.get("tunnel_name") or "VPN"
            is_running = str(row.get("status", "")).lower() == "running"
            key        = f"vpn:{name}"
            if not is_running:
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "critical",
                    category     = "vpn",
                    title        = f"VPN {name} — Desconectada",
                    message      = (
                        f"Túnel IPSec '{name}' está offline. "
                        f"IP remoto: {row.get('remote_ip') or '?'}. "
                        f"Verifique conectividade do link de saída."
                    ),
                    entity       = f"vpn_tunnel:{name}",
                    entity_label = name,
                )
            else:
                self._db.resolve_alert(key)

    # ------------------------------------------------------------------
    # Eventos de link (failover / quedas) — system-log INTERNET_AND_WAN
    # ------------------------------------------------------------------

    _WAN_EVENTS_STATE_KEY = "wan_events_last_ms"
    _WAN_EVENTS_BACKFILL_DAYS = 60
    # Nomenclatura do UDM nos eventos (WAN1/WAN2) → interface usada em wan_status
    _WAN_ID_TO_IFACE = {"WAN1": "WAN", "WAN2": "WAN2"}

    def _collect_wan_events(self) -> None:
        """
        Ingere eventos INTERNET_AND_WAN do system-log (queda, restauração,
        failover/retorno, perda de pacotes). Cursor em collection_state com 10 min
        de sobreposição; dedupe pelo id do evento. Primeira execução: 60 dias.
        """
        import re as _re
        now_ms = int(time.time() * 1000)
        raw = self._db.get_state(self._WAN_EVENTS_STATE_KEY)
        try:
            frm = int(raw) - 10 * 60_000 if raw else now_ms - self._WAN_EVENTS_BACKFILL_DAYS * 86_400_000
        except ValueError:
            frm = now_ms - self._WAN_EVENTS_BACKFILL_DAYS * 86_400_000

        def _param(e: Dict, k: str) -> Optional[str]:
            v = (e.get("parameters") or {}).get(k)
            return (v.get("name") or v.get("id")) if isinstance(v, dict) else v

        def _secs(txt: Optional[str]) -> Optional[int]:
            if not txt:
                return None
            parts = _re.findall(r"(\d+)\s*([dhms])", str(txt))
            return sum(int(n) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[u] for n, u in parts) if parts else None

        events: List[Dict] = []
        for page in range(1, 30):
            batch, _ = self._api.get_system_log(
                categories=["INTERNET_AND_WAN"], page_size=200, page_num=page,
                ts_from=frm, ts_to=now_ms,
            )
            events += batch or []
            if not batch or len(batch) < 200:
                break

        records, max_ts = [], int(raw) if raw and raw.isdigit() else 0
        for e in events:
            if not e.get("id") or not e.get("timestamp"):
                continue
            ts_ms = int(e["timestamp"])
            max_ts = max(max_ts, ts_ms)
            cnt = _param(e, "COUNT")
            records.append({
                "id":              str(e["id"]),
                "timestamp":       datetime.utcfromtimestamp(ts_ms / 1000),
                "key":             _re.sub(r"_\d+$", "", e.get("key") or e.get("event") or ""),
                "wan_id":          _param(e, "WAN_ID"),
                "wan_name":        _param(e, "WAN_NAME"),
                "isp_name":        _param(e, "ISP_NAME"),
                "subnet":          _param(e, "WAN_SUBNET"),
                "duration_s":      _secs(_param(e, "DURATION")),
                "count":           int(cnt) if cnt and str(cnt).isdigit() else None,
                "failover_wan_id": _param(e, "FAILOVER_WAN_ID"),
                "severity":        e.get("severity"),
            })
        inserted = self._db.insert_wan_events(records)
        if max_ts:
            self._db.upsert_state(self._WAN_EVENTS_STATE_KEY, str(max_ts))
        if inserted:
            logger.info("Eventos de link (INTERNET_AND_WAN): {} novos de {} recebidos", inserted, len(records))

    def _check_failover_alerts(self) -> None:
        """
        wan:failover:<iface> (crítico) — link principal caiu e o tráfego está no
        reserva. Estado vem do último evento FAILED_OVER/RETURNED/RESTORED do link;
        como eventos de retorno às vezes faltam (visto em 13-15/11), também
        considera retornado se o wan_status ao vivo do link estiver ok com
        disponibilidade ≥99% nas leituras dos últimos 5 min posteriores ao failover.
        Acima de 15 min no reserva, a mensagem passa a indicar modem travado.

        wan:flapping:<iface> (warning) — ≥3 incidentes de queda em 30 min.
        Eventos do mesmo incidente (FAILED_TEMPORARY + FAILED_OVER_TEMPORARY no
        mesmo segundo) são agrupados em janelas de 60s para não contar em dobro.
        """
        ev = self._db.get_wan_events(hours=24 * 7)
        now = datetime.utcnow()
        live = self._db.get_latest_wan_status()
        live_by_iface = {r["interface"]: r for _, r in live.iterrows()} if not live.empty else {}

        state_keys = {"NETWORK_FAILED_OVER_TO_BACKUP_WAN", "NETWORK_RETURNED_FROM_BACKUP_WAN",
                      "NETWORK_WAN_RESTORED"}
        active_failover, active_flap = set(), set()

        if not ev.empty:
            for wan_id, grp in ev.groupby("wan_id"):
                iface = self._WAN_ID_TO_IFACE.get(wan_id, wan_id)
                isp = (grp["isp_name"].dropna().iloc[-1] if grp["isp_name"].notna().any() else iface)
                entity, label = f"wan_iface:{iface}", f"WAN {iface}"

                # ── failover em curso?
                st = grp[grp["key"].isin(state_keys)]
                if not st.empty and st.iloc[-1]["key"] == "NETWORK_FAILED_OVER_TO_BACKUP_WAN":
                    since = st.iloc[-1]["timestamp"]
                    backup_id = st.iloc[-1]["failover_wan_id"]
                    backup_isp = (ev[ev["wan_id"] == backup_id]["isp_name"].dropna().iloc[-1]
                                  if backup_id and ev[ev["wan_id"] == backup_id]["isp_name"].notna().any()
                                  else (backup_id or "reserva"))
                    if not self._primary_recovered_live(iface, since, live_by_iface):
                        mins = int((now - since).total_seconds() // 60)
                        key = f"wan:failover:{iface}"
                        active_failover.add(key)
                        modem = self._probe_modem(iface)
                        if modem is False:
                            diag = (f" Diagnóstico: o modem {isp} NÃO responde na rede local → modem "
                                    f"travado/desligado. Ação: reiniciar o modem {isp}.")
                        elif modem is True:
                            diag = (f" Diagnóstico: o modem {isp} responde na rede local → o problema está "
                                    f"na operadora (sinal/fibra/rota). Reiniciar o modem provavelmente não "
                                    f"resolve; abra chamado na {isp}.")
                        else:
                            diag = ""
                        if mins >= 15:
                            msg = (f"{isp} fora há {mins} min; tráfego no {backup_isp}. Queda prolongada."
                                   + (diag or f" Provável modem {isp} travado ou sem sinal: verifique as "
                                             f"luzes e reinicie-o; se não voltar, abra chamado na operadora."))
                        else:
                            msg = f"{isp} caiu há {mins} min; o UDM passou o tráfego para o {backup_isp}." + diag
                        self._db.upsert_alert(
                            key, "critical", "wan",
                            f"Failover: {isp} fora — rodando no {backup_isp}", msg,
                            entity=entity, entity_label=label,
                        )

                # ── instabilidade (flapping) nos últimos 30 min
                fails = grp[grp["key"].isin({
                    "NETWORK_WAN_FAILED", "NETWORK_WAN_FAILED_TEMPORARY",
                    "NETWORK_FAILED_OVER_TO_BACKUP_WAN", "NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY",
                }) & (grp["timestamp"] >= now - pd.Timedelta(minutes=30))]["timestamp"].sort_values()
                incidents, last = 0, None
                for ts in fails:
                    if last is None or (ts - last).total_seconds() > 60:
                        incidents += 1
                    last = ts
                if incidents >= 3:
                    key = f"wan:flapping:{iface}"
                    active_flap.add(key)
                    self._db.upsert_alert(
                        key, "warning", "wan",
                        f"Link instável: {isp} ({incidents} quedas em 30 min)",
                        f"{isp} caiu {incidents} vezes nos últimos 30 min. Cada troca de link derruba "
                        f"chamadas, VPN e downloads em andamento. Se continuar, reinicie o modem {isp} "
                        f"ou acione a operadora.",
                        entity=entity, entity_label=label,
                    )

        self._db.resolve_stale_alerts_by_prefix("wan:failover:", active_failover)
        self._db.resolve_stale_alerts_by_prefix("wan:flapping:", active_flap)

    def _probe_modem(self, iface: str) -> Optional[bool]:
        """
        Ping no IP local do modem da interface (MODEM_IPS no .env, ex:
        "WAN=192.168.15.1"). True = responde, False = não responde, None = não
        configurado/sem como testar. Separa "modem travado" (reiniciar resolve)
        de "operadora fora" (reiniciar não adianta). Só é chamado com failover
        ativo — custo ~2 s nesse caso, zero no dia a dia.
        """
        import os
        import subprocess
        mapping = dict(
            item.split("=", 1) for item in os.getenv("MODEM_IPS", "").replace(" ", "").split(",")
            if "=" in item
        )
        ip = mapping.get(iface)
        if not ip:
            return None
        try:
            r = subprocess.run(["ping", "-c", "2", "-W", "1", ip],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=6)
            return r.returncode == 0
        except Exception as exc:
            logger.warning("Ping no modem {} ({}) falhou: {}", iface, ip, exc)
            return None

    def _primary_recovered_live(self, iface: str, since: datetime, live_by_iface: Dict) -> bool:
        """True se o wan_status ao vivo mostra o link ok/≥99% há ≥5 min, depois do failover."""
        row = live_by_iface.get(iface)
        if row is None or row.get("status") != "ok":
            return False
        avail = row.get("availability")
        if avail is not None and not pd.isna(avail) and float(avail) < 99:
            return False
        recent = self._db.get_wan_status_since(iface, max(since, datetime.utcnow() - pd.Timedelta(minutes=5)))
        return (not recent.empty
                and (recent["timestamp"].min() <= datetime.utcnow() - pd.Timedelta(minutes=4))
                and (recent["status"] == "ok").all())

    def _check_wan_alerts(self) -> None:
        wan_df = self._db.get_latest_wan_status()
        if wan_df.empty:
            return
        baselines = self._db.get_wan_latency_baseline()
        now = datetime.utcnow()
        for _, row in wan_df.iterrows():
            iface      = row.get("interface") or "WAN"
            key        = f"wan:{iface}"
            lat_key    = f"wan:latency:{iface}"
            qual_key   = f"wan:quality:{iface}"
            stale_key  = f"wan:stale:{iface}"
            wan_entity = f"wan_iface:{iface}"

            # ── Watchdog de frescor por interface ──────────────────────────
            # O heartbeat geral do collector (_check_collector_health) só detecta o
            # ciclo INTEIRO travar. Ele não pega o caso de UMA interface específica
            # parar de ser atualizada silenciosamente (ex: a health API para de
            # devolver o subsistema daquela interface, mas o resto do ciclo segue
            # normal). Sem isso, um status "ok" antigo seria tratado como atual pra
            # sempre. Limiar: 5min = ~5 ciclos de coleta (POLL_INTERVAL_SECONDS=60s).
            ts = row.get("timestamp")
            age_min = None
            if ts is not None:
                try:
                    ts_dt = ts.to_pydatetime() if hasattr(ts, "to_pydatetime") else ts
                    age_min = (now - ts_dt).total_seconds() / 60
                except Exception:
                    age_min = None
            if age_min is not None and age_min > 5:
                self._db.upsert_alert(
                    source_key   = stale_key,
                    severity     = "critical",
                    category     = "wan",
                    title        = f"Dados de {iface} desatualizados há {int(age_min)}min",
                    message      = (
                        f"A interface {iface} não recebe atualização de status há "
                        f"{int(age_min)}min, mesmo com o collector rodando. O último status "
                        "conhecido pode não refletir o estado real do link — verifique a "
                        "resposta da health API para esta interface."
                    ),
                    entity       = wan_entity,
                    entity_label = iface,
                )
                continue  # não confiar em status/latência desatualizados abaixo
            self._db.resolve_alert(stale_key)

            is_ok = str(row.get("status", "")).lower() == "ok"
            if not is_ok:
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "critical",
                    category     = "wan",
                    title        = f"Link {iface} — Offline",
                    message      = (
                        f"Interface {iface} está sem conectividade. "
                        f"IP: {row.get('wan_ip') or 'desconhecido'}."
                    ),
                    entity       = wan_entity,
                    entity_label = iface,
                )
                self._db.resolve_alert(lat_key)
                self._db.resolve_alert(qual_key)
            else:
                self._db.resolve_alert(key)
                # Detectar degradação de latência em relação ao baseline histórico
                current_lat  = row.get("latency_ms")
                baseline_lat = baselines.get(iface)
                if current_lat and baseline_lat and baseline_lat > 0:
                    ratio = current_lat / baseline_lat
                    if ratio >= 3.0:
                        self._db.upsert_alert(
                            source_key   = lat_key,
                            severity     = "critical",
                            category     = "wan",
                            title        = f"Latência {iface} crítica — {int(current_lat)}ms ({ratio:.1f}× baseline)",
                            message      = (
                                f"Latência {int(current_lat)}ms está {ratio:.1f}× acima do "
                                f"baseline histórico ({baseline_lat:.0f}ms). Possível degradação de link."
                            ),
                            entity       = wan_entity,
                            entity_label = iface,
                        )
                    elif ratio >= 1.5:
                        self._db.upsert_alert(
                            source_key   = lat_key,
                            severity     = "warning",
                            category     = "wan",
                            title        = f"Latência {iface} elevada — {int(current_lat)}ms ({ratio:.1f}× baseline)",
                            message      = (
                                f"Latência {int(current_lat)}ms está {ratio:.1f}× acima do "
                                f"baseline ({baseline_lat:.0f}ms). Monitorar estabilidade do link."
                            ),
                            entity       = wan_entity,
                            entity_label = iface,
                        )
                    else:
                        self._db.resolve_alert(lat_key)
                else:
                    self._db.resolve_alert(lat_key)

                # ── Qualidade do link (% de disponibilidade das sondas de ping) ──────
                # Sinal diferente de status up/down: um link pode aparecer "ok" (uptime
                # presente) e ainda assim estar perdendo pacote de forma real — foi
                # assim que o WAN2/Alares apareceu "ok" com só 93,5% de disponibilidade
                # (achado de 2026-09-04). A janela já vem agregada por horas pela própria
                # API do UniFi, então uma leitura abaixo do limiar já reflete instabilidade
                # sustentada, não um blip de uma sonda isolada — não precisa de média
                # de N leituras como o satisfaction score de Wi-Fi.
                avail = row.get("availability")
                if avail is not None:
                    if avail < 95.0:
                        self._db.upsert_alert(
                            source_key   = qual_key,
                            severity     = "critical",
                            category     = "wan",
                            title        = f"Qualidade {iface} crítica — {avail:.1f}% de disponibilidade",
                            message      = (
                                f"As sondas de ping de {iface} só tiveram sucesso em {avail:.1f}% "
                                "da janela de monitoramento — perda de pacote real, mesmo com o "
                                "link classificado como 'ok'. Possível instabilidade/flapping."
                            ),
                            entity       = wan_entity,
                            entity_label = iface,
                        )
                    elif avail < 99.0:
                        self._db.upsert_alert(
                            source_key   = qual_key,
                            severity     = "warning",
                            category     = "wan",
                            title        = f"Qualidade {iface} degradada — {avail:.1f}% de disponibilidade",
                            message      = (
                                f"As sondas de ping de {iface} tiveram {avail:.1f}% de sucesso na "
                                "janela de monitoramento — alguma perda de pacote. Monitorar."
                            ),
                            entity       = wan_entity,
                            entity_label = iface,
                        )
                    else:
                        self._db.resolve_alert(qual_key)
                else:
                    self._db.resolve_alert(qual_key)

    def _check_packet_loss_alerts(self) -> None:
        """
        Packet loss nas portas do switch/gateway. Diferente de latência (que varia
        naturalmente por horário/link), perda de pacote deveria ficar sempre perto
        de zero — por isso usamos limiar absoluto sobre uma janela de tempo, não
        baseline relativo como no caso da latência WAN.
        """
        df = self._db.get_port_drop_deltas(window_minutes=10)
        if df.empty:
            return
        dev_df = self._db.get_latest_ap_stats()
        dev_name_by_mac = (
            dict(zip(dev_df["mac"], dev_df["name"])) if not dev_df.empty else {}
        )
        for _, row in df.iterrows():
            mac, idx = row["device_mac"], row["port_idx"]
            name       = row.get("port_name") or f"porta {idx}"
            dev_label  = dev_name_by_mac.get(mac) or mac
            key   = f"perf:packet_loss:{mac}:{idx}"
            total = (row.get("rx_delta") or 0) + (row.get("tx_delta") or 0)
            mins  = max(1, int(row["elapsed_s"] // 60))
            if total >= 50:
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "critical",
                    category     = "performance",
                    title        = f"Packet loss crítico — {dev_label} {name} ({int(total)} pacotes/{mins}min)",
                    message      = (
                        f"{int(total)} pacotes descartados em {dev_label} ({name}) nos últimos {mins}min. "
                        "Verifique cabo, porta física ou interferência."
                    ),
                    entity       = mac,
                    entity_label = dev_label,
                )
            elif total >= 5:
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "warning",
                    category     = "performance",
                    title        = f"Packet loss detectado — {dev_label} {name} ({int(total)} pacotes/{mins}min)",
                    message      = (
                        f"{int(total)} pacotes descartados em {dev_label} ({name}) nos últimos {mins}min. Monitorar."
                    ),
                    entity       = mac,
                    entity_label = dev_label,
                )
            else:
                self._db.resolve_alert(key)

    # Perda de pacotes no LINK (por WAN), janelas de 5 min fechadas do UDM.
    # Abre olhando os últimos 30 min (6 janelas); fecha só após 1h limpa (12).
    # Replay das 24h reais da Brisanet (2026-12-01): fechar com 30 min limpos
    # dava 14-18 mensagens/dia (abre/fecha); com 1h limpa, 5 — um por episódio.
    _LOSS_WINDOWS        = 6     # 30 min
    _LOSS_CLEAR_WINDOWS  = 12    # 60 min
    _LOSS_WARN_AVG       = 3.0   # % média em 30 min → atenção
    _LOSS_WARN_BAD_COUNT = 3     # ou: ≥3 das 6 janelas com perda ≥ _LOSS_BAD_WINDOW
    _LOSS_BAD_WINDOW     = 5.0
    _LOSS_CRIT_AVG       = 10.0  # % média em 30 min → crítico
    _LOSS_CRIT_CLEAR     = 5.0   # crítico fecha: média 1h < 5% e nenhuma janela ≥ 10%
    _LOSS_CLEAR_AVG      = 1.0   # atenção fecha: média 1h < 1% e nenhuma janela ≥ 5%

    def _check_wan_loss_alerts(self) -> None:
        """Alerta de perda de pacotes alta e sustentada em cada link WAN."""
        status_df = self._db.get_latest_wan_status()
        down = set()
        if not status_df.empty:
            down = {r["interface"] for _, r in status_df.iterrows()
                    if str(r.get("status") or "").lower() == "down"}
        for iface, data in self._wan_loss_windows().items():
            all_w = data["windows"]
            wins  = all_w[-self._LOSS_WINDOWS:]
            clear = [l for _, l in all_w[-self._LOSS_CLEAR_WINDOWS:]]
            clear_avg = sum(clear) / len(clear) if clear else 0.0
            clear_ok  = len(clear) >= self._LOSS_CLEAR_WINDOWS
            warn_key, crit_key = f"wan:loss:{iface}", f"wan:loss_crit:{iface}"
            if iface in down:
                # Link caído já tem alerta próprio (wan:<iface>); perda aqui seria ruído.
                self._db.resolve_alert(warn_key)
                self._db.resolve_alert(crit_key)
                continue
            if len(wins) < self._LOSS_WINDOWS:
                continue  # dados insuficientes: não abre nem fecha
            losses = [l for _, l in wins]
            avg    = sum(losses) / len(losses)
            bad    = sum(1 for l in losses if l >= self._LOSS_BAD_WINDOW)
            peak   = max(losses)
            label  = f"{iface} ({data['isp']})" if data.get("isp") else iface
            facts  = (f"Média {avg:.1f}% nos últimos 30 min · {bad} de {len(losses)} janelas "
                      f"de 5 min com perda ≥{self._LOSS_BAD_WINDOW:.0f}% · pico {peak:.1f}%.")
            entity = f"wan_iface:{iface}"

            if avg >= self._LOSS_CRIT_AVG:
                self._db.upsert_alert(
                    source_key=crit_key, severity="critical", category="wan",
                    title=f"Perda de pacotes crítica — {label}",
                    message=f"{facts} Link degradado: tráfego e VPN sobre ele podem falhar.",
                    entity=entity, entity_label=label,
                )
            elif clear_ok and clear_avg < self._LOSS_CRIT_CLEAR and max(clear) < self._LOSS_CRIT_AVG:
                self._db.resolve_alert(crit_key)

            if avg >= self._LOSS_WARN_AVG or bad >= self._LOSS_WARN_BAD_COUNT:
                self._db.upsert_alert(
                    source_key=warn_key, severity="warning", category="wan",
                    title=f"Perda de pacotes alta — {label}",
                    message=f"{facts} Perda sustentada no link; acompanhar ou acionar a operadora.",
                    entity=entity, entity_label=label,
                )
            elif clear_ok and clear_avg < self._LOSS_CLEAR_AVG and max(clear) < self._LOSS_BAD_WINDOW:
                self._db.resolve_alert(warn_key)

    def _check_collector_health(self) -> None:
        """Alerta se o collector estiver travado ou atrasado."""
        last_ts_str = None
        try:
            with self._db._session() as sess:
                from src.models import CollectionState as _CS
                row = sess.query(_CS).filter(_CS.key == "last_collection_ts").first()
                if row:
                    last_ts_str = row.value
        except Exception:
            return
        if not last_ts_str:
            return
        try:
            last_dt  = datetime.fromisoformat(last_ts_str)
            age_min  = (datetime.utcnow() - last_dt).total_seconds() / 60
        except Exception:
            return
        # Alerta apenas se atrasado ANTES desta atualização de timestamp
        # (last_collection_ts é gravado no FINAL do ciclo, portanto se passamos por aqui
        #  o ciclo atual está completo — só alertamos se o CICLO ANTERIOR era velho)
        if age_min > 10:
            self._db.upsert_alert(
                source_key = "system:collector",
                severity   = "critical",
                category   = "system",
                title      = f"Collector parado — última coleta há {int(age_min)}min",
                message    = (
                    f"Nenhum ciclo de coleta completado nos últimos {int(age_min)} minutos. "
                    "Verifique o serviço unifi-collector."
                ),
            )
        elif age_min > 5:
            self._db.upsert_alert(
                source_key = "system:collector",
                severity   = "warning",
                category   = "system",
                title      = f"Collector com atraso — última coleta há {int(age_min)}min",
                message    = (
                    f"Ciclo de coleta atrasado ({int(age_min)}min). "
                    "Pode indicar lentidão ou erro transitório."
                ),
            )
        else:
            self._db.resolve_alert("system:collector")

    def _save_wan_ifnames(self, devices: List[Dict]) -> None:
        """Interface física de cada WAN do gateway ({"eth8": "WAN", "eth9": "WAN2"}), para o
        serviço NetFlow (src/netflow.py) dizer por qual link passou cada fluxo."""
        for dev in devices:
            if dev.get("type") not in ("udm", "ugw", "uxg"):
                continue
            ifmap = {(dev.get(k) or {}).get("ifname"): label
                     for k, label in (("wan1", "WAN"), ("wan2", "WAN2")) if (dev.get(k) or {}).get("ifname")}
            if ifmap:
                value = json.dumps(ifmap, sort_keys=True)
                if value != getattr(self, "_wan_ifnames_saved", None):
                    self._db.upsert_state("wan_ifnames", value)
                    self._wan_ifnames_saved = value
            return

    # NetFlow (src/netflow.py, serviço unifi-netflow) ----------------------------------
    NETFLOW_SAFE_RATE = 512        # amostragem padrão do UDM: carga mínima

    def _check_netflow(self) -> None:
        """
        1) Saúde do serviço unifi-netflow: heartbeat parado ou UDM sem mandar pacotes.
        2) Proteção de CPU: com a amostragem 1 em 2 o UDM processa metade das conexões.
           Se a CPU média do UDM em 15 min passar de NETFLOW_CPU_GUARD_PCT (padrão 60%),
           volta a amostragem para 1 em 512 e abre um alerta. Não volta sozinho para 1 em 2:
           alguém confere o motivo e roda `python run.py netflow-sampling 2`.
        """
        hb_raw = self._db.get_state("netflow_heartbeat")
        if hb_raw:
            hb = json.loads(hb_raw)
            now = datetime.utcnow()
            age = (now - datetime.fromisoformat(hb["ts"])).total_seconds() / 60
            last_pkt = hb.get("last_packet")
            pkt_age = (now - datetime.fromisoformat(last_pkt)).total_seconds() / 60 if last_pkt else None
            if age > 10:
                self._db.upsert_alert(
                    source_key="system:netflow", severity="warning", category="system",
                    title=f"Coletor NetFlow parado — último registro há {int(age)} min",
                    message="O serviço unifi-netflow não grava há mais de 10 min. Sem ele a tela "
                            "'Uso por máquina' para de atualizar. Verifique: systemctl status unifi-netflow.")
            elif pkt_age is None or pkt_age > 15:
                self._db.upsert_alert(
                    source_key="system:netflow", severity="warning", category="system",
                    title="UDM não está enviando NetFlow",
                    message="O serviço unifi-netflow está no ar, mas não recebe pacotes do UDM há "
                            f"{'mais de 15' if pkt_age is None else int(pkt_age)} min. Confira em Settings "
                            "do UniFi se o NetFlow está ativo e apontando para este servidor, porta 2055.")
            else:
                self._db.resolve_alert("system:netflow")
        self._netflow_cpu_guard()

    def _netflow_cpu_guard(self) -> None:
        limit = float(os.getenv("NETFLOW_CPU_GUARD_PCT", "60"))
        if limit <= 0:
            return
        tripped = self._db.get_state("netflow_guard")
        now = time.time()
        if tripped:
            # Já reduzido: só confere (a cada 10 min) se alguém restaurou a amostragem
            if now < getattr(self, "_nf_guard_next_check", 0):
                return
            self._nf_guard_next_check = now + 600
            cfg = self._api.get_netflow_setting() or {}
            if (cfg.get("sampling_rate") or self.NETFLOW_SAFE_RATE) < self.NETFLOW_SAFE_RATE:
                self._db.upsert_state("netflow_guard", "")
                self._db.resolve_alert("system:netflow_cpu")
            return
        with self._db._engine.connect() as conn:
            row = conn.execute(sql_text(
                "SELECT AVG(cpu_utilization_pct), COUNT(*) FROM device_stats "
                "WHERE device_model LIKE 'UDM%' AND timestamp >= :t"),
                {"t": (datetime.utcnow() - pd.Timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")}).fetchone()
        avg, n = (row[0], row[1]) if row else (None, 0)
        if avg is None or n < 10 or avg < limit:
            return
        cfg = self._api.get_netflow_setting() or {}
        rate = cfg.get("sampling_rate")
        if not cfg.get("enabled") or not rate or rate >= self.NETFLOW_SAFE_RATE:
            return
        ok = self._api.set_netflow_sampling(self.NETFLOW_SAFE_RATE)
        self._db.upsert_state("netflow_guard", json.dumps(
            {"ts": datetime.utcnow().isoformat(timespec="seconds"), "from_rate": rate, "cpu": round(avg, 1)}))
        self._db.upsert_alert(
            source_key="system:netflow_cpu", severity="warning", category="system",
            title=(f"NetFlow reduzido para 1 em {self.NETFLOW_SAFE_RATE} — CPU do UDM em {avg:.0f}%"
                   if ok else f"CPU do UDM em {avg:.0f}% — falhou ao reduzir o NetFlow"),
            message=(f"CPU média do UDM nos últimos 15 min: {avg:.1f}% (limite {limit:.0f}%). "
                     f"A amostragem do NetFlow estava em 1 em {rate} e "
                     + ("foi voltada para 1 em 512 para aliviar o roteador. Enquanto isso, a tela "
                        "'Uso por máquina' fica imprecisa. Depois de verificar a causa: "
                        "python run.py netflow-sampling 2" if ok else
                        "a mudança automática falhou — reduza manualmente em Settings do UniFi.")))
        logger.warning("NetFlow: CPU do UDM {:.1f}% ≥ {:.0f}% — amostragem 1 em {} → 512 ({})",
                       avg, limit, rate, "ok" if ok else "FALHOU")

    def _check_security_alerts(self) -> None:
        self._db.clear_stale_suspicious(max_age_days=7)
        sus_df = self._db.get_suspicious_clients()
        prefix = "security:suspicious_burst:"
        if sus_df.empty:
            self._db.resolve_stale_alerts_by_prefix(prefix, set())
            return
        active_keys = set()
        for _, r in sus_df.iterrows():
            mac  = r.get("mac") or "?"
            name = r.get("name") or mac
            key  = f"{prefix}{mac}"
            active_keys.add(key)
            self._db.upsert_alert(
                source_key   = key,
                severity     = "warning",
                category     = "security",
                title        = f"Dispositivo suspeito — {name}",
                message      = (
                    f"Motor de auditoria: {r.get('reason') or 'burst de bloqueios'} "
                    f"({int(r.get('total_blocks') or 0)} bloqueios totais)."
                ),
                entity       = mac,
                entity_label = name,
            )
        self._db.resolve_stale_alerts_by_prefix(prefix, active_keys)
