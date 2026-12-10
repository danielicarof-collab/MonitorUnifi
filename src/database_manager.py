"""
Database manager — schema creation, upserts, and all dashboard queries.

Supports SQLite (default) and PostgreSQL via the DB_URL environment variable.
All timestamps are stored as UTC.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
from loguru import logger
from sqlalchemy import create_engine, event, func, or_, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.exc import IntegrityError

from src.models import (
    Base, Client, ClientSnapshot, APStat, RogueAP, RogueAPSighting,
    CollectionState, DPITraffic, FirewallBlock, Threat, VPNStatus, WANStatus,
    DeviceStat, NetworkStat, PortStat, SpeedtestResult,
    WANThroughput, FirewallRule, PortForward, DashboardStat, Alert, AgentInsight,
    TrafficFlow, WanEvent, KpiDaily, NetProbe,
    NetflowClientMinute, NetflowClientHour, NetflowDestHour,
)
from src.tomticket_client import maybe_open_ticket
from src.notifier import notify_alert


class DatabaseManager:
    def __init__(self, db_url: str) -> None:
        connect_args = {}
        if db_url.startswith("sqlite"):
            # Allow multi-thread access from the Streamlit + collector processes
            connect_args = {"check_same_thread": False}

        self._engine = create_engine(db_url, connect_args=connect_args, echo=False)

        if db_url.startswith("sqlite"):
            # WAL permite leitores (dashboard/monitor) concorrentes com o writer
            # (collector) sem "database is locked"; busy_timeout faz o SQLite
            # esperar em vez de falhar na hora quando ainda assim há contenção.
            @event.listens_for(self._engine, "connect")
            def _set_sqlite_pragma(dbapi_conn, _):
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA busy_timeout=5000")
                cursor.close()

        self._Session = sessionmaker(bind=self._engine)
        logger.info("Database engine created: {}", db_url.split("@")[-1])

    # ------------------------------------------------------------------
    # Schema
    # ------------------------------------------------------------------

    def initialize_schema(self) -> None:
        Base.metadata.create_all(self._engine)
        self._migrate_schema()
        logger.info("Database schema initialised / verified")

    def _migrate_schema(self) -> None:
        """
        Aplica migrações incrementais que o create_all não executa
        (colunas novas em tabelas já existentes).
        """
        migrations = [
            # v2 — system-log support
            "ALTER TABLE firewall_blocks ADD COLUMN severity  VARCHAR(20)",
            "ALTER TABLE firewall_blocks ADD COLUMN raw_message TEXT",
            "ALTER TABLE firewall_blocks ADD COLUMN source     VARCHAR(20)",
            # v3 — device fingerprint fields
            "ALTER TABLE clients ADD COLUMN device_type VARCHAR(50)",
            "ALTER TABLE clients ADD COLUMN os_name VARCHAR(100)",
            "ALTER TABLE clients ADD COLUMN dev_family VARCHAR(100)",
            # v4 — temperature columns in device_stats
            "ALTER TABLE device_stats ADD COLUMN temp_cpu FLOAT",
            "ALTER TABLE device_stats ADD COLUMN temp_board FLOAT",
            "ALTER TABLE device_stats ADD COLUMN temp_phy FLOAT",
            # v5 — wan throughput, firewall rules, port forwards (tables created by create_all)
            # v6 — device_role em ap_stats para distinguir gateway/switch/ap
            "ALTER TABLE ap_stats ADD COLUMN device_role VARCHAR(20) DEFAULT 'access_point'",
            # v7 — source da coleta VPN (syslog_heuristic, integrations_api, ipsecvpn)
            "ALTER TABLE vpn_status ADD COLUMN source VARCHAR(30)",
            # v8 — canal 6GHz em ap_stats (APs tri-band, ex.: U7 Pro Max)
            "ALTER TABLE ap_stats ADD COLUMN channel_6g INTEGER",
            # v9 — correlação de alertas por entidade (MAC de AP, interface WAN, túnel VPN...)
            "ALTER TABLE alerts ADD COLUMN entity VARCHAR(255)",
            "ALTER TABLE alerts ADD COLUMN entity_label VARCHAR(255)",
            # v10 — remove 12 indices duplicados/redundantes (auditoria 2026-09-04): 4 duplicatas
            # exatas de indice single-column, e 8 indices single-column ja cobertos como prefixo
            # de um indice composto existente na mesma tabela. Custo real era so overhead de
            # escrita (indice extra a manter a cada INSERT), sem ganho de leitura. Os modelos em
            # models.py ja foram atualizados para declarar so o indice que sobrevive; os DROPs
            # abaixo removem a versao redundante que ja existia fisicamente em bancos existentes.
            "DROP INDEX IF EXISTS ix_tf_ts",
            "DROP INDEX IF EXISTS ix_ds_ts",
            "DROP INDEX IF EXISTS ix_speedtest_ts",
            "DROP INDEX IF EXISTS ix_ai_created",
            "DROP INDEX IF EXISTS ix_ap_stats_mac",
            "DROP INDEX IF EXISTS ix_device_stats_device_mac",
            "DROP INDEX IF EXISTS ix_client_snapshots_client_mac",
            "DROP INDEX IF EXISTS ix_firewall_blocks_client_mac",
            "DROP INDEX IF EXISTS ix_port_stats_device_mac",
            "DROP INDEX IF EXISTS ix_network_stats_network_name",
            "DROP INDEX IF EXISTS ix_wan_throughput_timestamp",
            "DROP INDEX IF EXISTS ix_rogue_ap_sightings_bssid",
            # v11 — availability (%) por interface WAN, capturado de uptime_stats.<IFACE>.availability
            # (achado de 2026-09-04: WAN2/Alares mostrou 93,5% de disponibilidade real com status='ok',
            # sinal de qualidade que não existia na tabela até aqui).
            "ALTER TABLE wan_status ADD COLUMN availability FLOAT",
            # v12 — perda de pacotes (%) por WAN, última janela de 5 min do aggregated-dashboard
            "ALTER TABLE wan_status ADD COLUMN packet_loss_pct FLOAT",
            # v13 — latência/perda por hora também da WAN2 (dashboard_stats)
            "ALTER TABLE dashboard_stats ADD COLUMN wan2_latency_avg FLOAT",
            "ALTER TABLE dashboard_stats ADD COLUMN wan2_latency_min FLOAT",
            "ALTER TABLE dashboard_stats ADD COLUMN wan2_latency_max FLOAT",
            "ALTER TABLE dashboard_stats ADD COLUMN wan2_dropped_rate FLOAT",
        ]
        with self._engine.connect() as conn:
            for sql in migrations:
                try:
                    conn.execute(text(sql))
                    conn.commit()
                except Exception:
                    pass  # coluna já existe ou banco não suporta — ok

    def _session(self) -> Session:
        return self._Session()

    # ------------------------------------------------------------------
    # Upserts (writes from collector)
    # ------------------------------------------------------------------

    def upsert_client(self, data: Dict[str, Any]) -> None:
        """Insert or update a client record keyed by MAC address."""
        mac = data.get("mac", "").lower()
        if not mac:
            return

        with self._session() as sess:
            client = sess.query(Client).filter_by(mac=mac).first()
            if client is None:
                client = Client(mac=mac, first_seen=datetime.utcnow())
                sess.add(client)

            client.name       = data.get("name") or data.get("alias") or client.name
            client.hostname   = data.get("hostname") or client.hostname
            client.ip         = data.get("ip") or client.ip
            client.vendor     = data.get("oui") or client.vendor
            client.device_type = data.get("device_type") or client.device_type
            client.os_name    = data.get("os_name") or client.os_name
            client.dev_family = data.get("dev_family") or client.dev_family
            api_ts = data.get("last_seen")
            if api_ts:
                # Use UniFi's own timestamp (Unix epoch) for accuracy
                try:
                    client.last_seen = datetime.utcfromtimestamp(int(api_ts))
                except (ValueError, OSError):
                    pass
            elif data.get("_is_active", True):
                # No API timestamp: only update for currently-active clients
                client.last_seen = datetime.utcnow()
            sess.commit()

    def insert_wan_status(self, data: Dict[str, Any]) -> None:
        with self._session() as sess:
            rec = WANStatus(
                interface    = data.get("interface", "WAN"),
                status       = data.get("status", "unknown"),
                uptime       = data.get("uptime"),
                latency_ms   = data.get("latency"),
                rx_bytes     = data.get("rx_bytes"),
                tx_bytes     = data.get("tx_bytes"),
                wan_ip       = data.get("wan_ip"),
                availability = data.get("availability"),
                packet_loss_pct = data.get("packet_loss_pct"),
                timestamp    = data.get("timestamp", datetime.utcnow()),
            )
            sess.add(rec)
            sess.commit()

    def insert_firewall_block(self, data: Dict[str, Any]) -> bool:
        """Returns True if the record was new (not a duplicate)."""
        raw_id = data.get("raw_event_id")
        if not raw_id:
            return False

        with self._session() as sess:
            exists = sess.query(FirewallBlock).filter_by(raw_event_id=raw_id).first()
            if exists:
                return False

            rec = FirewallBlock(
                raw_event_id = raw_id,
                timestamp    = data.get("timestamp", datetime.utcnow()),
                client_mac   = (data.get("client_mac") or "").lower() or None,
                client_ip    = data.get("client_ip"),
                client_name  = data.get("client_name"),
                rule_name    = data.get("rule_name"),
                rule_type    = data.get("rule_type", "firewall_rule"),
                destination  = data.get("destination"),
                dst_port     = data.get("dst_port"),
                protocol     = data.get("protocol"),
                category     = data.get("category"),
                severity     = data.get("severity", "medium"),
                raw_message  = data.get("raw_message"),
                source       = data.get("source", "unknown"),
            )
            sess.add(rec)
            try:
                sess.commit()
                # Update the client's running block counter
                if rec.client_mac:
                    self._increment_block_counter(rec.client_mac)
                return True
            except IntegrityError:
                sess.rollback()
                return False

    def insert_threat(self, data: Dict[str, Any]) -> bool:
        raw_id = data.get("raw_event_id")
        if not raw_id:
            return False

        with self._session() as sess:
            if sess.query(Threat).filter_by(raw_event_id=raw_id).first():
                return False

            rec = Threat(
                raw_event_id = raw_id,
                timestamp    = data.get("timestamp", datetime.utcnow()),
                client_mac   = (data.get("client_mac") or "").lower() or None,
                client_ip    = data.get("client_ip"),
                client_name  = data.get("client_name"),
                threat_type  = data.get("threat_type", "Unknown"),
                severity     = data.get("severity", "medium"),
                description  = data.get("description"),
                action_taken = data.get("action_taken"),
            )
            sess.add(rec)
            try:
                sess.commit()
                return True
            except IntegrityError:
                sess.rollback()
                return False

    def insert_dpi_snapshot(
        self, records: List[Dict[str, Any]], timestamp: Optional[datetime] = None
    ) -> None:
        """
        Grava um lote de DPI. Com `timestamp` (bucket horário da v2), o bucket é
        substituído por inteiro — regravar a mesma hora é idempotente.
        """
        with self._session() as sess:
            ts = timestamp or datetime.utcnow()
            if timestamp is not None:
                sess.query(DPITraffic).filter(DPITraffic.timestamp == ts).delete(
                    synchronize_session=False
                )
            for r in records:
                sess.add(DPITraffic(
                    timestamp   = ts,
                    client_mac  = r["client_mac"].lower(),
                    category    = r["category"],
                    application = r.get("application", ""),
                    rx_bytes    = r.get("rx_bytes", 0),
                    tx_bytes    = r.get("tx_bytes", 0),
                ))
            sess.commit()

    def get_dpi_top_apps(self, days: int = 30, limit: int = 10) -> pd.DataFrame:
        cutoff = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    DPITraffic.application,
                    DPITraffic.category,
                    func.sum(DPITraffic.rx_bytes).label("rx_bytes"),
                    func.sum(DPITraffic.tx_bytes).label("tx_bytes"),
                )
                .filter(DPITraffic.timestamp >= cutoff)
                .group_by(DPITraffic.application, DPITraffic.category)
                .order_by((func.sum(DPITraffic.rx_bytes) + func.sum(DPITraffic.tx_bytes)).desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        df = pd.DataFrame(rows, columns=["application", "category", "rx_bytes", "tx_bytes"])
        df["total_bytes"] = df["rx_bytes"] + df["tx_bytes"]
        return df

    def get_dpi_by_category(self, days: int = 30) -> pd.DataFrame:
        cutoff = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    DPITraffic.category,
                    func.sum(DPITraffic.rx_bytes + DPITraffic.tx_bytes).label("total_bytes"),
                )
                .filter(DPITraffic.timestamp >= cutoff)
                .group_by(DPITraffic.category)
                .order_by(func.sum(DPITraffic.rx_bytes + DPITraffic.tx_bytes).desc())
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame(rows, columns=["category", "total_bytes"])

    # ------------------------------------------------------------------
    # Traffic Flows — amostra via endpoint não-oficial /v2/.../traffic-flows
    # ------------------------------------------------------------------

    def batch_insert_traffic_flows(self, records: List[Dict[str, Any]]) -> int:
        """
        Insere flows novos (dedupe por flow_id) em uma transação.
        Retorna quantos foram realmente inseridos (excluindo já vistos).
        """
        if not records:
            return 0

        flow_ids = [r["flow_id"] for r in records if r.get("flow_id")]
        if not flow_ids:
            return 0

        with self._session() as sess:
            existing = set(
                row[0] for row in
                sess.query(TrafficFlow.flow_id)
                    .filter(TrafficFlow.flow_id.in_(flow_ids))
                    .all()
            )
            new_objs = [
                TrafficFlow(**r) for r in records
                if r.get("flow_id") and r["flow_id"] not in existing
            ]
            if not new_objs:
                return 0
            sess.add_all(new_objs)
            sess.commit()
            return len(new_objs)

    def get_top_traffic_destinations(self, hours: int = 24, limit: int = 10) -> pd.DataFrame:
        """Destinos (domínio quando disponível, senão IP) com mais bytes na amostra de flows."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            dest = func.coalesce(
                func.nullif(TrafficFlow.dst_domain, ""), TrafficFlow.dst_ip
            ).label("destination")
            rows = (
                sess.query(
                    dest,
                    func.sum(TrafficFlow.bytes_total).label("bytes_total"),
                    func.count(TrafficFlow.id).label("flows"),
                )
                .filter(TrafficFlow.timestamp >= since)
                .group_by(dest)
                .order_by(func.sum(TrafficFlow.bytes_total).desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame(columns=["destination", "bytes_total", "flows"])
        return pd.DataFrame(rows, columns=["destination", "bytes_total", "flows"])

    def get_top_traffic_apps(self, hours: int = 24, limit: int = 10) -> pd.DataFrame:
        """Serviços/apps (HTTPS, DNS, STUN…) com mais bytes na amostra de flows."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            rows = (
                sess.query(
                    func.coalesce(func.nullif(TrafficFlow.service, ""), "Desconhecido").label("service"),
                    func.sum(TrafficFlow.bytes_total).label("bytes_total"),
                    func.count(TrafficFlow.id).label("flows"),
                )
                .filter(TrafficFlow.timestamp >= since)
                .group_by(TrafficFlow.service)
                .order_by(func.sum(TrafficFlow.bytes_total).desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame(columns=["service", "bytes_total", "flows"])
        return pd.DataFrame(rows, columns=["service", "bytes_total", "flows"])

    def get_top_traffic_clients(self, hours: int = 24, limit: int = 10) -> pd.DataFrame:
        """Clientes com mais bytes na amostra de flows."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            client_expr = func.coalesce(
                func.nullif(TrafficFlow.client_name, ""), TrafficFlow.client_mac
            ).label("client")
            rows = (
                sess.query(
                    client_expr,
                    func.sum(TrafficFlow.bytes_total).label("bytes_total"),
                    func.count(TrafficFlow.id).label("flows"),
                )
                .filter(TrafficFlow.timestamp >= since, TrafficFlow.client_mac.isnot(None))
                .group_by(client_expr)
                .order_by(func.sum(TrafficFlow.bytes_total).desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame(columns=["client", "bytes_total", "flows"])
        return pd.DataFrame(rows, columns=["client", "bytes_total", "flows"])

    def get_flow_action_summary(self, hours: int = 24) -> Dict[str, int]:
        """Contagem de flows allowed vs blocked na amostra, últimas N horas."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            rows = (
                sess.query(TrafficFlow.action, func.count(TrafficFlow.id))
                .filter(TrafficFlow.timestamp >= since)
                .group_by(TrafficFlow.action)
                .all()
            )
        return {action or "unknown": cnt for action, cnt in rows}

    def get_recent_flows(self, limit: int = 100) -> pd.DataFrame:
        """Flows mais recentes da amostra, mais novos primeiro."""
        with self._session() as sess:
            rows = (
                sess.query(TrafficFlow)
                .order_by(TrafficFlow.timestamp.desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "timestamp":    r.timestamp,
            "client":       r.client_name or r.client_mac,
            "destination":  r.dst_domain or r.dst_ip,
            "service":      r.service,
            "action":       r.action,
            "policy_name":  r.policy_name,
            "bytes_total":  r.bytes_total,
            "protocol":     r.protocol,
        } for r in rows])

    def batch_insert_firewall_blocks(self, records: List[Dict[str, Any]]) -> int:
        """
        Insere múltiplos bloqueios em UMA transação (bulk insert).

        Muito mais rápido que inserções individuais — para páginas de 500
        eventos, reduz de ~500 commits para 2 queries (SELECT + INSERT).
        Retorna o número de novos registros inseridos (excluindo duplicatas).
        """
        if not records:
            return 0

        raw_ids = [r["raw_event_id"] for r in records if r.get("raw_event_id")]
        if not raw_ids:
            return 0

        with self._session() as sess:
            # Verifica quais IDs já existem — 1 query para todos
            existing = set(
                row[0] for row in
                sess.query(FirewallBlock.raw_event_id)
                   .filter(FirewallBlock.raw_event_id.in_(raw_ids))
                   .all()
            )

            new_objs: List[FirewallBlock] = []
            macs: List[str] = []

            for data in records:
                raw_id = data.get("raw_event_id")
                if not raw_id or raw_id in existing:
                    continue
                mac = (data.get("client_mac") or "").lower() or None
                new_objs.append(FirewallBlock(
                    raw_event_id = raw_id,
                    timestamp    = data.get("timestamp", datetime.utcnow()),
                    client_mac   = mac,
                    client_ip    = data.get("client_ip"),
                    client_name  = data.get("client_name"),
                    rule_name    = data.get("rule_name"),
                    rule_type    = data.get("rule_type", "firewall_rule"),
                    destination  = data.get("destination"),
                    dst_port     = data.get("dst_port"),
                    protocol     = data.get("protocol"),
                    category     = data.get("category"),
                    severity     = data.get("severity", "medium"),
                    raw_message  = data.get("raw_message"),
                    source       = data.get("source", "unknown"),
                ))
                if mac:
                    macs.append(mac)

            if new_objs:
                sess.bulk_save_objects(new_objs)
                sess.commit()

            if macs:
                self._batch_increment_counters(macs)

            return len(new_objs)

    def _batch_increment_counters(self, macs: List[str]) -> None:
        """Incrementa total_blocks para múltiplos MACs em uma transação."""
        from collections import Counter
        counts = Counter(macs)
        with self._session() as sess:
            for mac, n in counts.items():
                client = sess.query(Client).filter_by(mac=mac).first()
                if client:
                    client.total_blocks = (client.total_blocks or 0) + n
            sess.commit()

    def _increment_block_counter(self, mac: str) -> None:
        with self._session() as sess:
            client = sess.query(Client).filter_by(mac=mac.lower()).first()
            if client:
                client.total_blocks = (client.total_blocks or 0) + 1
                sess.commit()

    # ------------------------------------------------------------------
    # Suspicious-device management
    # ------------------------------------------------------------------

    def mark_suspicious(self, mac: str, reason: str) -> None:
        with self._session() as sess:
            client = sess.query(Client).filter_by(mac=mac.lower()).first()
            if client and not client.is_suspicious:
                client.is_suspicious = True
                client.suspicious_reason = reason
                sess.commit()
                logger.warning("Marked {} as suspicious: {}", mac, reason)

    def clear_stale_suspicious(self, max_age_days: int = 7) -> int:
        """Remove a flag de suspeito de clientes sem atividade (last_seen) há mais de max_age_days."""
        cutoff = datetime.utcnow() - timedelta(days=max_age_days)
        with self._session() as sess:
            rows = (
                sess.query(Client)
                .filter(Client.is_suspicious.is_(True), Client.last_seen < cutoff)
                .all()
            )
            for client in rows:
                logger.info(
                    "Suspicious flag expirada para {} (inativo desde {})",
                    client.mac, client.last_seen,
                )
                client.is_suspicious = False
                client.suspicious_reason = None
            if rows:
                sess.commit()
            return len(rows)

    def get_top_violators_24h(self, min_blocks: int = 100) -> pd.DataFrame:
        """Clientes com alto volume de bloqueios nas últimas 24h (detecção sustentada)."""
        since = datetime.utcnow() - timedelta(hours=24)
        with self._session() as sess:
            rows = (
                sess.query(
                    FirewallBlock.client_mac,
                    func.count(FirewallBlock.id).label("blocks"),
                )
                .filter(
                    FirewallBlock.timestamp >= since,
                    FirewallBlock.client_mac.isnot(None),
                )
                .group_by(FirewallBlock.client_mac)
                .having(func.count(FirewallBlock.id) >= min_blocks)
                .order_by(func.count(FirewallBlock.id).desc())
                .all()
            )
            if not rows:
                return pd.DataFrame(columns=["client_mac", "blocks"])
            return pd.DataFrame(rows, columns=["client_mac", "blocks"])

    def get_blocks_last_two_hours(self) -> tuple[int, int]:
        """Retorna (bloqueios_hora_atual, bloqueios_hora_anterior) para calcular trend."""
        now = datetime.utcnow()
        h1_start = now - timedelta(hours=1)
        h2_start = now - timedelta(hours=2)
        with self._session() as sess:
            current = sess.query(func.count(FirewallBlock.id)).filter(
                FirewallBlock.timestamp >= h1_start
            ).scalar() or 0
            previous = sess.query(func.count(FirewallBlock.id)).filter(
                FirewallBlock.timestamp >= h2_start,
                FirewallBlock.timestamp < h1_start,
            ).scalar() or 0
        return current, previous

    # ------------------------------------------------------------------
    # Dashboard queries
    # ------------------------------------------------------------------

    def get_top_violators(self, days: int = 30, limit: int = 10) -> pd.DataFrame:
        """Ranking of clients with the most firewall blocks in the past N days."""
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    FirewallBlock.client_mac,
                    FirewallBlock.client_name,
                    FirewallBlock.client_ip,
                    func.count(FirewallBlock.id).label("total_blocks"),
                    func.max(FirewallBlock.timestamp).label("last_seen"),
                )
                .filter(FirewallBlock.timestamp >= since)
                .group_by(FirewallBlock.client_mac)
                .order_by(func.count(FirewallBlock.id).desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame(columns=["mac", "name", "ip", "total_blocks", "last_seen"])
        return pd.DataFrame(rows, columns=["mac", "name", "ip", "total_blocks", "last_seen"])

    def get_recent_blocks(self, limit: int = 200) -> pd.DataFrame:
        with self._session() as sess:
            rows = (
                sess.query(FirewallBlock)
                .order_by(FirewallBlock.timestamp.desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "timestamp":   r.timestamp,
            "client_name": r.client_name or r.client_mac or "Unknown",
            "client_mac":  r.client_mac,
            "client_ip":   r.client_ip,
            "rule_name":   r.rule_name,
            "rule_type":   r.rule_type,
            "destination": r.destination,
            "category":    r.category,
        } for r in rows])

    def get_blocks_by_category(self, days: int = 30) -> pd.DataFrame:
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    FirewallBlock.category,
                    func.count(FirewallBlock.id).label("count"),
                )
                .filter(FirewallBlock.timestamp >= since, FirewallBlock.category.isnot(None))
                .group_by(FirewallBlock.category)
                .order_by(func.count(FirewallBlock.id).desc())
                .all()
            )
        return pd.DataFrame(rows, columns=["category", "count"]) if rows else pd.DataFrame()

    # ------------------------------------------------------------------
    # Blocked services — IP range → service name resolution
    # ------------------------------------------------------------------

    # (cidr, service_name, category, hex_color)
    _IP_SERVICE_MAP = [
        # Meta (Facebook / Instagram / WhatsApp)
        ("57.144.0.0/13",    "Facebook / Instagram", "Social Media",    "#1877F2"),
        ("31.13.0.0/16",     "Facebook / Instagram", "Social Media",    "#1877F2"),
        ("69.171.0.0/16",    "Facebook / Instagram", "Social Media",    "#1877F2"),
        ("157.240.0.0/17",   "Facebook / Instagram", "Social Media",    "#1877F2"),
        # Google / YouTube
        ("35.186.0.0/14",    "YouTube / Google",     "Video Streaming", "#FF0000"),
        ("216.239.32.0/19",  "YouTube / Google",     "Video Streaming", "#FF0000"),
        ("142.250.0.0/15",   "YouTube / Google",     "Video Streaming", "#FF0000"),
        ("142.251.0.0/16",   "YouTube / Google",     "Video Streaming", "#FF0000"),
        ("172.217.0.0/16",   "YouTube / Google",     "Video Streaming", "#FF0000"),
        ("64.233.160.0/19",  "YouTube / Google",     "Video Streaming", "#FF0000"),
        # Apple (iCloud, iMessage, App Store, etc.)
        ("17.0.0.0/8",       "Apple",                "Social Media",    "#555555"),
        # Fastly CDN (Twitch, Reddit, Twitter/X, Spotify…)
        ("151.101.0.0/16",   "Fastly CDN",           "CDN / Streaming", "#FF4500"),
        # Cloudflare
        ("104.16.0.0/12",    "Cloudflare",           "CDN",             "#F48120"),
        ("172.64.0.0/13",    "Cloudflare",           "CDN",             "#F48120"),
        # Akamai (ampla gama de clientes — streaming, Apple CDN, etc.)
        ("23.32.0.0/11",     "Akamai",               "CDN / Streaming", "#009BDE"),
        ("23.192.0.0/11",    "Akamai",               "CDN / Streaming", "#009BDE"),
        ("23.207.0.0/16",    "Akamai",               "CDN / Streaming", "#009BDE"),
        ("104.64.0.0/10",    "Akamai",               "CDN / Streaming", "#009BDE"),
        ("150.171.0.0/16",   "Akamai",               "CDN / Streaming", "#009BDE"),
        ("172.224.0.0/13",   "Akamai",               "CDN / Streaming", "#009BDE"),
        # LinkedIn
        ("108.174.0.0/20",   "LinkedIn",             "Social Media",    "#0A66C2"),
        ("13.107.42.0/24",   "LinkedIn",             "Social Media",    "#0A66C2"),
        # DNS públicos bloqueados
        ("8.8.8.0/24",       "Google DNS",           "DNS",             "#4285F4"),
        ("8.8.4.0/24",       "Google DNS",           "DNS",             "#4285F4"),
        ("1.1.1.0/24",       "Cloudflare DNS",       "DNS",             "#F48120"),
        # CDN Brasil
        ("191.34.0.0/16",    "GVT/Vivo Brasil",      "ISP CDN",         "#8B0000"),
        ("186.192.0.0/11",   "Claro Brasil",         "ISP CDN",         "#CC0000"),
    ]

    @staticmethod
    def _resolve_ip_service(ip: str) -> tuple[str, str, str]:
        """Resolve a destination IP to (service_name, category, color). Falls back to the raw IP."""
        import ipaddress
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip, "Outros", "#484f58"
        for cidr, name, cat, color in DatabaseManager._IP_SERVICE_MAP:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return name, cat, color
        return ip, "Outros", "#484f58"

    def get_blocked_services(self, days: int = 7) -> pd.DataFrame:
        """
        Bloqueios agrupados por serviço (Facebook, YouTube, etc.) resolvidos por faixa de IP.
        Retorna colunas: service, category, color, blocks, devices.
        """
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    FirewallBlock.destination,
                    func.count(FirewallBlock.id).label("cnt"),
                    func.count(func.distinct(FirewallBlock.client_mac)).label("devices"),
                )
                .filter(
                    FirewallBlock.timestamp >= since,
                    FirewallBlock.destination.isnot(None),
                    FirewallBlock.destination != "",
                    FirewallBlock.category == "Content Filtering",
                )
                .group_by(FirewallBlock.destination)
                .all()
            )

        if not rows:
            return pd.DataFrame(columns=["service", "category", "color", "blocks", "devices"])

        # Aggregate by service after IP resolution
        svc_agg: Dict[str, Dict] = {}
        for ip, cnt, devs in rows:
            name, cat, color = self._resolve_ip_service(ip)
            if name not in svc_agg:
                svc_agg[name] = {"category": cat, "color": color, "blocks": 0, "devices": 0}
            svc_agg[name]["blocks"]  += cnt
            svc_agg[name]["devices"] = max(svc_agg[name]["devices"], devs)

        # Separate known services from unresolved IPs ("Outros")
        known_names = {entry[1] for entry in self._IP_SERVICE_MAP}
        outros_blocks  = sum(v["blocks"]  for k, v in svc_agg.items() if k not in known_names)
        outros_devices = sum(v["devices"] for k, v in svc_agg.items() if k not in known_names)
        result = [
            {"service": k, **v}
            for k, v in sorted(svc_agg.items(), key=lambda x: -x[1]["blocks"])
            if k in known_names
        ]
        if outros_blocks:
            result.append({
                "service":  "Outros / Desconhecido",
                "category": "Outros",
                "color":    "#484f58",
                "blocks":   outros_blocks,
                "devices":  outros_devices,
            })
        return pd.DataFrame(result)

    def get_blocked_services_by_device(self, days: int = 7, limit: int = 10) -> pd.DataFrame:
        """
        Top dispositivos por serviço bloqueado.
        Retorna: client_name, service, category, blocks.
        """
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    FirewallBlock.client_name,
                    FirewallBlock.client_mac,
                    FirewallBlock.destination,
                    func.count(FirewallBlock.id).label("cnt"),
                )
                .filter(
                    FirewallBlock.timestamp >= since,
                    FirewallBlock.destination.isnot(None),
                    FirewallBlock.destination != "",
                    FirewallBlock.category == "Content Filtering",
                    FirewallBlock.client_name.isnot(None),
                )
                .group_by(FirewallBlock.client_name, FirewallBlock.client_mac, FirewallBlock.destination)
                .order_by(func.count(FirewallBlock.id).desc())
                .limit(limit * 5)
                .all()
            )

        if not rows:
            return pd.DataFrame(columns=["client_name", "service", "category", "color", "blocks"])

        records = []
        for name, mac, ip, cnt in rows:
            svc, cat, color = self._resolve_ip_service(ip)
            records.append({"client_name": name or mac or "?", "service": svc, "category": cat, "color": color, "blocks": cnt})

        df = pd.DataFrame(records)
        df = (
            df.groupby(["client_name", "service", "category", "color"], as_index=False)["blocks"]
            .sum()
            .sort_values("blocks", ascending=False)
            .head(limit)
        )
        return df

    def get_dpi_summary(self, days: int = 7) -> pd.DataFrame:
        """DPI top apps por volume de tráfego. Retorna vazio se DPI ainda não tem dados."""
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    DPITraffic.application,
                    DPITraffic.category,
                    func.sum(DPITraffic.rx_bytes + DPITraffic.tx_bytes).label("total_bytes"),
                    func.count(func.distinct(DPITraffic.client_mac)).label("devices"),
                )
                .filter(DPITraffic.timestamp >= since)
                .group_by(DPITraffic.application, DPITraffic.category)
                .order_by(func.sum(DPITraffic.rx_bytes + DPITraffic.tx_bytes).desc())
                .limit(15)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame(rows, columns=["application", "category", "total_bytes", "devices"])

    def get_threat_timeline(self, days: int = 7) -> pd.DataFrame:
        """Threat count per hour for the past N days."""
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(Threat.timestamp, Threat.severity, Threat.threat_type)
                .filter(Threat.timestamp >= since)
                .order_by(Threat.timestamp.asc())
                .all()
            )
        if not rows:
            return pd.DataFrame(columns=["timestamp", "severity", "threat_type"])
        df = pd.DataFrame(rows, columns=["timestamp", "severity", "threat_type"])
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        return df

    def get_block_timeline(self, days: int = 7) -> pd.DataFrame:
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(FirewallBlock.timestamp, FirewallBlock.rule_type, FirewallBlock.category)
                .filter(FirewallBlock.timestamp >= since)
                .order_by(FirewallBlock.timestamp.asc())
                .all()
            )
        if not rows:
            return pd.DataFrame(columns=["timestamp", "rule_type", "category"])
        df = pd.DataFrame(rows, columns=["timestamp", "rule_type", "category"])
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        return df

    def get_suspicious_clients(self) -> pd.DataFrame:
        with self._session() as sess:
            rows = (
                sess.query(Client)
                .filter_by(is_suspicious=True)
                .order_by(Client.total_blocks.desc())
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "mac":              r.mac,
            "name":             r.display_name(),
            "ip":               r.ip,
            "total_blocks":     r.total_blocks,
            "reason":           r.suspicious_reason,
            "last_seen":        r.last_seen,
        } for r in rows])

    def get_wan_uptime_stats(
        self, year: int, month: int
    ) -> Dict[str, Any]:
        """
        Disponibilidade do mês (calendário local), a MESMA dos KPIs do board: média dos dias
        fechados de kpi_daily (src/kpi.py, a partir dos eventos do UDM). Antes contava
        leituras com status "ok" de wan_status, que ficava "ok" durante quedas (99,992% em
        12/2026 com quedas reais) — dois números diferentes para a mesma pergunta.
        """
        first = f"{year:04d}-{month:02d}-01"
        nxt = f"{year + (month == 12):04d}-{month % 12 + 1:02d}-01"
        with self._engine.connect() as c:
            rows = c.execute(text(
                "SELECT metric, AVG(value), COUNT(value), SUM(value) FROM kpi_daily WHERE day>=:a AND day<:b "
                "AND metric IN ('avail_wan1','avail_wan2','avail_internet','latency_wan1',"
                "'unknown_wan1','unknown_wan2','down_min_internet') GROUP BY metric"),
                {"a": first, "b": nxt}).fetchall()
        m = {k: (avg, n, tot) for k, avg, n, tot in rows}
        pct = lambda k: round(m[k][0], 3) if k in m and m[k][1] else None
        lat = m.get("latency_wan1", (None,))[0]
        return {
            "year": year, "month": month,
            "days_measured": m.get("avail_wan1", (0, 0))[1],
            "uptime_pct": pct("avail_wan1"),            # link principal (WAN1)
            "wan2_pct": pct("avail_wan2"),
            "internet_pct": pct("avail_internet"),
            "down_min_internet": round(m["down_min_internet"][2], 1) if "down_min_internet" in m else None,
            "unknown_outages": int(sum(m[k][2] or 0 for k in ("unknown_wan1", "unknown_wan2") if k in m)),
            "avg_latency_ms": round(lat, 1) if lat else None,
        }

    def get_latest_wan_status(self) -> pd.DataFrame:
        with self._session() as sess:
            subq = (
                sess.query(
                    WANStatus.interface,
                    func.max(WANStatus.timestamp).label("max_ts"),
                )
                .group_by(WANStatus.interface)
                .subquery()
            )
            rows = (
                sess.query(WANStatus)
                .join(
                    subq,
                    (WANStatus.interface == subq.c.interface)
                    & (WANStatus.timestamp == subq.c.max_ts),
                )
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "interface":    r.interface,
            "status":       r.status,
            "latency_ms":   r.latency_ms,
            "uptime":       r.uptime,
            "wan_ip":       r.wan_ip,
            "rx_bytes":     r.rx_bytes,
            "tx_bytes":     r.tx_bytes,
            "availability": r.availability,
            "packet_loss_pct": r.packet_loss_pct,
            "timestamp":    r.timestamp,
        } for r in rows])

    def get_wan_status_since(self, interface: str, since: datetime) -> pd.DataFrame:
        """Leituras de wan_status de uma interface a partir de `since` (UTC)."""
        with self._session() as sess:
            rows = (
                sess.query(WANStatus.timestamp, WANStatus.status, WANStatus.availability)
                .filter(WANStatus.interface == interface, WANStatus.timestamp >= since)
                .order_by(WANStatus.timestamp.asc())
                .all()
            )
        return pd.DataFrame(rows, columns=["timestamp", "status", "availability"]) if rows else pd.DataFrame()

    def get_top_threats(self, days: int = 30, limit: int = 10) -> pd.DataFrame:
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(Threat)
                .filter(Threat.timestamp >= since)
                .order_by(Threat.timestamp.desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "timestamp":   r.timestamp,
            "client_name": r.client_name or r.client_mac or "Unknown",
            "threat_type": r.threat_type,
            "severity":    r.severity,
            "description": r.description,
            "action":      r.action_taken,
        } for r in rows])

    # ------------------------------------------------------------------
    # ClientSnapshot methods
    # ------------------------------------------------------------------

    def insert_client_snapshots(self, records: List[Dict[str, Any]]) -> None:
        with self._session() as sess:
            ts = datetime.utcnow()
            for r in records:
                sess.add(ClientSnapshot(
                    timestamp     = ts,
                    client_mac    = r["client_mac"],
                    signal        = r.get("signal"),
                    noise         = r.get("noise"),
                    tx_rate       = r.get("tx_rate"),
                    rx_rate       = r.get("rx_rate"),
                    satisfaction  = r.get("satisfaction"),
                    tx_bytes_rate = r.get("tx_bytes_rate"),
                    rx_bytes_rate = r.get("rx_bytes_rate"),
                    ap_mac        = r.get("ap_mac"),
                    radio_band    = r.get("radio_band"),
                    channel       = r.get("channel"),
                    essid         = r.get("essid"),
                    is_wired      = r.get("is_wired", False),
                    uptime_sec    = r.get("uptime_sec"),
                ))
            sess.commit()

    def get_latest_client_snapshots(self, cutoff_minutes: int = 0) -> pd.DataFrame:
        """Snapshot mais recente de cada cliente.

        Se cutoff_minutes > 0, retorna apenas clientes vistos nos últimos N minutos.
        """
        with self._session() as sess:
            subq = (
                sess.query(
                    ClientSnapshot.client_mac,
                    func.max(ClientSnapshot.timestamp).label("max_ts"),
                )
                .group_by(ClientSnapshot.client_mac)
                .subquery()
            )
            q = (
                sess.query(ClientSnapshot, Client)
                .join(subq, (ClientSnapshot.client_mac == subq.c.client_mac) &
                            (ClientSnapshot.timestamp == subq.c.max_ts))
                .outerjoin(Client, Client.mac == ClientSnapshot.client_mac)
            )
            if cutoff_minutes > 0:
                cutoff = datetime.utcnow() - timedelta(minutes=cutoff_minutes)
                q = q.filter(ClientSnapshot.timestamp >= cutoff)
            rows = q.all()
        if not rows:
            return pd.DataFrame()
        result = []
        for snap, client in rows:
            result.append({
                "mac":           snap.client_mac,
                "name":          (client.name or client.hostname or snap.client_mac) if client else snap.client_mac,
                "device_type":   client.device_type if client else "unknown",
                "os_name":       client.os_name if client else None,
                "vendor":        client.vendor if client else None,
                "ip":            client.ip if client else None,
                "signal":        snap.signal,
                "noise":         snap.noise,
                "tx_rate":       snap.tx_rate,
                "rx_rate":       snap.rx_rate,
                "satisfaction":  snap.satisfaction,
                "tx_bytes_rate": snap.tx_bytes_rate,
                "rx_bytes_rate": snap.rx_bytes_rate,
                "ap_mac":        snap.ap_mac,
                "radio_band":    snap.radio_band,
                "channel":       snap.channel,
                "essid":         snap.essid,
                "is_wired":      snap.is_wired,
                "uptime_sec":    snap.uptime_sec,
                "timestamp":     snap.timestamp,
            })
        return pd.DataFrame(result)

    def get_all_clients(self) -> pd.DataFrame:
        """Todos os clientes conhecidos."""
        with self._session() as sess:
            rows = sess.query(Client).order_by(Client.last_seen.desc()).all()
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "mac":           r.mac,
            "name":          r.display_name(),
            "ip":            r.ip,
            "vendor":        r.vendor,
            "device_type":   r.device_type or "unknown",
            "os_name":       r.os_name,
            "dev_family":    r.dev_family,
            "first_seen":    r.first_seen,
            "last_seen":     r.last_seen,
            "is_suspicious": r.is_suspicious,
            "total_blocks":  r.total_blocks,
        } for r in rows])

    def get_device_type_counts(self) -> pd.DataFrame:
        with self._session() as sess:
            rows = (
                sess.query(Client.device_type, func.count(Client.id).label("count"))
                .group_by(Client.device_type)
                .all()
            )
        if not rows:
            return pd.DataFrame(columns=["device_type", "count"])
        return pd.DataFrame(rows, columns=["device_type", "count"])

    def get_top_bandwidth_consumers(self, limit: int = 10) -> pd.DataFrame:
        """Top clientes por taxa de bytes atual (snapshot mais recente de cada um)."""
        df = self.get_latest_client_snapshots()
        if df.empty:
            return pd.DataFrame()
        df["total_rate"] = (
            pd.to_numeric(df["tx_bytes_rate"], errors="coerce").fillna(0)
            + pd.to_numeric(df["rx_bytes_rate"], errors="coerce").fillna(0)
        )
        return df.nlargest(limit, "total_rate")[
            ["mac", "name", "device_type", "ip",
             "tx_bytes_rate", "rx_bytes_rate", "total_rate",
             "radio_band", "essid"]
        ]

    # ------------------------------------------------------------------
    # APStat methods
    # ------------------------------------------------------------------

    def insert_ap_stat(self, data: Dict[str, Any]) -> None:
        with self._session() as sess:
            sess.add(APStat(
                timestamp       = data.get("timestamp", datetime.utcnow()),
                mac             = data["mac"],
                name            = data.get("name"),
                model           = data.get("model"),
                ip              = data.get("ip"),
                device_role     = data.get("device_role", "access_point"),
                num_clients     = data.get("num_clients", 0),
                num_clients_24g = data.get("num_clients_24g", 0),
                num_clients_5g  = data.get("num_clients_5g", 0),
                num_clients_6g  = data.get("num_clients_6g", 0),
                tx_bytes_rate   = data.get("tx_bytes_rate"),
                rx_bytes_rate   = data.get("rx_bytes_rate"),
                satisfaction    = data.get("satisfaction"),
                uptime_sec      = data.get("uptime_sec"),
                channel_24g     = data.get("channel_24g"),
                channel_5g      = data.get("channel_5g"),
                channel_6g      = data.get("channel_6g"),
            ))
            sess.commit()

    def get_latest_ap_stats(self) -> pd.DataFrame:
        with self._session() as sess:
            subq = (
                sess.query(APStat.mac, func.max(APStat.timestamp).label("max_ts"))
                .group_by(APStat.mac)
                .subquery()
            )
            rows = (
                sess.query(APStat)
                .join(subq, (APStat.mac == subq.c.mac) & (APStat.timestamp == subq.c.max_ts))
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "mac":             r.mac,
            "name":            r.name or r.mac,
            "model":           r.model,
            "ip":              r.ip,
            "device_role":     getattr(r, "device_role", "access_point") or "access_point",
            "num_clients":     r.num_clients,
            "num_clients_24g": r.num_clients_24g,
            "num_clients_5g":  r.num_clients_5g,
            "num_clients_6g":  r.num_clients_6g,
            "tx_bytes_rate":   r.tx_bytes_rate,
            "rx_bytes_rate":   r.rx_bytes_rate,
            "satisfaction":    r.satisfaction,
            "uptime_sec":      r.uptime_sec,
            "channel_24g":     r.channel_24g,
            "channel_5g":      r.channel_5g,
            "timestamp":       r.timestamp,
        } for r in rows])

    def get_port_drop_deltas(self, window_minutes: int = 10) -> pd.DataFrame:
        """
        Delta de rx_dropped/tx_dropped por porta entre a leitura mais antiga e a mais
        recente dentro da janela. O contador do UniFi é cumulativo desde o boot do
        dispositivo, então o valor absoluto não diz nada — o que importa é o quanto
        aumentou no período (taxa de descarte de pacotes).
        """
        cutoff = datetime.utcnow() - timedelta(minutes=window_minutes)
        with self._session() as sess:
            rows = (
                sess.query(PortStat)
                .filter(PortStat.timestamp >= cutoff)
                .order_by(PortStat.timestamp.asc())
                .all()
            )
        by_port: Dict[Tuple[str, int], List[PortStat]] = {}
        for r in rows:
            by_port.setdefault((r.device_mac, r.port_idx), []).append(r)

        results = []
        for (mac, idx), samples_ in by_port.items():
            if len(samples_) < 2:
                continue
            oldest, newest = samples_[0], samples_[-1]
            if oldest.rx_dropped is None or newest.rx_dropped is None:
                continue
            elapsed = (newest.timestamp - oldest.timestamp).total_seconds()
            if elapsed <= 0:
                continue
            rx_delta = newest.rx_dropped - oldest.rx_dropped
            tx_delta = (newest.tx_dropped or 0) - (oldest.tx_dropped or 0)
            if rx_delta < 0 or tx_delta < 0:
                # Contador resetou (reboot do device) — ignora este ciclo
                continue
            results.append({
                "device_mac": mac,
                "port_idx":   idx,
                "port_name":  newest.port_name or f"port{idx}",
                "is_up":      newest.is_up,
                "rx_delta":   rx_delta,
                "tx_delta":   tx_delta,
                "elapsed_s":  elapsed,
            })
        return pd.DataFrame(results)

    def get_recent_ap_satisfaction(self, mac: str, samples: int = 3) -> Optional[float]:
        """Média do satisfaction score (0-100, experiência Wi-Fi) das últimas N leituras de um AP."""
        with self._session() as sess:
            rows = (
                sess.query(APStat.satisfaction)
                .filter(APStat.mac == mac, APStat.satisfaction.isnot(None))
                .order_by(APStat.timestamp.desc())
                .limit(samples)
                .all()
            )
        vals = [r[0] for r in rows if r[0] is not None]
        if not vals:
            return None
        return sum(vals) / len(vals)

    # ------------------------------------------------------------------
    # RogueAP methods
    # ------------------------------------------------------------------

    def upsert_rogue_ap(self, data: Dict[str, Any]) -> None:
        bssid = data.get("bssid", "").lower()
        if not bssid:
            return
        with self._session() as sess:
            rec = sess.query(RogueAP).filter_by(bssid=bssid).first()
            if rec is None:
                rec = RogueAP(bssid=bssid, first_seen=datetime.utcnow())
                sess.add(rec)
            rec.ssid      = data.get("ssid")
            rec.channel   = data.get("channel")
            rec.signal    = data.get("signal")
            rec.security  = data.get("security")
            rec.is_rogue  = data.get("is_rogue", True)
            rec.ap_mac    = data.get("ap_mac")
            rec.last_seen = datetime.utcnow()
            sess.commit()

    def get_rogue_aps(self) -> pd.DataFrame:
        with self._session() as sess:
            rows = sess.query(RogueAP).order_by(RogueAP.last_seen.desc()).all()
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "bssid":      r.bssid,
            "ssid":       r.ssid or "—",
            "channel":    r.channel,
            "signal":     r.signal,
            "security":   r.security or "—",
            "is_rogue":   r.is_rogue,
            "ap_mac":     r.ap_mac,
            "first_seen": r.first_seen,
            "last_seen":  r.last_seen,
        } for r in rows])

    def upsert_rogue_ap_sighting(self, bssid: str, ap_mac: str, ap_name: str, signal: Any) -> None:
        """Registra a leitura de sinal de um BSSID por um AP gerenciado específico (para triangulação)."""
        bssid = (bssid or "").lower()
        ap_mac = (ap_mac or "").lower()
        if not bssid or not ap_mac:
            return
        with self._session() as sess:
            rec = sess.query(RogueAPSighting).filter_by(bssid=bssid, ap_mac=ap_mac).first()
            if rec is None:
                rec = RogueAPSighting(bssid=bssid, ap_mac=ap_mac)
                sess.add(rec)
            rec.ap_name   = ap_name
            rec.signal    = signal
            rec.timestamp = datetime.utcnow()
            sess.commit()

    def get_active_rogue_signal_comparison(self) -> pd.DataFrame:
        """Para cada BSSID atualmente marcado is_rogue=True, retorna a leitura de sinal por AP gerenciado."""
        with self._session() as sess:
            rogue_bssids = [
                r.bssid for r in sess.query(RogueAP.bssid).filter_by(is_rogue=True).all()
            ]
            if not rogue_bssids:
                return pd.DataFrame()
            rogues = {
                r.bssid: r for r in sess.query(RogueAP).filter(RogueAP.bssid.in_(rogue_bssids)).all()
            }
            sightings = (
                sess.query(RogueAPSighting)
                .filter(RogueAPSighting.bssid.in_(rogue_bssids))
                .order_by(RogueAPSighting.bssid, RogueAPSighting.signal.desc())
                .all()
            )
        if not sightings:
            return pd.DataFrame()
        return pd.DataFrame([{
            "bssid":     s.bssid,
            "ssid":      rogues[s.bssid].ssid if s.bssid in rogues else None,
            "ap_mac":    s.ap_mac,
            "ap_name":   s.ap_name or s.ap_mac,
            "signal":    s.signal,
            "timestamp": s.timestamp,
        } for s in sightings])

    def get_online_clients_count(self, minutes: int = 5) -> int:
        """Conta clientes vistos nos últimos N minutos via Client.last_seen."""
        cutoff = datetime.utcnow() - timedelta(minutes=minutes)
        with self._session() as sess:
            count = (
                sess.query(func.count(Client.id))
                .filter(Client.last_seen >= cutoff)
                .scalar()
            ) or 0
        return count

    def get_summary_stats(self, days: int = 30) -> Dict[str, int]:
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            # unique_violators: exclui MACs nulos para não inflar o count
            unique_q = (
                sess.query(func.count(func.distinct(FirewallBlock.client_mac)))
                .filter(
                    FirewallBlock.timestamp >= since,
                    FirewallBlock.client_mac.isnot(None),
                )
                .scalar()
            ) or 0
            stats = {
                "total_blocks":       sess.query(func.count(FirewallBlock.id)).filter(FirewallBlock.timestamp >= since).scalar() or 0,
                "unique_violators":   unique_q,
                "total_threats":      sess.query(func.count(FirewallBlock.id)).filter(
                    FirewallBlock.timestamp >= since,
                    FirewallBlock.category == "IDS/IPS",
                ).scalar() or 0,
                "suspicious_devices": sess.query(func.count(Client.id)).filter_by(is_suspicious=True).scalar() or 0,
            }
        stats["online_devices"] = self.get_online_clients_count(minutes=5)
        return stats

    def get_client_name(self, mac: str) -> Optional[str]:
        with self._session() as sess:
            c = sess.query(Client).filter_by(mac=mac.lower()).first()
            return c.display_name() if c else None

    def get_all_clients_map(self) -> Dict[str, str]:
        """Returns {mac: display_name} for the entire clients table."""
        with self._session() as sess:
            rows = sess.query(Client.mac, Client.name, Client.hostname).all()
        result = {}
        for mac, name, hostname in rows:
            result[mac] = name or hostname or mac
        return result

    def get_recent_blocks_for_mac(
        self, mac: str, since: datetime
    ) -> int:
        with self._session() as sess:
            return (
                sess.query(func.count(FirewallBlock.id))
                .filter(
                    FirewallBlock.client_mac == mac.lower(),
                    FirewallBlock.timestamp >= since,
                )
                .scalar()
            ) or 0

    # ------------------------------------------------------------------
    # Collection state — rastreamento de última coleta incremental
    # ------------------------------------------------------------------

    def get_last_event_timestamp(self) -> Optional[int]:
        """
        Retorna o timestamp (Unix ms) do evento mais recente já coletado
        via system-log, ou None se for a primeira coleta.
        """
        with self._session() as sess:
            row = sess.query(CollectionState).filter_by(
                key="last_syslog_ts_ms"
            ).first()
            if row and row.value:
                try:
                    return int(row.value)
                except ValueError:
                    pass
        return None

    def set_last_event_timestamp(self, ts_ms: int) -> None:
        """Salva o timestamp (Unix ms) do evento mais recente coletado."""
        self.upsert_state("last_syslog_ts_ms", str(ts_ms))

    def get_state(self, key: str) -> Optional[str]:
        """Retorna o valor bruto salvo em collection_state para `key`, ou None."""
        with self._session() as sess:
            row = sess.query(CollectionState).filter_by(key=key).first()
            return row.value if row else None

    def upsert_state(self, key: str, value: str) -> None:
        """Salva ou atualiza um par chave-valor em collection_state."""
        with self._session() as sess:
            row = sess.query(CollectionState).filter_by(key=key).first()
            if row:
                row.value      = value
                row.updated_at = datetime.utcnow()
            else:
                sess.add(CollectionState(key=key, value=value))
            sess.commit()

    # ------------------------------------------------------------------
    # Device Statistics (NEW)
    # ------------------------------------------------------------------

    def insert_device_stat(self, data: Dict[str, Any]) -> bool:
        """Insert a device statistic snapshot."""
        device_mac = data.get("device_mac", "").lower()
        if not device_mac:
            return False

        try:
            with self._session() as sess:
                rec = DeviceStat(
                    timestamp               = data.get("timestamp", datetime.utcnow()),
                    device_mac              = device_mac,
                    device_name             = data.get("device_name"),
                    device_model            = data.get("device_model"),
                    device_ip               = data.get("device_ip"),
                    cpu_utilization_pct     = data.get("cpu_utilization_pct"),
                    memory_utilization_pct  = data.get("memory_utilization_pct"),
                    load_average_1min       = data.get("load_average_1min"),
                    load_average_5min       = data.get("load_average_5min"),
                    load_average_15min      = data.get("load_average_15min"),
                    uptime_sec              = data.get("uptime_sec"),
                    last_heartbeat_at       = data.get("last_heartbeat_at"),
                    temp_cpu                = data.get("temp_cpu"),
                    temp_board              = data.get("temp_board"),
                    temp_phy                = data.get("temp_phy"),
                    tx_retries_pct_24g      = data.get("tx_retries_pct_24g"),
                    tx_retries_pct_5g       = data.get("tx_retries_pct_5g"),
                    tx_retries_pct_6g       = data.get("tx_retries_pct_6g"),
                    frequency_24g           = data.get("frequency_24g"),
                    frequency_5g            = data.get("frequency_5g"),
                    frequency_6g            = data.get("frequency_6g"),
                    tx_rate_bps             = data.get("tx_rate_bps"),
                    rx_rate_bps             = data.get("rx_rate_bps"),
                )
                sess.add(rec)
                sess.commit()
                return True
        except Exception as exc:
            logger.warning("Failed to insert device stat: {}", exc)
            return False

    def get_device_stats(self, device_mac: str, hours: int = 24) -> pd.DataFrame:
        """Get historical device statistics."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            rows = (
                sess.query(DeviceStat)
                .filter(
                    DeviceStat.device_mac == device_mac.lower(),
                    DeviceStat.timestamp >= since
                )
                .order_by(DeviceStat.timestamp.asc())
                .all()
            )

        if not rows:
            return pd.DataFrame()

        return pd.DataFrame([{
            "timestamp":      r.timestamp,
            "cpu_pct":        r.cpu_utilization_pct,
            "memory_pct":     r.memory_utilization_pct,
            "load_1min":      r.load_average_1min,
            "load_5min":      r.load_average_5min,
            "load_15min":     r.load_average_15min,
            "temp_cpu":       r.temp_cpu,
            "temp_board":     r.temp_board,
            "temp_phy":       r.temp_phy,
            "tx_retries_24g": r.tx_retries_pct_24g,
            "tx_retries_5g":  r.tx_retries_pct_5g,
            "tx_retries_6g":  r.tx_retries_pct_6g,
        } for r in rows])

    def get_latest_device_stat(self) -> pd.DataFrame:
        """Most recent hardware snapshot for every monitored device."""
        with self._session() as sess:
            subq = (
                sess.query(
                    DeviceStat.device_mac,
                    func.max(DeviceStat.timestamp).label("max_ts"),
                )
                .group_by(DeviceStat.device_mac)
                .subquery()
            )
            rows = (
                sess.query(DeviceStat)
                .join(
                    subq,
                    (DeviceStat.device_mac == subq.c.device_mac)
                    & (DeviceStat.timestamp == subq.c.max_ts),
                )
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "device_mac":   r.device_mac,
            "device_name":  r.device_name or r.device_mac,
            "device_model": r.device_model,
            "cpu_pct":      r.cpu_utilization_pct,
            "memory_pct":   r.memory_utilization_pct,
            "load_1min":    r.load_average_1min,
            "load_5min":    r.load_average_5min,
            "load_15min":   r.load_average_15min,
            "temp_cpu":     r.temp_cpu,
            "temp_board":   r.temp_board,
            "temp_phy":     r.temp_phy,
            "uptime_sec":   r.uptime_sec,
            "timestamp":    r.timestamp,
        } for r in rows])

    # ------------------------------------------------------------------
    # Port Statistics (NEW)
    # ------------------------------------------------------------------

    def insert_port_stats(self, records: List[Dict[str, Any]]) -> None:
        with self._session() as sess:
            ts = datetime.utcnow()
            for r in records:
                sess.add(PortStat(
                    timestamp      = ts,
                    device_mac     = r["device_mac"].lower(),
                    port_idx       = r.get("port_idx"),
                    port_name      = r.get("port_name"),
                    speed          = r.get("speed"),
                    is_up          = r.get("is_up"),
                    rx_bytes       = r.get("rx_bytes"),
                    tx_bytes       = r.get("tx_bytes"),
                    rx_bytes_rate  = r.get("rx_bytes_rate"),
                    tx_bytes_rate  = r.get("tx_bytes_rate"),
                    rx_errors      = r.get("rx_errors"),
                    tx_errors      = r.get("tx_errors"),
                    rx_dropped     = r.get("rx_dropped"),
                    tx_dropped     = r.get("tx_dropped"),
                    rx_multicast   = r.get("rx_multicast"),
                    poe_power_w    = r.get("poe_power_w"),
                ))
            sess.commit()

    def get_latest_port_stats(self, device_mac: str) -> pd.DataFrame:
        """Latest port snapshot for a device, one row per port."""
        with self._session() as sess:
            subq = (
                sess.query(
                    PortStat.device_mac,
                    func.max(PortStat.timestamp).label("max_ts"),
                )
                .filter(PortStat.device_mac == device_mac.lower())
                .group_by(PortStat.device_mac)
                .subquery()
            )
            rows = (
                sess.query(PortStat)
                .join(
                    subq,
                    (PortStat.device_mac == subq.c.device_mac)
                    & (PortStat.timestamp == subq.c.max_ts),
                )
                .order_by(PortStat.port_idx)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "port_idx":     r.port_idx,
            "port_name":    r.port_name or f"Port {r.port_idx}",
            "speed":        r.speed,
            "is_up":        r.is_up,
            "rx_bytes":     r.rx_bytes,
            "tx_bytes":     r.tx_bytes,
            "rx_bytes_rate": r.rx_bytes_rate,
            "tx_bytes_rate": r.tx_bytes_rate,
            "rx_errors":    r.rx_errors,
            "tx_errors":    r.tx_errors,
            "rx_dropped":   r.rx_dropped,
            "tx_dropped":   r.tx_dropped,
            "poe_power_w":  r.poe_power_w,
        } for r in rows])

    # ------------------------------------------------------------------
    # Speedtest Results (NEW)
    # ------------------------------------------------------------------

    def insert_speedtest_result(self, data: Dict[str, Any]) -> None:
        with self._session() as sess:
            sess.add(SpeedtestResult(
                timestamp     = data.get("timestamp", datetime.utcnow()),
                interface     = data.get("interface", "WAN"),
                ping_ms       = data.get("ping_ms"),
                download_mbps = data.get("download_mbps"),
                upload_mbps   = data.get("upload_mbps"),
                isp_name      = data.get("isp_name"),
                isp_org       = data.get("isp_org"),
                wan_ip        = data.get("wan_ip"),
            ))
            sess.commit()

    def upsert_speedtest_result(self, data: Dict[str, Any]) -> str:
        """
        Grava um speedtest com o horário do próprio UDM. Linha antiga do mesmo teste
        (gravada pelo caminho legado com o horário da coleta, minutos ou horas depois se o
        coletor estava parado, e possivelmente com a WAN errada) é corrigida em vez de
        duplicada: mesma velocidade e mesmo ping até 1 dia após o teste.
        Retorna "inserted", "fixed" ou "exists".
        """
        ts = data["timestamp"]
        with self._session() as sess:
            same = (sess.query(SpeedtestResult)
                    .filter(SpeedtestResult.timestamp >= ts - timedelta(minutes=1),
                            SpeedtestResult.timestamp <= ts + timedelta(days=1),
                            SpeedtestResult.download_mbps == data.get("download_mbps"),
                            SpeedtestResult.upload_mbps == data.get("upload_mbps"),
                            or_(SpeedtestResult.ping_ms.is_(None),
                                SpeedtestResult.ping_ms == data.get("ping_ms")))
                    .order_by(SpeedtestResult.timestamp.asc())
                    .first())
            if same is not None:
                if (same.interface, same.timestamp, same.isp_name) == (
                        data["interface"], ts, data.get("isp_name") or same.isp_name):
                    return "exists"
                same.interface = data["interface"]
                same.timestamp = ts
                same.ping_ms   = data.get("ping_ms", same.ping_ms)
                same.isp_name  = data.get("isp_name") or same.isp_name
                sess.commit()
                return "fixed"
            sess.add(SpeedtestResult(
                timestamp     = ts,
                interface     = data["interface"],
                ping_ms       = data.get("ping_ms"),
                download_mbps = data.get("download_mbps"),
                upload_mbps   = data.get("upload_mbps"),
                isp_name      = data.get("isp_name"),
            ))
            sess.commit()
            return "inserted"

    def get_speedtest_history(self, days: int = 30) -> pd.DataFrame:
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(SpeedtestResult)
                .filter(SpeedtestResult.timestamp >= since)
                .order_by(SpeedtestResult.timestamp.asc())
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "timestamp":     r.timestamp,
            "interface":     r.interface,
            "ping_ms":       r.ping_ms,
            "download_mbps": r.download_mbps,
            "upload_mbps":   r.upload_mbps,
            "isp_name":      r.isp_name,
            "wan_ip":        r.wan_ip,
        } for r in rows])

    def get_latest_speedtest(self) -> Optional[Dict[str, Any]]:
        with self._session() as sess:
            row = (
                sess.query(SpeedtestResult)
                .order_by(SpeedtestResult.timestamp.desc())
                .first()
            )
        if not row:
            return None
        return {
            "timestamp":     row.timestamp,
            "interface":     row.interface,
            "ping_ms":       row.ping_ms,
            "download_mbps": row.download_mbps,
            "upload_mbps":   row.upload_mbps,
            "isp_name":      row.isp_name,
            "isp_org":       row.isp_org,
            "wan_ip":        row.wan_ip,
        }

    def get_wan_latency_baseline(self, days: int = 30) -> Dict[str, float]:
        """Média histórica de latência por interface (exclui últimas 2h para evitar contaminação)."""
        since = datetime.utcnow() - timedelta(days=days)
        recent_cutoff = datetime.utcnow() - timedelta(hours=2)
        with self._session() as sess:
            rows = (
                sess.query(WANStatus.interface, func.avg(WANStatus.latency_ms))
                .filter(
                    WANStatus.timestamp >= since,
                    WANStatus.timestamp < recent_cutoff,
                    WANStatus.latency_ms.isnot(None),
                    WANStatus.latency_ms > 0,
                    WANStatus.status == "ok",
                )
                .group_by(WANStatus.interface)
                .all()
            )
        return {iface: round(float(avg), 1) for iface, avg in rows if avg}

    def get_wan_latency_sparkline(self, iface: str, points: int = 30) -> List[float]:
        """Últimas N leituras de latência (ms) de uma interface — pra sparkline, sem resample."""
        with self._session() as sess:
            rows = (
                sess.query(WANStatus.latency_ms)
                .filter(
                    WANStatus.interface == iface,
                    WANStatus.status == "ok",
                    WANStatus.latency_ms.isnot(None),
                )
                .order_by(WANStatus.timestamp.desc())
                .limit(points)
                .all()
            )
        return [float(r[0]) for r in reversed(rows) if r[0] is not None]

    def get_blocks_hourly(self, hours: int = 12) -> List[int]:
        """Bloqueios de firewall por hora, últimas N horas (mais antigo primeiro) — pra sparkline."""
        since = datetime.utcnow().replace(minute=0, second=0, microsecond=0) - timedelta(hours=hours - 1)
        # GROUP BY no SQL em vez de trazer cada linha e fazer o bucket em Python —
        # mesmo resultado, menos dado trafegado entre o DB e o processo.
        bucket_expr = func.strftime(
            "%Y-%m-%d %H:00:00",
            FirewallBlock.timestamp,
        )
        with self._session() as sess:
            rows = (
                sess.query(bucket_expr.label("bucket"), func.count().label("cnt"))
                .filter(FirewallBlock.timestamp >= since)
                .group_by("bucket")
                .all()
            )
        counts = {bucket: cnt for bucket, cnt in rows}
        buckets = []
        for i in range(hours):
            bucket_dt = since + timedelta(hours=i)
            buckets.append(counts.get(bucket_dt.strftime("%Y-%m-%d %H:00:00"), 0))
        return buckets

    def get_wan_latency_history(self, hours: int = 24) -> pd.DataFrame:
        """Histórico de latência WAN das últimas N horas, amostrado a cada 5min."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            rows = (
                sess.query(WANStatus)
                .filter(WANStatus.timestamp >= since, WANStatus.status == "ok",
                        WANStatus.latency_ms.isnot(None))
                .order_by(WANStatus.timestamp)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        df = pd.DataFrame([{
            "timestamp":  r.timestamp,
            "interface":  r.interface,
            "latency_ms": r.latency_ms,
        } for r in rows])
        # Resample a cada 5 min para reduzir pontos
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = (
            df.set_index("timestamp")
            .groupby("interface")
            .resample("5min")["latency_ms"]
            .mean()
            .reset_index()
        )
        return df

    def get_reliability_scores(self) -> Dict[str, Any]:
        """
        Calcula scores de confiabilidade em 4 dimensões (total 100 pontos).

        Conectividade (35): WAN online, latência dentro do baseline, VPN ativa.
        Segurança     (25): alertas críticos, IDS funcional.
        Hardware      (20): CPU, memória, temperatura.
        Cobertura     (20): collector ativo, retenção configurada, speedtest recente.
        """
        now = datetime.utcnow()
        since_24h = now - timedelta(hours=24)
        result: Dict[str, Any] = {}

        # ── 1. Conectividade (35 pts) ──────────────────────────────────
        conn = 0

        wan_df = self.get_latest_wan_status()
        if not wan_df.empty:
            ok_count = sum(1 for _, r in wan_df.iterrows()
                           if str(r.get("status", "")).lower() == "ok")
            conn += 15 if ok_count == len(wan_df) else (5 if ok_count > 0 else 0)
        else:
            conn += 5

        with self._session() as sess:
            lat_alert = (
                sess.query(Alert)
                .filter(Alert.source_key.like("wan:latency:%"),
                        Alert.resolved_at.is_(None))
                .first()
            )
        if lat_alert is None:
            conn += 10
        elif lat_alert.severity == "warning":
            conn += 7
        else:
            conn += 3

        vpn_df = self.get_vpn_status()
        if not vpn_df.empty:
            all_up = all(str(r.get("status", "")).lower() == "running"
                         for _, r in vpn_df.iterrows())
            conn += 10 if all_up else 4
        else:
            conn += 5

        result["conectividade"] = {"score": conn, "max": 35, "label": "Conectividade"}

        # ── 2. Segurança (25 pts) ──────────────────────────────────────
        sec = 0

        with self._session() as sess:
            crit_sec = (
                sess.query(func.count(Alert.id))
                .filter(Alert.severity == "critical", Alert.category == "security",
                        Alert.resolved_at.is_(None))
                .scalar()
            ) or 0
            ids_today = (
                sess.query(func.count(FirewallBlock.id))
                .filter(FirewallBlock.category == "IDS/IPS",
                        FirewallBlock.timestamp >= since_24h)
                .scalar()
            ) or 0

        sec += 15 if crit_sec == 0 else 8
        sec += 10 if ids_today > 0 else 5  # IDS detecting events = it's active

        result["seguranca"] = {"score": sec, "max": 25, "label": "Segurança"}

        # ── 3. Hardware (20 pts) ───────────────────────────────────────
        hw = 0

        hw_df = self.get_latest_device_stat()
        if not hw_df.empty:
            row = hw_df.iloc[0]
            cpu  = float(row.get("cpu_pct")    or 0)
            mem  = float(row.get("memory_pct") or 0)
            temp = float(row.get("temp_cpu")   or 0)
            hw += 7 if cpu  < 50 else (5 if cpu  < 70 else (3 if cpu  < 80 else 1))
            hw += 7 if mem  < 75 else (5 if mem  < 85 else (3 if mem  < 90 else 1))
            hw += 6 if temp < 45 else (4 if temp < 55 else (2 if temp < 65 else 0))
        else:
            hw = 10

        result["hardware"] = {"score": hw, "max": 20, "label": "Hardware"}

        # ── 4. Cobertura de Monitoramento (20 pts) ────────────────────
        cov = 0

        with self._session() as sess:
            state = (
                sess.query(CollectionState)
                .filter(CollectionState.key == "last_collection_ts")
                .first()
            )
        if state:
            try:
                age_min = (now - datetime.fromisoformat(state.value)).total_seconds() / 60
                cov += 8 if age_min <= 3 else (5 if age_min <= 10 else 2)
            except Exception:
                cov += 2

        cov += 4  # retenção configurada

        with self._session() as sess:
            coll_alert = (
                sess.query(Alert)
                .filter(Alert.source_key == "system:collector",
                        Alert.resolved_at.is_(None))
                .first()
            )
        cov += 4 if coll_alert is None else 1

        last_st = self.get_latest_speedtest()
        if last_st and last_st.get("timestamp"):
            age_days = (now - last_st["timestamp"]).days
            cov += 4 if age_days <= 14 else (2 if age_days <= 30 else 0)

        result["cobertura"] = {"score": cov, "max": 20, "label": "Cobertura"}

        # ── Total ─────────────────────────────────────────────────────
        total = sum(v["score"] for v in result.values())
        max_t = sum(v["max"]   for v in result.values())
        result["total"] = {"score": total, "max": max_t, "label": "Score Geral"}

        return result

    # ------------------------------------------------------------------
    # Network Statistics (NEW)
    # ------------------------------------------------------------------

    def insert_network_stat(self, data: Dict[str, Any]) -> bool:
        """Insert a network statistic snapshot."""
        network_name = data.get("network_name")
        if not network_name:
            return False

        try:
            with self._session() as sess:
                rec = NetworkStat(
                    timestamp       = data.get("timestamp", datetime.utcnow()),
                    network_name    = network_name,
                    network_id      = data.get("network_id"),
                    ip_subnet       = data.get("ip_subnet"),
                    num_clients     = data.get("num_clients", 0),
                    up_bytes        = data.get("up_bytes", 0),
                    down_bytes      = data.get("down_bytes", 0),
                    up_bytes_rate   = data.get("up_bytes_rate"),
                    down_bytes_rate = data.get("down_bytes_rate"),
                )
                sess.add(rec)
                sess.commit()
                return True
        except Exception as exc:
            logger.warning("Failed to insert network stat: {}", exc)
            return False

    def get_network_stats(self, network_name: str, hours: int = 24) -> pd.DataFrame:
        """Get historical network statistics."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            rows = (
                sess.query(NetworkStat)
                .filter(
                    NetworkStat.network_name == network_name,
                    NetworkStat.timestamp >= since
                )
                .order_by(NetworkStat.timestamp.asc())
                .all()
            )
        
        if not rows:
            return pd.DataFrame()
        
        return pd.DataFrame([{
            "timestamp": r.timestamp,
            "num_clients": r.num_clients,
            "up_bytes": r.up_bytes,
            "down_bytes": r.down_bytes,
            "up_rate_bps": r.up_bytes_rate,
            "down_rate_bps": r.down_bytes_rate,
        } for r in rows])

    # ------------------------------------------------------------------
    # VPN Status
    # ------------------------------------------------------------------

    def insert_vpn_statuses(self, records: List[Dict[str, Any]], ts: datetime) -> None:
        with self._session() as sess:
            for r in records:
                sess.add(VPNStatus(
                    timestamp   = ts,
                    tunnel_name = r.get("tunnel_name"),
                    status      = r.get("status", "unknown"),
                    remote_ip   = r.get("remote_ip"),
                    uptime      = r.get("uptime"),
                    source      = r.get("source"),
                ))
            sess.commit()

    def get_vpn_status(self) -> pd.DataFrame:
        """Latest snapshot of each VPN tunnel/session."""
        with self._session() as sess:
            subq = (
                sess.query(
                    VPNStatus.tunnel_name,
                    func.max(VPNStatus.timestamp).label("max_ts"),
                )
                .group_by(VPNStatus.tunnel_name)
                .subquery()
            )
            rows = (
                sess.query(VPNStatus)
                .join(
                    subq,
                    (VPNStatus.tunnel_name == subq.c.tunnel_name)
                    & (VPNStatus.timestamp == subq.c.max_ts),
                )
                .all()
            )
        if not rows:
            return pd.DataFrame()
        # Só túneis vistos na coleta mais recente: um túnel renomeado/removido no
        # UDM (ALARES-DC → Brisanet-DC, 2026-12-01) ficava listado para sempre com
        # a última leitura velha, duplicando o card e o alerta.
        newest = max(r.timestamp for r in rows)
        rows = [r for r in rows if (newest - r.timestamp).total_seconds() <= 600]
        return pd.DataFrame([{
            "tunnel_name": r.tunnel_name,
            "status":      r.status,
            "remote_ip":   r.remote_ip,
            "uptime":      r.uptime,
            "source":      r.source,
            "timestamp":   r.timestamp,
        } for r in rows])

    def get_vpn_uptime_stats(self, days: int = 7) -> Dict[str, Dict]:
        """
        Calcula uptime % por túnel VPN nos últimos N dias.
        Retorna dict: {tunnel_name: {uptime_pct, down_events, total_samples}}
        """
        cutoff = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(
                    VPNStatus.tunnel_name,
                    VPNStatus.status,
                    func.count(VPNStatus.id).label("cnt"),
                )
                .filter(VPNStatus.timestamp >= cutoff)
                .group_by(VPNStatus.tunnel_name, VPNStatus.status)
                .all()
            )

        result: Dict[str, Dict] = {}
        for row in rows:
            name = row.tunnel_name
            if name not in result:
                result[name] = {"up": 0, "down": 0, "total": 0}
            if row.status in ("running", "ok"):
                result[name]["up"] += row.cnt
            else:
                result[name]["down"] += row.cnt
            result[name]["total"] += row.cnt

        return {
            name: {
                "uptime_pct":    round(100 * d["up"] / d["total"], 1) if d["total"] else 0.0,
                "down_events":   d["down"],
                "total_samples": d["total"],
            }
            for name, d in result.items()
        }

    # ------------------------------------------------------------------
    # Alert management
    # ------------------------------------------------------------------

    def upsert_alert(
        self,
        source_key: str,
        severity: str,
        category: str,
        title: str,
        message: str,
        entity: Optional[str] = None,
        entity_label: Optional[str] = None,
    ) -> bool:
        """Create a new alert or update title/message if they changed.

        `entity`/`entity_label` identificam a entidade física/lógica afetada
        (MAC de AP, nome de interface WAN, nome de túnel VPN...) — usados pra
        agrupar alertas correlatos como um único incidente na UI. Deixe None
        para alertas que já são agregados/globais por natureza.

        Returns True when a NEW alert was created (used to trigger the
        optional TomTicket integration only once per incident, not on
        every collection cycle while the alert stays active).
        """
        created = False
        with self._session() as sess:
            existing = (
                sess.query(Alert)
                .filter_by(source_key=source_key, is_active=True)
                .first()
            )
            if existing is None:
                sess.add(Alert(
                    severity     = severity,
                    category     = category,
                    title        = title,
                    message      = message,
                    is_active    = True,
                    source_key   = source_key,
                    entity       = entity,
                    entity_label = entity_label,
                ))
                sess.commit()
                logger.warning("🚨 Alerta criado [{}]: {}", severity.upper(), title)
                created = True
            elif existing.title != title or existing.message != message:
                existing.title   = title
                existing.message = message
                if entity is not None:
                    existing.entity = entity
                if entity_label is not None:
                    existing.entity_label = entity_label
                sess.commit()
                logger.info("🔄 Alerta atualizado [{}]: {}", source_key, title)

        if created:
            maybe_open_ticket(source_key, severity, category, title, message)
            notify_alert(source_key, severity, category, title, message,
                         entity_label=entity_label)
        return created

    def resolve_alert(self, source_key: str) -> None:
        """Mark all active alerts with this source_key as resolved."""
        with self._session() as sess:
            rows = (
                sess.query(Alert)
                .filter_by(source_key=source_key, is_active=True)
                .all()
            )
            if rows:
                for row in rows:
                    row.is_active  = False
                    row.resolved_at = datetime.utcnow()
                sess.commit()
                logger.info("✅ Alerta resolvido: {}", source_key)
                r0 = rows[0]
                notify_alert(source_key, r0.severity, r0.category, r0.title, r0.message,
                             resolved=True, entity_label=r0.entity_label)

    def resolve_stale_alerts_by_prefix(self, prefix: str, active_keys: set,
                                       notify: bool = True) -> None:
        """
        Resolve alertas ativos cujo source_key começa com `prefix` mas não está em
        `active_keys` — sincroniza um conjunto de alertas por-entidade (ex: um alerta
        por AP com RF interference) quando o conjunto de entidades afetadas muda a
        cada ciclo, sem precisar rastrear estado manualmente entre chamadas.
        """
        with self._session() as sess:
            rows = (
                sess.query(Alert)
                .filter(Alert.source_key.like(f"{prefix}%"), Alert.is_active.is_(True))
                .all()
            )
            stale = [r for r in rows if r.source_key not in active_keys]
            for r in stale:
                r.is_active   = False
                r.resolved_at = datetime.utcnow()
            if stale:
                sess.commit()
                for r in stale:
                    logger.info("✅ Alerta resolvido: {}", r.source_key)
                    if notify:
                        notify_alert(r.source_key, r.severity, r.category, r.title, r.message,
                                     resolved=True, entity_label=r.entity_label)

    def get_active_alerts(self) -> pd.DataFrame:
        """All currently active (unresolved) alerts, newest first."""
        with self._session() as sess:
            rows = (
                sess.query(Alert)
                .filter_by(is_active=True)
                .order_by(Alert.created_at.desc())
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "id":           r.id,
            "created_at":   r.created_at,
            "severity":     r.severity,
            "category":     r.category,
            "title":        r.title,
            "message":      r.message,
            "source_key":   r.source_key,
            "entity":       r.entity,
            "entity_label": r.entity_label,
        } for r in rows])

    _SEV_RANK = {"critical": 0, "warning": 1, "info": 2}

    def get_active_alerts_grouped(self) -> List[Dict[str, Any]]:
        """
        Alertas ativos agrupados por entidade (mesmo AP, mesma interface WAN,
        mesmo túnel VPN...) — correlação simples de causa raiz. Alertas sem
        entidade (já são agregados/globais, ex.: RF interference cobrindo
        vários dispositivos de uma vez) viram grupos de 1 item cada, então a
        UI pode renderizar tudo com o mesmo componente.

        Retorna lista ordenada por severidade mais grave primeiro, depois
        por incidentes com mais alertas correlacionados primeiro.
        """
        with self._session() as sess:
            rows = (
                sess.query(Alert)
                .filter_by(is_active=True)
                .order_by(Alert.created_at.desc())
                .all()
            )
        if not rows:
            return []

        groups: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            # cada alerta sem entidade vira seu próprio grupo (chave única por id)
            key = f"entity:{r.entity}" if r.entity else f"solo:{r.id}"
            if key not in groups:
                groups[key] = {
                    "entity":       r.entity,
                    "entity_label": r.entity_label,
                    "alerts":       [],
                }
            groups[key]["alerts"].append({
                "id":         r.id,
                "created_at": r.created_at,
                "severity":   r.severity,
                "category":   r.category,
                "title":      r.title,
                "message":    r.message,
                "source_key": r.source_key,
            })

        result = []
        for g in groups.values():
            sevs = [a["severity"] for a in g["alerts"]]
            worst = min(sevs, key=lambda s: self._SEV_RANK.get(s, 9))
            g["severity"]  = worst
            g["count"]     = len(g["alerts"])
            g["alerts"].sort(key=lambda a: self._SEV_RANK.get(a["severity"], 9))
            result.append(g)

        result.sort(key=lambda g: (self._SEV_RANK.get(g["severity"], 9), -g["count"]))
        return result

    def get_alert_history(self, days: int = 7) -> pd.DataFrame:
        """All alerts (active + resolved) from the last N days."""
        since = datetime.utcnow() - timedelta(days=days)
        with self._session() as sess:
            rows = (
                sess.query(Alert)
                .filter(Alert.created_at >= since)
                .order_by(Alert.created_at.desc())
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "id":          r.id,
            "created_at":  r.created_at,
            "resolved_at": r.resolved_at,
            "severity":    r.severity,
            "category":    r.category,
            "title":       r.title,
            "message":     r.message,
            "is_active":   r.is_active,
            "source_key":  r.source_key,
        } for r in rows])

    def get_system_uptime(self) -> Optional[int]:
        """Returns the gateway (UDM-Pro/USG) uptime in seconds.

        Tenta em ordem:
          1. device_stat (tabela com uptime por dispositivo)
          2. wan_status.uptime para WAN (armazenado a partir de gw_system-stats ou
             uptime_stats.WAN — ambos refletem o uptime do gateway/link WAN)
        """
        from sqlalchemy import or_
        # ── 1. device_stat ────────────────────────────────────────────
        try:
            with self._session() as sess:
                subq = (
                    sess.query(
                        DeviceStat.device_mac,
                        func.max(DeviceStat.timestamp).label("max_ts"),
                    )
                    .group_by(DeviceStat.device_mac)
                    .subquery()
                )
                base_q = (
                    sess.query(DeviceStat.uptime_sec)
                    .join(
                        subq,
                        (DeviceStat.device_mac == subq.c.device_mac)
                        & (DeviceStat.timestamp == subq.c.max_ts),
                    )
                )
                gw_row = (
                    base_q.filter(
                        or_(
                            DeviceStat.device_model.like("UDM%"),
                            DeviceStat.device_model.like("USG%"),
                            DeviceStat.device_model.like("UDR%"),
                            DeviceStat.device_model.like("UNVR%"),
                        )
                    )
                    .order_by(DeviceStat.uptime_sec.desc())
                    .first()
                )
                if gw_row and gw_row[0]:
                    return gw_row[0]
                row = base_q.order_by(DeviceStat.uptime_sec.desc()).first()
                if row and row[0]:
                    return row[0]
        except Exception:
            pass  # tabela pode não existir em instâncias antigas

        # ── 2. wan_status.uptime para WAN (gw uptime / link uptime) ──
        with self._session() as sess:
            row = (
                sess.query(WANStatus.uptime)
                .filter(WANStatus.interface == "WAN", WANStatus.uptime.isnot(None))
                .order_by(WANStatus.timestamp.desc())
                .first()
            )
            return row[0] if row else None

    def get_monthly_wan_bytes(self) -> Dict[str, int]:
        """
        Uso mensal de dados WAN.

        Fonte primária: bucket mensal de /stat/report/monthly.gw — calculado pelo
        controlador UniFi com precisão total do mês.

        Fallback: soma dos buckets horários — pode estar incompleta se a API retornar
        apenas os últimos N pontos (tipicamente ~7 dias), gerando valor subestimado.

        Returns {"rx_bytes": N, "tx_bytes": N}.
        """
        now   = datetime.utcnow()
        start = datetime(now.year, now.month, 1)
        with self._session() as sess:
            # Primário: bucket mensal (total exato do mês completo)
            row_m = (
                sess.query(
                    func.sum(WANThroughput.rx_bytes),
                    func.sum(WANThroughput.tx_bytes),
                )
                .filter(
                    WANThroughput.interval == "monthly",
                    WANThroughput.timestamp >= start,
                )
                .first()
            )
            if row_m and row_m[0]:
                return {"rx_bytes": int(row_m[0]), "tx_bytes": int(row_m[1] or 0)}

            # Fallback: soma dos buckets horários disponíveis
            row = (
                sess.query(
                    func.sum(WANThroughput.rx_bytes),
                    func.sum(WANThroughput.tx_bytes),
                )
                .filter(
                    WANThroughput.interval == "hourly",
                    WANThroughput.timestamp >= start,
                )
                .first()
            )
            if row and row[0]:
                return {"rx_bytes": int(row[0]), "tx_bytes": int(row[1] or 0)}

        return {"rx_bytes": 0, "tx_bytes": 0}

    # ------------------------------------------------------------------
    # WAN Throughput History
    # ------------------------------------------------------------------

    def insert_wan_throughput(
        self, records: List[Dict[str, Any]], interval: str = "hourly"
    ) -> int:
        """Insert historical WAN throughput buckets; skip duplicates by timestamp+interval."""
        inserted = 0
        with self._session() as sess:
            for r in records:
                ts = r.get("timestamp")
                if ts is None:
                    continue
                exists = (
                    sess.query(WANThroughput)
                    .filter_by(timestamp=ts, interval=interval)
                    .first()
                )
                if exists:
                    continue
                sess.add(WANThroughput(
                    timestamp  = ts,
                    interval   = interval,
                    rx_bytes   = r.get("rx_bytes", 0),
                    tx_bytes   = r.get("tx_bytes", 0),
                    rx_dropped = r.get("rx_dropped", 0),
                    tx_dropped = r.get("tx_dropped", 0),
                ))
                inserted += 1
            sess.commit()
        return inserted

    # ------------------------------------------------------------------
    # WAN events (system-log INTERNET_AND_WAN) — quedas, failover, perda
    # ------------------------------------------------------------------

    def insert_wan_events(self, records: List[Dict[str, Any]]) -> int:
        """Insere eventos novos (dedupe pelo id do UDM). Retorna quantos eram novos."""
        if not records:
            return 0
        with self._session() as sess:
            ids = [r["id"] for r in records]
            seen = {row[0] for row in sess.query(WanEvent.id).filter(WanEvent.id.in_(ids)).all()}
            new = [WanEvent(**r) for r in records if r["id"] not in seen]
            sess.add_all(new)
            sess.commit()
            return len(new)

    def get_kpi_daily(self) -> pd.DataFrame:
        """Histórico permanente de KPIs (formato longo: day, metric, value). Ver src/kpi.py."""
        with self._session() as sess:
            rows = sess.query(KpiDaily.day, KpiDaily.metric, KpiDaily.value).all()
        return pd.DataFrame([tuple(r) for r in rows], columns=["day", "metric", "value"])

    def get_wan_events(self, hours: int = 24 * 60, keys: Optional[List[str]] = None) -> pd.DataFrame:
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            q = sess.query(WanEvent).filter(WanEvent.timestamp >= since)
            if keys:
                q = q.filter(WanEvent.key.in_(keys))
            rows = q.order_by(WanEvent.timestamp.asc()).all()
        if not rows:
            return pd.DataFrame()
        cols = ["id", "timestamp", "key", "wan_id", "wan_name", "isp_name", "subnet",
                "duration_s", "count", "failover_wan_id", "severity"]
        return pd.DataFrame([{c: getattr(r, c) for c in cols} for r in rows])

    def get_wan_throughput_history(
        self, hours: int = 24, interval: str = "hourly"
    ) -> pd.DataFrame:
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            rows = (
                sess.query(WANThroughput)
                .filter(
                    WANThroughput.interval  == interval,
                    WANThroughput.timestamp >= since,
                )
                .order_by(WANThroughput.timestamp.asc())
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "timestamp": r.timestamp,
            "rx_bytes":  r.rx_bytes,
            "tx_bytes":  r.tx_bytes,
        } for r in rows])

    # ------------------------------------------------------------------
    # Firewall Rules
    # ------------------------------------------------------------------

    def sync_firewall_rules(self, rules_data: List[Dict[str, Any]]) -> Tuple[int, int]:
        """
        Sincronização completa das regras de firewall.

        Insere/atualiza regras presentes na API e remove regras que não
        constam mais na resposta (foram deletadas no UniFi).
        Retorna (upserted, deleted).
        """
        api_ids = set()
        for data in rules_data:
            rule_id = data.get("rule_id") or data.get("_id") or data.get("id")
            if not rule_id:
                continue
            api_ids.add(str(rule_id))
            with self._session() as sess:
                rule = sess.query(FirewallRule).filter_by(rule_id=rule_id).first()
                if rule is None:
                    rule = FirewallRule(rule_id=rule_id)
                    sess.add(rule)
                rule.last_seen   = datetime.utcnow()
                rule.name        = data.get("name")
                rule.enabled     = bool(data.get("enabled", True))
                rule.action      = data.get("action")
                rule.protocol    = data.get("protocol") or data.get("proto_group", "all")
                rule.src_address = data.get("src_address") or data.get("src_address_group")
                rule.src_port    = data.get("src_port")
                rule.dst_address = data.get("dst_address") or data.get("dst_address_group")
                rule.dst_port    = data.get("dst_port")
                rule.rule_index  = data.get("rule_index")
                rule.ruleset     = data.get("ruleset")
                rule.description = data.get("description")
                sess.commit()

        # Remove regras que não estão mais na API
        deleted = 0
        if api_ids:
            with self._session() as sess:
                stale = (
                    sess.query(FirewallRule)
                    .filter(FirewallRule.rule_id.notin_(api_ids))
                    .all()
                )
                for r in stale:
                    sess.delete(r)
                    deleted += 1
                if deleted:
                    sess.commit()

        return len(api_ids), deleted

    def upsert_firewall_rule(self, data: Dict[str, Any]) -> None:
        """Mantido para compatibilidade — prefira sync_firewall_rules()."""
        rule_id = data.get("rule_id") or data.get("_id") or data.get("id")
        if not rule_id:
            return
        with self._session() as sess:
            rule = sess.query(FirewallRule).filter_by(rule_id=rule_id).first()
            if rule is None:
                rule = FirewallRule(rule_id=rule_id)
                sess.add(rule)
            rule.last_seen   = datetime.utcnow()
            rule.name        = data.get("name")
            rule.enabled     = bool(data.get("enabled", True))
            rule.action      = data.get("action")
            rule.protocol    = data.get("protocol") or data.get("proto_group", "all")
            rule.src_address = data.get("src_address") or data.get("src_address_group")
            rule.src_port    = data.get("src_port")
            rule.dst_address = data.get("dst_address") or data.get("dst_address_group")
            rule.dst_port    = data.get("dst_port")
            rule.rule_index  = data.get("rule_index")
            rule.ruleset     = data.get("ruleset")
            rule.description = data.get("description")
            sess.commit()

    def get_firewall_rules(self) -> pd.DataFrame:
        with self._session() as sess:
            rows = (
                sess.query(FirewallRule)
                .order_by(FirewallRule.ruleset, FirewallRule.rule_index)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "rule_id":     r.rule_id,
            "name":        r.name,
            "enabled":     r.enabled,
            "action":      r.action,
            "protocol":    r.protocol,
            "ruleset":     r.ruleset,
            "src_address": r.src_address,
            "src_port":    r.src_port,
            "dst_address": r.dst_address,
            "dst_port":    r.dst_port,
            "rule_index":  r.rule_index,
            "description": r.description,
            "last_seen":   r.last_seen,
        } for r in rows])

    # ------------------------------------------------------------------
    # Port Forwards
    # ------------------------------------------------------------------

    def upsert_port_forward(self, data: Dict[str, Any]) -> None:
        rule_id = data.get("_id") or data.get("id")
        if not rule_id:
            return
        with self._session() as sess:
            rule = sess.query(PortForward).filter_by(rule_id=rule_id).first()
            if rule is None:
                rule = PortForward(rule_id=rule_id)
                sess.add(rule)
            rule.last_seen = datetime.utcnow()
            rule.name      = data.get("name")
            rule.enabled   = bool(data.get("enabled", True))
            rule.proto     = data.get("proto")
            rule.src_port  = str(data.get("src_port") or "any")
            rule.dst_ip    = data.get("dst_ip")
            rule.dst_port  = str(data.get("dst_port") or "")
            rule.fwd_ip    = data.get("fwd_ip") or data.get("fwd")
            rule.fwd_port  = str(data.get("fwd_port") or "")
            rule.log       = bool(data.get("log", False))
            sess.commit()

    # ------------------------------------------------------------------
    # NetFlow — uso de internet por máquina (src/netflow.py)
    # ------------------------------------------------------------------

    def _netflow_names(self) -> Tuple[Dict[str, str], Dict[str, str]]:
        """Nome amigável por MAC e por IP (último IP visto de cada cliente)."""
        with self._engine.connect() as conn:
            rows = conn.execute(text(
                "SELECT mac, ip, COALESCE(NULLIF(name, ''), NULLIF(hostname, ''), mac) "
                "FROM clients ORDER BY last_seen")).fetchall()
        by_mac = {r[0]: r[2] for r in rows if r[0]}
        by_ip = {r[1]: r[2] for r in rows if r[1]}      # ordem por last_seen: o mais recente vence
        return by_mac, by_ip

    @staticmethod
    def _netflow_table(hours: int) -> Tuple[str, str]:
        return ("netflow_client_minute", "minute") if hours <= 48 else ("netflow_client_hour", "hour")

    def get_netflow_clients(self, hours: int = 24) -> pd.DataFrame:
        """
        Uso de internet por máquina nas últimas N horas (NetFlow, já corrigido pela amostragem).
        Colunas: client, client_ip, client_mac, bytes_down, bytes_up, bytes_total, + uma coluna
        de total por link (WAN, WAN2...).
        """
        table, col = self._netflow_table(hours)
        since = (datetime.utcnow() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        df = pd.read_sql(text(
            f"SELECT client_ip, MAX(client_mac) AS client_mac, wan, SUM(bytes_down) AS bytes_down, "
            f"SUM(bytes_up) AS bytes_up FROM {table} WHERE {col} >= :since "
            f"GROUP BY client_ip, wan"), self._engine, params={"since": since})
        cols = ["client", "client_ip", "client_mac", "bytes_down", "bytes_up", "bytes_total"]
        if df.empty:
            return pd.DataFrame(columns=cols)
        df["bytes_total"] = df["bytes_down"] + df["bytes_up"]
        # Registro gravado antes de o coletor publicar o mapa de links fica com o nome da
        # interface (eth8): traduz na leitura com o mapa atual.
        try:
            ifmap = json.loads(self.get_state("wan_ifnames") or "{}")
        except ValueError:
            ifmap = {}
        df["wan"] = df["wan"].map(lambda w: ifmap.get(w, w))
        by_wan = df.pivot_table(index="client_ip", columns="wan", values="bytes_total",
                                aggfunc="sum", fill_value=0)
        out = df.groupby("client_ip").agg(client_mac=("client_mac", "max"), bytes_down=("bytes_down", "sum"),
                                          bytes_up=("bytes_up", "sum"), bytes_total=("bytes_total", "sum"))
        out = out.join(by_wan).reset_index()
        by_mac, by_ip = self._netflow_names()
        out["client"] = [by_mac.get(m) or by_ip.get(ip) or ip
                         for m, ip in zip(out["client_mac"], out["client_ip"])]
        wans = sorted(by_wan.columns)
        return out[cols + wans].sort_values("bytes_total", ascending=False).reset_index(drop=True)

    def get_netflow_series(self, hours: int = 24, top: int = 8) -> pd.DataFrame:
        """
        Série temporal de bytes por máquina (top N pelo total; o resto como "Outros").
        Bucket: 5 min até 24 h, 1 h acima. Colunas: ts (UTC), client, bytes.
        """
        table, col = self._netflow_table(hours)
        since = (datetime.utcnow() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        df = pd.read_sql(text(
            f"SELECT {col} AS ts, client_ip, MAX(client_mac) AS client_mac, "
            f"SUM(bytes_down + bytes_up) AS bytes FROM {table} WHERE {col} >= :since "
            f"GROUP BY {col}, client_ip"), self._engine, params={"since": since})
        if df.empty:
            return pd.DataFrame(columns=["ts", "client", "bytes"])
        df["ts"] = pd.to_datetime(df["ts"], format="mixed")
        df["ts"] = df["ts"].dt.floor("5min" if hours <= 24 else "1h")
        tops = df.groupby("client_ip")["bytes"].sum().nlargest(top).index
        by_mac, by_ip = self._netflow_names()
        macs = df.groupby("client_ip")["client_mac"].max()
        name = {ip: by_mac.get(macs.get(ip)) or by_ip.get(ip) or ip for ip in tops}
        df["client"] = df["client_ip"].map(name).fillna("Outros")
        return df.groupby(["ts", "client"], as_index=False)["bytes"].sum()

    def get_netflow_destinations(self, hours: int = 24, client_ip: Optional[str] = None,
                                 limit: int = 20) -> pd.DataFrame:
        """
        Destinos (IP público + porta) com mais bytes. O NetFlow não traz domínio: o nome vem,
        quando existe, da amostra traffic_flows do próprio UDM para o mesmo IP.
        """
        since = (datetime.utcnow() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        where, params = "hour >= :since", {"since": since, "limit": limit}
        if client_ip:
            where += " AND client_ip = :ip"
            params["ip"] = client_ip
        df = pd.read_sql(text(
            "SELECT remote_ip, remote_port, protocol, SUM(bytes_down) AS bytes_down, "
            "SUM(bytes_up) AS bytes_up, SUM(bytes_down + bytes_up) AS bytes_total, "
            "COUNT(DISTINCT client_ip) AS clients "
            f"FROM netflow_dest_hour WHERE {where} GROUP BY remote_ip, remote_port, protocol "
            "ORDER BY bytes_total DESC LIMIT :limit"), self._engine, params=params)
        if df.empty:
            return pd.DataFrame(columns=["destination", "remote_ip", "remote_port", "protocol",
                                         "bytes_down", "bytes_up", "bytes_total", "clients"])
        ips = list(df["remote_ip"].unique())
        marks = ",".join(f":ip{i}" for i in range(len(ips)))
        with self._engine.connect() as conn:
            dom = dict(conn.execute(text(
                f"SELECT dst_ip, dst_domain FROM traffic_flows WHERE dst_ip IN ({marks}) "
                "AND dst_domain IS NOT NULL AND dst_domain != '' ORDER BY timestamp"),
                {f"ip{i}": ip for i, ip in enumerate(ips)}).fetchall())
        df["destination"] = [dom.get(ip, ip) for ip in df["remote_ip"]]
        df["protocol"] = df["protocol"].map({6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}).fillna(
            df["protocol"].astype(str))
        return df[["destination", "remote_ip", "remote_port", "protocol",
                   "bytes_down", "bytes_up", "bytes_total", "clients"]]

    def get_netflow_coverage(self, hours: int = 24) -> Optional[float]:
        """
        Soma do NetFlow ÷ contador da WAN (wan_throughput horário) nas horas fechadas do
        período. ~1,0 = o NetFlow está vendo o tráfego todo; None sem dados nos dois lados.
        """
        now_h = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
        a = (now_h - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        b = now_h.strftime("%Y-%m-%d %H:%M:%S")
        with self._engine.connect() as conn:
            hours_nf = {r[0][:13]: r[1] for r in conn.execute(text(
                "SELECT hour, SUM(bytes_down + bytes_up) FROM netflow_client_hour "
                "WHERE hour >= :a AND hour < :b GROUP BY hour"), {"a": a, "b": b})}
            hours_wan = {r[0][:13]: r[1] for r in conn.execute(text(
                "SELECT timestamp, SUM(rx_bytes + tx_bytes) FROM wan_throughput "
                "WHERE interval = 'hourly' AND timestamp >= :a AND timestamp < :b "
                "GROUP BY timestamp"), {"a": a, "b": b})}
        both = [h for h in hours_nf if hours_wan.get(h)]
        if not both:
            return None
        return sum(hours_nf[h] for h in both) / sum(hours_wan[h] for h in both)


    def apply_data_retention(self, days: int = 90) -> Dict[str, int]:
        """
        Remove registros mais antigos que N dias das tabelas de alta frequência.

        client_snapshots usa retenção curta (7 dias) — só coletamos clientes
        wireless e o histórico recente é suficiente para análise de qualidade.
        Demais tabelas usam o valor padrão de 90 dias.
        """
        now = datetime.utcnow()
        results: Dict[str, int] = {}
        # (model, ts_field, retention_days)
        high_freq = [
            (ClientSnapshot, "timestamp", 7),
            (WANStatus,      "timestamp", 30),   # 2.5K/dia — 30 dias suficiente para baseline
            (FirewallBlock,  "timestamp", days),
            (DeviceStat,     "timestamp", 30),   # 1.4K/dia
            (PortStat,       "timestamp", 14),   # 12 portas × 60s = 17K linhas/dia
            (NetworkStat,    "timestamp", days),
            (APStat,         "timestamp", 30),   # 1.5K/dia
            (VPNStatus,      "timestamp", 30),   # 2.7K/dia — histórico mensal suficiente
            # Adicionadas na auditoria de 2026-09-04 — estavam sem retenção nenhuma,
            # crescendo sem limite (traffic_flows sozinha já tinha 2,3M linhas / 1,1GB de banco).
            (TrafficFlow,       "timestamp",   14),   # amostra de tráfego recente, não exaustiva (ver docstring do model)
            (DPITraffic,        "timestamp",   30),
            (Threat,            "timestamp",   days),
            (RogueAPSighting,   "timestamp",   30),
            (SpeedtestResult,   "timestamp",   180),  # 1/semana — volume baixo, mantém histórico maior
            (WANThroughput,     "timestamp",   180),  # relatórios mensais dependem de alguns meses de histórico
            (DashboardStat,     "timestamp",   180),  # idem — usado no relatório PDF mensal
            (WanEvent,          "timestamp",   365),  # poucos eventos/mês; histórico longo de estabilidade dos links
            (NetProbe,          "timestamp",   90),   # 4K/dia; o agregado diário fica em kpi_daily
            # NetFlow (src/netflow.py): minuto para o detalhe recente, hora para o histórico
            (NetflowClientMinute, "minute",    7),
            (NetflowClientHour,   "hour",      180),
            (NetflowDestHour,     "hour",      14),
            (AgentInsight,      "created_at",  180),
        ]
        for model, ts_col, retention in high_freq:
            cutoff = now - timedelta(days=retention)
            try:
                with self._session() as sess:
                    deleted = (
                        sess.query(model)
                        .filter(getattr(model, ts_col) < cutoff)
                        .delete(synchronize_session=False)
                    )
                    sess.commit()
                    if deleted:
                        results[model.__tablename__] = deleted
            except Exception as exc:
                logger.warning("Retention error on {}: {}", model.__tablename__, exc)

        # RogueAP não é uma tabela append-only (upsert por bssid) — retenção por
        # last_seen em vez de timestamp de inserção, e bem mais longa (90 dias):
        # um vizinho de RF que sumiu há 3 meses não tem mais valor de triangulação.
        try:
            cutoff_rogue = now - timedelta(days=90)
            with self._session() as sess:
                deleted = (
                    sess.query(RogueAP)
                    .filter(RogueAP.last_seen < cutoff_rogue)
                    .delete(synchronize_session=False)
                )
                sess.commit()
                if deleted:
                    results[RogueAP.__tablename__] = deleted
        except Exception as exc:
            logger.warning("Retention error on {}: {}", RogueAP.__tablename__, exc)

        # Alerts: NUNCA apagar um alerta ativo (is_active=True), mesmo antigo — é
        # exatamente o tipo de dado que a auditoria de 2026-09-04 mostrou que não
        # pode desaparecer silenciosamente. Só remove alertas já RESOLVIDOS e com
        # resolved_at antigo — histórico de auditoria de curto prazo é suficiente.
        try:
            cutoff_alert = now - timedelta(days=180)
            with self._session() as sess:
                deleted = (
                    sess.query(Alert)
                    .filter(Alert.is_active.is_(False), Alert.resolved_at < cutoff_alert)
                    .delete(synchronize_session=False)
                )
                sess.commit()
                if deleted:
                    results[Alert.__tablename__] = deleted
        except Exception as exc:
            logger.warning("Retention error on {}: {}", Alert.__tablename__, exc)

        if results:
            logger.info(
                "Data retention aplicada: removidos {}",
                {k: v for k, v in results.items()},
            )
        return results

    def vacuum_database(self) -> None:
        """
        Recupera espaço em disco depois da retenção (SQLite não devolve espaço após
        DELETE sem VACUUM — o arquivo só cresce). Roda fora da transação normal
        (VACUUM não pode rodar dentro de uma transação aberta) e só faz sentido para
        SQLite; PostgreSQL usa autovacuum próprio, então é pulado nesse caso.
        """
        if not str(self._engine.url).startswith("sqlite"):
            return
        try:
            started = datetime.utcnow()
            # AUTOCOMMIT é obrigatório aqui — VACUUM não pode rodar dentro de uma
            # transação aberta (SQLAlchemy abre uma implícita por padrão).
            with self._engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                conn.execute(text("VACUUM"))
            elapsed = (datetime.utcnow() - started).total_seconds()
            logger.info("VACUUM concluído em {:.1f}s", elapsed)
        except Exception as exc:
            logger.warning("VACUUM falhou (não crítico, tenta de novo no próximo ciclo agendado): {}", exc)

    def get_port_forwards(self) -> pd.DataFrame:
        with self._session() as sess:
            rows = (
                sess.query(PortForward)
                .order_by(PortForward.name)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "name":     r.name,
            "enabled":  r.enabled,
            "proto":    r.proto,
            "src_port": r.src_port,
            "fwd_ip":   r.fwd_ip,
            "fwd_port": r.fwd_port,
            "dst_ip":   r.dst_ip,
            "dst_port": r.dst_port,
            "log":      r.log,
        } for r in rows])

    # ------------------------------------------------------------------
    # Dashboard Stats (/stat/dashboard — hourly WAN quality metrics)
    # ------------------------------------------------------------------

    def insert_dashboard_stat(self, data: Dict[str, Any]) -> bool:
        """Insert one hourly bucket; if the hour already exists, only fill WAN2
        quality columns that are still NULL (backfill), never overwrite."""
        ts = data.get("timestamp")
        if ts is None:
            return False
        w2_cols = ("wan2_latency_avg", "wan2_latency_min", "wan2_latency_max", "wan2_dropped_rate")
        with self._session() as sess:
            existing = sess.query(DashboardStat).filter_by(timestamp=ts).first()
            if existing:
                changed = False
                for c in w2_cols:
                    if getattr(existing, c) is None and data.get(c) is not None:
                        setattr(existing, c, data[c])
                        changed = True
                if changed:
                    sess.commit()
                return False
            sess.add(DashboardStat(
                timestamp     = ts,
                wan_rx_bytes  = data.get("wan_rx_bytes", 0),
                wan_tx_bytes  = data.get("wan_tx_bytes", 0),
                wan2_rx_bytes = data.get("wan2_rx_bytes", 0),
                wan2_tx_bytes = data.get("wan2_tx_bytes", 0),
                latency_avg   = data.get("latency_avg"),
                latency_min   = data.get("latency_min"),
                latency_max   = data.get("latency_max"),
                dropped_rate  = data.get("dropped_rate"),
                retries_rate  = data.get("retries_rate"),
                **{c: data.get(c) for c in w2_cols},
            ))
            sess.commit()
            return True

    def get_dashboard_history(self, hours: int = 25) -> pd.DataFrame:
        """Hourly dashboard quality metrics for the past N hours."""
        since = datetime.utcnow() - timedelta(hours=hours)
        with self._session() as sess:
            rows = (
                sess.query(DashboardStat)
                .filter(DashboardStat.timestamp >= since)
                .order_by(DashboardStat.timestamp.asc())
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "timestamp":     r.timestamp,
            "wan_rx_bytes":  r.wan_rx_bytes,
            "wan_tx_bytes":  r.wan_tx_bytes,
            "wan2_rx_bytes": r.wan2_rx_bytes,
            "wan2_tx_bytes": r.wan2_tx_bytes,
            "latency_avg":   r.latency_avg,
            "latency_min":   r.latency_min,
            "latency_max":   r.latency_max,
            "dropped_rate":  r.dropped_rate,
            "retries_rate":  r.retries_rate,
            "wan2_latency_avg":  r.wan2_latency_avg,
            "wan2_latency_min":  r.wan2_latency_min,
            "wan2_latency_max":  r.wan2_latency_max,
            "wan2_dropped_rate": r.wan2_dropped_rate,
        } for r in rows])

    def get_wan_isp_names(self) -> Dict[str, str]:
        """Operadora atual de cada interface ("WAN"/"WAN2"), pelo evento mais recente
        do UDM que trouxe ISP_NAME. Nada fixo no código: trocou a operadora, o nome
        segue o que o UDM informa."""
        iface = {"WAN1": "WAN", "WAN": "WAN", "WAN2": "WAN2"}
        out: Dict[str, str] = {}
        with self._session() as sess:
            rows = (
                sess.query(WanEvent.wan_id, WanEvent.isp_name)
                .filter(WanEvent.isp_name.isnot(None), WanEvent.isp_name != "")
                .order_by(WanEvent.timestamp.desc())
                .limit(500)
                .all()
            )
        for wan_id, isp in rows:
            k = iface.get((wan_id or "").upper())
            if k and k not in out:
                out[k] = isp
        return out

    # ------------------------------------------------------------------
    # Agent Insights
    # ------------------------------------------------------------------

    def build_network_context(self) -> Dict[str, Any]:
        """
        Constrói contexto compacto da rede para envio ao LLM.
        Apenas dados pré-agregados — sem linhas brutas.
        """
        now = datetime.utcnow()
        cutoff_1h  = now - timedelta(hours=1)
        cutoff_24h = now - timedelta(hours=24)

        with self._session() as sess:
            # WAN — status mais recente por interface
            wan_rows = (
                sess.query(WANStatus)
                .filter(WANStatus.timestamp >= cutoff_1h)
                .order_by(WANStatus.timestamp.desc())
                .limit(10)
                .all()
            )
            wan_by_iface: Dict[str, Any] = {}
            for w in wan_rows:
                if w.interface not in wan_by_iface:
                    wan_by_iface[w.interface] = {
                        "status":     w.status,
                        "latency_ms": w.latency_ms,
                        "uptime_h":   round(w.uptime / 3600, 1) if w.uptime else None,
                    }

            # VPN — status mais recente por túnel
            vpn_rows = (
                sess.query(VPNStatus)
                .filter(VPNStatus.timestamp >= cutoff_1h)
                .order_by(VPNStatus.timestamp.desc())
                .limit(10)
                .all()
            )
            vpn_by_tunnel: Dict[str, str] = {}
            for v in vpn_rows:
                if v.tunnel_name not in vpn_by_tunnel:
                    vpn_by_tunnel[v.tunnel_name] = v.status or "unknown"

            # Bloqueios 1h e 24h
            blocks_1h = (
                sess.query(func.count(FirewallBlock.id))
                .filter(FirewallBlock.timestamp >= cutoff_1h)
                .scalar()
            ) or 0
            blocks_24h = (
                sess.query(func.count(FirewallBlock.id))
                .filter(FirewallBlock.timestamp >= cutoff_24h)
                .scalar()
            ) or 0

            # Top violador 24h
            top_v = (
                sess.query(
                    FirewallBlock.client_mac,
                    FirewallBlock.client_name,
                    func.count(FirewallBlock.id).label("n"),
                )
                .filter(
                    FirewallBlock.timestamp >= cutoff_24h,
                    FirewallBlock.client_mac.isnot(None),
                )
                .group_by(FirewallBlock.client_mac, FirewallBlock.client_name)
                .order_by(func.count(FirewallBlock.id).desc())
                .first()
            )

            # Dispositivos online (últimos 10 min)
            online_cutoff = now - timedelta(minutes=10)
            online = (
                sess.query(func.count(func.distinct(ClientSnapshot.client_mac)))
                .filter(ClientSnapshot.timestamp >= online_cutoff)
                .scalar()
            ) or 0

            total_clients = sess.query(func.count(Client.id)).scalar() or 0

            # Novos dispositivos nas últimas 24h
            new_devices = (
                sess.query(func.count(Client.id))
                .filter(Client.first_seen >= cutoff_24h)
                .scalar()
            ) or 0

            # Latência média 1h do link principal (WAN), só leituras com o link de pé.
            # Antes misturava WAN e WAN2 numa média só.
            avg_lat = (
                sess.query(func.avg(WANStatus.latency_ms))
                .filter(WANStatus.timestamp >= cutoff_1h, WANStatus.interface == "WAN",
                        WANStatus.status == "ok", WANStatus.availability.isnot(None))
                .scalar()
            )

            # Dispositivo mais pesado em CPU (última hora)
            hot_dev = (
                sess.query(DeviceStat.device_name, DeviceStat.cpu_utilization_pct,
                           DeviceStat.temp_cpu)
                .filter(DeviceStat.timestamp >= cutoff_1h,
                        DeviceStat.cpu_utilization_pct.isnot(None))
                .order_by(DeviceStat.cpu_utilization_pct.desc())
                .first()
            )

        ctx: Dict[str, Any] = {
            "ts":           now.strftime("%d/%m/%Y %H:%M"),
            "wan":          wan_by_iface,
            "vpn":          vpn_by_tunnel,
            "blocks_1h":    blocks_1h,
            "blocks_24h":   blocks_24h,
            "devices":      {"online": online, "total": total_clients, "new_24h": new_devices},
            "latency_avg_ms": round(avg_lat, 1) if avg_lat else None,
        }
        if top_v and top_v.n > 0:
            ctx["top_violator"] = {
                "name":   top_v.client_name or top_v.client_mac or "desconhecido",
                "blocks": top_v.n,
            }
        if hot_dev:
            ctx["gateway"] = {
                "cpu_pct":  round(hot_dev.cpu_utilization_pct, 1),
                "temp_cpu": round(hot_dev.temp_cpu, 1) if hot_dev.temp_cpu else None,
            }
        return ctx

    def save_agent_insight(
        self,
        insight_text: str,
        context_hash: str,
        trigger: str,
        tokens_used: int,
        model: str,
        blocks_1h: int = 0,
        wan_status: str = "ok",
        vpn_status: str = "ok",
    ) -> None:
        with self._session() as sess:
            sess.add(AgentInsight(
                insight_text  = insight_text,
                context_hash  = context_hash,
                trigger       = trigger,
                tokens_used   = tokens_used,
                model         = model,
                blocks_1h     = blocks_1h,
                wan_status    = wan_status,
                vpn_status    = vpn_status,
            ))
            sess.commit()

    def get_latest_insight(self) -> Optional[Dict[str, Any]]:
        with self._session() as sess:
            row = (
                sess.query(AgentInsight)
                .order_by(AgentInsight.created_at.desc())
                .first()
            )
        if not row:
            return None
        return {
            "id":           row.id,
            "created_at":   row.created_at,
            "insight_text": row.insight_text,
            "context_hash": row.context_hash,
            "trigger":      row.trigger,
            "tokens_used":  row.tokens_used,
            "model":        row.model,
            "blocks_1h":    row.blocks_1h,
            "wan_status":   row.wan_status,
            "vpn_status":   row.vpn_status,
        }

    def get_agent_insights(self, limit: int = 24) -> pd.DataFrame:
        with self._session() as sess:
            rows = (
                sess.query(AgentInsight)
                .order_by(AgentInsight.created_at.desc())
                .limit(limit)
                .all()
            )
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([{
            "created_at":   r.created_at,
            "trigger":      r.trigger,
            "insight_text": r.insight_text,
            "tokens_used":  r.tokens_used,
            "wan_status":   r.wan_status,
            "vpn_status":   r.vpn_status,
            "blocks_1h":    r.blocks_1h,
        } for r in rows])

    def get_last_insight_context_hash(self) -> Optional[str]:
        with self._session() as sess:
            row = (
                sess.query(AgentInsight.context_hash, AgentInsight.created_at)
                .order_by(AgentInsight.created_at.desc())
                .first()
            )
        if not row:
            return None
        # Retorna None se o último insight tem mais de 6 horas (força novo ciclo periódico)
        if datetime.utcnow() - row.created_at > timedelta(hours=6):
            return None
        return row.context_hash
