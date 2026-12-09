"""
SQLAlchemy ORM models — the authoritative schema for the database.

Versão 3 — suporta system-log do UniFi OS 3.x+ (firmware 8.x/9.x/10.x)
           + device fingerprint, client snapshots, AP stats e rogue APs.
"""
from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Boolean, Float,
    DateTime, Text, BigInteger, Index,
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Client(Base):
    """Known network devices — updated on every collection cycle."""
    __tablename__ = "clients"

    id                = Column(Integer, primary_key=True, autoincrement=True)
    mac               = Column(String(17), unique=True, nullable=False, index=True)
    name              = Column(String(255))          # user-defined alias in UniFi
    hostname          = Column(String(255))          # DHCP hostname
    ip                = Column(String(45))           # last-seen IP
    vendor            = Column(String(255))          # OUI vendor
    first_seen        = Column(DateTime, default=datetime.utcnow)
    last_seen         = Column(DateTime, default=datetime.utcnow)
    is_suspicious     = Column(Boolean, default=False)
    suspicious_reason = Column(Text)
    total_blocks      = Column(Integer, default=0)   # running total
    # v3 — device fingerprint
    device_type       = Column(String(50))           # phone, computer, tablet, iot, gaming, tv, printer, camera, unknown
    os_name           = Column(String(100))          # iOS 17, Windows 11, Android 14
    dev_family        = Column(String(100))          # Apple iOS, Samsung Android

    def display_name(self) -> str:
        return self.name or self.hostname or self.mac


class WANStatus(Base):
    """Point-in-time snapshot of each WAN interface."""
    __tablename__ = "wan_status"

    id         = Column(Integer, primary_key=True, autoincrement=True)
    timestamp  = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    interface  = Column(String(10), nullable=False)   # WAN, WAN2
    status     = Column(String(10))                   # ok, error
    uptime     = Column(BigInteger)                   # seconds
    latency_ms = Column(Float)
    rx_bytes   = Column(BigInteger)
    tx_bytes   = Column(BigInteger)
    wan_ip     = Column(String(45))
    # % de disponibilidade das sondas de ping do UniFi (uptime_stats.<IFACE>.availability)
    # dentro da janela de monitoramento atual — sinal de QUALIDADE, distinto de status
    # up/down. Um link pode aparecer "ok" (uptime presente) e ainda assim estar com perda
    # de pacote/instabilidade real (ex: WAN2/Alares chegou a mostrar 93,5% de disponibilidade
    # enquanto status='ok' — achado da auditoria de 2026-09-04, confirmado ao vivo).
    availability = Column(Float)
    # % de perda de pacotes medida pelo UDM na última janela de 5 min FECHADA
    # (aggregated-dashboard → wan_activity.avg_packet_loss_pct). Adicionado 2026-12-01.
    packet_loss_pct = Column(Float)

    __table_args__ = (
        Index("ix_wan_interface_ts", "interface", "timestamp"),
    )


class FirewallBlock(Base):
    """
    Every firewall or traffic-rule block event, deduplicated by raw event ID.

    Suporta dois formatos de origem:
      - system_log : API v2 system-log/all  (firmware 8.x+ / UniFi OS 3.x+)
      - stat_event : API v1 /stat/event     (firmware legado)
    """
    __tablename__ = "firewall_blocks"

    id           = Column(Integer, primary_key=True, autoincrement=True)
    timestamp    = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    raw_event_id = Column(String(128), nullable=False, unique=True, index=True)  # UUID ou ObjectID
    client_mac   = Column(String(17))  # coberto pelo índice composto ix_fb_mac_ts abaixo
    client_ip    = Column(String(45))
    client_name  = Column(String(255))
    rule_name    = Column(String(255))
    rule_type    = Column(String(50))    # traffic_rule | firewall_rule
    destination  = Column(String(255))  # IP ou hostname de destino
    dst_port     = Column(Integer)
    protocol     = Column(String(10))   # tcp, udp, icmp
    category     = Column(String(100))  # YouTube, Social Media, …
    severity     = Column(String(20))   # low, medium, high, critical
    raw_message  = Column(Text)         # mensagem original completa (debug)
    source       = Column(String(20))   # system_log | stat_event

    __table_args__ = (
        Index("ix_fb_mac_ts", "client_mac", "timestamp"),
    )


class Threat(Base):
    """IPS/IDS and Threat Management events."""
    __tablename__ = "threats"

    id           = Column(Integer, primary_key=True, autoincrement=True)
    timestamp    = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    raw_event_id = Column(String(128), nullable=False, unique=True, index=True)
    client_mac   = Column(String(17), index=True)
    client_ip    = Column(String(45))
    client_name  = Column(String(255))
    threat_type  = Column(String(100))
    severity     = Column(String(20))
    description  = Column(Text)
    action_taken = Column(String(50))


class DPITraffic(Base):
    """Per-client DPI traffic snapshot (accumulated bytes per category)."""
    __tablename__ = "dpi_traffic"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    timestamp   = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    client_mac  = Column(String(17), index=True)
    category    = Column(String(100))
    application = Column(String(100))
    rx_bytes    = Column(BigInteger, default=0)
    tx_bytes    = Column(BigInteger, default=0)


class VPNStatus(Base):
    """Point-in-time status for each configured VPN tunnel."""
    __tablename__ = "vpn_status"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    timestamp   = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    tunnel_name = Column(String(255))
    status      = Column(String(20))   # running, down
    remote_ip   = Column(String(45))
    uptime      = Column(BigInteger)   # seconds
    source      = Column(String(30))   # integrations_api | ipsecvpn | syslog_heuristic | device_stat


class CollectionState(Base):
    """
    Persiste estado entre execuções do collector (chave-valor).

    Chaves usadas:
      last_syslog_ts_ms  — Unix epoch ms do evento mais recente coletado
                           via system-log. Usado para coleta incremental.
    """
    __tablename__ = "collection_state"

    key        = Column(String(64), primary_key=True)
    value      = Column(Text)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ClientSnapshot(Base):
    """Point-in-time snapshot of each active client's radio/wired statistics."""
    __tablename__ = "client_snapshots"

    id            = Column(Integer, primary_key=True, autoincrement=True)
    timestamp     = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    client_mac    = Column(String(17))  # coberto pelo índice composto ix_cs_mac_ts abaixo
    signal        = Column(Integer)        # RSSI dBm (negativo, ex: -65)
    noise         = Column(Integer)        # noise floor dBm
    tx_rate       = Column(Float)          # Mbps negociados tx
    rx_rate       = Column(Float)          # Mbps negociados rx
    satisfaction  = Column(Integer)        # 0-100 score UniFi
    tx_bytes_rate = Column(BigInteger)     # bytes/s agora
    rx_bytes_rate = Column(BigInteger)     # bytes/s agora
    ap_mac        = Column(String(17))
    radio_band    = Column(String(10))     # "2.4GHz", "5GHz", "6GHz", "Wired"
    channel       = Column(Integer)
    essid         = Column(String(255))
    is_wired      = Column(Boolean, default=False)
    uptime_sec    = Column(BigInteger)

    __table_args__ = (
        Index("ix_cs_mac_ts", "client_mac", "timestamp"),
    )


class APStat(Base):
    """Point-in-time statistics for each Access Point / network device."""
    __tablename__ = "ap_stats"

    id              = Column(Integer, primary_key=True, autoincrement=True)
    timestamp       = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    mac             = Column(String(17))  # coberto pelo índice composto ix_ap_mac_ts abaixo
    name            = Column(String(255))
    model           = Column(String(100))
    ip              = Column(String(45))
    device_role     = Column(String(20), default="access_point")  # gateway|switch|access_point|network_device
    num_clients     = Column(Integer, default=0)
    num_clients_24g = Column(Integer, default=0)
    num_clients_5g  = Column(Integer, default=0)
    num_clients_6g  = Column(Integer, default=0)
    tx_bytes_rate   = Column(BigInteger)
    rx_bytes_rate   = Column(BigInteger)
    satisfaction    = Column(Integer)
    uptime_sec      = Column(BigInteger)
    channel_24g     = Column(Integer)
    channel_5g      = Column(Integer)
    channel_6g      = Column(Integer)

    __table_args__ = (
        Index("ix_ap_mac_ts", "mac", "timestamp"),
    )


class DeviceStat(Base):
    """Detailed hardware and radio statistics for UniFi devices (APs, Switches, Gateways)."""
    __tablename__ = "device_stats"

    id                      = Column(Integer, primary_key=True, autoincrement=True)
    timestamp               = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    device_mac              = Column(String(17))  # coberto pelo índice composto ix_device_mac_ts abaixo
    device_name             = Column(String(255))
    device_model            = Column(String(100))
    device_ip               = Column(String(45))
    cpu_utilization_pct     = Column(Float)
    memory_utilization_pct  = Column(Float)
    load_average_1min       = Column(Float)
    load_average_5min       = Column(Float)
    load_average_15min      = Column(Float)
    uptime_sec              = Column(BigInteger)
    last_heartbeat_at       = Column(DateTime)
    # Temperatures (from /stat/device → temperatures[])
    temp_cpu                = Column(Float)   # CPU die temperature °C
    temp_board              = Column(Float)   # Board/Local temperature °C
    temp_phy                = Column(Float)   # PHY chip temperature °C
    # Radio retries (2.4/5/6 GHz)
    tx_retries_pct_24g      = Column(Float)
    tx_retries_pct_5g       = Column(Float)
    tx_retries_pct_6g       = Column(Float)
    frequency_24g           = Column(Float)
    frequency_5g            = Column(Float)
    frequency_6g            = Column(Float)
    # Throughput
    tx_rate_bps             = Column(BigInteger)
    rx_rate_bps             = Column(BigInteger)

    __table_args__ = (
        Index("ix_device_mac_ts", "device_mac", "timestamp"),
    )


class PortStat(Base):
    """Per-port statistics snapshot for switches and gateway (from /stat/device port_table)."""
    __tablename__ = "port_stats"

    id              = Column(Integer, primary_key=True, autoincrement=True)
    timestamp       = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    device_mac      = Column(String(17))  # coberto pelo índice composto ix_port_device_ts abaixo
    port_idx        = Column(Integer)
    port_name       = Column(String(64))
    speed           = Column(Integer)           # negotiated speed Mbps
    is_up           = Column(Boolean)
    rx_bytes        = Column(BigInteger)
    tx_bytes        = Column(BigInteger)
    rx_bytes_rate   = Column(BigInteger)        # bytes/s
    tx_bytes_rate   = Column(BigInteger)        # bytes/s
    rx_errors       = Column(BigInteger)
    tx_errors       = Column(BigInteger)
    rx_dropped      = Column(BigInteger)
    tx_dropped      = Column(BigInteger)
    rx_multicast    = Column(BigInteger)
    poe_power_w     = Column(Float)             # PoE watts if applicable

    __table_args__ = (
        Index("ix_port_device_ts", "device_mac", "timestamp"),
    )


class SpeedtestResult(Base):
    """ISP speedtest results captured from UDM-Pro uplink data."""
    __tablename__ = "speedtest_results"

    id              = Column(Integer, primary_key=True, autoincrement=True)
    timestamp       = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    interface       = Column(String(10))        # WAN, WAN2
    ping_ms         = Column(Float)
    download_mbps   = Column(Float)
    upload_mbps     = Column(Float)
    isp_name        = Column(String(255))
    isp_org         = Column(String(255))
    wan_ip          = Column(String(45))


class NetworkStat(Base):
    """Per-network traffic and client statistics."""
    __tablename__ = "network_stats"

    id              = Column(Integer, primary_key=True, autoincrement=True)
    timestamp       = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    network_name    = Column(String(255))                     # Nome da rede — coberto pelo índice composto ix_network_name_ts abaixo
    network_id      = Column(String(128))                     # ID da rede no UniFi
    ip_subnet       = Column(String(45))                      # Sub-rede IP
    num_clients     = Column(Integer, default=0)              # Número de clientes
    up_bytes        = Column(BigInteger, default=0)           # Upload total
    down_bytes      = Column(BigInteger, default=0)           # Download total
    up_bytes_rate   = Column(BigInteger)                      # Upload rate (bytes/s)
    down_bytes_rate = Column(BigInteger)                      # Download rate (bytes/s)

    __table_args__ = (
        Index("ix_network_name_ts", "network_name", "timestamp"),
    )


class RogueAP(Base):
    """Neighbouring / rogue access points detected by managed APs."""
    __tablename__ = "rogue_aps"

    id         = Column(Integer, primary_key=True, autoincrement=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen  = Column(DateTime, default=datetime.utcnow)
    bssid      = Column(String(17), unique=True, index=True)
    ssid       = Column(String(255))
    channel    = Column(Integer)
    signal     = Column(Integer)
    security   = Column(String(100))
    is_rogue   = Column(Boolean, default=True)
    ap_mac     = Column(String(17))   # MAC do AP que detectou (última leitura)


class RogueAPSighting(Base):
    """Leitura de sinal por AP gerenciado — permite comparar RSSI entre APs para triangulação física."""
    __tablename__ = "rogue_ap_sightings"

    id        = Column(Integer, primary_key=True, autoincrement=True)
    bssid     = Column(String(17))  # coberto pelo índice composto ix_rogue_sighting_bssid_ap abaixo
    ap_mac    = Column(String(17))
    ap_name   = Column(String(100))
    signal    = Column(Integer)
    timestamp = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index("ix_rogue_sighting_bssid_ap", "bssid", "ap_mac", unique=True),
    )


class WANThroughput(Base):
    """Historical WAN throughput from /stat/report/{interval}.gw — hourly buckets."""
    __tablename__ = "wan_throughput"

    id         = Column(Integer, primary_key=True, autoincrement=True)
    timestamp  = Column(DateTime, nullable=False)  # bucket time — coberto pelo índice composto ix_wt_ts_interval abaixo
    interval   = Column(String(20), default="hourly")           # hourly | 5minutes | daily
    rx_bytes   = Column(BigInteger, default=0)
    tx_bytes   = Column(BigInteger, default=0)
    rx_dropped = Column(BigInteger, default=0)
    tx_dropped = Column(BigInteger, default=0)

    __table_args__ = (
        Index("ix_wt_ts_interval", "timestamp", "interval"),
    )


class FirewallRule(Base):
    """Snapshot of configured firewall rules from /rest/firewallrule."""
    __tablename__ = "firewall_rules"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    last_seen   = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    rule_id     = Column(String(128), unique=True, index=True)
    name        = Column(String(255))
    enabled     = Column(Boolean, default=True)
    action      = Column(String(20))    # accept, drop, reject
    protocol    = Column(String(20))    # tcp, udp, all
    src_address = Column(String(255))
    src_port    = Column(String(255))
    dst_address = Column(String(255))
    dst_port    = Column(String(255))
    rule_index  = Column(Integer)
    ruleset     = Column(String(50))    # WAN_IN, WAN_LOCAL, LAN_IN, ...
    description = Column(Text)


class PortForward(Base):
    """Port forwarding rules from /list/portforward."""
    __tablename__ = "port_forwards"

    id        = Column(Integer, primary_key=True, autoincrement=True)
    last_seen = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    rule_id   = Column(String(128), unique=True, index=True)
    name      = Column(String(255))
    enabled   = Column(Boolean, default=True)
    proto     = Column(String(20))    # tcp, udp, tcp_udp
    src_port  = Column(String(50))
    dst_ip    = Column(String(45))
    dst_port  = Column(String(50))
    fwd_ip    = Column(String(45))
    fwd_port  = Column(String(50))
    log       = Column(Boolean, default=False)


class WanEvent(Base):
    """
    Eventos de link do UDM (system-log, categoria INTERNET_AND_WAN): queda,
    restauração, failover para o link reserva e retorno, perda de pacotes.

    Fonte de verdade para "o failover funcionou?". Até 2026-12-01 o coletor não
    lia essa categoria, então 8 failovers e 48h de Brisanet fora em 60 dias
    passaram sem nenhum alerta. Chave primária = id (UUID) do próprio evento,
    para a ingestão ser idempotente.
    """
    __tablename__ = "wan_events"

    id              = Column(String(64), primary_key=True)   # UUID do evento no UDM
    timestamp       = Column(DateTime, nullable=False, index=True)
    key             = Column(String(80), index=True)          # ex: NETWORK_FAILED_OVER_TO_BACKUP_WAN
    wan_id          = Column(String(10))                      # WAN1 / WAN2 (nomenclatura do UDM)
    wan_name        = Column(String(100))
    isp_name        = Column(String(100))
    subnet          = Column(String(50))
    duration_s      = Column(Integer)                         # DURATION do evento, em segundos
    count           = Column(Integer)                         # COUNT (FAILED_MULTIPLE_TIMES)
    failover_wan_id = Column(String(10))                      # link que assumiu (eventos de failover)
    severity        = Column(String(20))


class Alert(Base):
    """
    Eventos de alerta gerados pelo motor de monitoramento.

    Categorias: vpn, wan, security, system
    Severidades: critical, warning, info
    """
    __tablename__ = "alerts"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    created_at  = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    resolved_at = Column(DateTime, nullable=True)
    severity    = Column(String(20))       # critical, warning, info
    category    = Column(String(50))       # vpn, wan, security, system
    title       = Column(String(255))
    message     = Column(Text)
    is_active   = Column(Boolean, default=True, index=True)
    source_key  = Column(String(255), index=True)  # e.g. "vpn:ALARES-DC", "wan:WAN2"

    # Correlação — entidade física/lógica afetada (MAC de AP, nome de interface WAN,
    # nome de túnel VPN...). Alertas ativos com a mesma entity são agrupados como um
    # único "incidente" na UI em vez de aparecerem como cards soltos e desconexos.
    # NULL = alerta já é agregado/global por natureza (não tem 1 dono só).
    entity       = Column(String(255), index=True, nullable=True)
    entity_label = Column(String(255), nullable=True)  # nome amigável p/ exibição, ex: "AP-01"

    __table_args__ = (
        Index("ix_alert_active_ts", "is_active", "created_at"),
        Index("ix_alert_active_entity", "is_active", "entity"),
    )


class AgentInsight(Base):
    """
    Briefings gerados pelo agente de análise autônoma (LLM).

    Cada linha representa uma análise de um período específico.
    Armazena o contexto enviado (hash) para evitar chamadas duplicadas.
    """
    __tablename__ = "agent_insights"

    id           = Column(Integer, primary_key=True, autoincrement=True)
    created_at   = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    period_label = Column(String(50))        # ex: "última 1h", "última 6h"
    insight_text = Column(Text)              # texto gerado pelo LLM
    context_hash = Column(String(64))        # SHA-256 truncado do contexto enviado
    trigger      = Column(String(50))        # "anomaly" | "periodic"
    tokens_used  = Column(Integer, default=0)
    model        = Column(String(80))        # ex: "claude-haiku-4-5-20251001"
    blocks_1h    = Column(Integer, default=0)
    wan_status   = Column(String(20))        # ok | degraded | down
    vpn_status   = Column(String(20))        # ok | degraded | down


class DashboardStat(Base):
    """Hourly WAN quality metrics from /stat/dashboard — latency, drops, retries, WAN1+WAN2 bytes."""
    __tablename__ = "dashboard_stats"

    id            = Column(Integer, primary_key=True, autoincrement=True)
    timestamp     = Column(DateTime, nullable=False, index=True)  # bucket time (hourly)
    wan_rx_bytes  = Column(BigInteger, default=0)
    wan_tx_bytes  = Column(BigInteger, default=0)
    wan2_rx_bytes = Column(BigInteger, default=0)
    wan2_tx_bytes = Column(BigInteger, default=0)
    latency_avg   = Column(Float)    # ms
    latency_min   = Column(Float)    # ms
    latency_max   = Column(Float)    # ms
    dropped_rate  = Column(Float)    # dropped_rate_avg (fraction 0-1)
    retries_rate  = Column(Float)    # retries_rate_avg (fraction 0-1)
    # WAN2 (2026-12-01): antes só a WAN1 tinha latência/perda por hora, e o link
    # com perda real (Brisanet) não aparecia na página Qualidade WAN.
    wan2_latency_avg  = Column(Float)
    wan2_latency_min  = Column(Float)
    wan2_latency_max  = Column(Float)
    wan2_dropped_rate = Column(Float)  # fração 0-1


class TrafficFlow(Base):
    """
    Amostra de flows de tráfego (5-tuple + app/serviço + ação) via endpoint
    NÃO-OFICIAL `POST /proxy/network/v2/api/site/{site}/traffic-flows`
    (API interna usada pela própria tela "Insights" do UniFi Network app —
    não documentada em developer.ui.com).

    IMPORTANTE — limitação conhecida: os parâmetros de filtro por tempo
    (start/end) e paginação (page/pageSize/offset) não têm efeito real nesta
    versão de firmware (Network 10.4.57) — o endpoint sempre retorna os
    ~50 flows mais recentes de um buffer interno. Por isso esta tabela é uma
    AMOSTRA de tráfego recente (deduplicada por flow_id), não uma captura
    exaustiva. Para contagem completa de bloqueios, a fonte confiável
    continua sendo `FirewallBlock` (via system-log).
    """
    __tablename__ = "traffic_flows"

    id             = Column(Integer, primary_key=True, autoincrement=True)
    flow_id        = Column(String(64), nullable=False, unique=True, index=True)
    timestamp      = Column(DateTime, nullable=False, index=True)   # flow_start_time
    duration_ms    = Column(Integer)
    client_mac     = Column(String(17), index=True)
    client_name    = Column(String(255))
    client_ip      = Column(String(45))
    network_name   = Column(String(100))     # rede de origem (in.network_name)
    wan_name       = Column(String(100))     # interface de saída (out.network_name)
    dst_ip         = Column(String(45))
    dst_domain     = Column(String(255))      # hostname resolvido via DNS/SNI, quando disponível
    dst_port       = Column(Integer)
    protocol       = Column(String(10))
    service        = Column(String(50))       # HTTPS, DNS, STUN, etc. — classificação de app
    action         = Column(String(20))       # allowed | blocked
    policy_name    = Column(String(255))      # regra de firewall que bateu neste flow
    bytes_total    = Column(BigInteger, default=0)
    packets_total  = Column(Integer, default=0)


class KpiDaily(Base):
    """
    KPIs executivos, uma linha por dia LOCAL fechado e por métrica.

    Fica FORA de apply_data_retention de propósito: as tabelas brutas são apagadas
    em 14-90 dias e este é o histórico permanente apresentado ao board.
    Fórmulas e fontes em src/kpi.py e docs/KPIS.md.
    """
    __tablename__ = "kpi_daily"

    day        = Column(String(10), primary_key=True)   # YYYY-MM-DD, horário local
    metric     = Column(String(80), primary_key=True)
    value      = Column(Float, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow)


class NetProbe(Base):
    """
    Sonda de jitter do servidor para a internet, uma linha por minuto e destino (src/net_probe.py).
    Sai pelo link em uso no momento (não mede o reserva parado). O UDM não fornece jitter.
    """
    __tablename__ = "net_probe"

    id         = Column(Integer, primary_key=True, autoincrement=True)
    timestamp  = Column(DateTime, nullable=False, index=True)   # início da rodada (UTC)
    target     = Column(String(45), nullable=False)
    sent       = Column(Integer, nullable=False)
    received   = Column(Integer, nullable=False)
    rtt_avg_ms = Column(Float)
    jitter_ms  = Column(Float)      # média de |RTT(i) - RTT(i-1)| entre respostas consecutivas


class NetflowClientMinute(Base):
    """
    Tráfego de internet por máquina e por minuto, do NetFlow/IPFIX do UDM (src/netflow.py).

    Bytes já corrigidos pela amostragem (× samplingPopulation que o próprio UDM informa)
    e rateados pelos minutos que cada fluxo durou. Só conta tráfego que cruza a WAN:
    um lado IP privado (a máquina), o outro público. Validado em 2026-12-08 com
    amostragem 1 em 2: total ≈ contador da WAN ±20% em blocos de 2 min.
    bytes_down = internet → máquina; bytes_up = máquina → internet.
    """
    __tablename__ = "netflow_client_minute"

    minute     = Column(DateTime, primary_key=True)        # início do minuto (UTC)
    client_ip  = Column(String(45), primary_key=True)
    wan        = Column(String(16), primary_key=True)      # "WAN"/"WAN2" (ou nome da interface)
    client_mac = Column(String(17))
    bytes_down = Column(BigInteger, nullable=False, default=0)
    bytes_up   = Column(BigInteger, nullable=False, default=0)


class NetflowClientHour(Base):
    """Mesmo conteúdo de NetflowClientMinute por hora: histórico longo (180 dias)."""
    __tablename__ = "netflow_client_hour"

    hour       = Column(DateTime, primary_key=True)        # início da hora (UTC)
    client_ip  = Column(String(45), primary_key=True)
    wan        = Column(String(16), primary_key=True)
    client_mac = Column(String(17))
    bytes_down = Column(BigInteger, nullable=False, default=0)
    bytes_up   = Column(BigInteger, nullable=False, default=0)


class NetflowDestHour(Base):
    """
    Para onde cada máquina falou, por hora: IP público, porta de serviço e protocolo.
    O NetFlow não traz domínio; a tela tenta nomear o IP pela amostra de traffic_flows.
    Destinos com menos de NETFLOW_DEST_MIN_BYTES na hora são podados depois de fechada a hora.
    """
    __tablename__ = "netflow_dest_hour"

    hour        = Column(DateTime, primary_key=True)
    client_ip   = Column(String(45), primary_key=True)
    remote_ip   = Column(String(45), primary_key=True)
    remote_port = Column(Integer, primary_key=True)        # 0 quando o protocolo não tem porta
    protocol    = Column(Integer, primary_key=True)        # 6 TCP, 17 UDP, 1 ICMP...
    wan         = Column(String(16), primary_key=True)
    bytes_down  = Column(BigInteger, nullable=False, default=0)
    bytes_up    = Column(BigInteger, nullable=False, default=0)

    __table_args__ = (
        Index("ix_nfdh_client_hour", "client_ip", "hour"),
    )
