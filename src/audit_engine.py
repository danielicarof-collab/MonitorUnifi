"""
Audit Engine — post-processing layer that runs after each collection cycle.

Responsibilities:
  1. Detect suspicious devices (burst of blocks in a short window).
  2. Enrich firewall-block and threat records with client display names.
  3. Classify events into rule_type (traffic_rule vs firewall_rule).
  4. Infer content category from rule name / event message when not explicit.
  5. Infer device type from UniFi fingerprint, hostname patterns and OUI vendor.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, Optional

from loguru import logger

from src.api_client import UniFiAPIClient
from src.database_manager import DatabaseManager


class AuditEngine:
    def __init__(
        self,
        db: DatabaseManager,
        suspicious_threshold: int = 5,
        suspicious_window_minutes: int = 1,
    ) -> None:
        self._db = db
        self._threshold = suspicious_threshold
        self._window = timedelta(minutes=suspicious_window_minutes)
        self._rf_quiet_since: Dict[str, datetime] = {}   # alerta RF aberto → abaixo do limite desde

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Execute all audit checks.  Called after each collection cycle."""
        self._detect_suspicious_bursts()
        self._detect_sustained_violators()
        self._detect_hardware_anomalies()
        self._detect_rf_interference()

    # ------------------------------------------------------------------
    # Suspicious-burst detection
    # ------------------------------------------------------------------

    def _detect_suspicious_bursts(self) -> None:
        """
        Flag any client that triggered >= threshold blocks within the
        sliding window.  The check is done against the last N minutes of
        newly-inserted blocks.
        """
        recent_blocks = self._db.get_recent_blocks(limit=2000)
        if recent_blocks.empty:
            return

        cutoff = datetime.utcnow() - self._window
        recent = recent_blocks[recent_blocks["timestamp"] >= cutoff]
        if recent.empty:
            return

        per_client = recent.groupby("client_mac").size()
        for mac, count in per_client.items():
            if mac and count >= self._threshold:
                reason = (
                    f"{count} blocks in the last {int(self._window.total_seconds() // 60)} min "
                    f"(threshold: {self._threshold})"
                )
                self._db.mark_suspicious(mac, reason)

    # ------------------------------------------------------------------
    # Sustained violator detection (alto volume em 24h)
    # ------------------------------------------------------------------

    _SUSTAINED_THRESHOLD = 100  # bloqueios/24h para gerar alerta

    def _detect_sustained_violators(self) -> None:
        """
        Detecta dispositivos com alto volume de bloqueios nas últimas 24h.
        Diferente do burst (5 bloqueios em 1 minuto), aqui o critério é volume
        sustentado ao longo do dia — dispositivos com regra mal configurada,
        apps bloqueados ou comportamento anômalo.
        """
        df = self._db.get_top_violators_24h(min_blocks=self._SUSTAINED_THRESHOLD)
        prefix = "security:sustained_violators:"
        if df.empty:
            self._db.resolve_stale_alerts_by_prefix(prefix, set())
            return

        names_map = self._db.get_all_clients_map()
        active_keys = set()
        for _, row in df.iterrows():
            mac  = row["client_mac"]
            name = names_map.get(mac) or mac
            key  = f"{prefix}{mac}"
            active_keys.add(key)
            self._db.upsert_alert(
                source_key   = key,
                severity     = "warning",
                category     = "security",
                title        = f"Alto volume de bloqueios (24h) — {name}",
                message      = f"{int(row['blocks'])} bloqueios sustentados nas últimas 24h.",
                entity       = mac,
                entity_label = name,
            )
        self._db.resolve_stale_alerts_by_prefix(prefix, active_keys)
        logger.info("Sustained violators alert: {} devices above {}b/24h", len(df), self._SUSTAINED_THRESHOLD)

    # ------------------------------------------------------------------
    # Device type inference
    # ------------------------------------------------------------------

    # Modelos UniFi que são gateways/roteadores (não APs)
    _GATEWAY_MODELS = frozenset([
        "UDM", "UDMPRO", "UDMSE", "UDMPROSE", "UDMB",
        "USG", "USG3", "USG4", "USG-PRO-4", "USG-XG-8",
        "UDR", "UDMPLUS",
    ])

    # Modelos UniFi que são switches
    _SWITCH_MODELS_PREFIX = ("USW", "US-")

    # Modelos UniFi que são APs
    _AP_MODELS_PREFIX = ("UAP", "UAL", "U6", "U7", "UAP-AC", "UAP-HD", "UAP-IW",
                         "UAP-XG", "UAP-nanoHD", "UAP-BeaconHD")

    @staticmethod
    def classify_unifi_model(model: str) -> str:
        """Retorna 'gateway', 'switch', 'access_point' ou 'network_device'."""
        m = (model or "").upper()
        if m in AuditEngine._GATEWAY_MODELS:
            return "gateway"
        if any(m.startswith(p.upper()) for p in AuditEngine._SWITCH_MODELS_PREFIX):
            return "switch"
        if any(m.startswith(p.upper()) for p in AuditEngine._AP_MODELS_PREFIX):
            return "access_point"
        return "network_device"

    @staticmethod
    def infer_device_type(
        dev_cat: str = "",
        vendor: str = "",
        hostname: str = "",
        os_name: str = "",
    ) -> str:
        """
        Classifies a device into one of the standard device type categories
        using a priority chain: UniFi fingerprint → hostname patterns → OUI vendor.

        Returns one of: phone, computer, tablet, gaming, tv, iot,
                        printer, camera, network_device, unknown
        """
        # 1. UniFi fingerprint (dev_cat) — pode ser int ou string dependendo do firmware
        # Mapeamento numérico (UniFi OS 5.x retorna inteiros)
        _int_map = {
            0: "unknown", 1: "computer", 2: "phone", 3: "tablet",
            4: "gaming",  5: "tv",       6: "iot",   7: "printer",
            8: "camera",  9: "network_device",
        }
        if isinstance(dev_cat, int):
            mapped = _int_map.get(dev_cat)
            if mapped and mapped != "unknown":
                return mapped
            dev_cat = ""  # cai para hostname/vendor

        cat = str(dev_cat or "").lower()
        cat_map = {
            "mobile":         "phone",
            "phone":          "phone",
            "smartphone":     "phone",
            "laptop":         "computer",
            "desktop":        "computer",
            "pc":             "computer",
            "tablet":         "tablet",
            "gaming":         "gaming",
            "game console":   "gaming",
            "tv":             "tv",
            "smart tv":       "tv",
            "streaming":      "tv",
            "iot":            "iot",
            "home automation": "iot",
            "smart home":     "iot",
            "printer":        "printer",
            "ip camera":      "camera",
            "camera":         "camera",
        }
        for k, v in cat_map.items():
            if k in cat:
                return v

        hn = (hostname or "").lower()

        # 2. Hostname patterns para infraestrutura de rede (antes das outras categorias)
        # Detecta APs, switches e roteadores por padrão de nome
        import re as _re
        _infra_patterns = [
            r"^ap[-_\s]?\d",          # AP-01, AP_1, AP1
            r"^sw[-_\s]?\d",          # SW-01, SW1
            r"^switch[-_\s]?\d",      # switch-01
            r"^router",               # router
            r"^gateway",              # gateway
            r"^udm",                  # udm, udmpro
            r"^usg",                  # usg
            r"^uap",                  # uap-ac
            r"ap[-_]\d+$",            # main-ap-01
            r"[-_]ap[-_\d]",          # office-ap-1
            r"^ubnt",                 # ubnt
            r"^unifi",                # unifi-ap
            r"^tplink",               # tplink-ap
        ]
        if any(_re.search(p, hn) for p in _infra_patterns):
            return "network_device"

        # 3. Hostname patterns para outros tipos de dispositivo
        # NOTA: tablet vem antes de phone para que "galaxy-tab" > "galaxy"
        hostname_rules = [
            ("tablet",   ["ipad", "tablet", "kindle", "galaxy-tab"]),
            ("phone",    ["iphone", "android", "pixel", "galaxy", "huawei-", "xiaomi",
                          "mi-", "oneplus", "oppo", "vivo", "redmi",
                          "moto-", "moto_",    # Motorola (moto-g85-5G)
                          "poco",              # Xiaomi Poco
                          "watch",             # Smartwatch (Samsung, Apple Watch)
                          "samsung",           # Samsung genérico
                          "s21-", "s22-", "s23-", "s24-", "s25-",  # Samsung Galaxy S-series
                          "a05-", "a06-", "a10s", "a13-", "a14-",  # Samsung Galaxy A-series
                          "a24-", "a26-", "a32-", "a36-",           # Samsung Galaxy A-series
                          ]),
            ("computer", ["macbook", "imac", "mac-", "mac studio", "mac mini", "mac pro",
                          "fdb",               # Fomento do Brasil corporate PCs
                          "laptop", "thinkpad", "precision",
                          "latitude", "pavilion", "inspiron", "elitebook", "matebook",
                          "zenbook", "desktop", "pc-"]),
            ("gaming",   ["playstation", "ps4", "ps5", "xbox", "nintendo", "switch",
                          "steamdeck"]),
            ("tv",       ["appletv", "apple-tv", "firetv", "fire-tv", "chromecast",
                          "roku", "shield", "androidtv", "smart-tv", "bravia"]),
            ("iot",      ["esp32", "esp8266", "arduino", "raspberry", "homeassist",
                          "sonoff", "tasmota", "shelly", "ring-", "nest-", "echo-",
                          "alexa", "wemo"]),
            ("printer",  ["printer", "print-", "hp-laser", "canon-", "epson-",
                          "brother-"]),
            ("camera",   ["ipcam", "hikvision", "dahua", "reolink", "eufy-cam",
                          "arlo-"]),
        ]
        for dtype, patterns in hostname_rules:
            if any(p in hn for p in patterns):
                return dtype

        # 4. Vendor / OUI
        v = (vendor or "").lower()

        # Fabricantes de equipamentos de rede dedicados (APs, switches, roteadores)
        # NOTA: não incluir fabricantes de NICs de PCs (Intel, Realtek, Broadcom,
        #       Cloud Network Technology que fazem NICs para laptops Dell/HP)
        _network_vendors = [
            "ubiquiti",      # UniFi APs, switches
            "cisco",         # enterprise networking
            "netgear",       # consumer/SMB routers
            "zyxel",         # switches/routers (NIC brand, mas a maioria é infra)
            "mikrotik",      # RouterOS devices
            "aruba",         # enterprise APs
            "ruckus",        # enterprise APs
            "extreme network",
            "edgecore", "cambium", "engenius", "fortinet",
            "juniper", "d-link",
        ]
        # TP-Link: fabrica tanto roteadores/APs quanto NICs de PC.
        # Distinguimos pelo hostname — se hostname indica AP, classifica como infra.
        if "tp-link" in v and not any(p in hn for p in _infra_patterns):
            # TP-Link sem hostname de infra → pode ser adaptador USB Wi-Fi, classifica
            # como network_device apenas se o hostname não sugere computador
            computer_hn = ["laptop", "desktop", "notebook", "pc", "note"]
            if not any(p in hn for p in computer_hn):
                return "network_device"

        if any(x in v for x in _network_vendors):
            return "network_device"

        # Fabricantes de sistemas de segurança/controle → IoT
        if any(x in v for x in ["dimep", "intelbras", "hikvision", "dahua",
                                  "axis comm", "hanwha", "bosch security"]):
            return "iot"

        if "apple" in v:
            if any(p in hn for p in ["iphone", "ipad", "ipod"]):
                return "phone"
            return "computer"
        if any(x in v for x in ["samsung", "huawei", "xiaomi", "motorola",
                                  "oneplus", "oppo", "vivo", "realme"]):
            return "phone"
        # NICs de PC e laptops (Intel, Realtek, Broadcom, Cloud Network Technology = Dell Wi-Fi NICs)
        if any(x in v for x in ["intel corp", "intel(r)", "realtek", "broadcom",
                                  "cloud network technology",  # Dell Wi-Fi NICs
                                  "dell", "hewlett", "hp inc", "lenovo", "acer",
                                  "compal", "quanta", "wistron", "pegatron",
                                  "clevo", "liteon"]):
            return "computer"
        if any(x in v for x in ["roku", "lg electron"]):
            return "tv"
        if any(x in v for x in ["amazon", "espressif", "raspberry pi"]):
            return "iot"
        if any(x in v for x in ["nintendo", "sony interac"]):
            return "gaming"
        if any(x in v for x in ["canon", "epson", "brother", "xerox", "ricoh"]):
            return "printer"

        return "unknown"

    # ------------------------------------------------------------------
    # Event classification helpers (used by collector)
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Classificadores para API v1 /stat/event  (firmware legado)
    # ------------------------------------------------------------------

    @staticmethod
    def classify_rule_type(event: Dict[str, Any]) -> str:
        """
        Mapeia evento v1 → 'traffic_rule' ou 'firewall_rule'.
        Traffic Rules atuam sobre categorias DPI; Firewall Rules sobre IP/porta.
        """
        key = event.get("key", "")
        msg = event.get("msg", "")

        if "traffic_rule" in key.lower() or "traffic rule" in msg.lower():
            return "traffic_rule"
        if "app" in key.lower() or "category" in msg.lower():
            return "traffic_rule"
        return "firewall_rule"

    @staticmethod
    def extract_category(event: Dict[str, Any]) -> Optional[str]:
        """Infere categoria de conteúdo de evento v1."""
        if event.get("cat_name"):
            return event["cat_name"]

        app = event.get("app_name") or event.get("app", "")
        if app:
            return UniFiAPIClient.infer_category_from_text(app) or app

        rule = event.get("rule_name", "")
        if rule:
            return UniFiAPIClient.infer_category_from_text(rule) or rule

        msg = event.get("msg", "")
        if msg:
            return UniFiAPIClient.infer_category_from_text(msg)

        return None

    @staticmethod
    def extract_severity(event: Dict[str, Any]) -> str:
        """Normaliza severidade de evento v1 → critical/high/medium/low."""
        raw = str(event.get("severity", "")).lower()
        if raw in ("0", "critical", "emergency", "alert"):
            return "critical"
        if raw in ("1", "high", "error"):
            return "high"
        if raw in ("2", "medium", "warning"):
            return "medium"
        return "low"

    # ------------------------------------------------------------------
    # Classificadores para system-log v2  (firmware 8.x+ / UniFi OS 3.x+)
    # ------------------------------------------------------------------

    @staticmethod
    def classify_rule_type_syslog(
        event: Dict[str, Any], rule_name: str
    ) -> str:
        """
        Determina o tipo de regra a partir de evento do system-log v2.

        Verifica campos 'type' e 'event' (UniFi OS 5.x):
          type = CONTENT_FILTERING_AND_RESTRICTIONS → traffic_rule
          type = TRAFFIC_RULE_BLOCK                 → traffic_rule
          event/key = BLOCKED_BY_FIREWALL           → firewall_rule
        """
        ev_type  = str(event.get("type")  or event.get("eventType") or "").upper()
        ev_event = str(event.get("event") or event.get("key")       or "").upper()

        if "TRAFFIC_RULE" in ev_type or "TRAFFIC_RULE" in ev_event:
            return "traffic_rule"
        # Filtragem de conteúdo usa traffic rules no UniFi OS 5.x
        if "CONTENT_FILTERING" in ev_type or "CONTENT_FILTER" in ev_type:
            return "traffic_rule"
        if "FIREWALL" in ev_type or "FIREWALL" in ev_event or "FW" in ev_type:
            return "firewall_rule"

        rn_lower = rule_name.lower()
        if "traffic" in rn_lower or rn_lower.startswith("tr "):
            return "traffic_rule"

        return "firewall_rule"

    @staticmethod
    def extract_category_syslog(
        event: Dict[str, Any], rule_name: str, message: str
    ) -> Optional[str]:
        """
        Infere categoria de conteúdo de evento do system-log v2.

        Prioridade:
          1. Campo 'type' (UniFi OS 5.x) → categoria legível
          2. Campos explícitos de app/categoria
          3. Nome da regra → inferência ou uso direto
          4. Texto da mensagem
        """
        # 1. Campo 'type' do system-log v2 (mais confiável)
        _TYPE_CAT = {
            "CONTENT_FILTERING_AND_RESTRICTIONS": "Content Filtering",
            "SECURITY_FIREWALL":  "Firewall Block",
            "SECURITY_IDS_IPS":   "IDS/IPS",
            "INTERNET_SECURITY":  "Internet Security",
            "HONEYPOT":           "Honeypot",
        }
        ev_type = str(event.get("type") or "").upper()
        for _key, _cat in _TYPE_CAT.items():
            if _key in ev_type:
                return _cat

        # 2. Campos explícitos de categoria/aplicação
        cat = (
            event.get("category") or event.get("appCategory")
            or event.get("applicationCategory") or event.get("cat_name")
        )
        if cat and cat not in ("SECURITY", "AUDIT"):
            return cat

        app = event.get("application") or event.get("app") or event.get("appName")
        if app:
            return UniFiAPIClient.infer_category_from_text(str(app)) or str(app)

        # 3. Nome da regra
        if rule_name:
            inferred = UniFiAPIClient.infer_category_from_text(rule_name)
            if inferred:
                return inferred
            if len(rule_name) > 3 and rule_name.lower() not in ("drop", "block", "deny"):
                return rule_name

        # 4. Texto da mensagem
        if message:
            return UniFiAPIClient.infer_category_from_text(message)

        return None

    # ------------------------------------------------------------------
    # Hardware Anomaly Detection (NEW)
    # ------------------------------------------------------------------

    def _detect_hardware_anomalies(self) -> None:
        """
        Detecta sobrecarga de hardware em dispositivos UniFi (CPU>80%, Mem>90%).
        Gera alerta no NOC quando limites são ultrapassados.
        """
        from sqlalchemy import text
        query = text("""
            SELECT device_mac, device_name, cpu_utilization_pct, memory_utilization_pct, load_average_15min
            FROM device_stats
            WHERE timestamp = (SELECT MAX(timestamp) FROM device_stats ds2 WHERE ds2.device_mac = device_stats.device_mac)
            AND (cpu_utilization_pct > 80 OR memory_utilization_pct > 90)
        """)
        try:
            with self._db._engine.connect() as conn:
                rows = conn.execute(query).fetchall()
            prefix = "infra:hardware_overload:"
            active_keys = set()
            for device_mac, device_name, cpu, mem, load in rows:
                name = device_name or device_mac
                key  = f"{prefix}{device_mac}"
                active_keys.add(key)
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "warning",
                    category     = "infrastructure",
                    title        = f"Sobrecarga de hardware — {name}",
                    message      = (
                        f"CPU={cpu:.0f}% Mem={mem:.0f}%"
                        + (f" Load15={load:.2f}" if load is not None else "")
                        + ". Limites críticos ultrapassados."
                    ),
                    entity       = device_mac,
                    entity_label = name,
                )
            self._db.resolve_stale_alerts_by_prefix(prefix, active_keys)
        except Exception as e:
            logger.debug("Hardware anomaly detection error: {}", e)

    # ------------------------------------------------------------------
    # RF Interference Detection (NEW)
    # ------------------------------------------------------------------

    RF_WINDOW_MIN  = 30     # média móvel: TX retries oscila muito de minuto a minuto
    RF_OPEN_PCT    = 20.0   # abre quando a média de alguma banda passa disto
    RF_CLOSE_PCT   = 15.0   # e só fecha quando todas ficam abaixo disto (histerese)
    RF_MIN_SAMPLES = 15     # ~metade das leituras esperadas na janela (1 a cada ~65 s)
    RF_CLOSE_AFTER = timedelta(minutes=30)   # tempo seguido abaixo de RF_CLOSE_PCT para fechar

    def _detect_rf_interference(self) -> None:
        """
        Interferência de RF por AP, pela MÉDIA dos TX retries nos últimos 30 min.

        A regra antiga olhava só a última leitura (> 20%) e abria/fechava o alerta
        ~350 vezes por dia (alertas de ~2 min). Com média e histerese, um AP com
        retries cronicamente altos fica com UM alerta aberto enquanto durar, e só
        fecha depois de 30 min seguidos abaixo de 15% (em 3 dias reais: de ~140 para
        ~3 aberturas/dia por AP). Poucas leituras na janela (AP reiniciando, coleta
        falhou) mantêm o estado atual; nenhuma leitura fecha o alerta (não há o que
        afirmar).
        """
        from sqlalchemy import text
        prefix = "infra:rf_interference:"
        if not hasattr(self, "_rf_quiet_since"):
            self._rf_quiet_since = {}
        now = datetime.utcnow()
        since = now - timedelta(minutes=self.RF_WINDOW_MIN)
        try:
            with self._db._engine.connect() as conn:
                rows = conn.execute(text("""
                    SELECT device_mac, MAX(device_name), COUNT(*),
                           AVG(tx_retries_pct_24g), AVG(tx_retries_pct_5g), AVG(tx_retries_pct_6g)
                    FROM device_stats
                    WHERE timestamp >= :since AND timestamp <= :now
                      AND (tx_retries_pct_24g IS NOT NULL OR tx_retries_pct_5g IS NOT NULL
                           OR tx_retries_pct_6g IS NOT NULL)
                    GROUP BY device_mac
                """), {"since": since, "now": now}).fetchall()
                open_keys = {r[0] for r in conn.execute(text(
                    "SELECT source_key FROM alerts WHERE is_active = 1 AND source_key LIKE :p"),
                    {"p": prefix + "%"})}
            active_keys = set()
            for device_mac, device_name, n, r24, r5, r6 in rows:
                key = f"{prefix}{device_mac}"
                was_open = key in open_keys
                if n < self.RF_MIN_SAMPLES:
                    if was_open:
                        active_keys.add(key)
                    continue
                limit = self.RF_CLOSE_PCT if was_open else self.RF_OPEN_PCT
                bands = [f"{label} {v:.0f}%" for label, v in
                         (("2.4GHz", r24), ("5GHz", r5), ("6GHz", r6))
                         if v is not None and v > limit]
                if not bands:
                    if was_open:   # abaixo do limite: só fecha depois de RF_CLOSE_AFTER seguidos
                        quiet_since = self._rf_quiet_since.setdefault(key, now)
                        if now - quiet_since < self.RF_CLOSE_AFTER:
                            active_keys.add(key)
                    continue
                self._rf_quiet_since.pop(key, None)
                active_keys.add(key)
                name = device_name or device_mac
                self._db.upsert_alert(
                    source_key   = key,
                    severity     = "warning",
                    category     = "infrastructure",
                    title        = f"Interferência RF — {name}",
                    message      = (f"TX retries elevados (média {self.RF_WINDOW_MIN} min): "
                                    f"{', '.join(bands)}"),
                    entity       = device_mac,
                    entity_label = name,
                )
            for key in list(self._rf_quiet_since):
                if key not in active_keys:
                    self._rf_quiet_since.pop(key)
            self._db.resolve_stale_alerts_by_prefix(prefix, active_keys)
        except Exception as e:
            logger.debug("RF interference detection error: {}", e)
