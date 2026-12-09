"""
Native HTTP client para UniFi Network API (UDM-Pro / UDM / CloudKey).

Suporta múltiplas versões do UniFi Network Application:
  - API v1            (/proxy/network/api/s/{site}/...)           — firmware legado
  - API v2            (/proxy/network/v2/api/site/{site}/...)     — firmware 8.4+
  - Integrations v1   (/proxy/network/integration/v1/sites/...) — UniFi OS 5.x+ / Network 10.x+
  - System-Log        (/proxy/network/v2/api/site/{site}/system-log/all)
                                                                   — UniFi OS 3.x+ (firmware 8.x+)

Autenticação (em ordem de preferência):
  - API Key via header X-API-Key                                   (UniFi OS 5.x+ / Network 10.x+)
    → Gerada em: UniFi OS → Settings → API → Create API Key
    → Não requer login/logout, não está sujeita a rate-limit (429)
    → Necessária para endpoints /proxy/network/integration/v1/...
  - Cookie TOKEN (JWT) + csrfToken extraído do payload do JWT      (UniFi OS 3.x+)
  - Cookie csrf_token separado                                      (UniFi OS ≤ 2.x)

O cliente detecta automaticamente o site, extrai o CSRF do JWT e faz
fallback transparente entre endpoints para compatibilidade máxima.
"""
import base64
import json as _json
import time
import urllib3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import requests
from loguru import logger

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── retry / circuit breaker / cache constants ─────────────────────────
_RETRY_DELAYS       = (2, 4, 8)      # seconds between attempts
_CB_FAIL_THRESHOLD  = 3              # trips circuit breaker after N consecutive fails
_CB_RESET_SECONDS   = 300            # 5 minutes open before allowing probe
_CACHE_TTL_SECONDS  = 60             # memory cache TTL for slow-changing endpoints

# ── DPI category IDs — fonte: GET /v1/dpi/categories (Network API 10.4) ──
# Atualizado da API real; substitui mapeamento legado incorreto.
DPI_CATEGORIES: Dict[int, str] = {
    0:   "Instant messengers",
    1:   "Peer-to-peer networks",
    3:   "File sharing services and tools",
    4:   "Media streaming services",
    5:   "Email messaging services",
    6:   "VoIP services",
    7:   "Database tools",
    8:   "Online games",
    9:   "Management tools and protocols",
    10:  "Remote access terminals",
    11:  "Tunneling and proxy services",
    12:  "Investment platforms",
    13:  "Web services",
    14:  "Security update tools",
    15:  "Web instant messengers",
    17:  "Business tools",
    18:  "Network protocols",
    19:  "Network protocols",
    20:  "Network protocols",
    22:  "Adult",
    23:  "Private protocols",
    24:  "Social networks",
    28:  "TopSites-Adult",
    29:  "TopSites-Arts",
    30:  "TopSites-Business",
    31:  "TopSites-Computers",
    33:  "TopSites-Health",
    34:  "TopSites-Home",
    36:  "TopSites-News",
    37:  "TopSites-Recreation",
    40:  "TopSites-Science",
    41:  "TopSites-Shopping",
    42:  "TopSites-Society",
    43:  "TopSites-Sports",
    255: "Unknown",
}

# Cache em memória — preenchido via get_dpi_categories() na primeira coleta
_DPI_CATEGORIES_LIVE: Dict[int, str] = {}
# Catálogo de apps DPI — id = (category << 16) | application (via get_dpi_applications())
_DPI_APPS_LIVE: Dict[int, str] = {}

BLOCK_EVENT_KEYS  = {"EVT_FW_", "EVT_TRAFFIC_RULE_", "EVT_FIREWALL_"}
THREAT_EVENT_KEYS = {"EVT_IPS_", "EVT_IDPS_", "EVT_THREAT_"}

APP_CATEGORY_MAP: Dict[str, str] = {
    "youtube":   "Video Streaming", "netflix":   "Video Streaming",
    "twitch":    "Video Streaming", "tiktok":    "Social Media",
    "instagram": "Social Media",    "facebook":  "Social Media",
    "twitter":   "Social Media",    "whatsapp":  "Chat",
    "telegram":  "Chat",            "discord":   "Chat / Gaming",
    "pornhub":   "Adult Content",   "xvideos":   "Adult Content",
    "intrusion": "IDS/IPS",         "honeypot":  "Honeypot",
    "malicious": "IDS/IPS",         "threat":    "IDS/IPS",
}


class UniFiAPIClient:
    """
    HTTP client para UniFi Network API (UDM-Pro / UDM / CloudKey).

    Faz descoberta automática do site e tenta múltiplas versões de
    endpoint para garantir compatibilidade entre firmwares.
    """

    def __init__(
        self,
        host: str,
        username: str = "",
        password: str = "",
        site: str = "default",
        verify_ssl: bool = False,
        api_key: Optional[str] = None,
    ) -> None:
        self.host       = host.rstrip("/")
        self.username   = username
        self.password   = password
        self.site       = site          # pode ser atualizado por discover_site()
        self.verify_ssl = verify_ssl

        # API Key (UniFi OS 5.x+ / Network 10.x+)
        # Quando presente, substitui autenticação por cookie/CSRF completamente.
        self._api_key: Optional[str] = api_key.strip() if api_key else None
        self._use_api_key: bool      = bool(self._api_key)

        self._session        = requests.Session()
        self._session.verify = verify_ssl
        self._csrf_token: Optional[str] = None
        self._authenticated: bool       = False
        # Definido como False na primeira vez que a integrations API retorna 401,
        # evitando tentativas repetidas e logs de ERROR em cada ciclo.
        self._integrations_available: Optional[bool] = None
        # UUID do site para integration/v1 (distinto do slug 'default' usado pela API legada)
        self._site_uuid: Optional[str] = None

        # ── circuit breaker state ─────────────────────────────────────
        self._cb_failures:   int                = 0
        self._cb_opened_at:  Optional[datetime] = None

        # ── in-memory response cache ──────────────────────────────────
        # key: URL string → (cached_value, expires_at)
        self._cache: Dict[str, Tuple[Any, datetime]] = {}

    # ── bases de URL ─────────────────────────────────────────────────

    @property
    def _base_v1(self) -> str:
        """API v1 — padrão na maioria das versões."""
        return f"{self.host}/proxy/network/api/s/{self.site}"

    @property
    def _base_v2(self) -> str:
        """API v2 — introduzida no UniFi Network 8.4+."""
        return f"{self.host}/proxy/network/v2/api/site/{self.site}"

    @property
    def _base_integrations_v1(self) -> str:
        """Integrations API v1 — Network 10.1.84+. Usa UUID do site quando disponível."""
        site_id = self._site_uuid or self.site
        return f"{self.host}/proxy/network/integration/v1/sites/{site_id}"

    # ── autenticação ─────────────────────────────────────────────────

    @staticmethod
    def _extract_csrf_from_jwt(token: str) -> Optional[str]:
        """
        Extrai o csrfToken do payload do JWT armazenado no cookie TOKEN.

        UniFi OS 3.x+ não usa cookie separado 'csrf_token' — em vez disso
        incorpora o csrfToken dentro do próprio JWT de autenticação.

        Formato JWT: header.payload.signature  (base64url)
        Payload decodificado contém: {"csrfToken": "uuid...", ...}
        """
        if not token:
            return None
        try:
            parts = token.split(".")
            if len(parts) != 3:
                return None
            # base64url → base64 padrão (adiciona padding se necessário)
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            payload = _json.loads(base64.b64decode(padded).decode("utf-8"))
            return payload.get("csrfToken") or payload.get("csrf_token")
        except Exception:
            return None

    def login(self) -> bool:
        # Não tenta novo login se já está autenticado
        if self._authenticated:
            return True

        # API Key sem username/password → não precisa de cookie, marca como autenticado
        if self._use_api_key and not (self.username and self.password):
            self._authenticated = True
            logger.info("API Key authentication ativo (sem credenciais de cookie configuradas).")
            return True

        # Se username/password disponíveis → faz login por cookie
        # Isso habilita endpoints legados v1/v2 e system-log (que não aceitam API Key).
        # Quando api_key também está configurada, ela é usada em paralelo apenas
        # para os endpoints de integrations via _headers_integrations().
        if not (self.username and self.password):
            logger.error("Sem credenciais para login. Configure UNIFI_API_KEY ou UNIFI_USERNAME+UNIFI_PASSWORD.")
            return False

        url     = f"{self.host}/api/auth/login"
        payload = {"username": self.username, "password": self.password,
                   "rememberMe": False, "token": ""}
        try:
            resp = self._session.post(url, json=payload, timeout=15)

            # 429 = rate limit do UDM-Pro (muitas tentativas de login)
            if resp.status_code == 429:
                logger.error(
                    "429 Too Many Requests — o UDM-Pro bloqueou o IP por "
                    "excesso de tentativas de login. Aguarde 5 minutos e tente novamente."
                )
                self._authenticated = False
                return False

            resp.raise_for_status()
            # Extrai CSRF token — ordem de prioridade por versão de firmware:
            # 1. Cookie direto "csrf_token"  (UniFi OS ≤ 2.x / antigos)
            # 2. Header X-CSRF-Token         (alguns firmwares intermediários)
            # 3. Dentro do JWT "TOKEN"       (UniFi OS 3.x+ / UDM-Pro atual)
            self._csrf_token = (
                self._session.cookies.get("csrf_token")
                or resp.headers.get("X-CSRF-Token")
                or resp.headers.get("x-csrf-token")
                or self._extract_csrf_from_jwt(
                    self._session.cookies.get("TOKEN", "")
                )
            )
            if self._csrf_token:
                logger.debug("CSRF token obtido: {}…", self._csrf_token[:12])
            else:
                logger.debug("CSRF token não encontrado — continuando sem ele.")
            self._authenticated = True
            logger.info("Authenticated with UniFi API at {}", self.host)
            return True
        except requests.RequestException as exc:
            logger.error("UniFi authentication failed: {}", exc)
            self._authenticated = False
            return False

    def logout(self) -> None:
        if self._use_api_key:
            # API Key não usa sessão por cookie — sem requisição de logout necessária
            self._authenticated = False
            logger.info("API Key session encerrada (sem requisição de logout).")
            return
        try:
            self._session.post(f"{self.host}/api/auth/logout", timeout=5)
        except Exception:
            pass
        self._authenticated = False
        self._session.cookies.clear()
        logger.info("Logged out from UniFi API")

    # ── descoberta de site ────────────────────────────────────────────

    def discover_site(self) -> str:
        """
        Retorna o nome/ID real do primeiro site acessível.

        Quando API Key está configurada, usa o endpoint de integrations.
        Caso contrário, tenta vários endpoints legados em ordem.
        Atualiza self.site se encontrar algo diferente de 'default'.
        """
        if not self._authenticated:
            self.login()

        # ── Modo API Key: usa endpoint de integrations ────────────────
        # Usa requests.get direto (sem self._session) para evitar que cookies de
        # sessão ativos interfiram na autenticação via API Key.
        if self._use_api_key:
            url = f"{self.host}/proxy/network/integration/v1/sites"
            try:
                resp = requests.get(
                    url,
                    headers=self._headers_integrations(),
                    verify=self.verify_ssl,
                    timeout=10,
                )
            except requests.RequestException as exc:
                logger.warning("discover_site (API Key) falhou: {}", exc)
                resp = None
            if resp is not None and resp.status_code == 200:
                try:
                    body  = resp.json()
                    sites = body.get("data", body)
                    if isinstance(sites, list) and sites:
                        first = sites[0]
                        # UUID é necessário para paths integration/v1; slug para API legada
                        uuid  = first.get("id")
                        slug  = (
                            first.get("internalReference")
                            or first.get("name")
                            or self.site
                        )
                        if uuid:
                            self._site_uuid = uuid
                            # Resetar flag para que endpoints sejam tentados com UUID correto
                            self._integrations_available = None
                        if slug and slug.lower() != self.site.lower():
                            logger.info(
                                "Site auto-detectado: slug='{}', uuid='{}'",
                                slug, uuid or "n/a",
                            )
                            self.site = slug
                        else:
                            logger.info(
                                "Site confirmado: '{}' (uuid={})",
                                self.site, uuid or "n/a",
                            )
                        return self.site
                except Exception:
                    pass
            logger.warning(
                "Não foi possível listar sites via API Key — mantendo '{}'.", self.site
            )
            return self.site

        # ── Modo legado: cookie/CSRF ──────────────────────────────────
        candidates = [
            # v1 — clássico
            f"{self.host}/proxy/network/api/self/sites",
            # v2
            f"{self.host}/proxy/network/v2/api/site",
            # legacy (controladores não-UDM)
            f"{self.host}/api/self/sites",
        ]

        headers = {"Content-Type": "application/json"}
        if self._csrf_token:
            headers["X-Csrf-Token"] = self._csrf_token

        for url in candidates:
            try:
                resp = self._session.get(url, headers=headers, timeout=10)
                if resp.status_code != 200:
                    continue
                body  = resp.json()
                sites = body.get("data", body)
                if isinstance(sites, list) and sites:
                    # Prefere o nome mais curto/legível
                    first = sites[0]
                    name  = (
                        first.get("name")
                        or first.get("id")
                        or first.get("_id")
                        or "default"
                    )
                    if name and name != self.site:
                        logger.info(
                            "Site auto-detectado: '{}' (configurado: '{}'). "
                            "Atualizando.", name, self.site
                        )
                        self.site = name
                    else:
                        logger.info("Site confirmado: '{}'", self.site)

                    # Exibe todos os sites disponíveis para diagnóstico
                    all_names = [
                        s.get("name") or s.get("id") or "?"
                        for s in sites
                    ]
                    logger.debug("Sites disponíveis: {}", all_names)
                    return self.site
            except Exception:
                continue

        logger.warning(
            "Não foi possível listar os sites — mantendo '{}'. "
            "Verifique se o usuário tem permissão de leitura.", self.site
        )
        return self.site

    # ── helper interno ────────────────────────────────────────────────

    def _headers(self) -> Dict[str, str]:
        """Headers para endpoints legados v1/v2 — nunca inclui API Key."""
        h = {"Content-Type": "application/json"}
        if self._csrf_token:
            h["X-Csrf-Token"] = self._csrf_token
        return h

    def _headers_integrations(self) -> Dict[str, str]:
        """Headers para Integrations API v1 — inclui API Key quando configurada."""
        h = {"Content-Type": "application/json"}
        if self._use_api_key:
            h["X-API-Key"] = self._api_key
        elif self._csrf_token:
            h["X-Csrf-Token"] = self._csrf_token
        return h

    # ── circuit breaker helpers ───────────────────────────────────────

    def _cb_is_open(self) -> bool:
        if self._cb_opened_at is None:
            return False
        if datetime.utcnow() - self._cb_opened_at >= timedelta(seconds=_CB_RESET_SECONDS):
            # half-open: allow one probe
            self._cb_opened_at = None
            self._cb_failures  = 0
            return False
        return True

    def _cb_record_success(self) -> None:
        self._cb_failures  = 0
        self._cb_opened_at = None

    def _cb_record_failure(self) -> None:
        self._cb_failures += 1
        if self._cb_failures >= _CB_FAIL_THRESHOLD and self._cb_opened_at is None:
            self._cb_opened_at = datetime.utcnow()
            logger.warning(
                "Circuit breaker ABERTO após {} falhas consecutivas — "
                "suspendendo chamadas por {}s.",
                self._cb_failures, _CB_RESET_SECONDS,
            )

    # ── cache helpers ─────────────────────────────────────────────────

    def _cache_get(self, key: str) -> Tuple[bool, Any]:
        entry = self._cache.get(key)
        if entry and datetime.utcnow() < entry[1]:
            return True, entry[0]
        return False, None

    def _cache_set(self, key: str, value: Any) -> None:
        self._cache[key] = (value, datetime.utcnow() + timedelta(seconds=_CACHE_TTL_SECONDS))

    # ── retry helper ──────────────────────────────────────────────────

    def _get_with_retry(
        self,
        url: str,
        headers: Dict[str, str],
        use_session: bool = True,
        timeout: int = 30,
        **kwargs: Any,
    ) -> Optional[requests.Response]:
        """GET with exponential-backoff retry and circuit breaker."""
        if self._cb_is_open():
            logger.debug("Circuit breaker aberto — pulando GET {}", url)
            return None

        last_exc: Optional[Exception] = None
        for attempt, delay in enumerate((*_RETRY_DELAYS, None), start=1):
            try:
                if use_session:
                    resp = self._session.get(url, headers=headers, timeout=timeout, **kwargs)
                else:
                    resp = requests.get(url, headers=headers, verify=self.verify_ssl, timeout=timeout, **kwargs)
                # 429 rate-limit: wait and retry
                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", delay or 8))
                    logger.warning("429 Too Many Requests em {} — aguardando {}s (tentativa {})", url, retry_after, attempt)
                    time.sleep(retry_after)
                    continue
                # 5xx server errors: retry
                if resp.status_code >= 500 and delay is not None:
                    logger.warning("{} em {} (tentativa {}) — retry em {}s", resp.status_code, url, attempt, delay)
                    time.sleep(delay)
                    continue
                self._cb_record_success()
                return resp
            except requests.Timeout:
                logger.warning("Timeout em GET {} (tentativa {})", url, attempt)
                last_exc = None
            except requests.RequestException as exc:
                logger.warning("Erro de rede em GET {} (tentativa {}): {}", url, attempt, exc)
                last_exc = exc
            if delay is not None:
                time.sleep(delay)

        self._cb_record_failure()
        if last_exc:
            logger.error("GET {} falhou após {} tentativas: {}", url, len(_RETRY_DELAYS) + 1, last_exc)
        else:
            logger.error("GET {} falhou após {} tentativas (timeout)", url, len(_RETRY_DELAYS) + 1)
        return None

    def _get_raw(self, url: str, _hdrs: Optional[Dict] = None, **kwargs) -> Optional[requests.Response]:
        """GET autenticado retornando o objeto Response (sem parse)."""
        if not self._authenticated:
            if not self.login():
                return None
        headers = _hdrs if _hdrs is not None else self._headers()
        resp = self._get_with_retry(url, headers, use_session=True)
        if resp is None:
            return None
        if resp.status_code == 401:
            if self._use_api_key:
                logger.warning("401 — API Key sem permissão para: {}", url)
                return resp
            # Sessão cookie expirou — tenta relogin UMA única vez
            logger.warning("Sessão expirada — re-autenticando…")
            self._authenticated = False
            if not self.login():
                return None
            resp = self._get_with_retry(url, headers, use_session=True)
        return resp

    def _request(self, method: str, endpoint: str, cache: bool = False, **kwargs) -> Optional[Any]:
        """Requisição v1 autenticada com parse de JSON, retry e cache opcional."""
        if not self._authenticated:
            if not self.login():
                return None

        url = f"{self._base_v1}{endpoint}"

        # Cache only applies to GET requests
        if method.upper() == "GET" and cache:
            hit, cached = self._cache_get(url)
            if hit:
                return cached

        try:
            if method.upper() == "GET":
                resp = self._get_with_retry(url, self._headers(), use_session=True)
                if resp is None:
                    return None
            else:
                resp = self._session.request(
                    method, url, headers=self._headers(), timeout=30, **kwargs
                )

            if resp.status_code == 401:
                logger.warning("Sessão expirada — re-autenticando…")
                self._authenticated = False
                if not self.login():
                    return None
                if method.upper() == "GET":
                    resp = self._get_with_retry(url, self._headers(), use_session=True)
                    if resp is None:
                        return None
                else:
                    resp = self._session.request(
                        method, url, headers=self._headers(), timeout=30, **kwargs
                    )

            if resp.status_code == 404:
                # Distingue "endpoint inexistente" de "coleção vazia":
                # O UniFi retorna HTTP 404 + api.err.NotFound quando o log
                # de eventos/alarmes está vazio (comportamento não-padrão).
                # Nesses casos retornamos [] em vez de None para não acionar
                # o fallback v2 desnecessariamente.
                try:
                    body = resp.json()
                    if body.get("meta", {}).get("msg") == "api.err.NotFound":
                        logger.debug("Coleção vazia em {} — retornando []", endpoint)
                        return []
                except Exception:
                    pass
                return None  # Endpoint realmente ausente → fallback v2

            resp.raise_for_status()
            body = resp.json()

            # Trata api.err.NotFound em corpo HTTP 200 (evento/alarme vazio
            # em algumas versões do firmware retorna 200 + rc=error)
            meta = body.get("meta", {})
            if isinstance(meta, dict) and meta.get("rc") == "error":
                logger.debug("API retornou rc=error em {}: {}", endpoint,
                             meta.get("msg", ""))
                return []   # lista vazia — não é None (evita fallback desnecessário)

            result = body.get("data", body)
            if method.upper() == "GET" and cache:
                self._cache_set(url, result)
            return result

        except requests.Timeout:
            logger.warning("Timeout em {} {}", method, endpoint)
            self._cb_record_failure()
            return None
        except requests.RequestException as exc:
            logger.error("API error [{} {}]: {}", method, endpoint, exc)
            self._cb_record_failure()
            return None
        except ValueError as exc:
            logger.error("JSON parse error em {}: {}", endpoint, exc)
            return None

    def _request_v2(self, endpoint: str, **kwargs) -> Optional[Any]:
        """Requisição via API v2."""
        url = f"{self._base_v2}{endpoint}"
        resp = self._get_raw(url, **kwargs)
        if resp is None or resp.status_code == 404:
            return None
        try:
            resp.raise_for_status()
            body = resp.json()
            return body.get("data", body)
        except Exception:
            return None

    def _request_integrations(self, endpoint: str, **kwargs) -> Optional[Any]:
        """
        Requisição via Integrations API v1 (UniFi OS 5.x+ / Network 10.x+).

        Base: /proxy/network/integration/v1/sites/{siteId}{endpoint}
        Requer API Key (header X-API-Key). Funciona também com sessão de cookie,
        mas o uso primário é com api_key configurada.

        Retorna o campo 'data' do JSON, ou None em caso de erro/ausência.
        """
        if not self._authenticated:
            if not self.login():
                return None

        # Pula integrations completamente se já sabemos que retorna 401
        if self._integrations_available is False:
            return None

        url = f"{self._base_integrations_v1}{endpoint}"

        # Usa requests.get direto (sem self._session) para evitar que cookies de
        # sessão ativos causem 401 nos endpoints de integrations com API Key.
        use_session = not self._use_api_key
        resp = self._get_with_retry(
            url, self._headers_integrations(), use_session=use_session, **kwargs
        )
        if resp is None:
            return None

        if resp.status_code == 401:
            if self._use_api_key:
                if self._integrations_available is None:
                    logger.warning(
                        "Integrations API retornou 401 em {} — "
                        "API Key sem permissão de Network. "
                        "Usando apenas endpoints legados (cookie auth).",
                        endpoint,
                    )
                    self._integrations_available = False
                return None
            logger.warning("Sessão expirada (integrations) — re-autenticando…")
            self._authenticated = False
            if not self.login():
                return None
            resp = self._get_with_retry(
                url, self._headers_integrations(), use_session=True, **kwargs
            )
            if resp is None:
                return None
        if resp.status_code == 404:
            logger.debug("Integrations endpoint ausente: {} — firmware não suportado?", endpoint)
            return None
        if resp.status_code == 403:
            logger.warning(
                "403 Forbidden em {} — API Key sem permissão ou endpoint requer acesso especial.",
                endpoint,
            )
            return None
        try:
            resp.raise_for_status()
            self._integrations_available = True  # confirmado funcionando
            body = resp.json()
            return body.get("data", body)
        except requests.Timeout:
            logger.warning("Timeout em integrations GET {}", endpoint)
            return None
        except requests.RequestException as exc:
            logger.error("Integrations API error [{}]: {}", endpoint, exc)
            return None
        except ValueError as exc:
            logger.error("JSON parse error (integrations) em {}: {}", endpoint, exc)
            return None

    def _request_with_fallback(
        self,
        v1_endpoint: str,
        v2_endpoint: str,
        label: str,
        **kwargs,
    ) -> List[Dict]:
        """
        Tenta v1, depois v2, depois loga aviso claro sobre o problema.
        Retorna lista vazia em caso de falha total (nunca lança exceção).
        """
        # Tentativa v1
        result = self._request("GET", v1_endpoint, **kwargs)
        if result is not None:
            return result if isinstance(result, list) else []

        # Tentativa v2
        logger.debug("{} — v1 retornou 404, tentando v2…", label)
        result = self._request_v2(v2_endpoint, **kwargs)
        if result is not None:
            logger.info("{} — usando endpoint v2 com sucesso.", label)
            return result if isinstance(result, list) else []

        # Ambos falharam
        logger.warning(
            "{} — endpoints v1 e v2 retornaram 404.\n"
            "  Causas comuns:\n"
            "  1. Usuário 'View Only' sem acesso a eventos — "
            "     tente criar um usuário com role 'Administrator (Read Only)'\n"
            "  2. Site name incorreto — execute: python run.py diagnose\n"
            "  3. Versão do firmware não suporta este endpoint",
            label,
        )
        return []

    # ── endpoints públicos ────────────────────────────────────────────

    def get_active_clients(self) -> List[Dict]:
        """Clientes ativos via /stat/sta (legado), com fallback para API v1."""
        result = self._request("GET", "/stat/sta")
        if isinstance(result, list) and result:
            return result
        # Fallback: API v1 connected clients (UUID-based, mais rico)
        v1 = self._request_integrations("/clients", params={"limit": 200})
        if isinstance(v1, dict) and "data" in v1:
            return [self._normalize_v1_client(c) for c in v1.get("data", [])]
        return []

    @staticmethod
    def _normalize_v1_client(c: Dict) -> Dict:
        """Converte cliente da API v1 para formato compatível com /stat/sta."""
        return {
            "mac":           (c.get("macAddress") or "").lower().replace("-", ":"),
            "ip":            c.get("ipAddress", ""),
            "hostname":      c.get("name", ""),
            "name":          c.get("name", ""),
            "last_seen":     None,
            "_v1_id":        c.get("id", ""),
            "_v1_type":      c.get("type", ""),    # WIRED / WIRELESS / VPN
            "_uplink_device":c.get("uplinkDeviceId", ""),
        }

    def get_known_clients(self) -> List[Dict]:
        result = self._request("GET", "/rest/user")
        return result if isinstance(result, list) else []

    def get_health(self) -> List[Dict]:
        result = self._request("GET", "/stat/health")
        return result if isinstance(result, list) else []

    def get_dpi_stats(self) -> List[Dict]:
        """Legado /stat/dpi. No UniFi OS 6.x (UDM-Pro 6.0.19) responde 200 com [{}] — sem dados."""
        result = self._request("GET", "/stat/dpi")
        return result if isinstance(result, list) else []

    def get_traffic_by_app(self, start_ms: int, end_ms: int) -> Optional[Dict[str, Any]]:
        """
        DPI por aplicativo/cliente numa janela [start_ms, end_ms).

        Endpoint (NÃO-OFICIAL, v2): GET /proxy/network/v2/api/site/{site}/traffic
        Usado pela própria UI do UniFi Network. Validado em 2026-12-01 no UDM-Pro 6.0.19:
        janelas são aditivas (soma de [h0,h1)+[h1,h2) == [h0,h2)), granularidade ≥5min.
        Retorna {"client_usage_by_app": [...], "total_usage_by_app": [...]} ou None.
        IDs: application + category; nome via catálogo (category << 16) | application.
        """
        url = (f"{self._base_v2}/traffic?start={int(start_ms)}&end={int(end_ms)}"
               f"&includeTrafficUsage=true&includeUnidentified=true")
        resp = self._get_raw(url)
        if resp is None or resp.status_code != 200:
            logger.warning("DPI v2 /traffic indisponível (status={})",
                           None if resp is None else resp.status_code)
            return None
        try:
            body = resp.json()
        except ValueError:
            return None
        return body if isinstance(body, dict) and "client_usage_by_app" in body else None

    def get_speedtest_results(self) -> Optional[List[Dict[str, Any]]]:
        """
        Histórico de speedtests do UDM, um item por teste e por WAN (v2, NÃO-OFICIAL):
        {time (ms), wan_networkgroup ("WAN"/"WAN2"), interface_name, download_mbps,
        upload_mbps, latency_ms}. None se o firmware não tiver o endpoint.
        """
        data = self._request_v2("/speedtest")
        return data if isinstance(data, list) else None

    def get_netflow_setting(self) -> Optional[Dict[str, Any]]:
        """
        Configuração de NetFlow do site (v1 /rest/setting, chave "netflow"):
        enabled, server, port, version (10 = IPFIX), sampling_mode ("hash"), sampling_rate
        (1 em N; o UDM recusa 1 com 400 InvalidValue, aceita 2 — verificado 2026-12-08),
        network_ids, refresh_rate, export_frequency.
        """
        for s in self._request("GET", "/rest/setting") or []:
            if isinstance(s, dict) and s.get("key") == "netflow":
                return s
        return None

    def set_netflow_sampling(self, rate: int) -> bool:
        """Muda só sampling_rate (o resto da configuração fica igual). True se o UDM ficou com o valor."""
        cur = self.get_netflow_setting()
        if not cur or not cur.get("_id"):
            return False
        if cur.get("sampling_rate") == rate:
            return True
        self._request("PUT", f"/rest/setting/netflow/{cur['_id']}", json=dict(cur, sampling_rate=rate))
        after = self.get_netflow_setting() or {}
        return after.get("sampling_rate") == rate

    def get_aggregated_dashboard(self, history_seconds: int = 86400) -> Optional[Dict[str, Any]]:
        """
        Dashboard agregado da UI do UniFi Network (NÃO-OFICIAL, v2).

        Endpoint: GET /proxy/network/v2/api/site/{site}/aggregated-dashboard?historySeconds=N
        Campo usado: wan_activity.activity_by_network_group.<WAN|WAN2>.history[] — buckets de
        5min com avg_rx_rate_bps/avg_tx_rate_bps. ATENÇÃO: apesar do sufixo "_bps", o valor é
        BYTES por segundo (validado 2026-12-01: soma*300s bate com o total DPI da mesma janela).
        """
        resp = self._get_raw(f"{self._base_v2}/aggregated-dashboard?historySeconds={int(history_seconds)}")
        if resp is None or resp.status_code != 200:
            return None
        try:
            body = resp.json()
        except ValueError:
            return None
        return body if isinstance(body, dict) else None

    def get_dpi_applications(self) -> Dict[int, str]:
        """
        Catálogo global de apps DPI (Integration API oficial): GET /v1/dpi/applications.
        O id é (category << 16) | application. Cacheado em _DPI_APPS_LIVE.
        """
        global _DPI_APPS_LIVE
        apps: Dict[int, str] = {}
        offset = 0
        try:
            while True:
                resp = requests.get(
                    f"{self.host}/proxy/network/integration/v1/dpi/applications",
                    headers=self._headers_integrations(),
                    verify=self.verify_ssl,
                    timeout=15,
                    params={"limit": 500, "offset": offset},
                )
                if resp.status_code != 200:
                    break
                data = resp.json()
                page = data.get("data", [])
                for entry in page:
                    if entry.get("id") is not None and entry.get("name"):
                        apps[int(entry["id"])] = entry["name"]
                offset += len(page)
                if not page or offset >= data.get("totalCount", 0):
                    break
        except Exception as exc:
            logger.debug("Falha ao buscar catálogo de apps DPI: {}", exc)
        if apps:
            _DPI_APPS_LIVE = apps
            logger.info("DPI applications atualizadas da API: {} apps", len(apps))
        return apps

    @staticmethod
    def has_dpi_app_catalog() -> bool:
        return bool(_DPI_APPS_LIVE)

    @staticmethod
    def dpi_app_name(cat_id: int, app_id: int) -> str:
        """Resolve (categoria, app) → nome do app via catálogo; fallback 'App cat:app'."""
        try:
            key = (int(cat_id) << 16) | int(app_id)
        except (TypeError, ValueError):
            return ""
        return _DPI_APPS_LIVE.get(key, f"App {cat_id}:{app_id}")

    def get_events(self, limit: int = 3000, start: int = 0) -> List[Dict]:
        """Log de eventos com fallback automático v1 → v2."""
        return self._request_with_fallback(
            v1_endpoint="/stat/event",
            v2_endpoint="/event",
            label="Events",
            params={"_limit": limit, "_start": start},
        )

    def get_alarms(self) -> List[Dict]:
        """Alarmes IPS/IDS com fallback automático v1 → v2."""
        return self._request_with_fallback(
            v1_endpoint="/stat/alarm",
            v2_endpoint="/alarm",
            label="Alarms",
        )

    def get_devices(self) -> List[Dict]:
        result = self._request("GET", "/stat/device", cache=True)
        return result if isinstance(result, list) else []

    def get_rogue_aps(self) -> List[Dict]:
        """Fetch neighbouring / rogue APs detected by managed access points."""
        result = self._request("GET", "/stat/rogueap")
        return result if isinstance(result, list) else []

    def get_vpn_clients(self) -> List[Dict]:
        result = self._request("GET", "/stat/remoteuservpn")
        return result if isinstance(result, list) else []

    def get_site_to_site_vpn(self) -> List[Dict]:
        """
        Túneis VPN site-to-site (IPSec) via endpoint legado /stat/ipsecvpn.

        A Integrations API (/vpn/site-to-site-tunnels) requer permissão de
        API Key que frequentemente não está disponível (retorna 401). Por isso
        vamos direto ao endpoint legado v1, que funciona via cookie auth.
        """
        result = self._request("GET", "/stat/ipsecvpn")
        if isinstance(result, list) and result:
            logger.debug("VPN site-to-site: {} túneis via /stat/ipsecvpn", len(result))
            return result
        return []

    def get_vpn_syslog_events(self, page_size: int = 100) -> List[Dict]:
        """
        Busca eventos VPN do system-log (category=VPN).

        Útil para derivar o status atual dos túneis quando /stat/ipsecvpn
        não retorna dados. O system-log VPN registra eventos de conexão e
        desconexão de túneis IPSec/WireGuard.
        """
        events, _ = self.get_system_log(
            categories=["VPN"], page_size=page_size, page_num=1
        )
        return events if isinstance(events, list) else []

    def get_vpn_connections(self) -> Optional[List[Dict]]:
        """
        Estado REAL dos túneis site-to-site, como a tela de VPN do UniFi mostra.

        Endpoint (NÃO-OFICIAL, v2): GET /proxy/network/v2/api/site/{site}/vpn/connections
        Resposta: {"connections": [{"network_id", "status": CONNECTED|DISCONNECTED,
                   "remote_ip", "assoc_time" (epoch s, só quando conectado), "type"}]}
        `network_id` == `_id` da rede em /rest/networkconf (ver get_site_vpn_networks).
        Confirmado ao vivo em 2026-12-01 (Network 10.x / UDM-Pro 5.0.16).
        Retorna None se o endpoint não existir/falhar (cai nas heurísticas).
        """
        result = self._request_v2("/vpn/connections")
        if isinstance(result, dict):
            conns = result.get("connections")
            return conns if isinstance(conns, list) else None
        return result if isinstance(result, list) else None

    def get_site_vpn_networks(self) -> List[Dict]:
        """Redes site-to-site configuradas (purpose=site-vpn) — nome, WAN e peer de cada túnel."""
        result = self._request("GET", "/rest/networkconf")
        if not isinstance(result, list):
            return []
        return [n for n in result if n.get("purpose") == "site-vpn"]

    def get_vpn_servers(self) -> List[Dict]:
        """
        Servidores VPN configurados (OpenVPN, WireGuard).

        Endpoint oficial (Network API 10.3.58 → Supporting Resources):
          GET /v1/sites/{siteId}/vpn/servers
        """
        result = self._request_integrations("/vpn/servers")
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "data" in result:
            return result["data"] if isinstance(result["data"], list) else []
        return []

    def get_site_to_site_tunnels_integrations(self) -> Optional[List[Dict]]:
        """
        Túneis VPN site-to-site via Integrations API (Network API 10.3.58).

        Endpoint: GET /v1/sites/{siteId}/vpn/site-to-site-tunnels
        Requer API Key com permissão de Network.
        Retorna campos: name, status, uptimeSec, remoteIp, wanId.
        Retorna None se endpoint não disponível ou sem permissão.
        """
        if self._integrations_available is False:
            return None
        result = self._request_integrations("/vpn/site-to-site-tunnels")
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "data" in result:
            d = result["data"]
            return d if isinstance(d, list) else []
        return None

    def get_devices_integrations(self) -> List[Dict]:
        """
        Lista de dispositivos via Integrations API.

        Endpoint: GET /v1/sites/{siteId}/devices
        Retorna campos: id (UUID), macAddress, name, model, state, ipAddress.
        Útil para obter o UUID necessário em get_device_statistics_latest().
        """
        result = self._request_integrations("/devices")
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    def get_device_statistics_latest(self, device_id: str) -> Optional[Dict]:
        """
        Estatísticas em tempo real de um dispositivo via Integrations API.

        Endpoint: GET /v1/sites/{siteId}/devices/{deviceId}/statistics/latest
        Retorna: uptimeSec, cpuUtilizationPct, memoryUtilizationPct, uplink{txRateBps, rxRateBps}
        """
        if self._integrations_available is False:
            return None
        result = self._request_integrations(f"/devices/{device_id}/statistics/latest")
        if isinstance(result, dict):
            return result
        return None

    def get_wan_interfaces(self) -> List[Dict]:
        """
        Interfaces WAN disponíveis no site.

        Endpoint oficial (Network API 10.3.58 → Supporting Resources):
          GET /v1/sites/{siteId}/wans
        """
        result = self._request_integrations("/wans")
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "data" in result:
            return result["data"] if isinstance(result["data"], list) else []
        return []

    # ── Endpoints históricos e de configuração ────────────────────────

    def get_gateway_report(
        self,
        interval: str = "hourly",
        start_ts: Optional[int] = None,
        end_ts: Optional[int] = None,
    ) -> List[Dict]:
        """
        Relatório histórico de throughput do gateway (WAN).

        Endpoint: POST /stat/report/{interval}.gw
        Intervalos válidos: "5minutes", "hourly", "daily", "monthly"

        Retorna lista de buckets com rx_bytes, tx_bytes por período.
        """
        attrs = ["wan-rx_bytes", "wan-tx_bytes", "wan-rx_dropped", "wan-tx_dropped", "time"]
        body: Dict[str, Any] = {"attrs": attrs}
        if start_ts is not None:
            body["start"] = start_ts
        if end_ts is not None:
            body["end"] = end_ts
        result = self._request("POST", f"/stat/report/{interval}.gw", json=body)
        return result if isinstance(result, list) else []

    def get_dashboard_stats(self) -> List[Dict]:
        """
        Métricas de qualidade de rede em buckets horários (24-25 buckets).

        Endpoint: GET /stat/dashboard
        Campos: wan-rx_bytes, wan-tx_bytes, wan2-rx_bytes, wan2-tx_bytes,
                latency_avg, latency_min, latency_max, dropped_rate_avg, retries_rate_avg.
        """
        result = self._request("GET", "/stat/dashboard")
        return result if isinstance(result, list) else []

    def get_ips_events(self, limit: int = 200) -> List[Dict]:
        """
        Eventos IPS/IDS via endpoint legado.

        Endpoint: GET /stat/ips-event
        """
        result = self._request("GET", "/stat/ips-event", params={"_limit": limit})
        return result if isinstance(result, list) else []

    def get_firewall_rules(self) -> List[Dict]:
        """
        Regras de firewall via legado + políticas via API v1.

        Tenta primeiro GET /v1/sites/{siteId}/firewall/policies (Network API 10.3.58).
        Cai para GET /rest/firewallrule (firmware legado) se não disponível.
        """
        # Tenta API v1 primeiro (mais completa)
        v1_result = self._request_integrations("/firewall/policies", params={"limit": 200})
        if isinstance(v1_result, dict) and "data" in v1_result:
            policies = v1_result.get("data", [])
            if isinstance(policies, list) and policies:
                return [self._normalize_firewall_policy(p) for p in policies]
        elif isinstance(v1_result, list) and v1_result:
            return [self._normalize_firewall_policy(p) for p in v1_result]
        # Fallback: API legada
        result = self._request("GET", "/rest/firewallrule")
        return result if isinstance(result, list) else []

    @staticmethod
    def _normalize_firewall_policy(p: Dict) -> Dict:
        """Normaliza uma política de firewall da API v1 para o formato esperado."""
        action_obj = p.get("action") or {}
        action_type = action_obj.get("type", "").lower() if isinstance(action_obj, dict) else str(action_obj).lower()
        src = p.get("source") or {}
        dst = p.get("destination") or {}
        return {
            "rule_id":     p.get("id", ""),
            "name":        p.get("name", ""),
            "enabled":     p.get("enabled", True),
            "action":      action_type or "unknown",
            "protocol":    "all",
            "src_address": src.get("zoneId", "") if isinstance(src, dict) else "",
            "dst_address": dst.get("zoneId", "") if isinstance(dst, dict) else "",
            "src_port":    "",
            "dst_port":    "",
            "rule_index":  p.get("index", 0),
            "ruleset":     "POLICY",
            "description": p.get("description", ""),
        }

    def get_firewall_zones(self) -> List[Dict]:
        """
        Zonas de firewall configuradas.

        Endpoint: GET /v1/sites/{siteId}/firewall/zones
        """
        result = self._request_integrations("/firewall/zones", params={"limit": 200})
        if isinstance(result, dict) and "data" in result:
            return result.get("data", [])
        return result if isinstance(result, list) else []

    def get_port_forwards(self) -> List[Dict]:
        """
        Regras de port forwarding configuradas.

        Tenta em ordem:
          1. GET /v1/sites/{siteId}/firewall/port-forwarding-rules  (API v1 10.3.58+)
          2. GET /list/portforward  (API legada)
        """
        v1 = self._request_integrations("/firewall/port-forwarding-rules")
        if isinstance(v1, dict) and "data" in v1:
            rules = v1.get("data") or []
            if isinstance(rules, list) and rules:
                logger.debug("Port forwards: {} regras via API v1", len(rules))
                return [self._normalize_port_forward_v1(r) for r in rules]
        result = self._request("GET", "/list/portforward")
        return result if isinstance(result, list) else []

    @staticmethod
    def _normalize_port_forward_v1(r: Dict) -> Dict:
        """Converte formato API v1 para o schema interno."""
        enabled = r.get("enabled", True)
        proto   = (r.get("protocol") or "tcp").lower()
        return {
            "_id":      r.get("id") or r.get("_id"),
            "name":     r.get("name") or r.get("description") or "Port Forward",
            "enabled":  enabled,
            "proto":    proto,
            "src_port": str(r.get("externalPort") or r.get("src_port") or ""),
            "dst_ip":   r.get("externalIp") or r.get("dst_ip") or "",
            "dst_port": str(r.get("externalPort") or r.get("dst_port") or ""),
            "fwd_ip":   r.get("internalIp") or r.get("fwd_ip") or "",
            "fwd_port": str(r.get("internalPort") or r.get("fwd_port") or ""),
            "log":      r.get("log", False),
        }

    def get_dpi_settings(self) -> Dict:
        """Retorna as configurações de DPI do site."""
        result = self._request("GET", "/rest/setting/dpi")
        if isinstance(result, list) and result:
            return result[0]
        if isinstance(result, dict):
            return result
        return {}

    def enable_dpi(self) -> bool:
        """
        Tenta habilitar DPI (Deep Packet Inspection) no site.
        Retorna True se bem-sucedido.
        """
        settings = self.get_dpi_settings()
        if not settings:
            logger.warning("DPI: não foi possível obter configurações atuais")
            return False
        if settings.get("enabled") and settings.get("fingerprinting_enabled"):
            logger.info("DPI: já está habilitado")
            return True
        setting_id = settings.get("_id")
        if not setting_id:
            logger.warning("DPI: ID da configuração não encontrado")
            return False
        payload = {**settings, "enabled": True, "fingerprinting_enabled": True}
        result = self._request("PUT", f"/rest/setting/dpi/{setting_id}", json=payload)
        if result is not None:
            logger.info("DPI: habilitado com sucesso")
            return True
        logger.warning("DPI: falha ao habilitar")
        return False

    def get_site_dpi(self) -> List[Dict]:
        """
        DPI agregado do site inteiro.

        Endpoint: GET /stat/sitedpi
        """
        result = self._request("GET", "/stat/sitedpi")
        return result if isinstance(result, list) else []

    def get_traffic_flows(self) -> List[Dict]:
        """
        Flows de tráfego recentes (cliente, destino/domínio, app/serviço,
        ação allow/blocked, regra que bateu, bytes).

        Endpoint: POST /proxy/network/v2/api/site/{site}/traffic-flows
        NÃO-OFICIAL — não documentado em developer.ui.com. Descoberto por
        engenharia reversa: é a API interna que alimenta a tela "Insights →
        Flows/Activity" do próprio UniFi Network app.

        LIMITAÇÃO CONHECIDA: os parâmetros de filtro por tempo (start/end)
        e paginação (page/pageSize/offset) testados não têm efeito real
        nesta versão de firmware (Network 10.4.57) — o endpoint sempre
        retorna os ~50 flows mais recentes de um buffer interno, não uma
        janela paginável. Por isso só é adequado para amostragem contínua
        (poll a cada ciclo + dedupe por id), nunca para backfill histórico.

        Registros com id prefixado "cache-" são flows válidos ainda não
        persistidos no armazenamento definitivo (fila em memória) — os
        campos vêm completos, só o "id" é temporário. Isso significa que um
        mesmo flow pode, em tese, aparecer duas vezes na amostra (uma com
        id "cache-..." enquanto está na fila, outra com ObjectId real após
        persistir) — risco aceito nesta amostra, não é uma fonte exaustiva.
        """
        try:
            resp = self._session.post(
                f"{self._base_v2}/traffic-flows",
                json={},
                headers=self._headers(),
                timeout=15,
            )
            resp.raise_for_status()
            body = resp.json()
        except requests.RequestException as exc:
            logger.warning("get_traffic_flows falhou: {}", exc)
            return []
        except ValueError:
            logger.warning("get_traffic_flows: resposta não é JSON válido")
            return []

        data = body.get("data", [])
        if not isinstance(data, list):
            return []
        return [
            d for d in data
            if isinstance(d, dict) and d.get("id") and d.get("flow_start_time")
        ]

    def get_sysinfo(self) -> Dict[str, Any]:
        """
        Informações do sistema/controller (versão firmware, hostname).

        Endpoint: GET /stat/sysinfo
        """
        result = self._request("GET", "/stat/sysinfo", cache=True)
        if isinstance(result, list) and result:
            return result[0]
        if isinstance(result, dict):
            return result
        return {}

    def get_system_log(
        self,
        categories: Optional[List[str]] = None,
        page_size: int = 500,
        page_num: int = 1,
        ts_from: Optional[int] = None,
        ts_to: Optional[int] = None,
    ) -> Tuple[List[Dict], int]:
        """
        Busca logs do sistema via API v2  (UniFi OS 3.x+ / firmware 8.x+).

        Endpoint : POST /proxy/network/v2/api/site/{site}/system-log/all

        Categorias válidas (confirmadas no firmware 5.0.16 / Network 9.x):
          SECURITY, VPN, INTERNET_AND_WAN, AUDIT, CLIENT_DEVICES,
          UNIFI_DEVICES, SOFTWARE_UPDATES, POWER, UNIFI_ETHERNET_PORTS

        Retorna (lista_de_eventos, total_disponível).
        Retorna ([], 0) se o endpoint não existir (firmware antigo) ou erro.
        """
        if not self._authenticated:
            if not self.login():
                return [], 0

        body: Dict[str, Any] = {
            "categories": categories or ["SECURITY"],
            "pageSize":   page_size,
            "pageNum":    page_num,
        }
        if ts_from is not None:
            body["timestampFrom"] = ts_from
        if ts_to is not None:
            body["timestampTo"] = ts_to

        url = f"{self._base_v2}/system-log/all"

        def _post() -> requests.Response:
            return self._session.post(
                url, json=body, headers=self._headers(), timeout=45
            )

        try:
            resp = _post()

            if resp.status_code == 401:
                logger.warning("Sessão expirada (system-log) — re-autenticando…")
                self._authenticated = False
                if not self.login():
                    return [], 0
                resp = _post()

            if resp.status_code == 404:
                logger.debug("system-log endpoint ausente — firmware antigo?")
                return [], 0

            resp.raise_for_status()
            body_r = resp.json()

            # Flexibilidade: o campo de dados pode ter nomes diferentes
            data = (
                body_r.get("data")
                or body_r.get("logs")
                or body_r.get("events")
                or []
            )
            total = int(
                body_r.get("total_element_count")   # system-log v2 UniFi OS 5.x
                or body_r.get("count")
                or body_r.get("totalCount")
                or body_r.get("total")
                or len(data)
            )
            return (data if isinstance(data, list) else []), total

        except requests.Timeout:
            logger.warning("Timeout ao buscar system-log (page {})", page_num)
            return [], 0
        except requests.RequestException as exc:
            logger.error("Erro de rede em system-log: {}", exc)
            return [], 0
        except (ValueError, KeyError) as exc:
            logger.error("JSON parse error em system-log: {}", exc)
            return [], 0

    # ── diagnóstico completo ──────────────────────────────────────────

    def run_diagnostics(self) -> Dict[str, Any]:
        """
        Testa todos os endpoints e retorna um relatório detalhado.
        Use via: python run.py diagnose

        Faz UMA única autenticação e reutiliza a sessão para todos os testes,
        evitando disparar o rate-limiter (429) do UDM-Pro.
        """
        # Login único — se falhar (inclusive por 429) para tudo aqui
        if not self._authenticated:
            ok = self.login()
        else:
            ok = True

        report: Dict[str, Any] = {
            "host":            self.host,
            "site_configured": self.site,
            "auth_mode":       "api_key" if self._use_api_key else "cookie",
            "authenticated":   self._authenticated,
            "endpoints":       {},
        }

        if not ok:
            report["site_discovered"] = self.site
            for label in ["health","clients","known_clients","dpi",
                          "events_v1","devices","integrations_devices",
                          "integrations_networks"]:
                report["endpoints"][label] = "NÃO TESTADO (falha no login)"
            return report

        # Testa listagem de sites (reutiliza sessão já autenticada)
        report["site_discovered"] = self.discover_site()

        def _classify_get(resp: Optional[requests.Response]) -> str:
            if resp is None:
                return "TIMEOUT/NETWORK_ERROR"
            if resp.status_code == 200:
                try:
                    b = resp.json()
                    d = b.get("data", b)
                    n = len(d) if isinstance(d, list) else "n/a"
                    return f"OK ({n} items)"
                except Exception:
                    return "OK (parse error)"
            if resp.status_code == 401:
                return "401 UNAUTHORIZED"
            if resp.status_code == 403:
                return "403 FORBIDDEN"
            if resp.status_code == 404:
                try:
                    b = resp.json()
                    if b.get("meta", {}).get("msg") == "api.err.NotFound":
                        return "OK (0 items — log vazio)"
                except Exception:
                    pass
                return "404 NOT FOUND"
            return str(resp.status_code)

        # ── Endpoints legados (v1) ───────────────────────────────────────
        legacy_tests: List[Tuple[str, str]] = [
            ("health",          f"{self._base_v1}/stat/health"),
            ("clients",         f"{self._base_v1}/stat/sta"),
            ("known_clients",   f"{self._base_v1}/rest/user"),
            ("dpi",             f"{self._base_v1}/stat/dpi"),
            ("sitedpi",         f"{self._base_v1}/stat/sitedpi"),
            ("devices",         f"{self._base_v1}/stat/device"),
            ("events_v1",       f"{self._base_v1}/stat/event?_limit=5"),
            ("alarms_v1",       f"{self._base_v1}/stat/alarm"),
            ("ipsecvpn",        f"{self._base_v1}/stat/ipsecvpn"),
            ("firewallrule",    f"{self._base_v1}/rest/firewallrule"),
            ("portforward",     f"{self._base_v1}/list/portforward"),
            ("sysinfo",         f"{self._base_v1}/stat/sysinfo"),
            ("speedtest_result",f"{self._base_v1}/stat/speed-test-result"),
        ]
        for label, url in legacy_tests:
            report["endpoints"][label] = _classify_get(self._get_raw(url))

        # ── WAN throughput history (POST endpoint) ─────────────────────
        import time as _time
        end_ms   = int(_time.time() * 1000)
        start_ms = end_ms - 3 * 3600 * 1000  # last 3 hours
        wt_result = self._request(
            "POST", "/stat/report/hourly.gw",
            json={"attrs": ["wan-rx_bytes", "wan-tx_bytes", "time"],
                  "start": start_ms, "end": end_ms},
        )
        if wt_result is None:
            report["endpoints"]["wan_throughput_hourly"] = "404 NOT FOUND"
        elif isinstance(wt_result, list):
            report["endpoints"]["wan_throughput_hourly"] = f"OK ({len(wt_result)} buckets)"
        else:
            report["endpoints"]["wan_throughput_hourly"] = "FORMATO INESPERADO"

        # ── Integrations API v1 (API Key) ────────────────────────────────
        integrations_tests: List[Tuple[str, str]] = [
            ("integrations_sites",    f"{self.host}/proxy/network/integration/v1/sites"),
            ("integrations_devices",  f"{self._base_integrations_v1}/devices"),
            ("integrations_networks", f"{self._base_integrations_v1}/networks"),
            # Endpoints documentados em Network API 10.3.58
            ("integrations_vpn_s2s",  f"{self._base_integrations_v1}/vpn/site-to-site-tunnels"),
            ("integrations_vpn_srv",  f"{self._base_integrations_v1}/vpn/servers"),
            ("integrations_wans",     f"{self._base_integrations_v1}/wans"),
            ("integrations_clients",  f"{self._base_integrations_v1}/clients?limit=5"),
        ]
        for label, url in integrations_tests:
            resp = self._get_raw(url, _hdrs=self._headers_integrations())
            report["endpoints"][label] = _classify_get(resp)

        # ── System-Log (POST) ─────────────────────────────────────────
        for cat in ("SECURITY", "VPN", "INTERNET_AND_WAN"):
            events, total = self.get_system_log(
                categories=[cat], page_size=5, page_num=1
            )
            label = f"syslog_{cat.lower()}"
            if total > 0:
                report["endpoints"][label] = f"OK ({total} items total)"
            elif isinstance(events, list):
                report["endpoints"][label] = "OK (0 items)"
            else:
                report["endpoints"][label] = "ERRO"

        return report

    # ── helpers estáticos ─────────────────────────────────────────────

    @staticmethod
    def dpi_category_name(cat_id: int) -> str:
        """Resolve DPI category ID → name. Prefers live data fetched from API."""
        if _DPI_CATEGORIES_LIVE:
            return _DPI_CATEGORIES_LIVE.get(cat_id, DPI_CATEGORIES.get(cat_id, f"Category {cat_id}"))
        return DPI_CATEGORIES.get(cat_id, f"Category {cat_id}")

    def get_dpi_categories(self) -> Dict[int, str]:
        """
        Busca categorias DPI da API global e atualiza o cache em memória.

        Endpoint: GET /v1/dpi/categories  (sem siteId — recurso global)
        Chamada uma vez por sessão do collector; resultado cacheado em _DPI_CATEGORIES_LIVE.
        """
        global _DPI_CATEGORIES_LIVE
        try:
            all_cats: Dict[int, str] = {}
            offset = 0
            while True:
                resp = requests.get(
                    f"{self.host}/proxy/network/integration/v1/dpi/categories",
                    headers=self._headers_integrations(),
                    verify=self.verify_ssl,
                    timeout=15,
                    params={"limit": 200, "offset": offset},
                )
                if resp.status_code != 200:
                    break
                data = resp.json()
                for entry in data.get("data", []):
                    cat_id = entry.get("id")
                    name   = entry.get("name", "")
                    if cat_id is not None and name:
                        all_cats[int(cat_id)] = name
                total = data.get("totalCount", 0)
                offset += len(data.get("data", []))
                if offset >= total or not data.get("data"):
                    break
            if all_cats:
                _DPI_CATEGORIES_LIVE = all_cats
                logger.info("DPI categories atualizadas da API: {} categorias", len(all_cats))
            return all_cats
        except Exception as exc:
            logger.debug("Falha ao buscar DPI categories da API: {}", exc)
            return {}

    @staticmethod
    def is_block_event(event_key: str) -> bool:
        return any(event_key.startswith(p) for p in BLOCK_EVENT_KEYS)

    @staticmethod
    def is_threat_event(event_key: str) -> bool:
        return any(event_key.startswith(p) for p in THREAT_EVENT_KEYS)

    # ── Device Statistics (Integrations API v1 / Network 10.x+) ─────────

    def get_device_statistics(self, device_id: str) -> Optional[Dict[str, Any]]:
        """
        Obtém estatísticas detalhadas de um dispositivo UniFi.

        Prioridade:
          1. Integrations API v1  → /proxy/network/integration/v1/sites/{site}/devices/{id}/statistics/latest
             Requer API Key. Retorna: uptimeSec, cpuUtilizationPct, memoryUtilizationPct,
             loadAverage1/5/15Min, interfaces.radios[].frequencyGHz/txRetriesPct
          2. Legacy v1            → /proxy/network/api/s/{site}/stat/device/{id}
             Funciona com autenticação por cookie.
        """
        # Tentativa via Integrations API (requer api_key ou sessão com permissão)
        if self._use_api_key:
            result = self._request_integrations(f"/devices/{device_id}/statistics/latest")
            if result is not None:
                # Integrations API pode retornar dict direto ou lista com 1 elemento
                return result if isinstance(result, dict) else (result[0] if result else None)

        # Fallback: endpoint legado v1
        result = self._request("GET", f"/stat/device/{device_id}")
        return result if isinstance(result, dict) else None

    def get_all_devices_statistics(self) -> List[Dict[str, Any]]:
        """
        Obtém estatísticas para TODOS os dispositivos adotados.

        Prioridade:
          1. Integrations API v1  → /proxy/network/integration/v1/sites/{site}/devices
             Quando API Key configurada.
          2. Legacy v1            → /proxy/network/api/s/{site}/stat/device
             Fallback para firmware antigo ou autenticação por cookie.
        """
        if self._use_api_key:
            result = self._request_integrations("/devices")
            if result is not None:
                return result if isinstance(result, list) else []

        result = self._request("GET", "/stat/device")
        return result if isinstance(result, list) else []

    # ── Network Statistics (Integrations API v1 / Network 10.x+) ────────

    def get_networks(self) -> List[Dict[str, Any]]:
        """
        Obtém informações sobre todas as redes configuradas.

        Prioridade:
          1. Integrations API v1  → retorna métricas de tráfego por rede
             (só funciona quando API Key tem permissão de Network)
          2. Legacy v1            → /rest/networkconf — só configuração, sem tráfego.
        """
        result = self._request_integrations("/networks")
        if result is not None:
            return result if isinstance(result, list) else []

        result = self._request("GET", "/rest/networkconf", cache=True)
        return result if isinstance(result, list) else []

    def get_network_details(self, network_id: str) -> Optional[Dict[str, Any]]:
        """
        Obtém detalhes de uma rede específica.

        Prioridade:
          1. Integrations API v1  → /proxy/network/integration/v1/sites/{site}/networks/{id}
          2. Legacy v1            → /proxy/network/api/s/{site}/rest/networkconf/{id}
        """
        if self._use_api_key:
            result = self._request_integrations(f"/networks/{network_id}")
            if result is not None:
                return result if isinstance(result, dict) else None

        return self._request("GET", f"/rest/networkconf/{network_id}")

    # ── Device Health & Performance ────────────────────────────────────

    def get_device_uptime(self, device_id: str) -> Optional[int]:
        """
        Retorna o uptime em segundos de um dispositivo.
        """
        stats = self.get_device_statistics(device_id)
        if stats and isinstance(stats, dict):
            return stats.get("uptimeSec")
        return None

    def get_device_load(self, device_id: str) -> Optional[Dict[str, float]]:
        """
        Retorna a carga média do dispositivo (1, 5, 15 min).
        """
        stats = self.get_device_statistics(device_id)
        if stats and isinstance(stats, dict):
            return {
                "load_1min": stats.get("loadAverage1Min"),
                "load_5min": stats.get("loadAverage5Min"),
                "load_15min": stats.get("loadAverage15Min"),
            }
        return None

    def get_device_resource_utilization(self, device_id: str) -> Optional[Dict[str, float]]:
        """
        Retorna utilização de CPU e memória do dispositivo.
        """
        stats = self.get_device_statistics(device_id)
        if stats and isinstance(stats, dict):
            return {
                "cpu_pct": stats.get("cpuUtilizationPct"),
                "memory_pct": stats.get("memoryUtilizationPct"),
            }
        return None

    def get_device_radio_quality(self, device_id: str) -> Optional[Dict[str, Any]]:
        """
        Retorna qualidade de rádio (TX retries %) e frequências por banda.
        """
        stats = self.get_device_statistics(device_id)
        if stats and isinstance(stats, dict):
            interfaces = stats.get("interfaces", {})
            if isinstance(interfaces, dict):
                radios = interfaces.get("radios", [])
                if isinstance(radios, list):
                    return {
                        "radios": [
                            {
                                "frequency_ghz": r.get("frequencyGHz"),
                                "tx_retries_pct": r.get("txRetriesPct"),
                            }
                            for r in radios
                        ]
                    }
        return None

    @staticmethod
    def infer_category_from_text(text: str) -> Optional[str]:
        lower = text.lower()
        for keyword, category in APP_CATEGORY_MAP.items():
            if keyword in lower:
                return category
        return None
