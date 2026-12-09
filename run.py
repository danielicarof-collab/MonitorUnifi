#!/usr/bin/env python3
"""
UniFi Intelligence Hub — CLI entry point.

Commands:
  python run.py collect       Run the collector daemon (polls indefinitely)
  python run.py collect-once  Run exactly one collection cycle, then exit
  python run.py ui            Launch the Streamlit dashboard
  python run.py init-db       Create / migrate the database schema only
  python run.py diagnose      Test all API endpoints and show a full report
  python run.py netflow       Receive the UDM NetFlow/IPFIX (UDP 2055) and store per-client usage
  python run.py netflow-sampling N   Set the UDM NetFlow sampling to 1-in-N (2 = detailed, 512 = default)
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

from loguru import logger

# ------------------------------------------------------------------
# Logger setup
# ------------------------------------------------------------------
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
LOG_FILE  = os.getenv("LOG_FILE", str(ROOT / "data" / "collector.log"))

logger.remove()
# Cores só em terminal (colorize=None detecta): sob o systemd a saída vai para o journal
logger.add(sys.stderr, level=LOG_LEVEL, colorize=None,
           format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | {message}")
logger.add(LOG_FILE, level=LOG_LEVEL, rotation="10 MB", retention="30 days",
           format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}")


# ------------------------------------------------------------------
# Shared factory helpers
# ------------------------------------------------------------------

def _build_db():
    from src.database_manager import DatabaseManager
    db_url = os.getenv("DB_URL", "sqlite:///./data/unifi_hub.db")
    db = DatabaseManager(db_url)
    db.initialize_schema()
    return db


def _build_api():
    from src.api_client import UniFiAPIClient
    host       = os.getenv("UNIFI_HOST", "").strip()
    api_key    = os.getenv("UNIFI_API_KEY", "").strip() or None
    username   = os.getenv("UNIFI_USERNAME", "").strip()
    password   = os.getenv("UNIFI_PASSWORD", "").strip()
    site       = os.getenv("UNIFI_SITE", "default")
    verify_ssl = os.getenv("UNIFI_VERIFY_SSL", "false").lower() == "true"

    if not host:
        logger.error(
            "Variável UNIFI_HOST não definida.\n"
            "Copie .env.example para .env e preencha com suas credenciais."
        )
        sys.exit(1)

    if api_key and username and password:
        logger.info("Modo de autenticação: API Key (integrations) + cookie (legado)")
    elif api_key:
        logger.info("Modo de autenticação: API Key apenas (UniFi OS 5.x+ / Network 10.x+)")
    elif username and password:
        logger.info("Modo de autenticação: username/password (legado)")
    else:
        logger.error(
            "Autenticação não configurada.\n"
            "Defina UNIFI_API_KEY (recomendado para UniFi OS 5.x+) OU\n"
            "defina UNIFI_USERNAME + UNIFI_PASSWORD (autenticação legada).\n"
            "Copie .env.example para .env e preencha com suas credenciais."
        )
        sys.exit(1)

    return UniFiAPIClient(
        host=host,
        username=username,
        password=password,
        site=site,
        verify_ssl=verify_ssl,
        api_key=api_key,
    )


def _build_collector(db, api):
    from src.audit_engine import AuditEngine
    from src.collector import DataCollector

    threshold = int(os.getenv("SUSPICIOUS_BLOCKS_THRESHOLD", "5"))
    audit     = AuditEngine(db, suspicious_threshold=threshold)
    limit     = int(os.getenv("EVENTS_FETCH_LIMIT", "3000"))

    return DataCollector(api=api, db=db, audit=audit, events_fetch_limit=limit)


# ------------------------------------------------------------------
# Commands
# ------------------------------------------------------------------

def cmd_init_db() -> None:
    logger.info("Initialising database schema…")
    db = _build_db()
    logger.info("Done.")


def cmd_collect_once() -> None:
    logger.info("Running single collection cycle…")
    db        = _build_db()
    api       = _build_api()
    collector = _build_collector(db, api)
    collector.collect_once()
    api.logout()


def cmd_collect() -> None:
    interval = int(os.getenv("POLL_INTERVAL_SECONDS", "60"))
    logger.info("Starting collector daemon (interval={}s)…", interval)
    db        = _build_db()
    api       = _build_api()
    collector = _build_collector(db, api)
    collector.run_continuous(interval_seconds=interval)


def cmd_diagnose() -> None:
    """Testa todos os endpoints da API e exibe um relatório detalhado."""
    print("\n" + "═" * 62)
    print("  UniFi Intelligence Hub — Diagnóstico de API")
    print("═" * 62)
    api    = _build_api()
    report = api.run_diagnostics()

    auth_mode = report.get("auth_mode", "cookie")
    auth_label = "API Key (UniFi OS 5.x+)" if auth_mode == "api_key" else "username/password (legado)"

    print(f"\n  Host        : {report['host']}")
    print(f"  Auth        : {auth_label}")
    print(f"  Site (.env) : {report['site_configured']}")
    print(f"  Site real   : {report['site_discovered']}")
    print(f"  Autenticado : {'✅ Sim' if report['authenticated'] else '❌ Não'}")

    # Endpoints legados
    print("\n  ── Endpoints Legados (v1/v2) ─────────────────────────")
    legacy_keys = ["health","clients","known_clients","dpi","sitedpi","devices",
                   "events_v1","alarms_v1","ipsecvpn","firewallrule","portforward",
                   "sysinfo","speedtest_result","wan_throughput_hourly"]
    ok_count = fail_count = 0
    for ep in legacy_keys:
        status = report["endpoints"].get(ep, "N/A")
        ok = status.startswith("OK")
        icon = "✅" if ok else "❌"
        print(f"  {icon}  {ep:<22} {status}")
        if ok: ok_count += 1
        else:  fail_count += 1

    # Endpoints de Integrations (API Key)
    print("\n  ── Integrations API v1 (API Key) ─────────────────────")
    integ_keys = ["integrations_sites","integrations_devices","integrations_networks"]
    for ep in integ_keys:
        status = report["endpoints"].get(ep, "N/A")
        ok = status.startswith("OK")
        icon = "✅" if ok else ("⚠️ " if auth_mode != "api_key" else "❌")
        hint = " (requer UNIFI_API_KEY)" if (not ok and auth_mode != "api_key") else ""
        print(f"  {icon}  {ep:<22} {status}{hint}")
        if ok: ok_count += 1

    # System-Log
    print("\n  ── System-Log (firmware 8.x+) ────────────────────────")
    for k, v in report["endpoints"].items():
        if k.startswith("syslog_"):
            ok = v.startswith("OK")
            icon = "✅" if ok else "❌"
            print(f"  {icon}  {k:<22} {v}")
            if ok: ok_count += 1
            else:  fail_count += 1

    print("\n  ── Diagnóstico ───────────────────────────────────────")
    syslog_ok = any(
        v.startswith("OK") for k, v in report["endpoints"].items()
        if k.startswith("syslog_")
    )
    events_ok      = report["endpoints"].get("events_v1", "").startswith("OK")
    integrations_ok = report["endpoints"].get("integrations_devices", "").startswith("OK")

    if auth_mode != "api_key":
        print("  ℹ️  Dica: defina UNIFI_API_KEY no .env para usar a API Key")
        print("     (UniFi OS 5.x+ / Network 10.x+) e acessar métricas avançadas.")

    if integrations_ok:
        print("  ✅ Integrations API v1 acessível — métricas avançadas de dispositivos e redes OK.")
    elif auth_mode == "api_key":
        print("  ❌ Integrations API não acessível — verifique se a API Key tem permissão.")

    if fail_count == 0 or (syslog_ok and ok_count >= 5):
        print("  ✅ Sistema pronto! Execute: python run.py collect-once")
        if syslog_ok:
            print("  ✅ System-Log (firmware moderno) acessível — eventos de firewall OK.")
        elif events_ok:
            print("  ✅ Events v1 (firmware legado) acessível.")
    else:
        print(f"  ⚠️  {fail_count} endpoint(s) com problema.\n")

        if not syslog_ok and not events_ok:
            print("  PROBLEMA: eventos de segurança não acessíveis.")
            print("  SOLUÇÕES:")
            print("    A) Verifique o role do usuário: deve ser 'Administrator (Read Only)'")
            print(f"    B) Site correto: UNIFI_SITE={report['site_discovered']}")

        if report["endpoints"].get("health", "").startswith("404"):
            print("  PROBLEMA: /stat/health retornou 404 → UNIFI_SITE incorreto.")
            print(f"    Atualize: UNIFI_SITE={report['site_discovered']}")

    print("\n" + "═" * 62 + "\n")
    api.logout()


def cmd_raw_dump() -> None:
    """Dump JSON bruto dos endpoints críticos para diagnóstico de campo."""
    import json
    api = _build_api()
    api.discover_site()

    def _first_device_id() -> str:
        # Integrations API requires UUID (not MongoDB _id from legacy API)
        integ_devs = api.get_devices_integrations() or []
        for d in integ_devs:
            model = d.get("model", "").upper()
            if any(m in model for m in ("UDM", "USG", "UDR")):
                uid = d.get("id") or ""
                if uid:
                    return uid
        return integ_devs[0].get("id") or "" if integ_devs else ""

    endpoints = [
        # ── Legados (cookie auth) ──────────────────────────────────────
        ("stat/health",           lambda: api.get_health()),
        ("stat/ipsecvpn",         lambda: api._request("GET", "/stat/ipsecvpn")),
        ("stat/vpn",              lambda: api._request("GET", "/stat/vpn")),
        ("stat/device (uptime)",  lambda: [
            {k: v for k, v in d.items()
             if k in ("name","model","mac","uptime","type","_id")}
            for d in (api.get_devices() or [])
        ]),
        ("stat/report/monthly.gw", lambda: api._request("POST", "/stat/report/monthly.gw",
            json={"attrs": ["wan-rx_bytes","wan-tx_bytes","time"]})),
        ("stat/report/hourly.gw (últimas 3h)", lambda: api._request(
            "POST", "/stat/report/hourly.gw",
            json={"attrs": ["wan-rx_bytes","wan-tx_bytes","time"],
                  "start": int(__import__("time").time() - 3*3600) * 1000,
                  "end":   int(__import__("time").time()) * 1000})),
        # ── Integrations API v1 (API Key) ──────────────────────────────
        ("integrations/vpn/site-to-site-tunnels",
            lambda: api.get_site_to_site_tunnels_integrations()),
        ("integrations/wans",     lambda: api.get_wan_interfaces()),
        ("integrations/vpn/servers", lambda: api.get_vpn_servers()),
        ("integrations/networks", lambda: api.get_networks()),
        ("integrations/devices/stats (gateway)", lambda: (
            lambda dev_id: api.get_device_statistics_latest(dev_id) if dev_id else "sem gateway detectado"
        )(_first_device_id())),
        # ── System-log VPN (syslog heurístico) ────────────────────────
        ("system-log VPN events (últimos 10)", lambda: api.get_vpn_syslog_events(page_size=10)),
    ]

    print("\n" + "═" * 62)
    print("  raw-dump — JSON bruto dos endpoints críticos")
    print("═" * 62 + "\n")

    for label, fn in endpoints:
        print(f"── {label} {'─' * max(0, 55 - len(label))}")
        try:
            data = fn()
            print(json.dumps(data, indent=2, default=str, ensure_ascii=False))
        except Exception as exc:
            print(f"  ERRO: {exc}")
        print()

    api.logout()


def cmd_netflow() -> None:
    """Serviço unifi-netflow: recebe o IPFIX do UDM e grava o uso de internet por máquina."""
    from urllib.parse import urlparse
    from src.netflow import run_service
    db = _build_db()
    host = urlparse(os.getenv("UNIFI_HOST", "")).hostname or os.getenv("UNIFI_HOST", "")
    allowed = {h.strip() for h in os.getenv("NETFLOW_EXPORTERS", host).split(",") if h.strip()}
    run_service(db, port=int(os.getenv("NETFLOW_PORT", "2055")),
                bind=os.getenv("NETFLOW_BIND", "0.0.0.0"), allowed_exporters=allowed or None)


def cmd_netflow_sampling() -> None:
    """Muda a amostragem do NetFlow no UDM (só esse campo) e limpa a proteção de CPU."""
    if len(sys.argv) < 3 or not sys.argv[2].isdigit():
        print("Uso: python run.py netflow-sampling N   (2 = detalhado, 512 = padrão do UDM)")
        sys.exit(1)
    rate = int(sys.argv[2])
    api = _build_api()
    api.discover_site()
    before = (api.get_netflow_setting() or {}).get("sampling_rate")
    ok = api.set_netflow_sampling(rate)
    print(f"Amostragem: 1 em {before} → {'1 em ' + str(rate) if ok else 'NÃO aceita pelo UDM'}")
    if ok and rate < 512:
        _build_db().upsert_state("netflow_guard", "")
    api.logout()
    sys.exit(0 if ok else 1)


def cmd_ui() -> None:
    logger.info("Starting Streamlit dashboard…")
    app_path = str(ROOT / "ui" / "app.py")
    subprocess.run(
        [sys.executable, "-m", "streamlit", "run", app_path,
         "--server.headless", "true"],
        check=False,
    )


def cmd_notify_test() -> None:
    """Envia uma mensagem de teste para os canais de notificação configurados no .env."""
    from src import notifier
    print("Canais configurados:", ", ".join(notifier.channels()) or "nenhum")
    for canal, resultado in notifier.send_test().items():
        print(f"  {canal}: {resultado}")


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------

COMMANDS = {
    "collect":      cmd_collect,
    "collect-once": cmd_collect_once,
    "ui":           cmd_ui,
    "init-db":      cmd_init_db,
    "diagnose":     cmd_diagnose,
    "raw-dump":     cmd_raw_dump,
    "notify-test":  cmd_notify_test,
    "netflow":      cmd_netflow,
    "netflow-sampling": cmd_netflow_sampling,
}

if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "ui"

    handler = COMMANDS.get(command)
    if handler is None:
        print(__doc__)
        print(f"Erro: comando desconhecido '{command}'")
        print(f"Comandos disponíveis: {', '.join(COMMANDS)}")
        sys.exit(1)

    handler()
