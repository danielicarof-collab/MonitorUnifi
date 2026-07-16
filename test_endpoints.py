#!/usr/bin/env python3
"""Probe all candidate endpoints and report status, fields, response size."""
import json, os, sys, time, requests
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dotenv import load_dotenv
load_dotenv(".env")

HOST     = os.getenv("UNIFI_HOST", "").rstrip("/")
API_KEY  = os.getenv("UNIFI_API_KEY", "")
USERNAME = os.getenv("UNIFI_USERNAME", "")
PASSWORD = os.getenv("UNIFI_PASSWORD", "")
SITE     = "default"
SITE_UUID = "88f7af54-98f8-306a-a1c7-c9349722b1f6"

requests.packages.urllib3.disable_warnings()

# ── Auth: cookie session ──────────────────────────────────────────────
sess = requests.Session()
sess.verify = False
r = sess.post(f"{HOST}/api/auth/login",
              json={"username": USERNAME, "password": PASSWORD},
              timeout=10)
if r.status_code not in (200, 201):
    print(f"Login failed: {r.status_code}")
    sys.exit(1)

# Extract CSRF from JWT
import base64
try:
    tok = sess.cookies.get("TOKEN", "")
    parts = tok.split(".")
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    payload = json.loads(base64.b64decode(padded).decode())
    csrf = payload.get("csrfToken") or payload.get("csrf_token", "")
except Exception:
    csrf = ""

def get_cookie(url, label):
    hdrs = {"Content-Type": "application/json"}
    if csrf:
        hdrs["X-Csrf-Token"] = csrf
    try:
        r = sess.get(url, headers=hdrs, timeout=10)
        body = r.json() if r.content else {}
        data = body.get("data", body)
        items = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        fields = sorted(set(k for it in items[:3] for k in (it.keys() if isinstance(it, dict) else [])))
        count = len(items) if isinstance(items, list) else (1 if data else 0)
        size = len(r.content)
        snippet = json.dumps(items[0], default=str)[:200] if items else str(data)[:200]
        print(f"  HTTP {r.status_code} | n={count} | {size}B | fields: {fields[:12]}")
        if r.status_code == 200 and count:
            print(f"    sample: {snippet}")
        return r.status_code, count, fields
    except Exception as e:
        print(f"  ERROR: {e}")
        return 0, 0, []

def get_apikey(url, label):
    hdrs = {"X-API-Key": API_KEY, "Content-Type": "application/json"}
    try:
        r = requests.get(url, headers=hdrs, verify=False, timeout=10)
        body = r.json() if r.content else {}
        data = body.get("data", body)
        items = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        fields = sorted(set(k for it in items[:3] for k in (it.keys() if isinstance(it, dict) else [])))
        count = len(items) if isinstance(items, list) else (1 if data else 0)
        size = len(r.content)
        snippet = json.dumps(items[0], default=str)[:200] if items else str(data)[:200]
        print(f"  HTTP {r.status_code} | n={count} | {size}B | fields: {fields[:12]}")
        if r.status_code == 200 and count:
            print(f"    sample: {snippet}")
        return r.status_code, count, fields
    except Exception as e:
        print(f"  ERROR: {e}")
        return 0, 0, []

def post_cookie(url, body, label):
    hdrs = {"Content-Type": "application/json"}
    if csrf:
        hdrs["X-Csrf-Token"] = csrf
    try:
        r = sess.post(url, headers=hdrs, json=body, timeout=15)
        items = r.json().get("data", []) if r.content else []
        count = len(items) if isinstance(items, list) else 0
        size = len(r.content)
        fields = sorted(set(k for it in items[:3] for k in (it.keys() if isinstance(it, dict) else [])))
        snippet = json.dumps(items[0], default=str)[:200] if items else ""
        print(f"  HTTP {r.status_code} | n={count} | {size}B | fields: {fields[:12]}")
        if r.status_code == 200 and count:
            print(f"    sample: {snippet}")
        return r.status_code, count, fields
    except Exception as e:
        print(f"  ERROR: {e}")
        return 0, 0, []

BASE = f"{HOST}/proxy/network/api/s/{SITE}"
BASE_I = f"{HOST}/proxy/network/integration/v1/sites/{SITE_UUID}"

endpoints_cookie = [
    (f"{BASE}/stat/rogueap",                 "stat/rogueap"),
    (f"{BASE}/stat/sitestats",               "stat/sitestats"),
    (f"{BASE}/rest/portconf",                "rest/portconf"),
    (f"{BASE}/rest/wlanconf",                "rest/wlanconf"),
    (f"{BASE}/stat/alluser",                 "stat/alluser"),
    (f"{BASE}/rest/user",                    "rest/user"),
    (f"{BASE}/rest/alarm",                   "rest/alarm"),
    (f"{BASE}/cnt/alarm",                    "cnt/alarm"),
    (f"{BASE}/rest/networkconf",             "rest/networkconf"),
    (f"{BASE}/rest/dynamicdns",              "rest/dynamicdns"),
    (f"{BASE}/stat/dashboard",               "stat/dashboard"),
    (f"{BASE}/stat/health",                  "stat/health"),
    (f"{BASE}/stat/sta",                     "stat/sta"),
]

endpoints_post_cookie = [
    (f"{BASE}/stat/report/daily.gw",
     {"attrs":["wan-rx_bytes","wan-tx_bytes"],"start":int(time.time()-86400*7)*1000,"end":int(time.time())*1000},
     "stat/report/daily.gw"),
    (f"{BASE}/stat/report/monthly.site",
     {"attrs":["time"],"start":int(time.time()-86400*60)*1000,"end":int(time.time())*1000},
     "stat/report/monthly.site"),
    (f"{BASE}/stat/report/hourly.site",
     {"attrs":["time"],"start":int(time.time()-86400)*1000,"end":int(time.time())*1000},
     "stat/report/hourly.site"),
    (f"{BASE}/stat/report/daily.site",
     {"attrs":["time"],"start":int(time.time()-86400*7)*1000,"end":int(time.time())*1000},
     "stat/report/daily.site"),
    (f"{BASE}/stat/report/hourly.ap",
     {"attrs":["time"],"start":int(time.time()-86400)*1000,"end":int(time.time())*1000},
     "stat/report/hourly.ap"),
    (f"{BASE}/stat/report/daily.ap",
     {"attrs":["time"],"start":int(time.time()-86400*7)*1000,"end":int(time.time())*1000},
     "stat/report/daily.ap"),
]

endpoints_apikey = [
    (f"{BASE_I}/clients",                    "integration/clients"),
    (f"{BASE_I}/wan-interfaces",             "integration/wan-interfaces"),
    (f"{BASE_I}/vpn/servers",                "integration/vpn/servers"),
    (f"{BASE_I}/vpn/site-to-site-tunnels",   "integration/vpn/s2s-tunnels"),
]

print("\n═══ COOKIE AUTH ENDPOINTS ═══════════════════════════════════")
for url, label in endpoints_cookie:
    print(f"\n▶ {label}")
    get_cookie(url, label)

print("\n═══ POST (REPORTS) COOKIE AUTH ══════════════════════════════")
for url, body, label in endpoints_post_cookie:
    print(f"\n▶ {label}")
    post_cookie(url, body, label)

print("\n═══ API KEY ENDPOINTS ════════════════════════════════════════")
for url, label in endpoints_apikey:
    print(f"\n▶ {label}")
    get_apikey(url, label)

# Client stats (need a client ID)
print("\n▶ integration/clients/{id}/statistics/latest")
r2 = requests.get(f"{BASE_I}/clients", headers={"X-API-Key": API_KEY}, verify=False, timeout=10)
if r2.status_code == 200:
    clients_i = r2.json().get("data", [])
    if clients_i:
        cid = clients_i[0].get("id")
        print(f"  Using client id={cid}")
        get_apikey(f"{BASE_I}/clients/{cid}/statistics/latest", "client stats")
    else:
        print("  No clients via integration API")
else:
    print(f"  HTTP {r2.status_code} getting clients list")

print("\n═══ DONE ════════════════════════════════════════════════════\n")
