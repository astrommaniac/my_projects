#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║           Network Scanner PRO — by rainbowcamel               ║
║  ARP · Port · Service · CVE · OS · History · HTML · Monitor ║
╚══════════════════════════════════════════════════════════════╝

Requirements:
    pip install rich scapy requests

Usage:
    sudo python3 network_scanner_pro.py              # סריקה רגילה
    sudo python3 network_scanner_pro.py 192.168.1.0/24
    sudo python3 network_scanner_pro.py --monitor    # מצב ניטור רציף
    sudo python3 network_scanner_pro.py --history    # הצג היסטוריה
"""

import sys
import os
import json
import time
import socket
import struct
import sqlite3
import hashlib
import ipaddress
import subprocess
import threading
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.rule import Rule
from rich.prompt import Prompt, Confirm
from rich import box
from rich.columns import Columns
from rich.text import Text
from rich.live import Live

try:
    from scapy.all import ARP, Ether, srp, IP, TCP, sr1, conf as scapy_conf
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False

console = Console()
DB_PATH = Path("scanner_history.db")
REPORT_PATH = Path("scan_report.html")

# ── נתונים ──
COMMON_SERVICES = {
    21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
    80:"HTTP", 110:"POP3", 135:"RPC", 139:"NetBIOS", 143:"IMAP",
    443:"HTTPS", 445:"SMB", 465:"SMTPS", 587:"SMTP-TLS",
    993:"IMAPS", 995:"POP3S", 1433:"MSSQL", 1521:"Oracle",
    3306:"MySQL", 3389:"RDP", 5432:"PostgreSQL", 5900:"VNC",
    6379:"Redis", 8080:"HTTP-Alt", 8443:"HTTPS-Alt",
    8888:"Jupyter", 27017:"MongoDB", 2375:"Docker", 6443:"K8s",
    9200:"Elasticsearch", 5601:"Kibana",
}

KNOWN_VULNS = {
    "FTP":     [{"id":"CVE-2011-0762","severity":"HIGH","desc":"vsftpd backdoor — גישה מרחוק ללא הרשאה"}],
    "Telnet":  [{"id":"CVE-1999-0619","severity":"CRITICAL","desc":"Telnet — תקשורת לא מוצפנת, חשיפת סיסמאות"}],
    "SMB":     [{"id":"CVE-2017-0144","severity":"CRITICAL","desc":"EternalBlue — ניצול SMBv1, WannaCry"}],
    "RDP":     [{"id":"CVE-2019-0708","severity":"CRITICAL","desc":"BlueKeep — RCE ללא אימות"}],
    "SSH":     [{"id":"CVE-2023-38408","severity":"CRITICAL","desc":"OpenSSH < 9.3p2 — Remote code execution"}],
    "HTTP":    [{"id":"CVE-2021-41773","severity":"CRITICAL","desc":"Apache path traversal"}],
    "MySQL":   [{"id":"CVE-2012-2122","severity":"HIGH","desc":"MySQL auth bypass"}],
    "Redis":   [{"id":"CVE-2022-0543","severity":"CRITICAL","desc":"Redis Lua sandbox escape — RCE"}],
    "MongoDB": [{"id":"CVE-2013-4650","severity":"HIGH","desc":"MongoDB ללא אימות"}],
    "VNC":     [{"id":"CVE-2019-15681","severity":"HIGH","desc":"LibVNCServer memory leak"}],
    "Docker":  [{"id":"CVE-2019-5736","severity":"HIGH","desc":"runc container escape"}],
}

WEAK_PASSWORDS = {
    "SSH":    [("root","root"),("admin","admin"),("admin","password"),("root","toor"),
               ("pi","raspberry"),("ubuntu","ubuntu"),("user","user"),("test","test")],
    "FTP":    [("anonymous",""),("admin","admin"),("ftp","ftp"),("root","root"),
               ("admin","password"),("user","user")],
    "Telnet": [("admin","admin"),("root","root"),("admin","password")],
    "MySQL":  [("root",""),("root","root"),("root","password"),("admin","admin")],
}

SEV_COLORS = {"CRITICAL":"bold red","HIGH":"red","MEDIUM":"yellow","LOW":"cyan","INFO":"white"}
TOP_PORTS = [21,22,23,25,53,80,110,135,139,143,443,445,465,587,993,995,
             1433,1521,3306,3389,5432,5900,6379,8080,8443,8888,27017,2375,6443,9200,5601]


# ── פרופילי סריקה ──
SCAN_PROFILES = {
    "fast": {
        "label":        "⚡ מהיר",
        "description":  "סריקה אגרסיבית — מהירה אבל בולטת יותר ברשת",
        "port_timeout": 0.3,
        "arp_timeout":  1,
        "arp_retry":    0,
        "max_workers":  100,
        "ports":        TOP_PORTS,                    # כל הפורטים הנפוצים
        "delay":        0,                            # ללא השהייה
        "color":        "yellow",
    },
    "normal": {
        "label":        "🔵 רגיל",
        "description":  "איזון בין מהירות לסתירות",
        "port_timeout": 0.5,
        "arp_timeout":  2,
        "arp_retry":    1,
        "max_workers":  50,
        "ports":        TOP_PORTS,
        "delay":        0,
        "color":        "cyan",
    },
    "quiet": {
        "label":        "🤫 שקט (Stealth)",
        "description":  "סריקה איטית ודיסקרטית — קשה לזיהוי על ידי IDS/Firewall",
        "port_timeout": 1.5,
        "arp_timeout":  3,
        "arp_retry":    1,
        "max_workers":  10,
        "ports":        TOP_PORTS[:20],               # רק פורטים הכי קריטיים
        "delay":        0.5,                          # השהייה בין פורטים
        "color":        "green",
    },
}

MAC_OUI = {
    "00:50:56":"VMware","00:0c:29":"VMware","b8:27:eb":"Raspberry Pi",
    "dc:a6:32":"Raspberry Pi","00:1b:21":"Intel","18:31:bf":"Apple",
    "f4:5c:89":"Apple","3c:22:fb":"Apple","00:14:22":"Dell",
    "fc:aa:14":"TP-Link","00:1a:2b":"Cisco","00:0e:38":"Cisco",
    "00:50:ba":"D-Link","1c:7e:e5":"D-Link",
}

# ══════════════════════════════════════════
#  DATABASE — היסטוריה
# ══════════════════════════════════════════
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT, target TEXT,
        devices_json TEXT, hash TEXT
    )""")
    conn.commit()
    conn.close()


def save_scan(target: str, devices: list) -> str:
    data = json.dumps(devices, ensure_ascii=False, sort_keys=True)
    h = hashlib.md5(data.encode()).hexdigest()[:8]
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT INTO scans (timestamp,target,devices_json,hash) VALUES (?,?,?,?)",
                 (datetime.now().isoformat(), target, data, h))
    conn.commit()
    conn.close()
    return h


def load_last_scan(target: str) -> list | None:
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT devices_json FROM scans WHERE target=? ORDER BY id DESC LIMIT 1", (target,)
    ).fetchone()
    conn.close()
    return json.loads(row[0]) if row else None


def diff_scans(old: list, new: list) -> dict:
    """מחשב הבדלים בין סריקות."""
    old_ips = {d["ip"]: d for d in old}
    new_ips = {d["ip"]: d for d in new}

    appeared  = [d for ip, d in new_ips.items() if ip not in old_ips]
    vanished  = [d for ip, d in old_ips.items() if ip not in new_ips]
    changed   = []

    for ip in set(old_ips) & set(new_ips):
        old_ports = {p["port"] for p in old_ips[ip].get("open_ports", [])}
        new_ports = {p["port"] for p in new_ips[ip].get("open_ports", [])}
        if old_ports != new_ports:
            changed.append({
                "ip": ip,
                "new_ports": list(new_ports - old_ports),
                "closed_ports": list(old_ports - new_ports),
            })

    return {"appeared": appeared, "vanished": vanished, "changed": changed}


def show_history():
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id, timestamp, target, hash FROM scans ORDER BY id DESC LIMIT 20"
    ).fetchall()
    conn.close()

    if not rows:
        console.print("[yellow]אין היסטוריית סריקות עדיין[/yellow]")
        return

    table = Table(title="📜 היסטוריית סריקות", box=box.ROUNDED, border_style="purple")
    table.add_column("#", style="dim", width=5)
    table.add_column("תאריך", style="cyan", width=22)
    table.add_column("יעד", style="white", width=20)
    table.add_column("Hash", style="dim", width=10)

    for r in rows:
        table.add_row(str(r[0]), r[1][:19], r[2], r[3])

    console.print(table)


# ══════════════════════════════════════════
#  OS DETECTION — זיהוי מערכת הפעלה
# ══════════════════════════════════════════
def detect_os(ip: str) -> str:
    """זיהוי OS לפי TTL + TCP fingerprinting."""
    # שיטה 1: TTL מ-ping
    ttl = get_ttl(ip)
    os_guess = ttl_to_os(ttl)

    # שיטה 2: TCP Window size fingerprinting (עם Scapy)
    if SCAPY_OK and os_guess == "Unknown":
        try:
            scapy_conf.verb = 0
            pkt = IP(dst=ip)/TCP(dport=80, flags="S")
            resp = sr1(pkt, timeout=1)
            if resp and resp.haslayer(TCP):
                window = resp[TCP].window
                if window == 65535:
                    os_guess = "Windows / macOS"
                elif window == 5840:
                    os_guess = "Linux"
                elif window == 65535:
                    os_guess = "FreeBSD"
        except Exception:
            pass

    # שיטה 3: Banner grabbing
    if os_guess == "Unknown":
        os_guess = banner_os_detect(ip)

    return os_guess


def get_ttl(ip: str) -> int:
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "1", ip],
            capture_output=True, text=True
        )
        for line in result.stdout.splitlines():
            if "ttl=" in line.lower():
                ttl_str = [p for p in line.split() if "ttl=" in p.lower()][0]
                return int(ttl_str.split("=")[1])
    except Exception:
        pass
    return 0


def ttl_to_os(ttl: int) -> str:
    if ttl == 0:
        return "Unknown"
    elif ttl <= 64:
        return "Linux / Android"
    elif ttl <= 128:
        return "Windows"
    elif ttl <= 255:
        return "Cisco / FreeBSD / macOS"
    return "Unknown"


def banner_os_detect(ip: str) -> str:
    """זיהוי OS מ-SSH banner."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        sock.connect((ip, 22))
        banner = sock.recv(256).decode(errors="ignore").lower()
        sock.close()
        if "ubuntu" in banner:   return "Linux (Ubuntu)"
        if "debian" in banner:   return "Linux (Debian)"
        if "centos" in banner:   return "Linux (CentOS)"
        if "raspbian" in banner: return "Raspberry Pi OS"
        if "openbsd" in banner:  return "OpenBSD"
        if "freebsd" in banner:  return "FreeBSD"
        if "windows" in banner:  return "Windows"
        if "ssh" in banner:      return "Linux"
    except Exception:
        pass
    return "Unknown"


# ══════════════════════════════════════════
#  NETWORK SCAN
# ══════════════════════════════════════════
def arp_scan(network: str, profile: dict = None) -> list:
    if profile is None: profile = SCAN_PROFILES["normal"]
    if not SCAPY_OK:
        return ping_scan(network)
    scapy_conf.verb = 0
    try:
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=network),
                     timeout=profile["arp_timeout"], retry=profile["arp_retry"])
        return sorted([{
            "ip": r.psrc, "mac": r.hwsrc,
            "hostname": resolve_hostname(r.psrc),
            "vendor": mac_vendor(r.hwsrc),
        } for _, r in ans], key=lambda d: socket.inet_aton(d["ip"]))
    except PermissionError:
        return ping_scan(network)


def ping_scan(network: str) -> list:
    devices = []
    try:
        hosts = list(ipaddress.ip_network(network, strict=False).hosts())[:64]
        def ping(ip):
            r = subprocess.run(["ping","-c","1","-W","1",str(ip)], capture_output=True)
            if r.returncode == 0:
                return {"ip":str(ip),"mac":"N/A","hostname":resolve_hostname(str(ip)),"vendor":"Unknown"}
        with ThreadPoolExecutor(max_workers=50) as ex:
            for res in as_completed([ex.submit(ping, ip) for ip in hosts]):
                if res.result(): devices.append(res.result())
    except Exception: pass
    return sorted(devices, key=lambda d: socket.inet_aton(d["ip"]))


def resolve_hostname(ip: str) -> str:
    try: return socket.gethostbyaddr(ip)[0]
    except: return "Unknown"


def mac_vendor(mac: str) -> str:
    prefix = mac[:8].lower()
    for oui, vendor in MAC_OUI.items():
        if prefix == oui.lower(): return vendor
    return "Unknown"


def get_local_network() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close()
        p = ip.split(".")
        return f"{p[0]}.{p[1]}.{p[2]}.0/24"
    except: return "192.168.1.0/24"


# ══════════════════════════════════════════
#  PORT SCAN
# ══════════════════════════════════════════
def scan_port(ip: str, port: int, timeout: float = 0.5, delay: float = 0) -> dict | None:
    if delay: time.sleep(delay)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if sock.connect_ex((ip, port)) == 0:
            banner = grab_banner(sock, port)
            sock.close()
            return {"port": port, "service": COMMON_SERVICES.get(port,"Unknown"), "banner": banner}
        sock.close()
    except: pass
    return None


def grab_banner(sock, port: int) -> str:
    try:
        if port in (80, 8080): sock.send(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
        else: sock.send(b"\r\n")
        sock.settimeout(0.5)
        return sock.recv(256).decode(errors="ignore").strip()[:80]
    except: return ""


def port_scan(ip: str, ports=None) -> list:
    if ports is None: ports = TOP_PORTS
    results = []
    with ThreadPoolExecutor(max_workers=50) as ex:
        for f in as_completed([ex.submit(scan_port, ip, p) for p in ports]):
            r = f.result()
            if r: results.append(r)
    return sorted(results, key=lambda p: p["port"])


# ══════════════════════════════════════════
#  CVE LOOKUP
# ══════════════════════════════════════════
def get_cves(service: str, banner: str = "") -> list:
    vulns = []
    for k, cves in KNOWN_VULNS.items():
        if k.lower() in service.lower():
            vulns.extend(cves)
    try:
        resp = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                           params={"keywordSearch": service, "resultsPerPage": 3}, timeout=3)
        if resp.status_code == 200:
            for item in resp.json().get("vulnerabilities", [])[:3]:
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                descs = cve.get("descriptions", [])
                desc = next((d["value"] for d in descs if d["lang"]=="en"), "")[:100]
                metrics = cve.get("metrics", {})
                sev = "MEDIUM"
                for k in ("cvssMetricV31","cvssMetricV30","cvssMetricV2"):
                    if k in metrics and metrics[k]:
                        sev = metrics[k][0]["cvssData"].get("baseSeverity","MEDIUM"); break
                if cve_id and not any(v["id"]==cve_id for v in vulns):
                    vulns.append({"id":cve_id,"severity":sev,"desc":desc})
    except: pass
    return vulns[:5]


# ══════════════════════════════════════════
#  BRUTE-FORCE DETECTION
# ══════════════════════════════════════════
def brute_check_ssh(ip: str, creds: list) -> list:
    """בדיקת SSH עם paramiko אם מותקן."""
    hits = []
    try:
        import paramiko
        for user, pwd in creds:
            try:
                c = paramiko.SSHClient()
                c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                c.connect(ip, port=22, username=user, password=pwd, timeout=2, banner_timeout=2)
                hits.append((user, pwd))
                c.close()
            except paramiko.AuthenticationException:
                pass
            except Exception:
                break
    except ImportError:
        # paramiko לא מותקן — בדיקת banner בלבד
        pass
    return hits


def brute_check_ftp(ip: str, creds: list) -> list:
    """בדיקת FTP עם ftplib."""
    hits = []
    try:
        import ftplib
        for user, pwd in creds:
            try:
                ftp = ftplib.FTP()
                ftp.connect(ip, 21, timeout=2)
                ftp.login(user, pwd)
                hits.append((user, pwd))
                ftp.quit()
            except ftplib.error_perm:
                pass
            except Exception:
                break
    except Exception:
        pass
    return hits


def brute_force_check(ip: str, open_ports: list) -> dict:
    """מריץ בדיקות brute-force על שירותים פתוחים."""
    results = {}
    for port_info in open_ports:
        service = port_info["service"]
        port    = port_info["port"]
        creds   = WEAK_PASSWORDS.get(service, [])
        if not creds:
            continue

        hits = []
        if service == "SSH":
            hits = brute_check_ssh(ip, creds)
        elif service == "FTP":
            hits = brute_check_ftp(ip, creds)

        results[f"{port}/{service}"] = {
            "tested": len(creds),
            "hits":   hits,
            "vulnerable": len(hits) > 0,
        }
    return results


# ══════════════════════════════════════════
#  HTML REPORT
# ══════════════════════════════════════════
def generate_html_report(target: str, devices: list, scan_time: str):
    sev_counts = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
    for d in devices:
        for p in d.get("open_ports",[]):
            for cve in p.get("cves",[]):
                sev = cve.get("severity","LOW")
                sev_counts[sev] = sev_counts.get(sev, 0) + 1

    port_freq = {}
    for d in devices:
        for p in d.get("open_ports",[]):
            svc = p["service"]
            port_freq[svc] = port_freq.get(svc, 0) + 1

    port_labels = json.dumps(list(port_freq.keys()))
    port_data   = json.dumps(list(port_freq.values()))

    devices_html = ""
    for d in devices:
        ports = d.get("open_ports", [])
        brute = d.get("brute_results", {})

        ports_html = ""
        for p in ports:
            cves = p.get("cves", [])
            cve_badges = "".join(
                f'<span class="badge badge-{c["severity"].lower()}">'
                f'{c["id"]} <b>{c["severity"]}</b></span>' for c in cves
            )
            brute_key = f"{p['port']}/{p['service']}"
            brute_info = ""
            if brute_key in brute:
                br = brute[brute_key]
                if br["vulnerable"]:
                    creds_str = ", ".join(f"{u}/{pw}" for u, pw in br["hits"])
                    brute_info = f'<div class="brute-hit">🔓 סיסמאות חלשות: {creds_str}</div>'
                else:
                    brute_info = f'<div class="brute-ok">✓ נבדקו {br["tested"]} סיסמאות — לא נמצאו חולשות</div>'

            ports_html += f"""
            <tr>
              <td><b>{p['port']}</b></td>
              <td>{p['service']}</td>
              <td class="banner">{p.get('banner','') or '—'}</td>
              <td>{cve_badges or '<span class="no-cve">✓</span>'}</td>
              <td>{brute_info}</td>
            </tr>"""

        os_badge = f'<span class="os-badge">{d.get("os","Unknown")}</span>'
        devices_html += f"""
        <div class="device-card">
          <div class="device-header">
            <span class="ip">{d['ip']}</span>
            <span class="hostname">{d.get('hostname','Unknown')}</span>
            {os_badge}
            <span class="mac">{d.get('mac','N/A')}</span>
            <span class="vendor">{d.get('vendor','Unknown')}</span>
          </div>
          {'<table class="ports-table"><tr><th>Port</th><th>Service</th><th>Banner</th><th>CVEs</th><th>Brute Check</th></tr>' + ports_html + '</table>' if ports else '<p class="no-ports">לא נמצאו פורטים פתוחים</p>'}
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Network Scan Report — {target}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
  :root {{
    --bg:#0d1322; --card:#131c30; --border:#2a3550;
    --purple:#9b7fd4; --teal:#3ddbd9; --red:#e05555;
    --orange:#e0834a; --yellow:#d4b84a; --green:#50c864;
    --white:#eef2f7; --silver:#8899aa;
  }}
  * {{ margin:0; padding:0; box-sizing:border-box }}
  body {{ background:var(--bg); color:var(--white); font-family:Arial,sans-serif; padding:2rem }}
  h1 {{ font-size:2rem; color:var(--purple); margin-bottom:.3rem }}
  .meta {{ color:var(--silver); font-size:.85rem; margin-bottom:2rem }}
  .stats {{ display:grid; grid-template-columns:repeat(4,1fr); gap:1rem; margin-bottom:2rem }}
  .stat-card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:1.2rem; text-align:center }}
  .stat-num {{ font-size:2.5rem; font-weight:700; color:var(--purple) }}
  .stat-label {{ font-size:.8rem; color:var(--silver); margin-top:.3rem }}
  .charts {{ display:grid; grid-template-columns:1fr 1fr; gap:1.5rem; margin-bottom:2rem }}
  .chart-card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:1.5rem }}
  .chart-card h3 {{ color:var(--purple); margin-bottom:1rem; font-size:.95rem }}
  .device-card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:1.5rem; margin-bottom:1.2rem }}
  .device-header {{ display:flex; align-items:center; flex-wrap:wrap; gap:.7rem; margin-bottom:1rem }}
  .ip {{ font-size:1.2rem; font-weight:700; color:var(--teal) }}
  .hostname {{ color:var(--silver); font-size:.9rem }}
  .mac {{ font-family:monospace; font-size:.8rem; color:var(--silver) }}
  .vendor {{ background:rgba(155,127,212,.15); color:var(--purple); padding:.2rem .6rem; border-radius:6px; font-size:.75rem }}
  .os-badge {{ background:rgba(61,219,217,.12); color:var(--teal); padding:.2rem .7rem; border-radius:6px; font-size:.8rem }}
  .ports-table {{ width:100%; border-collapse:collapse; font-size:.85rem }}
  .ports-table th {{ background:rgba(155,127,212,.1); color:var(--purple); padding:.5rem .7rem; text-align:right }}
  .ports-table td {{ padding:.5rem .7rem; border-top:1px solid var(--border); vertical-align:top }}
  .banner {{ font-family:monospace; font-size:.75rem; color:var(--silver); max-width:200px; overflow:hidden; text-overflow:ellipsis }}
  .badge {{ display:inline-block; padding:.15rem .5rem; border-radius:5px; font-size:.72rem; margin:.1rem; white-space:nowrap }}
  .badge-critical {{ background:rgba(220,50,50,.2); color:#ff6b6b }}
  .badge-high     {{ background:rgba(220,100,50,.2); color:#ff9955 }}
  .badge-medium   {{ background:rgba(220,180,50,.2); color:#ffd055 }}
  .badge-low      {{ background:rgba(80,200,100,.2); color:#50c864 }}
  .no-cve {{ color:var(--green); font-size:.8rem }}
  .no-ports {{ color:var(--silver); font-style:italic; font-size:.85rem }}
  .brute-hit {{ color:#ff6b6b; font-size:.8rem; font-weight:bold }}
  .brute-ok  {{ color:var(--green); font-size:.75rem }}
  h2 {{ color:var(--purple); margin-bottom:1rem; font-size:1.2rem; border-bottom:1px solid var(--border); padding-bottom:.5rem }}
  @media(max-width:700px) {{ .stats,.charts {{ grid-template-columns:1fr }} }}
</style>
</head>
<body>
<h1>🔍 Network Scan Report</h1>
<div class="meta">יעד: <b>{target}</b> · {scan_time} · נוצר על ידי Network Scanner PRO</div>

<div class="stats">
  <div class="stat-card"><div class="stat-num">{len(devices)}</div><div class="stat-label">התקנים שנמצאו</div></div>
  <div class="stat-card"><div class="stat-num">{sum(len(d.get('open_ports',[])) for d in devices)}</div><div class="stat-label">פורטים פתוחים</div></div>
  <div class="stat-card"><div class="stat-num" style="color:{'#ff6b6b' if sev_counts['CRITICAL']>0 else '#50c864'}">{sev_counts['CRITICAL']}</div><div class="stat-label">CRITICAL CVEs</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#ff9955">{sev_counts['HIGH']}</div><div class="stat-label">HIGH CVEs</div></div>
</div>

<div class="charts">
  <div class="chart-card">
    <h3>📊 חלוקת CVEs לפי חומרה</h3>
    <canvas id="sevChart" height="200"></canvas>
  </div>
  <div class="chart-card">
    <h3>🔌 שירותים נפוצים</h3>
    <canvas id="portChart" height="200"></canvas>
  </div>
</div>

<h2>🖥 פרטי התקנים</h2>
{devices_html}

<script>
new Chart(document.getElementById('sevChart'), {{
  type: 'doughnut',
  data: {{
    labels: ['CRITICAL','HIGH','MEDIUM','LOW'],
    datasets: [{{
      data: [{sev_counts['CRITICAL']},{sev_counts['HIGH']},{sev_counts['MEDIUM']},{sev_counts['LOW']}],
      backgroundColor: ['#ff6b6b','#ff9955','#ffd055','#50c864'],
    }}]
  }},
  options: {{ plugins: {{ legend: {{ labels: {{ color: '#eef2f7' }} }} }} }}
}});
new Chart(document.getElementById('portChart'), {{
  type: 'bar',
  data: {{
    labels: {port_labels},
    datasets: [{{ label:'מספר התקנים', data: {port_data},
      backgroundColor: '#9b7fd4', borderRadius: 6 }}]
  }},
  options: {{
    plugins: {{ legend: {{ labels: {{ color:'#eef2f7' }} }} }},
    scales: {{
      x: {{ ticks: {{ color:'#8899aa' }}, grid: {{ color:'#2a3550' }} }},
      y: {{ ticks: {{ color:'#8899aa', stepSize:1 }}, grid: {{ color:'#2a3550' }} }},
    }}
  }}
}});
</script>
</body>
</html>"""

    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        f.write(html)
    console.print(f"[green]✓ דוח HTML נשמר:[/green] [bold]{REPORT_PATH}[/bold]")


# ══════════════════════════════════════════
#  LIVE MONITOR
# ══════════════════════════════════════════
def live_monitor(target: str, interval: int = 30):
    """ניטור רציף — סורק כל X שניות ומדווח על שינויים. Q לעצירה."""
    console.print(Panel.fit(
        f"[bold purple]🔴 מצב ניטור רציף[/bold purple]\n"
        f"יעד: [cyan]{target}[/cyan] · כל [yellow]{interval}[/yellow] שניות\n"
        "[dim]לחץ [bold]Q[/bold] לעצירה, או Ctrl+C[/dim]",
        border_style="purple"
    ))

    # ── Thread שמאזין ל-Q — תמיכה ב-Windows ו-Linux/Mac ──
    stop_event = threading.Event()

    def listen_for_quit():
        """מאזין ללחיצות מקלדת ברקע — תואם Windows ו-Unix."""
        try:
            import platform
            if platform.system() == "Windows":
                import msvcrt
                while not stop_event.is_set():
                    if msvcrt.kbhit():
                        ch = msvcrt.getwch().lower()
                        if ch in ("q", "\x03"):
                            stop_event.set()
                            break
                    time.sleep(0.1)
            else:
                import tty, termios, select, sys
                fd = sys.stdin.fileno()
                old_settings = termios.tcgetattr(fd)
                try:
                    tty.setraw(fd)
                    while not stop_event.is_set():
                        if select.select([sys.stdin], [], [], 0.1)[0]:
                            ch = sys.stdin.read(1).lower()
                            if ch in ("q", "\x03"):
                                stop_event.set()
                                break
                finally:
                    termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except Exception:
            pass  # fallback — Ctrl+C בלבד

    quit_thread = threading.Thread(target=listen_for_quit, daemon=True)
    quit_thread.start()

    last_devices = None
    scan_count = 0

    try:
        while not stop_event.is_set():
            scan_count += 1
            now = datetime.now().strftime("%H:%M:%S")

            with console.status(f"[cyan][{now}] סריקה #{scan_count}... [dim](Q לעצירה)[/dim][/cyan]"):
                current = arp_scan(target)
                current_ips = {d["ip"] for d in current}

            if stop_event.is_set():
                break

            if last_devices is not None:
                last_ips = {d["ip"] for d in last_devices}

                appeared = current_ips - last_ips
                vanished = last_ips - current_ips

                if appeared:
                    for ip in appeared:
                        d = next(x for x in current if x["ip"]==ip)
                        console.print(
                            f"[{now}] [bold green]⬆ התחבר:[/bold green] "
                            f"[cyan]{ip}[/cyan] ({d.get('hostname','Unknown')}) — {d.get('vendor','')}"
                        )
                if vanished:
                    for ip in vanished:
                        d = next(x for x in last_devices if x["ip"]==ip)
                        console.print(
                            f"[{now}] [bold red]⬇ התנתק:[/bold red] "
                            f"[cyan]{ip}[/cyan] ({d.get('hostname','Unknown')})"
                        )
                if not appeared and not vanished:
                    console.print(f"[{now}] [dim]✓ אין שינויים — {len(current)} התקנים[/dim]")
            else:
                console.print(f"[{now}] [bold]📡 סריקה ראשונה — {len(current)} התקנים[/bold]")
                for d in current:
                    console.print(f"  · [cyan]{d['ip']}[/cyan] {d.get('hostname','')} [{d.get('vendor','')}]")

            last_devices = current

            # המתנה עם בדיקת Q כל 0.1 שניות
            for _ in range(interval * 10):
                if stop_event.is_set():
                    break
                time.sleep(0.1)

    except KeyboardInterrupt:
        stop_event.set()

    console.print("\n[purple]✓ ניטור הופסק[/purple]")


# ══════════════════════════════════════════
#  TUI DISPLAY
# ══════════════════════════════════════════
def print_banner():
    console.print(Panel.fit(
        "[bold purple]Network Scanner PRO[/bold purple]\n"
        "[dim]by rainbowcamel[/dim]\n\n"
        "[cyan]ARP[/cyan] · [cyan]Ports[/cyan] · [cyan]CVE[/cyan] · "
        "[cyan]OS Detection[/cyan] · [cyan]Brute-Force[/cyan] · "
        "[cyan]History[/cyan] · [cyan]HTML Report[/cyan] · [cyan]Monitor[/cyan]",
        border_style="purple", padding=(1,4)
    ))


def show_main_menu() -> str:
    """תפריט ראשי אינטראקטיבי."""
    menu = Table(box=box.ROUNDED, border_style="purple", show_header=False,
                 padding=(0, 2), expand=False)
    menu.add_column("", style="bold purple", width=4, justify="center")
    menu.add_column("", style="bold white",  width=24)
    menu.add_column("", style="dim",         width=48)

    menu.add_row("1", "סריקת רשת מלאה",      "ARP + פורטים + CVE + OS + Brute-Force")
    menu.add_row("2", "סריקת IP בודד",        "סריקה מעמיקה של כתובת ספציפית")
    menu.add_row("3", "ניטור רציף",           "מעקב חי אחרי שינויים ברשת")
    menu.add_row("4", "היסטוריית סריקות",     "צפייה בסריקות קודמות והשוואה")
    menu.add_row("5", "גילוי התקנים בלבד",   "ARP scan מהיר ללא סריקת פורטים")
    menu.add_row("6", "CVE Lookup",           "חיפוש פגיעויות לשירות ספציפי")
    menu.add_row("0", "יציאה",                "")

    console.print()
    console.print(menu)
    console.print()

    choice = Prompt.ask(
        "[purple]בחר אפשרות[/purple]",
        choices=["0","1","2","3","4","5","6"],
        default="1"
    )
    return choice


def menu_cve_lookup():
    """חיפוש CVE לשירות ספציפי."""
    service = Prompt.ask("[purple]שם שירות[/purple] (לדוגמה: SSH, Apache, MySQL)")
    console.print(f"\n[cyan]מחפש CVEs עבור {service}...[/cyan]")
    with console.status("[red]מתחבר ל-NVD...[/red]"):
        cves = get_cves(service)
    if not cves:
        console.print("[green]✓ לא נמצאו CVEs ידועות[/green]")
        return
    t = Table(title=f"[red]CVEs עבור {service}[/red]", box=box.ROUNDED,
              border_style="red", header_style="bold red", show_lines=True, expand=True)
    t.add_column("CVE ID",    style="bold white", width=20, no_wrap=True)
    t.add_column("Severity",  width=12, no_wrap=True)
    t.add_column("תיאור",     min_width=35, ratio=1)
    for cve in cves:
        sev = cve["severity"]
        t.add_row(cve["id"], f"[{SEV_COLORS.get(sev,'white')}]{sev}[/]", cve["desc"])
    console.print(t)


def menu_quick_discover(target: str, profile: dict):
    """גילוי התקנים בלבד ללא סריקת פורטים."""
    console.print(f"\n[bold purple]📡 גילוי התקנים ב-{target}[/bold purple]")
    with console.status("[cyan]סורק...[/cyan]"):
        devices = arp_scan(target, profile)
    if not devices:
        console.print("[yellow]לא נמצאו התקנים[/yellow]")
        return
    with console.status("[cyan]מזהה OS...[/cyan]"):
        for d in devices:
            d["os"] = detect_os(d["ip"])
    print_devices(devices)
    console.print(f"[green]✓ נמצאו {len(devices)} התקנים[/green]")


def print_diff(diff: dict):
    if not any([diff["appeared"], diff["vanished"], diff["changed"]]):
        console.print("[green]✓ אין שינויים מהסריקה הקודמת[/green]")
        return

    console.print(Rule("[bold yellow]🔄 שינויים מהסריקה הקודמת[/bold yellow]", style="yellow"))

    for d in diff["appeared"]:
        console.print(f"  [bold green]⬆ התקן חדש:[/bold green] [cyan]{d['ip']}[/cyan] ({d.get('hostname','')})")
    for d in diff["vanished"]:
        console.print(f"  [bold red]⬇ נעלם:[/bold red] [cyan]{d['ip']}[/cyan] ({d.get('hostname','')})")
    for d in diff["changed"]:
        ip = d["ip"]
        if d["new_ports"]:
            console.print(f"  [bold yellow]⚠ {ip}[/bold yellow] — פורטים חדשים: [red]{d['new_ports']}[/red]")
        if d["closed_ports"]:
            console.print(f"  [bold dim]  {ip}[/bold dim] — פורטים שנסגרו: {d['closed_ports']}")


def print_devices(devices: list):
    t = Table(title="[bold]🖥 התקנים[/bold]", box=box.ROUNDED, border_style="purple", header_style="bold purple")
    t.add_column("#", style="dim", width=4)
    t.add_column("IP", style="cyan", width=16)
    t.add_column("OS", style="white", width=22)
    t.add_column("Hostname", style="white", width=22)
    t.add_column("MAC", style="yellow", width=19)
    t.add_column("Vendor", style="green", width=14)
    for i, d in enumerate(devices, 1):
        t.add_row(str(i), d["ip"], d.get("os","Unknown"), d["hostname"], d["mac"], d["vendor"])
    console.print(t)


def print_ports_and_cves(ip: str, ports: list):
    if not ports:
        console.print(f"  [dim]אין פורטים פתוחים ב-{ip}[/dim]")
        return
    t = Table(title=f"[cyan]🔌 {ip}[/cyan]", box=box.SIMPLE_HEAVY, border_style="cyan", header_style="bold cyan")
    t.add_column("Port", style="cyan bold", width=7)
    t.add_column("Service", width=14)
    t.add_column("Banner", style="dim", width=40)
    t.add_column("CVEs", width=8)
    for p in ports:
        cves = p.get("_cves", [])
        cnt  = f"[red]{len(cves)}[/red]" if cves else "[dim]0[/dim]"
        t.add_row(str(p["port"]), p["service"], p.get("banner","") or "—", cnt)
    console.print(t)

    # CVE table
    all_cves = [(p, c) for p in ports for c in p.get("_cves",[])]
    if all_cves:
        ct = Table(title="[red]⚠ CVEs[/red]", box=box.ROUNDED, border_style="red",
                   header_style="bold red", show_lines=True, expand=True)
        ct.add_column("CVE ID",       style="bold white", width=20, no_wrap=True)
        ct.add_column("Severity",     width=12, no_wrap=True)
        ct.add_column("Port/Service", style="cyan", width=16, no_wrap=True)
        ct.add_column("תיאור",        min_width=35, ratio=1)
        for port_info, cve in all_cves:
            sev = cve["severity"]
            ct.add_row(cve["id"], f"[{SEV_COLORS.get(sev,'white')}]{sev}[/]",
                       f"{port_info['port']}/{port_info['service']}", cve["desc"])
        console.print(ct)


def print_brute_results(brute: dict):
    if not brute: return
    t = Table(title="[bold]🔐 בדיקת Brute-Force[/bold]", box=box.ROUNDED, border_style="yellow", header_style="bold yellow")
    t.add_column("שירות", style="cyan", width=14)
    t.add_column("נבדקו", style="dim", width=8)
    t.add_column("תוצאה", width=40)
    for svc, res in brute.items():
        if res["vulnerable"]:
            creds = ", ".join(f"{u}/{p}" for u,p in res["hits"])
            result = f"[bold red]⚠ VULNERABLE — {creds}[/bold red]"
        else:
            result = f"[green]✓ בטוח[/green]"
        t.add_row(svc, str(res["tested"]), result)
    console.print(t)


# ══════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════

def parse_ports(ports_arg: str) -> list[int]:
    """מפרסר מחרוזת פורטים לרשימה.
    
    תמיכה בפורמטים:
      22,80,443          — רשימה
      1-1024             — טווח
      22,80,443,8000-9000 — שילוב
      all                — כל 65535 הפורטים
      top100             — 100 הפורטים הנפוצים ביותר
    """
    TOP_100 = [
        21,22,23,25,53,80,110,111,135,139,143,443,445,465,514,
        587,631,993,995,1080,1194,1433,1521,1723,1883,2049,2375,
        3000,3306,3389,3690,4444,5000,5432,5900,5985,6379,6443,
        7001,8000,8080,8081,8443,8888,9000,9090,9200,9300,10000,
        27017,27018,28017,5601,5672,15672,6881,8161,9092,2181,
        7000,7001,7199,9042,11211,6000,6001,389,636,88,464,
        749,3268,3269,49152,49153,49154,49155,1099,4848,8009,
        8161,9043,4444,5555,6666,7777,8888,9999,
    ]

    ports_arg = ports_arg.strip().lower()

    if ports_arg == "all":
        return list(range(1, 65536))
    if ports_arg == "top100":
        return sorted(set(TOP_100))

    ports = set()
    for part in ports_arg.split(","):
        part = part.strip()
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                ports.update(range(int(start), int(end) + 1))
            except ValueError:
                console.print(f"[red]✗ טווח לא תקין: {part}[/red]")
        else:
            try:
                ports.add(int(part))
            except ValueError:
                console.print(f"[red]✗ פורט לא תקין: {part}[/red]")

    valid = [p for p in ports if 1 <= p <= 65535]
    return sorted(valid)


def prompt_port_selection(current_ports: list[int]) -> list[int]:
    """תפריט אינטראקטיבי לבחירת פורטים."""
    console.print()
    console.print(Rule("[bold purple]🔌 בחירת פורטים לסריקה[/bold purple]", style="purple"))

    options = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
    options.add_column("", style="bold purple", width=4)
    options.add_column("", style="bold white", width=22)
    options.add_column("", style="dim")

    options.add_row("1", f"ברירת מחדל ({len(current_ports)} פורטים)",
                    "הפורטים הנפוצים הקיימים במצב הסריקה שנבחר")
    options.add_row("2", "Top 100",
                    "100 הפורטים הנפוצים ביותר")
    options.add_row("3", "כל הפורטים (1-65535)",
                    "סריקה מלאה — איטית מאוד, לא מומלץ עם מצב מהיר")
    options.add_row("4", "טווח מותאם אישית",
                    "לדוגמה: 22,80,443 או 1-1024 או 8000-9000,443")

    console.print(options)
    choice = Prompt.ask("[purple]בחר[/purple]", choices=["1","2","3","4"], default="1")

    if choice == "1":
        return current_ports
    elif choice == "2":
        ports = parse_ports("top100")
        console.print(f"[dim]✓ {len(ports)} פורטים נבחרו[/dim]")
        return ports
    elif choice == "3":
        if not Confirm.ask("[red]סריקת כל 65535 הפורטים עלולה לקחת זמן רב. להמשיך?[/red]"):
            return current_ports
        ports = list(range(1, 65536))
        console.print(f"[dim]✓ {len(ports)} פורטים נבחרו[/dim]")
        return ports
    else:
        raw = Prompt.ask("[purple]הכנס פורטים[/purple]",
                         default="22,80,443,8080")
        ports = parse_ports(raw)
        if not ports:
            console.print("[yellow]לא הוזנו פורטים תקינים — משתמש בברירת מחדל[/yellow]")
            return current_ports
        console.print(f"[dim]✓ {len(ports)} פורטים נבחרו: {str(sorted(ports)[:10])[1:-1]}{'...' if len(ports)>10 else ''}[/dim]")
        return ports

def main():
    parser = argparse.ArgumentParser(description="Network Scanner PRO")
    parser.add_argument("target", nargs="?", help="IP או רשת לסריקה")
    parser.add_argument("--monitor", action="store_true", help="מצב ניטור רציף")
    parser.add_argument("--history", action="store_true", help="הצג היסטוריית סריקות")
    parser.add_argument("--interval", type=int, default=30, help="מרווח ניטור בשניות (ברירת מחדל: 30)")
    parser.add_argument("--no-brute", action="store_true", help="דלג על בדיקת brute-force")
    parser.add_argument("--mode", choices=["fast","normal","quiet"], default=None,
                        help="מצב סריקה: fast / normal / quiet (ברירת מחדל: שאל)")
    parser.add_argument("--ports", default=None,
                        help="פורטים לסריקה: 22,80,443 או טווח 1-1024 או 'all' לכל הפורטים")
    parser.add_argument("--no-html", action="store_true", help="אל תצור דוח HTML")
    args = parser.parse_args()

    init_db()
    print_banner()

    if args.history:
        show_history()
        return

    if args.monitor:
        target = args.target or get_local_network()
        live_monitor(target, args.interval)
        return

    # ── תפריט ראשי (רק אם אין ארגומנטים) ──
    menu_choice = None
    if not args.target and not args.mode:
        menu_choice = show_main_menu()
        if menu_choice == "0":
            console.print("[purple]להתראות![/purple]")
            return
        elif menu_choice == "3":
            local = get_local_network()
            target = Prompt.ask("[purple]רשת לניטור[/purple]", default=local)
            interval = int(Prompt.ask("[purple]מרווח בשניות[/purple]", default="30"))
            live_monitor(target, interval)
            return
        elif menu_choice == "4":
            show_history()
            return
        elif menu_choice == "6":
            menu_cve_lookup()
            return

    # ── בחירת מצב סריקה ──
    if args.mode:
        profile = SCAN_PROFILES[args.mode]
    else:
        console.print()
        for key, p in SCAN_PROFILES.items():
            console.print(f"  [{p['color']}]{p['label']}[/{p['color']}]  [dim]({key})[/dim] — {p['description']}")
        console.print()
        mode_choice = Prompt.ask(
            "[purple]מצב סריקה[/purple]",
            choices=["fast", "normal", "quiet"],
            default="normal"
        )
        profile = SCAN_PROFILES[mode_choice]

    console.print(
        f"\n[bold {profile['color']}]{profile['label']}[/bold {profile['color']}] — "
        f"[dim]{profile['description']}[/dim]"
    )
    if profile == SCAN_PROFILES["quiet"]:
        console.print("[dim]  · timeout: 1.5s · threads: 10 · delay: 0.5s · פורטים קריטיים בלבד[/dim]")
    elif profile == SCAN_PROFILES["fast"]:
        console.print("[dim]  · timeout: 0.3s · threads: 100 · ללא השהייה[/dim]")

    # ── יעד ──
    if args.target:
        target = args.target
    elif menu_choice == "2":
        target = Prompt.ask("[purple]כתובת IP לסריקה[/purple]")
    elif menu_choice == "5":
        local = get_local_network()
        target = Prompt.ask("[purple]רשת לגילוי[/purple]", default=local)
        target_profile = profile
        menu_quick_discover(target, target_profile)
        return
    else:
        local = get_local_network()
        console.print(f"\n[dim]רשת מקומית:[/dim] [cyan]{local}[/cyan]")
        target = Prompt.ask("[purple]יעד[/purple]", default=local)

    # ── מצב ניטור ──
    try:
        is_network = "/" in target
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        console.print("[red]✗ כתובת לא תקינה[/red]"); sys.exit(1)

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    console.print(Rule(style="purple"))

    # ── שלב 1: גילוי התקנים ──
    console.print(f"\n[bold purple]▶ שלב 1 — גילוי התקנים[/bold purple]")
    with console.status("[cyan]ARP scan...[/cyan]"):
        devices = arp_scan(target, profile) if is_network else [
            {"ip": target, "mac":"N/A", "hostname": resolve_hostname(target), "vendor":"N/A"}
        ]

    if not devices:
        console.print("[yellow]לא נמצאו התקנים[/yellow]"); return

    # ── שלב 2: OS Detection ──
    console.print(f"\n[bold purple]▶ שלב 2 — זיהוי מערכות הפעלה[/bold purple]")
    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}"),
                  console=console) as progress:
        task = progress.add_task("OS Detection", total=len(devices))
        with ThreadPoolExecutor(max_workers=10) as ex:
            futures = {ex.submit(detect_os, d["ip"]): d for d in devices}
            for f in as_completed(futures):
                futures[f]["os"] = f.result()
                progress.advance(task)

    print_devices(devices)

    # ── היסטוריה: השוואה ──
    last = load_last_scan(target)
    if last:
        console.print(f"\n[dim]נמצאה סריקה קודמת — מחשב שינויים...[/dim]")
        diff = diff_scans(last, [dict(d, open_ports=[]) for d in devices])
        print_diff(diff)

    # ── בחירת פורטים ──
    if args.ports:
        custom_ports = parse_ports(args.ports)
        if custom_ports:
            console.print(f"\n[dim]✓ פורטים מפרמטר: {len(custom_ports)} פורטים[/dim]")
            profile["ports"] = custom_ports
        else:
            console.print("[yellow]פורטים לא תקינים — משתמש בברירת מחדל[/yellow]")
    else:
        profile["ports"] = prompt_port_selection(profile["ports"])

    # ── בחירת התקנים לסריקה ──
    console.print(Rule(style="purple"))
    console.print(f"\n[bold purple]▶ שלב 3 — סריקת פורטים, CVE ו-Brute Force[/bold purple]")

    if is_network and len(devices) > 1:
        choice = Prompt.ask("סרוק [bold]all[/bold] או מספר התקן", default="all")
        targets = devices if choice.lower()=="all" else [devices[int(choice)-1]]
    else:
        targets = devices

    all_results = {}

    for device in targets:
        ip = device["ip"]
        console.print(f"\n[cyan]🔍 {ip} ({device['hostname']}) [{device.get('os','?')}][/cyan]")

        # Port scan
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TextColumn("{task.completed}/{task.total} ports"),
                      console=console) as pr:
            task = pr.add_task(f"Port scan {ip}", total=len(profile["ports"]))
            open_ports = []
            with ThreadPoolExecutor(max_workers=profile["max_workers"]) as ex:
                futs = [ex.submit(scan_port, ip, p, profile["port_timeout"], profile["delay"]) for p in profile["ports"]]
                for f in as_completed(futs):
                    pr.advance(task)
                    r = f.result()
                    if r: open_ports.append(r)
        open_ports.sort(key=lambda p: p["port"])

        # CVE lookup
        with console.status("[red]CVE lookup...[/red]"):
            for p in open_ports:
                p["_cves"] = get_cves(p["service"], p.get("banner",""))

        print_ports_and_cves(ip, open_ports)

        # Brute-force
        brute = {}
        if not args.no_brute and open_ports:
            with console.status("[yellow]בדיקת brute-force...[/yellow]"):
                brute = brute_force_check(ip, open_ports)
            print_brute_results(brute)

        # Store
        device["open_ports"] = [
            {**p, "cves": p.pop("_cves", [])} for p in open_ports
        ]
        device["brute_results"] = brute
        all_results[ip] = open_ports

    # ── שמירת היסטוריה ──
    scan_hash = save_scan(target, devices)
    console.print(f"\n[dim]✓ סריקה נשמרה בהיסטוריה (hash: {scan_hash})[/dim]")

    # ── דוח HTML ──
    if not args.no_html:
        generate_html_report(target, devices, scan_time)

    # ── סיכום ──
    console.print(Rule(style="purple"))
    total_ports = sum(len(d.get("open_ports",[])) for d in devices)
    total_cves  = sum(len(p.get("cves",[])) for d in devices for p in d.get("open_ports",[]))
    total_brute = sum(1 for d in devices for r in d.get("brute_results",{}).values() if r.get("vulnerable"))

    t = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
    t.add_column(style="dim"); t.add_column(style="bold white")
    t.add_row("התקנים שנסרקו", str(len(targets)))
    t.add_row("פורטים פתוחים", str(total_ports))
    t.add_row("פגיעויות CVE", f"[red]{total_cves}[/red]" if total_cves else "[green]0[/green]")
    t.add_row("חולשות סיסמאות", f"[bold red]{total_brute}[/bold red]" if total_brute else "[green]0[/green]")
    t.add_row("דוח HTML", str(REPORT_PATH))

    console.print(Panel(t, title="[bold purple]📊 סיכום[/bold purple]", border_style="purple"))
    console.print("\n[bold purple]✓ סריקה הושלמה![/bold purple]\n")


if __name__ == "__main__":
    main()
