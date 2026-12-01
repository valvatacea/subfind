#!/usr/bin/env python3
# d2ip.py - Resolve domain ke IP address
# Output dicetak ke layar (stdout), mirip d2ip.py
# Tambahan: fallback NS delegation - jika tidak ada A record, resolve IP nameserver-nya.

import sys
import os
import re
import shutil
import socket
import subprocess

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common.validators import validate_domain
from common.nsfw_filter import is_blocked

if len(sys.argv) < 2:
    print("Usage: d2ip.py <domain>")
    print("Example: d2ip.py google.com")
    sys.exit(1)

DOMAIN = sys.argv[1]

# Validasi domain + filter NSFW (opsional, via Python)
if not validate_domain(DOMAIN):
    print("Domain tidak valid.")
    sys.exit(1)

blocked, kata = is_blocked(DOMAIN)
if blocked:
    print(f"Domain diblokir: {kata}")
    sys.exit(1)

print(f"Domain: {DOMAIN}")
print("")

IP_RE = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')

def collect_ips(text):
    ips = []
    for line in (text or "").splitlines():
        for tok in line.split():
            if IP_RE.match(tok):
                ips.append(tok)
    return ips

# --- Kumpulkan IP A record dari berbagai tool ---
a_ips = []

# dig
if shutil.which("dig"):
    print("=== dig ===")
    out = subprocess.run(["dig", "+short", DOMAIN], capture_output=True, text=True)
    print(out.stdout, end="")
    a_ips.extend(collect_ips(out.stdout))

# host
if shutil.which("host"):
    print("=== host ===")
    out = subprocess.run(["host", DOMAIN], capture_output=True, text=True)
    for line in out.stdout.splitlines():
        if re.search(r'has (IPv6 )?address', line):
            parts = line.split()
            if parts:
                print(parts[-1])
                if IP_RE.match(parts[-1]):
                    a_ips.append(parts[-1])
    # tetap tampilkan stdout mentah bila tidak ada address line
    if not any(re.search(r'has (IPv6 )?address', l) for l in out.stdout.splitlines()):
        print(out.stdout, end="")

# getent
if shutil.which("getent"):
    print("=== getent ===")
    out = subprocess.run(["getent", "hosts", DOMAIN], capture_output=True, text=True)
    for line in out.stdout.splitlines():
        parts = line.split()
        if parts:
            print(parts[0])
            if IP_RE.match(parts[0]):
                a_ips.append(parts[0])

# nslookup
if shutil.which("nslookup"):
    print("=== nslookup ===")
    out = subprocess.run(["nslookup", DOMAIN], capture_output=True, text=True)
    first = True
    for line in out.stdout.splitlines():
        if line.startswith("Address:"):
            parts = line.split()
            if len(parts) >= 2:
                if first:
                    first = False
                    continue  # skip baris pertama (DNS server)
                print(parts[1])
                if IP_RE.match(parts[1]):
                    a_ips.append(parts[1])

# socket (cepat)
try:
    ip = socket.gethostbyname(DOMAIN)
    print("=== socket ===")
    print(ip)
    if IP_RE.match(ip):
        a_ips.append(ip)
except Exception:
    pass

# --- Fallback NS delegation ---
# Jika tidak ada A record, coba resolve IP nameserver-nya.
a_ips = list(dict.fromkeys(a_ips))  # dedup, preserve order
if not a_ips:
    print("")
    print("=== NS (fallback: domain hanya punya NS delegation) ===")
    ns_hosts = []
    if shutil.which("dig"):
        out = subprocess.run(["dig", "+short", DOMAIN, "NS"], capture_output=True, text=True)
        for line in out.stdout.splitlines():
            h = line.strip().rstrip(".")
            if h:
                ns_hosts.append(h)
                print(f"NS: {h}")
    # fallback host -t ns
    if not ns_hosts and shutil.which("host"):
        out = subprocess.run(["host", "-t", "ns", DOMAIN], capture_output=True, text=True)
        for line in out.stdout.splitlines():
            m = re.search(r'nameserver\s+(\S+)', line, re.I)
            if m:
                h = m.group(1).rstrip(".")
                ns_hosts.append(h)
                print(f"NS: {h}")

    ns_ips = []
    for h in ns_hosts:
        # resolve tiap NS host
        try:
            ip = socket.gethostbyname(h)
            if IP_RE.match(ip) and ip not in ns_ips:
                ns_ips.append(ip)
                print(f"  -> {h}: {ip}")
        except Exception:
            if shutil.which("dig"):
                out = subprocess.run(["dig", "+short", h], capture_output=True, text=True)
                for tok in collect_ips(out.stdout):
                    if tok not in ns_ips:
                        ns_ips.append(tok)
                        print(f"  -> {h}: {tok}")

    if ns_ips:
        print("")
        print("=== NS IP (hasil fallback) ===")
        for ip in ns_ips:
            print(ip)
    else:
        print("(tidak ada NS record / tidak bisa resolve)")

print("")
print("Selesai.")
