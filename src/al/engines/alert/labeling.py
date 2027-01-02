"""Quy tac gan nhan P1/P2/P3 cho canh bao (ground-truth goi y).

Nguyen tac: nhan KHONG chi dua vao mot truong (vi du severity) ma ket hop nhieu yeu to:
  - do nghiem trong cua Suricata (severity)
  - loai tan cong (category + chu ky signature)
  - muc quan trong cua tai san bi nham (DMZ/SOC > Endpoint > ngoai)
Nhan nay luu vao cot label_rule; analyst xem lai va ghi label_final (tranh model chi hoc lai luat).

P1 (xu ly ngay): tan cong nghiem trong / co dau hieu khai thac thanh cong vao tai san quan trong.
P2 (xu ly trong ca): tan cong web, do quet dich vu, hanh vi dang ngo muc trung binh.
P3 (theo doi): trinh sat nhe, ICMP, luu luong thong tin, nhieu ky thuat.
"""
from __future__ import annotations

import ipaddress
import re

# Tai san va muc quan trong (theo so do mang GNS3)
ZONES = [
    ("192.168.10.0/24", "SOC", 3),
    ("192.168.30.0/24", "DMZ", 3),
    ("192.168.20.0/24", "ENDPOINT", 2),
    ("172.16.1.0/24", "EXTERNAL", 1),
]

# Tu khoa phan loai signature
RE_SQLI = re.compile(r"sql|union\s+select|information_schema|benchmark|sleep|updatexml", re.I)
RE_EXPLOIT = re.compile(r"exploit|shellshock|cve-|rce|command injection|/etc/passwd|path traversal|lfi|rfi", re.I)
RE_TRAVERSAL = re.compile(r"/etc/passwd|\.\./|%2e%2e|traversal|directory", re.I)
RE_SCAN = re.compile(r"nmap|scan|portscan|sweep", re.I)
RE_RECON = re.compile(r"icmp|ping|crawl|user-agent|apt|info ", re.I)
RE_DOS = re.compile(r"dos|denial of service|flood|slowloris", re.I)
RE_BRUTE = re.compile(r"brute|patator|hydra|login|auth.*fail", re.I)
RE_WEBATK = re.compile(r"web_server|web application|xss|printenv|htpasswd|htaccess|bash_history", re.I)
RE_STREAM = re.compile(r"^SURICATA STREAM|invalid timestamp|retransmission|handshake", re.I)


def zone_of(ip: str | None):
    if not ip:
        return "UNKNOWN", 1
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "UNKNOWN", 1
    for cidr, name, crit in ZONES:
        if a in ipaddress.ip_network(cidr):
            return name, crit
    return "OTHER", 1


def classify_signature(sig: str, category: str) -> dict:
    s = f"{sig} {category}"
    return {
        "is_sqli": bool(RE_SQLI.search(s)),
        "is_exploit": bool(RE_EXPLOIT.search(s)),
        "is_traversal": bool(RE_TRAVERSAL.search(s)),
        "is_scan": bool(RE_SCAN.search(s)),
        "is_recon": bool(RE_RECON.search(s)),
        "is_dos": bool(RE_DOS.search(s)),
        "is_brute": bool(RE_BRUTE.search(s)),
        "is_webattack": bool(RE_WEBATK.search(s)),
        "is_stream_noise": bool(RE_STREAM.search(sig or "")),
    }


def label_rule(alert: dict) -> str:
    """alert: dict da chuan hoa (severity, signature, category, src_ip, dst_ip, dst_port)."""
    sev = alert.get("severity") or 3
    sig = alert.get("signature") or ""
    cat = (alert.get("category") or "").lower()
    flags = classify_signature(sig, cat)
    _, dst_crit = zone_of(alert.get("dst_ip"))
    _, _src_crit = zone_of(alert.get("src_ip"))
    target_crit = max(dst_crit, 1)

    serious_cat = any(k in cat for k in [
        "administrator privilege gain", "user privilege gain", "denial of service",
    ])
    successful_exploit = flags["is_traversal"] or flags["is_exploit"] or (
        flags["is_sqli"] and any(k in sig.lower() for k in ["information_schema", "schema columns", "benchmark"]))

    # P1: khai thac nghiem trong vao tai san quan trong
    if (sev == 1 and target_crit >= 2) or serious_cat or (successful_exploit and target_crit >= 2):
        return "P1"
    # P2: tan cong web / do quet dich vu / muc trung binh
    if (sev == 2) or "web application attack" in cat or flags["is_sqli"] or flags["is_webattack"] \
            or (flags["is_scan"] and target_crit >= 2):
        return "P2"
    # P3: con lai (trinh sat, ICMP, thong tin, nhieu)
    return "P3"
