"""AI -> block: dua IP bi Module 2 cham P1 vao TI list tren Wazuh
de luat 100200 tu dong chan (nhanh AI bo sung cho nhanh Threat Intelligence)."""
from __future__ import annotations

import ipaddress
import os
import subprocess
import time

from al.common.logging_setup import get_logger

log = get_logger("alert.ai_block")

# Cau hinh qua bien moi truong (co gia tri mac dinh cho lab)
WAZUH_HOST = os.environ.get("AL_AI_BLOCK_WAZUH", "wazuh@192.168.10.10")
SSH_KEY    = os.environ.get("AL_AI_BLOCK_SSH_KEY", "/home/adminal/.ssh/ai2wazuh")
LIST       = os.environ.get("AL_AI_BLOCK_LIST", "/var/ossec/etc/lists/ti-malicious-ip")
MIN_CONF   = float(os.environ.get("AL_AI_BLOCK_MIN_CONF", "0.8"))   # nguong do tin cay
DEBOUNCE   = int(os.environ.get("AL_AI_BLOCK_DEBOUNCE", "30"))      # giay giua 2 lan restart

# Khong bao gio chan cac dia chi noi bo / gateway
WHITELIST = [
    ipaddress.ip_network("192.168.0.0/16"),   # toan bo VLAN noi bo
    ipaddress.ip_network("172.16.1.1/32"),    # gateway phia attacker
    ipaddress.ip_network("127.0.0.0/8"),
]
_last_reload = [0.0]


def _whitelisted(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True   # IP khong hop le -> coi nhu whitelist (khong chan)
    return any(a in n for n in WHITELIST)


def _ssh(cmd: str, timeout: int = 20) -> bool:
    try:
        r = subprocess.run(
            ["ssh", "-i", SSH_KEY,
             "-o", "StrictHostKeyChecking=accept-new",
             "-o", "ConnectTimeout=8", WAZUH_HOST, cmd],
            capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            log.warning("ai-block ssh rc=%s: %s", r.returncode, r.stderr.strip())
        return r.returncode == 0
    except Exception as e:
        log.warning("ai-block ssh loi: %s", e)
        return False


def promote(ip: str, label: str = "ai-detected") -> bool:
    """Dua IP vao TI list tren Wazuh; chi restart khi vuot debounce."""
    if not ip or _whitelisted(ip):
        return False
    add = f"grep -q '^{ip}:' {LIST} || echo '{ip}:{label}' >> {LIST}"
    if not _ssh(add):
        return False
    log.info("AI->block: da dua %s vao TI list (%s)", ip, label)
    now = time.time()
    if now - _last_reload[0] > DEBOUNCE:
        if _ssh("sudo systemctl restart wazuh-manager", timeout=60):
            _last_reload[0] = now
    return True


def maybe_block(priority, src_ip, conf) -> bool:
    """Goi tu Module 2: chi chan khi P1 VA do tin cay >= nguong."""
    try:
        if str(priority).upper() != "P1":
            return False
        if conf is not None and float(conf) < MIN_CONF:
            return False
        return promote(src_ip, "ai-detected")
    except Exception as e:
        log.warning("AI->block bo qua: %s", e)
        return False
