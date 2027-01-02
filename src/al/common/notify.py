"""Gui thong bao Telegram theo muc uu tien AI (P1/P2/P3).

Alert duoc lam giau theo khung chuan SOC (Context-Rich / Actionable / High-Fidelity):
  - Nhan dien: rule, timestamp, severity (chu), MITRE ATT&CK
  - Asset context: hostname, vai tro, moi truong (Prod/Test), muc quan trong
  - IOC: IP nguon-dich, cong, giao thuc, ma luat
  - Actionable: huong xu ly (playbook) + dau moi leo thang (escalation)
  - High-Fidelity: loc theo min_priority (tuning) + gom su kien (deduplication)

Cau hinh (config/settings.yaml):
  notify:
    telegram:
      enabled: true
      min_priority: P1       # P1 = chi bao P1; P2 = bao P1+P2
      cooldown_sec: 120
      escalation: "SOC L2: @ten_ban  |  IR/IT: 09xx.xxx.xxx"
Bi mat (config/.env):
  AL_TELEGRAM_TOKEN=...
  AL_TELEGRAM_CHAT=...
"""
from __future__ import annotations

import html
import time
from datetime import datetime

import requests


def _esc(x) -> str:
    return html.escape(str(x), quote=False)

from al.common.config import get_settings
from al.common.logging_setup import get_logger

log = get_logger("notify")

PRIO_RANK = {"P1": 1, "P2": 2, "P3": 3}
SEV_ICON = {"P1": "🔴", "P2": "🟠", "P3": "🟡"}
# Muc uu tien AI -> nhan severity dang chu (khung chuan: Low/Medium/High/Critical)
SEV_TEXT = {"P1": "Critical/High (Nghiem trong)", "P2": "Medium (Trung binh)", "P3": "Low (Thap)"}

# Loai tan cong suy ra tu cac co is_* (them boi enrich): ten + MITRE ATT&CK + goi y xu ly
_TYPES = [
    ("is_traversal", "Khai thac lo hong / Path Traversal", "T1190 Exploit Public-Facing App",
     "Chan IP ngay; va may chu; soat truy cap /etc/passwd va webshell."),
    ("is_exploit", "Khai thac lo hong", "T1190 Exploit Public-Facing App",
     "Chan IP ngay; va dich vu dinh CVE; soat dau hieu RCE."),
    ("is_sqli", "SQL Injection", "T1190 Exploit Public-Facing App",
     "Chan IP; kiem tra ro ri CSDL; dung prepared statement."),
    ("is_webattack", "Tan cong ung dung web", "T1190 Exploit Public-Facing App",
     "Chan IP; loc dau vao; bat WAF/CSP."),
    ("is_brute", "Brute force (do mat khau)", "T1110 Brute Force",
     "Chan IP; khoa tai khoan; bat MFA/fail2ban."),
    ("is_dos", "Tu choi dich vu (DoS)", "T1498 Network Denial of Service",
     "Rate-limit/chan nguon; bat SYN cookies."),
    ("is_scan", "Quet cong/dich vu", "T1046 Network Service Discovery",
     "Chan/giam sat IP; canh giac buoc khai thac tiep theo."),
    ("is_recon", "Trinh sat", "T1595 Active Scanning",
     "Ghi nhan, theo doi nguon."),
]

# Asset context mac dinh theo so do lab (hostname, vai tro, moi truong, muc quan trong).
# Co the ghi de qua settings: notify.telegram.assets: {"192.168.30.100": "web-dvwa|Web DVWA|Production|Cao"}
_DEFAULT_ASSETS = {
    "192.168.30.100": ("web-dvwa", "May chu Web (DVWA)", "Production (DMZ)", "Cao"),
    "192.168.10.10": ("wazuh-manager", "SIEM Manager", "Production (SOC)", "Rat cao"),
    "192.168.10.20": ("ai-soc", "May phan tich AI", "Production (SOC)", "Cao"),
    "192.168.10.5": ("ips-suricata", "IPS inline", "Production (SOC)", "Cao"),
    "192.168.10.6": ("ids-suricata", "IDS SPAN", "Production (SOC)", "Trung binh"),
    "172.16.1.10": ("kali", "May tan cong (ngoai)", "External", "-"),
}


def _load_assets():
    try:
        raw = get_settings().get("notify.telegram.assets", {}) or {}
    except Exception:
        raw = {}
    assets = dict(_DEFAULT_ASSETS)
    for ip, v in raw.items():
        if isinstance(v, str):
            parts = ([*v.split("|"), "", "", "", ""])[:4]
            assets[ip] = tuple(parts)
    return assets


def is_icmp_ping(row) -> bool:
    proto = str(row.get("proto") or "").upper()
    sig = str(row.get("signature") or "").lower()
    return proto == "ICMP" or "ping" in sig or ("icmp" in sig and "flood" not in sig)


def attack_type(row) -> tuple[str, str, str]:
    """Tra ve (ten_loai, mitre, huong_xu_ly) suy tu cac co is_*."""
    for flag, name, mitre, handling in _TYPES:
        try:
            if int(row.get(flag, 0)) == 1:
                return name, mitre, handling
        except Exception:
            pass
    if is_icmp_ping(row):
        return ("Ping / Quet ICMP", "T1018 Remote System Discovery",
                "Ghi nhan; chan ICMP tu nguon la; canh giac quet mang tiep theo.")
    return "Canh bao khac", "-", "Ra soat, xac minh nguon."


def asset_ctx(assets, ip) -> str:
    """Mo ta tai san: hostname (vai tro) · moi truong · quan trong."""
    a = assets.get(str(ip))
    if not a:
        return ""
    host, role, env, crit = a
    bits = [b for b in [host and f"<b>{host}</b>", role, env] if b]
    s = " · ".join(bits)
    if crit and crit != "-":
        s += f" · Quan trong: {crit}"
    return s


class TelegramNotifier:
    def __init__(self):
        s = get_settings()
        self.enabled = bool(s.get("notify.telegram.enabled", False))
        self.min_priority = str(s.get("notify.telegram.min_priority", "P1")).upper()
        self.cooldown = int(s.get("notify.telegram.cooldown_sec", 120))
        self.escalation = str(s.get("notify.telegram.escalation",
                                    "SOC L2: (chua cau hinh)  |  IR/IT: (chua cau hinh)"))
        self.token = s.secret("AL_TELEGRAM_TOKEN")
        self.chat = s.secret("AL_TELEGRAM_CHAT")
        self.assets = _load_assets()
        # Loai LUON bao du duoi nguong uu tien (scan/ping thuong bi cham P2/P3)
        raw_always = s.get("notify.telegram.always_notify", ["scan", "recon", "icmp"]) or []
        self.always = {str(x).lower().replace("is_", "") for x in raw_always}
        self._last: dict = {}
        if self.enabled and not (self.token and self.chat):
            log.warning("Telegram bat nhung thieu AL_TELEGRAM_TOKEN/CHAT trong config/.env")

    def _should(self, priority: str) -> bool:
        return PRIO_RANK.get(priority, 9) <= PRIO_RANK.get(self.min_priority, 1)

    def _always_hit(self, row) -> bool:
        """True neu row thuoc loai trong always_notify -> bao du duoi nguong."""
        if not self.always:
            return False
        for flag in ("is_scan", "is_recon", "is_dos", "is_brute", "is_sqli",
                     "is_exploit", "is_traversal", "is_webattack"):
            if flag[3:] in self.always:
                try:
                    if int(row.get(flag, 0)) == 1:
                        return True
                except Exception:
                    pass
        return bool(("icmp" in self.always or "ping" in self.always) and is_icmp_ping(row))

    def notify(self, priority, src_ip, dst_ip, rule, row=None, conf=None, count=1,
               module="Module 2 · Alert Classification") -> bool:
        if not self.enabled or not (self.token and self.chat):
            return False
        row = row if row is not None else {}
        # Bao neu dat nguong, HOAC thuoc loai always_notify (scan/recon/ping)
        if not self._should(priority) and not self._always_hit(row):
            return False
        key = (src_ip, priority, (rule or "")[:40])
        now = time.time()
        if now - self._last.get(key, 0) < self.cooldown:
            return False
        self._last[key] = now
        atk, mitre, handling = attack_type(row)

        def g(k):
            v = row.get(k)
            return "" if v is None else v

        # cong + giao thuc dich (IOC)
        dport = g("dst_port")
        try:
            dport = int(float(dport)) if str(dport) not in ("", "nan") else None
        except Exception:
            dport = None
        dst_s = f"{dst_ip}:{dport}" if dport else f"{dst_ip}"
        proto_s = "/".join(x for x in [str(g("proto") or ""), str(g("app_proto") or "")] if x) or "-"
        szone = g("src_zone") or "?"
        dzone = g("dst_zone") or "?"
        sigid = g("signature_id") or "-"
        sev = g("severity")
        sev_c = "" if sev in ("", None) else f", sev {sev}"
        lbl = g("label_rule") or "-"
        conf_c = f" ({conf:.0%})" if conf is not None else ""
        mark = "✔ khop" if str(lbl) == str(priority) else "⚠ lech"
        dedup = f"  ·  Gom {int(count)} su kien" if count and int(count) > 1 else ""

        # Asset context goi gon: host (vai tro, moi truong, quan trong)
        def asset_bits(ip):
            a = self.assets.get(str(ip))
            if not a:
                return "", ""
            host, role, env, crit = a
            tail = [x for x in [role, env] if x]
            if crit and crit != "-":
                tail.append(f"QT: {crit}")
            return host, (" (" + ", ".join(tail) + ")" if tail else "")

        shost, _ = asset_bits(src_ip)
        dhost, _ = asset_bits(dst_ip)
        src_box = f"{src_ip} · {szone}" + (f" · {shost}" if shost else "")
        dst_box = f"{dst_s} · {dzone}" + (f" · {dhost}" if dhost else "")
        rule_box = (rule or "-")[:40]

        # Dinh dang dong thuong (nhan in dam) - KHONG dung <pre> de Telegram khong hien nut Copy
        head_mod = _esc(module or "AI-SOC")
        lines = [
            f"<b>{head_mod}</b>",
            f"<b>Nguon:</b> {_esc(src_box)}",
            f"<b>Dich:</b> {_esc(dst_box)}",
            f"<b>Proto:</b> {_esc(proto_s)}",
            f"<b>Luat:</b> {_esc(rule_box)} ({_esc(str(sigid))}{_esc(sev_c)})",
            f"<b>MITRE:</b> {_esc(mitre)}",
            f"<b>AI:</b> {priority}{conf_c} · rule {_esc(str(lbl))} {mark}",
            f"<b>Time:</b> {datetime.now():%d-%m %H:%M:%S}",
        ]
        header = (f"{SEV_ICON.get(priority, '⚠️')} <b>[AI-SOC] {priority} · "
                  f"{SEV_TEXT.get(priority, '')}</b>{dedup}  —  {_esc(atk)}")
        text = header + "\n" + "\n".join(lines) + f"\n🛡 <b>Xu ly:</b> {_esc(handling)}"
        return self._send(text)

    def _send(self, text: str) -> bool:
        try:
            r = requests.post(f"https://api.telegram.org/bot{self.token}/sendMessage",
                              data={"chat_id": self.chat, "text": text, "parse_mode": "HTML",
                                    "disable_web_page_preview": True}, timeout=8)
            if r.status_code != 200:
                log.warning("Telegram loi %s: %s", r.status_code, r.text[:120])
                return False
            return True
        except Exception as e:
            log.warning("Telegram exception: %s", e)
            return False

    def notify_event(self, module, priority, title, fields, conf=None,
                     handling="", mitre="", cooldown_key=None) -> bool:
        """Gui canh bao dang chung cho Module 1 (anomaly) va Module 3 (malware).

        fields: danh sach (nhan, gia_tri) hien trong khung monospace.
        """
        if not self.enabled or not (self.token and self.chat):
            return False
        if not self._should(priority):
            return False
        key = cooldown_key or (module, str(title)[:40])
        now = time.time()
        if now - self._last.get(key, 0) < self.cooldown:
            return False
        self._last[key] = now

        head_mod = _esc(module or "AI-SOC")
        lines = [f"<b>{head_mod}</b>"]
        for label, val in fields:
            lines.append(f"<b>{_esc(str(label))}:</b> {_esc(str(val))}")
        conf_s = f" ({conf:.0%})" if conf is not None else ""
        mitre_s = f" · {_esc(mitre)}" if mitre else ""
        header = (f"{SEV_ICON.get(priority, '⚠️')} <b>[AI-SOC] {priority} · "
                  f"{SEV_TEXT.get(priority, '')}</b>  —  {_esc(str(title))}{conf_s}{mitre_s}")
        text = header + "\n" + "\n".join(lines) + f"\n🛡 <b>Xu ly:</b> {_esc(handling)}"
        return self._send(text)


_notifier: TelegramNotifier | None = None


def get_notifier() -> TelegramNotifier:
    global _notifier
    if _notifier is None:
        _notifier = TelegramNotifier()
    return _notifier
