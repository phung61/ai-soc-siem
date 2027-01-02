"""Thu canh bao tu Wazuh Indexer (OpenSearch) - Phase 2, TU CHUA.

- fetch_alerts: lay canh bao Suricata tu Wazuh (schema ALERT_COLS).
- ingest_from_indexer: lay + cham P1/P2/P3 + ghi DB (1 lan).
- watch_indexer: chay nen, NAP MODEL 1 LAN roi lap moi N giay (on dinh nhat).
"""
from __future__ import annotations

import time

import pandas as pd
import requests
import urllib3
from sqlalchemy import insert
from sqlalchemy.dialects.postgresql import insert as pg_insert

from al.common.config import get_settings
from al.common.db import alert_labels, alert_results, alerts, get_engine, job_run
from al.common.logging_setup import get_logger
from al.engines.alert.collector import ALERT_COLS, enrich
from al.engines.alert.features import build_features
from al.engines.alert.infer import AlertClassifier
from al.engines.alert.labeling import label_rule

log = get_logger("alert.wazuh_indexer")


def _rows_from_hits(hits: list[dict], source: str) -> list[dict]:
    rows = []
    for h in hits:
        o = h.get("_source", {}) or {}
        data = o.get("data", {}) or {}
        if data.get("event_type") != "alert":
            continue
        a = data.get("alert", {}) or {}
        http = data.get("http", {}) or {}
        ts = o.get("timestamp") or data.get("timestamp")
        rows.append({
            "alert_uid": f"{data.get('flow_id','')}-{ts}" if data.get("flow_id") else h.get("_id"),
            "ts": ts, "source": source,
            "severity": a.get("severity"), "signature": a.get("signature"),
            "signature_id": f"{a.get('gid','')}:{a.get('signature_id','')}",
            "category": a.get("category") or "",
            "proto": data.get("proto"), "app_proto": data.get("app_proto"),
            "src_ip": data.get("src_ip"), "src_port": data.get("src_port"),
            "dst_ip": data.get("dest_ip"), "dst_port": data.get("dest_port"),
            "http_method": http.get("http_method"), "http_status": http.get("status"),
            "has_http": 1 if http else 0,
        })
    return rows


def fetch_alerts(since_minutes: int = 15, max_rows: int = 5000,
                 source: str = "WAZUH", index: str = "wazuh-alerts-*") -> pd.DataFrame:
    s = get_settings()
    url = s.get("collectors.wazuh.indexer_url", "https://127.0.0.1:9200").rstrip("/")
    verify = bool(s.get("collectors.wazuh.verify_tls", False))
    user = s.secret("AL_WAZUH_INDEXER_USER") or "admin"
    pwd = s.secret("AL_WAZUH_INDEXER_PASS")
    if not pwd:
        raise RuntimeError("Chua khai bao AL_WAZUH_INDEXER_PASS trong config/.env")
    if not verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    body = {
        "size": min(max_rows, 10000),
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {
            "must": [{"match": {"data.event_type": "alert"}}],
            "filter": [{"range": {"timestamp": {"gte": f"now-{since_minutes}m"}}}],
        }},
    }
    r = requests.get(f"{url}/{index}/_search", json=body, auth=(user, pwd),
                     verify=verify, timeout=30)
    r.raise_for_status()
    hits = r.json().get("hits", {}).get("hits", [])
    df = pd.DataFrame(_rows_from_hits(hits, source), columns=ALERT_COLS)
    df["ts"] = pd.to_datetime(df["ts"], errors="coerce", utc=True)
    log.info("Lay %d canh bao tu Wazuh Indexer (%s, %d phut)", len(df), url, since_minutes)
    return df


def fetch_auth_bruteforce(since_minutes: int = 5, max_rows: int = 200,
                          index: str = "wazuh-alerts-*") -> list[dict]:
    """Lay canh bao brute-force dang nhap (host) da duoc Wazuh tong hop (level>=10, vd SSH 5712)."""
    s = get_settings()
    url = s.get("collectors.wazuh.indexer_url", "https://127.0.0.1:9200").rstrip("/")
    verify = bool(s.get("collectors.wazuh.verify_tls", False))
    user = s.secret("AL_WAZUH_INDEXER_USER") or "admin"
    pwd = s.secret("AL_WAZUH_INDEXER_PASS")
    if not pwd:
        raise RuntimeError("Chua khai bao AL_WAZUH_INDEXER_PASS trong config/.env")
    if not verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    body = {
        "size": min(max_rows, 1000),
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {
            "must": [{"match": {"rule.groups": "authentication_failures"}}],
            "filter": [
                {"range": {"timestamp": {"gte": f"now-{since_minutes}m"}}},
                {"range": {"rule.level": {"gte": 10}}},
            ],
        }},
    }
    r = requests.get(f"{url}/{index}/_search", json=body, auth=(user, pwd),
                     verify=verify, timeout=30)
    r.raise_for_status()
    return r.json().get("hits", {}).get("hits", [])


def ingest_auth_bruteforce(since_minutes: int = 5) -> int:
    """Brute-force dang nhap host (vd SSH K6) -> Telegram kenh AI (Module 2).

    Wazuh tu tuong quan nhieu lan dang nhap that bai thanh 1 canh bao brute-force;
    ta chi lay canh bao da tong hop do va gui qua kenh AI (khong dua vao model Suricata).
    """
    from al.common.notify import get_notifier
    hits = fetch_auth_bruteforce(since_minutes=since_minutes)
    if not hits:
        return 0
    nt = get_notifier()
    sent = 0
    for h in hits:
        o = h.get("_source", {}) or {}
        rule = o.get("rule", {}) or {}
        data = o.get("data", {}) or {}
        agent = o.get("agent", {}) or {}
        groups = rule.get("groups", []) or []
        srcip = data.get("srcip") or data.get("src_ip") or "-"
        rid = rule.get("id", "-")
        level = int(rule.get("level", 0) or 0)
        desc = (rule.get("description") or "")[:80]
        if "sshd" in groups or "ssh" in str(desc).lower():
            service = "SSH"
        elif any("win" in str(g) for g in groups):
            service = "Windows"
        else:
            service = "Dang nhap"
        ok = nt.notify_event(
            module="Module 2 · Alert Classification", priority="P1",
            title="Brute-force dang nhap (host)",
            fields=[("Nguon", srcip),
                    ("Dich", f"{agent.get('name', '-')} ({agent.get('ip', '-')})"),
                    ("Dich vu", service),
                    ("Rule", f"{rid} · lvl {level}"),
                    ("Mo ta", desc)],
            conf=None,
            handling="Chan IP nguon; khoa/han dang nhap that bai; bat MFA hoac fail2ban.",
            mitre="TA0006 Credential Access · T1110 Brute Force",
            cooldown_key=("auth-brute", srcip, rid))
        if ok:
            sent += 1
    if sent:
        log.info("Brute-force dang nhap: gui %d canh bao (Module 2)", sent)
    return sent


def _score_store(df: pd.DataFrame, clf: AlertClassifier, source: str) -> int:
    """Cham P1/P2/P3 + ghi DB, dung model da nap san (clf)."""
    eng = get_engine()
    df["label_rule"] = df.apply(label_rule, axis=1)
    X = build_features(df)
    labels, proba = clf.predict(X)
    from al.common.notify import get_notifier
    pending = []  # canh bao MOI -> gui thong bao sau khi commit
    with job_run("alert.pull") as jr, eng.begin() as c:
        for i in range(len(df)):
            r = df.iloc[i]
            stmt = pg_insert(alerts).values(
                source=source, alert_uid=str(r["alert_uid"])[:128],
                alert_ts=None if pd.isna(r["ts"]) else r["ts"].to_pydatetime(),
                rule_description=r["signature"], rule_groups=[r["category"]],
                suricata_severity=int(r["severity"]) if pd.notna(r["severity"]) else None,
                src_ip=r["src_ip"], dst_ip=r["dst_ip"],
                dst_port=int(r["dst_port"]) if pd.notna(r["dst_port"]) else None,
                raw={"signature_id": r["signature_id"]}, processed=True)
            stmt = stmt.on_conflict_do_nothing(index_elements=["alert_uid"])
            aid = c.execute(stmt.returning(alerts.c.id)).scalar()
            if aid is None:
                continue
            c.execute(insert(alert_labels).values(alert_id=aid, label_rule=r["label_rule"]))
            c.execute(insert(alert_results).values(
                alert_id=aid, priority=labels[i],
                proba={cl: float(proba[i][j]) for j, cl in enumerate(clf.le.classes_.tolist())}
                if hasattr(clf.le, "classes_") else None,
                method="model", model_version=clf.version))
            pending.append((labels[i], r["src_ip"], r["dst_ip"], r["signature"] or "",
                            r.to_dict(), float(proba[i].max())))
        jr.rows = len(df)
    # Deduplication: gom su kien cung (nguon, luat, uu tien) trong lot nay thanh 1 canh bao
    notifier = get_notifier()
    from collections import OrderedDict
    groups: OrderedDict = OrderedDict()
    for prio, src, dst, rule, row, conf in pending:
        k = (src, prio, (rule or "")[:40])
        g = groups.get(k)
        if g is None:
            groups[k] = g = {"prio": prio, "src": src, "dst": dst,
                             "rule": rule, "row": row, "conf": conf, "n": 0}
        g["n"] += 1
        if conf is not None and (g["conf"] is None or conf > g["conf"]):
            g["conf"], g["row"], g["dst"] = conf, row, dst
    for g in groups.values():
        notifier.notify(g["prio"], g["src"], g["dst"], g["rule"], g["row"], g["conf"], g["n"])
    return len(df)


def ingest_from_indexer(since_minutes: int = 15, source: str = "WAZUH",
                        max_rows: int = 5000, clf: AlertClassifier | None = None) -> int:
    raw = fetch_alerts(since_minutes=since_minutes, max_rows=max_rows, source=source)
    if raw.empty:
        return 0
    df = enrich(raw)
    if df.empty:
        return 0
    return _score_store(df, clf or AlertClassifier(), source)


def watch_indexer(interval: int = 30, since_minutes: int = 1, source: str = "WAZUH") -> int:
    """Chay nen on dinh: nap model MOT LAN, lap moi `interval` giay."""
    clf = AlertClassifier()
    log.info("Theo doi Wazuh moi %ds (cua so %d phut). Ctrl+C de dung.", interval, since_minutes)
    while True:
        try:
            n = ingest_from_indexer(since_minutes=since_minutes, source=source, clf=clf)
            if n:
                log.info("Da cham %d canh bao", n)
            # Them kenh: brute-force dang nhap host (K6 SSH) tu luat Wazuh
            try:
                ingest_auth_bruteforce(since_minutes=max(since_minutes, 3))
            except Exception as e:
                log.warning("Bo qua auth brute-force: %s", e)
        except KeyboardInterrupt:
            log.info("Da dung theo yeu cau.")
            return 0
        except Exception as e:
            log.error("Loi vong lap (bo qua, tiep tuc): %s", e)
        time.sleep(interval)
