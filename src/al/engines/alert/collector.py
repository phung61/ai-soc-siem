"""Doc canh bao tu Suricata eve.json (hoac Wazuh alerts.json) va chuan hoa ve mot schema chung.

Giai doan 1: doc tu file mau. Giai doan 2: doc truc tiep tu Wazuh Indexer / eve.json real-time.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from al.engines.alert.labeling import classify_signature, zone_of

ALERT_COLS = ["alert_uid", "ts", "source", "severity", "signature", "signature_id",
              "category", "proto", "app_proto", "src_ip", "src_port", "dst_ip", "dst_port",
              "http_method", "http_status", "has_http"]


def parse_eve(path: Path, source: str = "SURICATA", max_rows: int | None = None) -> pd.DataFrame:
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if o.get("event_type") != "alert":
                continue
            a = o.get("alert", {})
            http = o.get("http", {}) or {}
            rows.append({
                "alert_uid": f"{o.get('flow_id','')}-{o.get('timestamp','')}",
                "ts": o.get("timestamp"),
                "source": source,
                "severity": a.get("severity"),
                "signature": a.get("signature"),
                "signature_id": f"{a.get('gid','')}:{a.get('signature_id','')}",
                "category": a.get("category") or "",
                "proto": o.get("proto"),
                "app_proto": o.get("app_proto"),
                "src_ip": o.get("src_ip"), "src_port": o.get("src_port"),
                "dst_ip": o.get("dest_ip"), "dst_port": o.get("dest_port"),
                "http_method": http.get("http_method"),
                "http_status": http.get("status"),
                "has_http": 1 if http else 0,
            })
            if max_rows and len(rows) >= max_rows:
                break
    df = pd.DataFrame(rows, columns=ALERT_COLS)
    df["ts"] = pd.to_datetime(df["ts"], errors="coerce", utc=True)
    return df


def enrich(df: pd.DataFrame) -> pd.DataFrame:
    """Them vung mang, muc quan trong, cac co signature."""
    df = df.copy()
    zdst = df["dst_ip"].map(lambda ip: zone_of(ip))
    zsrc = df["src_ip"].map(lambda ip: zone_of(ip))
    df["dst_zone"] = zdst.map(lambda z: z[0])
    df["dst_crit"] = zdst.map(lambda z: z[1])
    df["src_zone"] = zsrc.map(lambda z: z[0])
    df["src_crit"] = zsrc.map(lambda z: z[1])
    flags = df.apply(lambda r: classify_signature(r["signature"] or "", r["category"] or ""), axis=1)
    for k in ["is_sqli", "is_exploit", "is_traversal", "is_scan", "is_recon", "is_dos",
              "is_brute", "is_webattack", "is_stream_noise"]:
        df[k] = flags.map(lambda d, k=k: int(d[k]))
    return df
