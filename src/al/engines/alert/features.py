"""Trich dac trưng cho Module phan loai canh bao.

Dac trưng ket hop: thuoc tinh canh bao + co signature + vung mang + ngu canh (burst) +
cho san cho diem bat thuong (M1), xac suat ma doc (M3), diem TI o giai doan tich hop.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

PORT_CLASS = {80: "web", 443: "web", 8080: "web", 8443: "web",
              22: "ssh", 3306: "db", 5432: "db", 1433: "db", 1521: "db", 3389: "rdp", 53: "dns"}

SIG_FLAGS = ["is_sqli", "is_exploit", "is_traversal", "is_scan", "is_recon",
             "is_dos", "is_brute", "is_webattack", "is_stream_noise"]

FEATURE_ORDER = (
    ["severity", "dst_crit", "src_crit", "has_http", "src_burst_60s", "same_dst_burst_60s",
     "is_external_src", "anomaly_score", "malware_prob", "ti_score", "has_context"]
    + SIG_FLAGS
    + [f"proto_{p}" for p in ["TCP", "UDP", "ICMP"]]
    + [f"port_{c}" for c in ["web", "ssh", "db", "rdp", "dns", "other"]]
)


def build_features(df: pd.DataFrame, anomaly=None, malware=None, ti=None) -> pd.DataFrame:
    df = df.sort_values("ts").reset_index(drop=True).copy()

    # burst: so canh bao cung src (va cung src->dst) trong cua so 60s
    df["src_burst_60s"] = _rolling_count(df, ["src_ip"])
    df["same_dst_burst_60s"] = _rolling_count(df, ["src_ip", "dst_ip"])

    df["is_external_src"] = (df["src_zone"] == "EXTERNAL").astype(int)
    df["severity"] = pd.to_numeric(df["severity"], errors="coerce").fillna(3).astype(int)

    # ngu canh tu cac module khac (giai doan 1 chua co -> 0, co co has_context)
    df["anomaly_score"] = 0.0 if anomaly is None else anomaly
    df["malware_prob"] = 0.0 if malware is None else malware
    df["ti_score"] = 0.0 if ti is None else ti
    df["has_context"] = 0 if (anomaly is None and malware is None and ti is None) else 1

    for p in ["TCP", "UDP", "ICMP"]:
        df[f"proto_{p}"] = (df["proto"] == p).astype(int)

    pc = df["dst_port"].map(lambda x: PORT_CLASS.get(int(x), "other") if pd.notna(x) else "other")
    for c in ["web", "ssh", "db", "rdp", "dns", "other"]:
        df[f"port_{c}"] = (pc == c).astype(int)

    for k in SIG_FLAGS:
        if k not in df:
            df[k] = 0
    return df[FEATURE_ORDER].astype(float)


def _rolling_count(df: pd.DataFrame, keys: list[str], window_s: int = 60) -> pd.Series:
    """Dem so canh bao cung khoa trong window_s giay truoc do (ke ca dong hien tai)."""
    out = np.ones(len(df), dtype=float)
    ts = df["ts"].astype("int64").to_numpy() // 10**9  # giay
    from collections import defaultdict, deque
    buckets: dict = defaultdict(deque)
    key_vals = list(zip(*[df[k].astype(str).to_numpy() for k in keys], strict=False))
    for i, (k, t) in enumerate(zip(key_vals, ts, strict=False)):
        dq = buckets[k]
        dq.append(t)
        while dq and t - dq[0] > window_s:
            dq.popleft()
        out[i] = len(dq)
    return pd.Series(out, index=df.index)
