"""Nap flow tu CSV cua CICFlowMeter vao DB va cham diem bat thuong.

Giai doan 1: dat file CSV vao data/incoming/flows/ (hoac chi duong dan) -> `al anomaly ingest`.
Giai doan 2: sensor IDS_Suricata ghi pcap -> CICFlowMeter -> CSV -> cung luong nay.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sqlalchemy import select, update

from al.common.config import get_settings
from al.common.db import anomaly_results, flows, get_engine, job_run
from al.common.logging_setup import get_logger
from al.common.registry import active_version, read_json, version_dir
from al.engines.anomaly.dataset import read_flow_csv
from al.engines.anomaly.features import LABEL_COL

log = get_logger("anomaly.infer")


def _load():
    from al.engines.anomaly.models import AnomalyDetector
    v = active_version("anomaly")
    d = version_dir("anomaly", v)
    return v, joblib.load(d / "preprocessor.joblib"), AnomalyDetector.load(d), read_json(d / "metadata.json")


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def ingest_csv(paths: list[Path], source: str, move_done: bool = False) -> int:
    s = get_settings()
    if source not in s.sources:
        raise ValueError(f"Nguon '{source}' khong hop le, chon trong {s.sources}")
    v = active_version("anomaly")
    feats = read_json(version_dir("anomaly", v) / "metadata.json")["features"]
    files = []
    for p in paths:
        files += sorted(p.glob("*.csv")) if p.is_dir() else [p]
    total = 0
    with job_run("anomaly.ingest") as jr:
        for f in files:
            df = read_flow_csv(f)
            miss = [c for c in feats if c not in df.columns]
            if miss:
                log.error("%s thieu %d cot feature (vd %s) -> bo qua", f.name, len(miss), miss[:5])
                continue
            ts = pd.to_datetime(df["timestamp"], errors="coerce", dayfirst=True) if "timestamp" in df else None
            fvals = df[feats].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
            n = len(df)
            def col(name):
                return df[name].tolist() if name in df.columns else [None] * n
            tss = [None] * n if ts is None else [None if pd.isna(t) else t.to_pydatetime() for t in ts]
            feat_recs = [{k: (None if pd.isna(x) else float(x)) for k, x in rec.items()}
                         for rec in fvals.to_dict("records")]
            rows = [{"source": source, "flow_ts": t, "src_ip": si, "dst_ip": di,
                     "src_port": _int(sp), "dst_port": _int(dp), "protocol": _int(pr),
                     "features": fr, "label": lb, "file_name": f.name}
                    for t, si, di, sp, dp, pr, fr, lb in zip(
                        tss, col("src_ip"), col("dst_ip"), col("src_port"), col("dst_port"),
                        col("protocol"), feat_recs, col(LABEL_COL), strict=False)]
            with get_engine().begin() as c:
                for k in range(0, len(rows), 2000):
                    c.execute(flows.insert(), rows[k:k + 2000])
            total += len(rows)
            log.info("Nap %d flow tu %s (nguon %s)", len(rows), f.name, source)
            if move_done:
                f.rename(f.with_suffix(".csv.done"))
        jr.rows = total
    return total


def _f(features, *names, default=0.0):
    """Lay 1 dac trung so tu dict features (thu nhieu ten, an toan None)."""
    for n in names:
        val = features.get(n) if features else None
        if val is not None:
            try:
                return float(val)
            except (TypeError, ValueError):
                pass
    return default


# Cong dich vu thuong bi brute-force
_SVC_PORTS = {21, 22, 23, 25, 110, 139, 143, 445, 1433, 3306, 3389, 5432, 80, 443, 8080}


def classify_anomaly(features, dst_port, proto):
    """Luat nhe lam giau (enrichment): anh xa hinh dang luong bat thuong -> ky thuat MITRE kha di.

    Module 1 la bo phat hien bat thuong hoc khong giam sat, chi noi 'la/khong la'; ham nay
    KHONG phai mo hinh phan loai, ma la luat heuristic giup phan tich vien doc nhanh 'kieu' bat thuong.
    Tra ve (tieu_de, mitre, huong_xu_ly).
    """
    pkts_s = _f(features, "flow_packets_s", "flow_pkts_s")
    syn = _f(features, "syn_flag_count")
    fwd = _f(features, "total_fwd_packets", "total_fwd_packet")
    bwd = _f(features, "total_backward_packets", "total_bwd_packets")
    dport = int(dst_port or 0)
    total_pkts = fwd + bwd

    # 1) DoS / Flood: toc do goi rat cao, hoac SYN nhieu ma gan nhu khong co goi ve (SYN flood)
    if pkts_s >= 1000 or (syn >= 50 and bwd <= 2):
        return ("Nghi DoS / Flood", "TA0040 Impact - T1498 Network DoS",
                "Chan/han luu luong nguon; kiem tra tai dich va rule chong flood.")
    # 2) Quet cong / do tham: luong rat ngan, it goi, gan nhu khong phan hoi
    if total_pkts <= 4 and bwd <= 1:
        return ("Nghi quet cong / do tham", "TA0043 Reconnaissance - T1046 Service Scanning",
                "Doi chieu IDS; theo doi nguon co quet dai cong/dai IP khong.")
    # 3) Brute-force dich vu: nhieu goi toi cong dich vu quen thuoc
    if dport in _SVC_PORTS and fwd >= 6:
        return ("Nghi brute-force dich vu", "TA0006 Credential Access - T1110 Brute Force",
                "Kiem tra log dang nhap dich; bat gioi han dang nhap/khoa tam/CAPTCHA.")
    # 4) Khong phan loai duoc bang luat
    return ("Luu luong bat thuong (chua phan loai ky thuat)", "T1046 / T1498 (ung vien)",
            "Co lap/dieu tra luong; doi chieu IDS va lich su ket noi.")


# Tai san noi bo duoc bao ve (nan nhan). Dung de khu nhieu: khong coi may bi tan cong
# la "nguon" khi no chi dang phan hoi lai (flow chieu ve). Co the ghi de qua settings.
_PROTECTED_ASSETS = {
    "192.168.30.100", "192.168.10.10", "192.168.10.20", "192.168.10.5", "192.168.10.6",
}


def _is_protected(ip) -> bool:
    return str(ip) in _PROTECTED_ASSETS


def run(batch: int = 5000) -> int:
    """Cham diem cac flow chua xu ly trong DB."""
    eng = get_engine()
    with eng.connect() as c:
        if c.execute(select(flows.c.id).where(flows.c.processed.is_(False)).limit(1)).first() is None:
            return 0
    v, pre, det, meta = _load()
    feats = meta["features"]
    done = 0
    with job_run("anomaly.run") as jr:
        while True:
            with eng.connect() as c:
                rs = c.execute(select(flows.c.id, flows.c.source, flows.c.features,
                                      flows.c.src_ip, flows.c.dst_ip, flows.c.dst_port, flows.c.protocol)
                               .where(flows.c.processed.is_(False)).order_by(flows.c.id).limit(batch)).all()
            if not rs:
                break
            df = pd.DataFrame([r.features for r in rs]).reindex(columns=feats)
            res = det.score(pre.transform(df))
            out = [{"flow_id": r.id, "source": r.source, "score": float(res["score"][i]),
                    "iforest_score": float(res["iforest"][i]),
                    "ae_score": None if res["autoencoder"] is None else float(res["autoencoder"][i]),
                    "is_anomaly": bool(res["is_anomaly"][i]), "model_version": v}
                   for i, r in enumerate(rs)]
            with eng.begin() as c:
                c.execute(anomaly_results.insert(), out)
                c.execute(update(flows).where(flows.c.id.in_([r.id for r in rs])).values(processed=True))
            done += len(rs)
            log.info("Da cham %d flow (%d bat thuong trong lo nay)", done, int(res["is_anomaly"].sum()))
            # Module 1 -> luong canh bao: gui Telegram cac flow bat thuong
            try:
                from al.common.notify import get_notifier
                nt = get_notifier()
                proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}
                # Gom luong bat thuong theo CAP IP khong huong; chon chieu tan cong
                # (src khong phai tai san noi bo) de khong bao nhan nhau nhu "nguon quet".
                reps: dict = {}
                for i, r in enumerate(rs):
                    if not bool(res["is_anomaly"][i]):
                        continue
                    a, b = r.src_ip or "-", r.dst_ip or "-"
                    pair = tuple(sorted((a, b)))
                    attack_dir = 0 if _is_protected(a) else 1  # src ngoai = huong tan cong
                    sc = float(res["score"][i])
                    cur = reps.get(pair)
                    if cur is None or attack_dir > cur[0] or (attack_dir == cur[0] and sc > cur[1]):
                        reps[pair] = (attack_dir, sc, i, r)
                for _, sc, i, r in reps.values():
                    prio = "P1" if sc >= 0.9 else "P2"
                    title, mitre, handling = classify_anomaly(r.features or {}, r.dst_port, r.protocol)
                    nt.notify_event(
                        module="Module 1 · Anomaly Detection", priority=prio,
                        title=title, mitre=mitre,
                        fields=[("Nguon", r.src_ip or "-"),
                                ("Dich", f"{r.dst_ip or '-'}:{r.dst_port or '-'}"),
                                ("Giao thuc", proto_name.get(r.protocol, r.protocol or "-")),
                                ("Diem BT", f"{sc:.0%}")],
                        conf=sc,
                        handling=handling,
                        cooldown_key=("anomaly", pair[0], pair[1], title))
            except Exception as e:
                log.warning("Khong gui duoc canh bao anomaly: %s", e)
        jr.rows = done
    return done


def check_drift(path: Path) -> pd.DataFrame:
    """So sanh CSV lab voi traffic BENIGN luc train (canh bao lech CICFlowMeter / don vi)."""
    _, pre, _, _ = _load()
    return pre.drift_report(read_flow_csv(path))
