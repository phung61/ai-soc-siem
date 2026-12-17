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
            col = lambda name: df[name].tolist() if name in df.columns else [None] * n
            tss = [None] * n if ts is None else [None if pd.isna(t) else t.to_pydatetime() for t in ts]
            feat_recs = [{k: (None if pd.isna(x) else float(x)) for k, x in rec.items()}
                         for rec in fvals.to_dict("records")]
            rows = [{"source": source, "flow_ts": t, "src_ip": si, "dst_ip": di,
                     "src_port": _int(sp), "dst_port": _int(dp), "protocol": _int(pr),
                     "features": fr, "label": lb, "file_name": f.name}
                    for t, si, di, sp, dp, pr, fr, lb in zip(
                        tss, col("src_ip"), col("dst_ip"), col("src_port"), col("dst_port"),
                        col("protocol"), feat_recs, col(LABEL_COL))]
            with get_engine().begin() as c:
                for k in range(0, len(rows), 2000):
                    c.execute(flows.insert(), rows[k:k + 2000])
            total += len(rows)
            log.info("Nap %d flow tu %s (nguon %s)", len(rows), f.name, source)
            if move_done:
                f.rename(f.with_suffix(".csv.done"))
        jr.rows = total
    return total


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
                rs = c.execute(select(flows.c.id, flows.c.source, flows.c.features)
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
        jr.rows = done
    return done


def check_drift(path: Path) -> pd.DataFrame:
    """So sanh CSV lab voi traffic BENIGN luc train (canh bao lech CICFlowMeter / don vi)."""
    _, pre, _, _ = _load()
    return pre.drift_report(read_flow_csv(path))
