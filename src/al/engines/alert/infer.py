"""Nap canh bao, gan nhan goi y, cham diem P1/P2/P3 va ghi vao database."""
from __future__ import annotations

from pathlib import Path

import joblib
import pandas as pd
from sqlalchemy import insert
from sqlalchemy.dialects.postgresql import insert as pg_insert

from al.common.db import alert_labels, alert_results, alerts, get_engine, job_run
from al.common.logging_setup import get_logger
from al.common.registry import active_version, read_json, version_dir
from al.engines.alert.collector import enrich, parse_eve
from al.engines.alert.features import build_features
from al.engines.alert.labeling import label_rule

log = get_logger("alert.infer")


class AlertClassifier:
    def __init__(self):
        self.version = active_version("alert")
        d = version_dir("alert", self.version)
        bundle = joblib.load(d / "model.joblib")
        self.meta = read_json(d / "metadata.json")
        self.best = bundle["best"]
        self.model = bundle["xgb"] if self.best == "xgboost" else bundle["rf"]
        self.le = bundle["label_encoder"]
        log.info("Da nap model alert %s (%s)", self.version, self.best)

    def predict(self, X):
        proba = self.model.predict_proba(X)
        idx = proba.argmax(axis=1)
        labels = self.le.inverse_transform(idx)
        return labels, proba


def ingest_and_score(eve_path: str, source: str = "SURICATA", max_rows: int | None = None) -> int:
    eng = get_engine()
    clf = AlertClassifier()
    df = enrich(parse_eve(Path(eve_path), source=source, max_rows=max_rows))
    if df.empty:
        return 0
    df["label_rule"] = df.apply(label_rule, axis=1)
    X = build_features(df)
    labels, proba = clf.predict(X)

    with job_run("alert.score") as jr:
        with eng.begin() as c:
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
            jr.rows = len(df)
    log.info("Da cham %d canh bao", len(df))
    return len(df)
