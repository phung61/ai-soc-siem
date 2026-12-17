"""Train Module 1 tren CICIDS2017 va danh gia theo tung kieu tan cong."""
from __future__ import annotations

import platform
from importlib.metadata import PackageNotFoundError, version as _pkg_version


def pkg_version(name: str) -> str:
    for n in (name, f"{name}-cpu"):
        try:
            return _pkg_version(n)
        except PackageNotFoundError:
            pass
    return "khong ro"

import joblib
import numpy as np
import pandas as pd

from al.common.config import get_settings
from al.common.db import job_run
from al.common.logging_setup import get_logger
from al.common.registry import new_version, register, version_dir, write_json
from al.engines.anomaly.dataset import load_cicids, sample_test, select_features
from al.engines.anomaly.features import LABEL_COL, FlowPreprocessor
from al.engines.anomaly.models import AnomalyDetector

log = get_logger("anomaly.train")


def _metrics(y: np.ndarray, score: np.ndarray, pred: np.ndarray, labels: np.ndarray) -> dict:
    from sklearn.metrics import (average_precision_score, f1_score, precision_score,
                                 recall_score, roc_auc_score)
    ben = y == 0
    m = {
        "rows": int(len(y)), "benign": int(ben.sum()), "attack": int((~ben).sum()),
        "roc_auc": float(roc_auc_score(y, score)),
        "pr_auc": float(average_precision_score(y, score)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "fpr": float(pred[ben].mean()),
    }
    per = {}
    for lab in sorted(set(labels[~ben])):
        mask = labels == lab
        per[lab] = {"rows": int(mask.sum()), "detection_rate": float(pred[mask].mean())}
    m["per_attack"] = per
    return m


def _plots(out, y, score, threshold_pct, per_attack):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import roc_curve

    fpr, tpr, _ = roc_curve(y, score)
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(fpr, tpr)
    ax.plot([0, 1], [0, 1], ls="--", c="gray", lw=0.8)
    ax.set_xlabel("False Positive Rate"); ax.set_ylabel("Detection rate (TPR)")
    ax.set_title("Module 1 - ROC (thu Ba -> thu Sau)")
    fig.tight_layout(); fig.savefig(out / "roc.png", dpi=120); plt.close(fig)

    items = sorted(per_attack.items(), key=lambda kv: kv[1]["detection_rate"])
    fig, ax = plt.subplots(figsize=(7, 0.35 * len(items) + 1.2))
    ax.barh([k for k, _ in items], [v["detection_rate"] for _, v in items])
    ax.set_xlim(0, 1); ax.set_xlabel(f"Ty le phat hien (nguong phan vi {threshold_pct:.2f})")
    ax.set_title("Module 1 - phat hien theo kieu tan cong")
    fig.tight_layout(); fig.savefig(out / "detection_by_attack.png", dpi=120); plt.close(fig)


def train(max_train: int = 400_000, calib_frac: float = 0.15, max_test_benign: int = 300_000,
          max_test_attack: int = 300_000, use_autoencoder: bool = True, epochs: int = 20,
          seed: int = 42, activate: bool = True) -> str:
    q = float(get_settings().get("models.anomaly.threshold_quantile", 0.99))
    with job_run("anomaly.train") as jr:
        df_mon, df_rest = load_cicids()
        ben = df_mon[df_mon[LABEL_COL] == "BENIGN"].sample(frac=1.0, random_state=seed)
        n_cal = int(len(ben) * calib_frac)
        df_cal, df_tr = ben.iloc[:n_cal], ben.iloc[n_cal:n_cal + max_train]
        df_te = sample_test(df_rest, max_test_benign, max_test_attack, seed)
        del df_mon, df_rest, ben
        log.info("Train %d | Calib %d | Test %d (benign %d, attack %d)", len(df_tr), len(df_cal), len(df_te),
                 (df_te[LABEL_COL] == "BENIGN").sum(), (df_te[LABEL_COL] != "BENIGN").sum())

        feats = select_features(df_tr)
        log.info("Dung %d feature", len(feats))
        pre = FlowPreprocessor(feats).fit(df_tr)
        x_tr, x_cal, x_te = pre.transform(df_tr), pre.transform(df_cal), pre.transform(df_te)

        det = AnomalyDetector(use_autoencoder=use_autoencoder, seed=seed).fit(
            x_tr, x_cal, epochs=epochs, threshold_q=q)
        res = det.score(x_te)
        labels = df_te[LABEL_COL].to_numpy()
        y = (labels != "BENIGN").astype(int)
        metrics = {"combined": _metrics(y, res["combined"], res["is_anomaly"].astype(int), labels)}
        # so sanh tung model rieng le (cung nguong phan vi q)
        for name in ("iforest", "autoencoder"):
            if res[name] is not None:
                p = (res[name] >= q).astype(int)
                mm = _metrics(y, res[name], p, labels)
                mm.pop("per_attack")
                metrics[name] = mm
        metrics["threshold_quantile"] = q

        version = new_version()
        out = version_dir("anomaly", version)
        out.mkdir(parents=True, exist_ok=False)
        try:
            det.save(out)
            joblib.dump(pre, out / "preprocessor.joblib")
            _plots(out, y, res["combined"], q, metrics["combined"]["per_attack"])
            meta = {
                "module": "anomaly", "version": version, "algorithm": "IsolationForest + Autoencoder",
                "dataset": "CICIDS2017 MachineLearningCSV (CICFlowMeter V3)",
                "split": "train/calib = BENIGN thu Hai; test = thu Ba-thu Sau",
                "features": feats, "n_features": len(feats), "threshold_quantile": q,
                "threshold_combined": det.threshold, "rows": {"train": len(df_tr), "calib": len(df_cal),
                                                             "test": len(df_te)},
                "libs": {k: pkg_version(k) for k in ("scikit-learn", "tensorflow", "numpy", "pandas")},
                "python": platform.python_version(),
            }
            write_json(out / "metadata.json", meta)
            write_json(out / "metrics.json", metrics)
            c = metrics["combined"]
            register("anomaly", version, f"CICIDS2017 train={len(df_tr)} test={len(df_te)}",
                     {"roc_auc": c["roc_auc"], "recall": c["recall"], "fpr": c["fpr"]}, activate=activate)
        except Exception:
            import shutil
            shutil.rmtree(out, ignore_errors=True)   # khong de lai model dang do khi loi
            raise
        jr.rows, jr.message = len(df_tr), f"{version} auc={c['roc_auc']:.4f}"
        log.info("Da luu model %s tai %s", version, out)
        return version


def per_attack_table(metrics: dict) -> pd.DataFrame:
    rows = [(k, v["rows"], v["detection_rate"]) for k, v in metrics["combined"]["per_attack"].items()]
    return pd.DataFrame(rows, columns=["kieu_tan_cong", "so_flow", "ty_le_phat_hien"]).sort_values(
        "ty_le_phat_hien", ascending=False)
