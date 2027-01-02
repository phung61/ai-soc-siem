"""Train Module 1 tren CICIDS2017: train thu Hai, chon cach gop tren thu Tu, thi tren thu Ba/Nam/Sau."""
from __future__ import annotations

import platform
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

import joblib
import pandas as pd

from al.common.config import get_settings
from al.common.db import job_run
from al.common.logging_setup import get_logger
from al.common.registry import new_version, register, version_dir, write_json
from al.engines.anomaly.dataset import load_cicids, sample_test, select_features
from al.engines.anomaly.features import LABEL_COL, FlowPreprocessor
from al.engines.anomaly.models import AnomalyDetector

log = get_logger("anomaly.train")


def pkg_version(name: str) -> str:
    for n in (name, f"{name}-cpu"):
        try:
            return _pkg_version(n)
        except PackageNotFoundError:
            pass
    return "khong ro"


def _metrics(y, score, pred, labels, with_attacks=True) -> dict:
    from sklearn.metrics import (
        average_precision_score,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    ben = y == 0
    m = {
        "rows": len(y), "benign": int(ben.sum()), "attack": int((~ben).sum()),
        "roc_auc": float(roc_auc_score(y, score)),
        "pr_auc": float(average_precision_score(y, score)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "fpr": float(pred[ben].mean()),
    }
    if with_attacks:
        m["per_attack"] = {lab: {"rows": int((labels == lab).sum()),
                                 "detection_rate": float(pred[labels == lab].mean())}
                           for lab in sorted(set(labels[~ben]))}
    return m


def _plots(out, y, test_scores: dict, chosen: str, per_attack):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import roc_curve

    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    for name, s in test_scores.items():
        fpr, tpr, _ = roc_curve(y, s)
        ax.plot(fpr, tpr, lw=2.2 if name == chosen else 1, label=name + (" (chon)" if name == chosen else ""))
    ax.plot([0, 1], [0, 1], ls="--", c="gray", lw=0.8)
    ax.set_xlabel("False Positive Rate"); ax.set_ylabel("Detection rate (TPR)")
    ax.set_title("Module 1 - ROC tren tap thi (thu Ba, Nam, Sau)"); ax.legend(loc="lower right")
    fig.tight_layout(); fig.savefig(out / "roc.png", dpi=120); plt.close(fig)

    items = sorted(per_attack.items(), key=lambda kv: kv[1]["detection_rate"])
    fig, ax = plt.subplots(figsize=(7, 0.35 * len(items) + 1.2))
    ax.barh([k for k, _ in items], [v["detection_rate"] for _, v in items])
    ax.set_xlim(0, 1); ax.set_xlabel("Ty le phat hien")
    ax.set_title(f"Module 1 ({chosen}) - phat hien theo kieu tan cong")
    fig.tight_layout(); fig.savefig(out / "detection_by_attack.png", dpi=120); plt.close(fig)


def train(max_train: int = 400_000, calib_frac: float = 0.15, max_test_benign: int = 300_000,
          max_test_attack: int = 300_000, max_val: int = 200_000, use_autoencoder: bool = True,
          epochs: int = 50, target_fpr: float | None = None, val_day: str = "Wednesday",
          force_mode: str | None = None, seed: int = 42, activate: bool = True) -> str:
    if target_fpr is None:
        target_fpr = 1 - float(get_settings().get("models.anomaly.threshold_quantile", 0.99))
    with job_run("anomaly.train") as jr:
        df_mon, df_val, df_rest = load_cicids(val_day=val_day)
        ben = df_mon[df_mon[LABEL_COL] == "BENIGN"].sample(frac=1.0, random_state=seed)
        n_cal = int(len(ben) * calib_frac)
        df_cal, df_tr = ben.iloc[:n_cal], ben.iloc[n_cal:n_cal + max_train]
        df_va = sample_test(df_val, max_val // 2, max_val // 2, seed)
        df_te = sample_test(df_rest, max_test_benign, max_test_attack, seed)
        del df_mon, df_val, df_rest, ben
        log.info("Train %d | Calib %d | Val %d (%s) | Test %d", len(df_tr), len(df_cal), len(df_va),
                 val_day, len(df_te))

        feats = select_features(df_tr)
        log.info("Dung %d feature", len(feats))
        pre = FlowPreprocessor(feats).fit(df_tr)
        x_tr, x_cal = pre.transform(df_tr), pre.transform(df_cal)
        det = AnomalyDetector(use_autoencoder=use_autoencoder, seed=seed).fit(x_tr, x_cal, epochs=epochs)
        del x_tr

        # --- chon cach gop + nguong tren ngay kiem dinh
        y_va = (df_va[LABEL_COL] != "BENIGN").to_numpy().astype(int)
        selection = det.select(det.parts(pre.transform(df_va)), y_va, target_fpr, force_mode)

        # --- thi: moi cach gop dung nguong cua chinh no (dat tren ngay kiem dinh)
        labels = df_te[LABEL_COL].to_numpy()
        y = (labels != "BENIGN").astype(int)
        parts_te = det.parts(pre.transform(df_te))
        test = {}
        test_scores = {}
        for m in det.modes:
            s = det.combine(parts_te, m)
            test_scores[m] = s
            test[m] = _metrics(y, s, (s >= selection[m]["threshold"]).astype(int), labels,
                               with_attacks=(m == det.mode))
        metrics = {"chosen_mode": det.mode, "target_fpr": target_fpr, "val_day": val_day,
                   "selection_val": selection, "test": test}

        version = new_version()
        out = version_dir("anomaly", version)
        out.mkdir(parents=True, exist_ok=False)
        try:
            det.save(out)
            joblib.dump(pre, out / "preprocessor.joblib")
            _plots(out, y, test_scores, det.mode, test[det.mode]["per_attack"])
            meta = {
                "module": "anomaly", "version": version, "algorithm": "IsolationForest + Autoencoder",
                "combine_mode": det.mode, "threshold": det.threshold, "target_fpr": target_fpr,
                "dataset": "CICIDS2017 MachineLearningCSV (CICFlowMeter V3)",
                "split": f"train/calib = BENIGN thu Hai; val = {val_day}; test = cac ngay con lai",
                "features": feats, "n_features": len(feats),
                "rows": {"train": len(df_tr), "calib": len(df_cal), "val": len(df_va), "test": len(df_te)},
                "libs": {k: pkg_version(k) for k in ("scikit-learn", "tensorflow", "numpy", "pandas")},
                "python": platform.python_version(),
            }
            write_json(out / "metadata.json", meta)
            write_json(out / "metrics.json", metrics)
            c = test[det.mode]
            register("anomaly", version, f"CICIDS2017 mode={det.mode} train={len(df_tr)} test={len(df_te)}",
                     {"roc_auc": c["roc_auc"], "recall": c["recall"], "fpr": c["fpr"], "mode": det.mode},
                     activate=activate)
        except Exception:
            import shutil
            shutil.rmtree(out, ignore_errors=True)   # khong de lai model dang do khi loi
            raise
        jr.rows, jr.message = len(df_tr), f"{version} mode={det.mode} auc={c['roc_auc']:.4f}"
        log.info("Da luu model %s tai %s", version, out)
        return version


def per_attack_table(metrics: dict) -> pd.DataFrame:
    pa = metrics["test"][metrics["chosen_mode"]]["per_attack"]
    rows = [(k, v["rows"], v["detection_rate"]) for k, v in pa.items()]
    return pd.DataFrame(rows, columns=["kieu_tan_cong", "so_flow", "ty_le_phat_hien"]).sort_values(
        "ty_le_phat_hien", ascending=False)
