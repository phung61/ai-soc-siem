"""Train Module 2: so sanh XGBoost va Random Forest phan loai P1/P2/P3.

Nhan tu quy tac goi y (label_rule). Model KHONG dung truc tiep nhan; no hoc tu dac trưng
(dac trưng co severity/co signature nhung cung co ngu canh, vung mang, burst) de tong quat hoa.
Uu tien Recall cua P1 (khong bo sot canh bao nghiem trong) qua class_weight.
"""
from __future__ import annotations

import platform
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

import joblib
import numpy as np

from al.common.db import job_run
from al.common.logging_setup import get_logger
from al.common.registry import new_version, register, version_dir, write_json
from al.engines.alert.collector import enrich, parse_eve
from al.engines.alert.features import FEATURE_ORDER, build_features
from al.engines.alert.labeling import label_rule

log = get_logger("alert.train")
CLASSES = ["P1", "P2", "P3"]


def pkg_version(name: str) -> str:
    try:
        return _pkg_version(name)
    except PackageNotFoundError:
        return "khong ro"


def _metrics(y_true, y_pred, proba=None) -> dict:
    from sklearn.metrics import (
        classification_report,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
    )
    rep = classification_report(y_true, y_pred, labels=CLASSES, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_true, y_pred, labels=CLASSES)
    return {
        "macro_f1": float(f1_score(y_true, y_pred, labels=CLASSES, average="macro", zero_division=0)),
        "accuracy": float((np.array(y_true) == np.array(y_pred)).mean()),
        "recall_P1": float(recall_score(y_true, y_pred, labels=["P1"], average="macro", zero_division=0)),
        "precision_P1": float(precision_score(y_true, y_pred, labels=["P1"], average="macro", zero_division=0)),
        "per_class": {c: {"precision": rep[c]["precision"], "recall": rep[c]["recall"],
                          "f1": rep[c]["f1-score"], "support": int(rep[c]["support"])} for c in CLASSES},
        "confusion": {"labels": CLASSES, "matrix": cm.tolist()},
    }


def _plot_cm(out, cm, title, fname):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(3)); ax.set_xticklabels(CLASSES)
    ax.set_yticks(range(3)); ax.set_yticklabels(CLASSES)
    ax.set_xlabel("Du doan"); ax.set_ylabel("Thuc te"); ax.set_title(title)
    for i in range(3):
        for j in range(3):
            ax.text(j, i, cm[i][j], ha="center", va="center",
                    color="white" if cm[i][j] > cm.max() / 2 else "black")
    fig.tight_layout(); fig.savefig(out / fname, dpi=120); plt.close(fig)


def _plot_importance(out, names, importances, fname):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    idx = np.argsort(importances)[-15:]
    fig, ax = plt.subplots(figsize=(6, 5))
    ax.barh([names[i] for i in idx], [importances[i] for i in idx])
    ax.set_title("Module 2 - 15 dac trưng quan trong nhat (XGBoost)")
    fig.tight_layout(); fig.savefig(out / fname, dpi=120); plt.close(fig)



# Cac ho signature giu lai de test "chua tung thay" (phu ca 3 muc)
HOLDOUT_SIGS = ["SQL Injection Select Sleep", "Information Schema", "Shellshock",
                "printenv", "Nmap SYN", "ICMP PING", "APT User-Agent"]


def _generalization_eval(df, X, y, seed):
    """Train tren signature da biet, test tren signature CHUA tung thay -> do tong quat hoa thuc su."""
    import xgboost as xgb
    from sklearn.preprocessing import LabelEncoder
    from sklearn.utils.class_weight import compute_sample_weight
    sigs = df["signature"].fillna("")
    hold = sigs.apply(lambda t: any(k.lower() in t.lower() for k in HOLDOUT_SIGS)).to_numpy()
    if hold.sum() < 20 or (~hold).sum() < 100:
        return None
    le = LabelEncoder().fit(CLASSES)
    Xtr, ytr = X[~hold], le.transform(y[~hold])
    w = compute_sample_weight({le.transform(["P1"])[0]: 3.0, le.transform(["P2"])[0]: 1.5,
                               le.transform(["P3"])[0]: 1.0}, ytr)
    clf = xgb.XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8,
        colsample_bytree=0.8, objective="multi:softprob", num_class=3, eval_metric="mlogloss",
        random_state=seed, n_jobs=-1)
    clf.fit(Xtr, ytr, sample_weight=w)
    pred = le.inverse_transform(clf.predict(X[hold]))
    m = _metrics(y[hold], pred)
    m["n_holdout"] = int(hold.sum())
    m["holdout_signatures"] = sorted(sigs[hold].unique().tolist())[:12]
    return m


def train(eve_path: str, source: str = "SURICATA", test_size: float = 0.25,
          seed: int = 42, activate: bool = True) -> str:
    from pathlib import Path

    import xgboost as xgb
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import LabelEncoder

    with job_run("alert.train") as jr:
        log.info("Doc canh bao tu %s ...", eve_path)
        df = enrich(parse_eve(Path(eve_path), source=source))
        if df.empty:
            raise ValueError("Khong doc duoc canh bao nao tu file.")
        df["label"] = df.apply(label_rule, axis=1)
        dist = df["label"].value_counts().to_dict()
        log.info("Tong %d canh bao. Phan bo nhan: %s", len(df), dist)

        X = build_features(df)
        y = df["label"].to_numpy()
        le = LabelEncoder().fit(CLASSES)
        y_enc = le.transform(y)

        Xtr, Xte, ytr, _yte, _ytr_s, yte_s = train_test_split(
            X, y_enc, y, test_size=test_size, random_state=seed, stratify=y_enc)

        # class weight: uu tien P1 (khong bo sot)
        from sklearn.utils.class_weight import compute_sample_weight
        w = compute_sample_weight({le.transform(["P1"])[0]: 3.0,
                                   le.transform(["P2"])[0]: 1.5,
                                   le.transform(["P3"])[0]: 1.0}, ytr)

        log.info("Train XGBoost ...")
        xgb_clf = xgb.XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8,
            colsample_bytree=0.8, objective="multi:softprob", num_class=3,
            eval_metric="mlogloss", random_state=seed, n_jobs=-1)
        xgb_clf.fit(Xtr, ytr, sample_weight=w)
        xgb_pred = le.inverse_transform(xgb_clf.predict(Xte))
        m_xgb = _metrics(yte_s, xgb_pred)

        log.info("Train Random Forest ...")
        rf = RandomForestClassifier(n_estimators=300, max_depth=None, n_jobs=-1,
                                    class_weight={le.transform(["P1"])[0]: 3.0,
                                                  le.transform(["P2"])[0]: 1.5,
                                                  le.transform(["P3"])[0]: 1.0},
                                    random_state=seed)
        rf.fit(Xtr, ytr)
        rf_pred = le.inverse_transform(rf.predict(Xte))
        m_rf = _metrics(yte_s, rf_pred)

        log.info("Danh gia tong quat hoa (signature chua tung thay)...")
        m_gen = _generalization_eval(df, X, y, seed)

        best = "xgboost" if m_xgb["recall_P1"] >= m_rf["recall_P1"] else "random_forest"
        log.info("XGBoost macro-F1=%.4f recallP1=%.4f | RF macro-F1=%.4f recallP1=%.4f -> chon %s",
                 m_xgb["macro_f1"], m_xgb["recall_P1"], m_rf["macro_f1"], m_rf["recall_P1"], best)

        version = new_version()
        out = version_dir("alert", version)
        out.mkdir(parents=True, exist_ok=False)
        try:
            joblib.dump({"xgb": xgb_clf, "rf": rf, "label_encoder": le, "best": best,
                         "features": FEATURE_ORDER}, out / "model.joblib")
            _plot_cm(out, np.array(m_xgb["confusion"]["matrix"]), "XGBoost - Ma tran nham lan", "cm_xgb.png")
            _plot_cm(out, np.array(m_rf["confusion"]["matrix"]), "Random Forest - Ma tran nham lan", "cm_rf.png")
            _plot_importance(out, FEATURE_ORDER, xgb_clf.feature_importances_, "importance.png")
            metrics = {"best_model": best, "label_distribution": dist,
                       "xgboost": m_xgb, "random_forest": m_rf, "generalization": m_gen,
                       "n_total": len(df), "n_test": len(yte_s)}
            meta = {"module": "alert", "version": version, "algorithms": ["XGBoost", "RandomForest"],
                    "best_model": best, "classes": CLASSES, "n_features": len(FEATURE_ORDER),
                    "features": FEATURE_ORDER, "label_source": "label_rule (quy tac goi y, analyst duyet label_final)",
                    "dataset": f"{source} eve.json, {len(df)} canh bao",
                    "libs": {k: pkg_version(k) for k in ("xgboost", "scikit-learn", "numpy", "pandas")},
                    "python": platform.python_version()}
            write_json(out / "metadata.json", meta)
            write_json(out / "metrics.json", metrics)
            m_best = m_xgb if best == "xgboost" else m_rf
            register("alert", version, meta["dataset"],
                     {"macro_f1": m_best["macro_f1"], "recall_P1": m_best["recall_P1"], "model": best},
                     activate=activate)
        except Exception:
            import shutil
            shutil.rmtree(out, ignore_errors=True)
            raise
        jr.rows = len(df)
        jr.message = f"{version} best={best} f1={m_best['macro_f1']:.4f}"
        log.info("Da luu model %s tai %s", version, out)
        return version
