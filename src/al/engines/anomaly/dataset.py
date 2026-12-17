"""Doc CICIDS2017 MachineLearningCSV.

Chia du lieu theo NGAY (giong thuc te: hoc tu luc mang binh thuong, phat hien ve sau):
  - Train  : BENIGN cua ngay thu Hai (ngay chi co traffic binh thuong)
  - Calib  : mot phan BENIGN thu Hai giu lai -> dat nguong, early stopping Autoencoder
  - Test   : thu Ba -> thu Sau (BENIGN + cac kieu tan cong)
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from al.common.config import get_settings
from al.common.logging_setup import get_logger
from al.engines.anomaly.features import LABEL_COL, normalize_columns, normalize_label

log = get_logger("anomaly.dataset")


def cicids_dir() -> Path:
    return get_settings().path("raw") / "cicids2017"


def read_flow_csv(path: Path) -> pd.DataFrame:
    # latin-1 doc duoc moi byte -> khong mat dong "Web Attack" (nhan ghi bang Windows-1252)
    df = pd.read_csv(path, encoding="latin-1", low_memory=False)
    df = normalize_columns(df)
    if LABEL_COL in df.columns:
        df[LABEL_COL] = df[LABEL_COL].map(normalize_label)
    return df


def load_cicids(train_day: str = "Monday") -> tuple[pd.DataFrame, pd.DataFrame]:
    files = sorted(cicids_dir().rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"Khong co file CSV trong {cicids_dir()} (giai nen MachineLearningCSV.zip vao day)")
    train_parts, test_parts = [], []
    for f in files:
        df = read_flow_csv(f)
        if LABEL_COL not in df.columns:
            log.warning("Bo qua %s: khong co cot Label", f.name)
            continue
        df["day_file"] = f.name
        (train_parts if train_day.lower() in f.name.lower() else test_parts).append(df)
        log.info("Doc %-55s %8d dong", f.name, len(df))
    if not train_parts or not test_parts:
        raise ValueError(f"Can ca file ngay '{train_day}' (train) va cac ngay khac (test)")
    return pd.concat(train_parts, ignore_index=True), pd.concat(test_parts, ignore_index=True)


def select_features(df: pd.DataFrame) -> list[str]:
    from al.engines.anomaly.features import EXCLUDE, META_COLS
    skip = EXCLUDE | set(META_COLS) | {LABEL_COL, "day_file"}
    feats = []
    for c in df.columns:
        if c in skip:
            continue
        col = pd.to_numeric(df[c], errors="coerce").replace([np.inf, -np.inf], np.nan)
        if col.notna().mean() > 0.99 and col.nunique(dropna=True) > 1:   # bo cot hang so
            feats.append(c)
    return feats


def sample_test(df: pd.DataFrame, max_benign: int, max_attack: int, seed: int) -> pd.DataFrame:
    ben = df[df[LABEL_COL] == "BENIGN"]
    att = df[df[LABEL_COL] != "BENIGN"]
    ben = ben.sample(min(len(ben), max_benign), random_state=seed)
    if len(att) > max_attack:   # giu ty le giua cac kieu tan cong, nhung giu toan bo kieu hiem
        frac = max_attack / len(att)
        parts = []
        for _, g in att.groupby(LABEL_COL):          # khong dung apply: pandas 3 lam mat cot nhom
            parts.append(g if len(g) < 2000 else g.sample(max(2000, int(len(g) * frac)), random_state=seed))
        att = pd.concat(parts)
    return pd.concat([ben, att], ignore_index=True)
