"""Doc CICIDS2017 MachineLearningCSV.

Chia du lieu theo NGAY (giong thuc te: hoc tu luc mang binh thuong, phat hien ve sau):
  - Train  : BENIGN cua ngay thu Hai (ngay chi co traffic binh thuong)
  - Calib  : mot phan BENIGN thu Hai giu lai -> doi diem ve phan vi, early stopping Autoencoder
  - Val    : thu Tu (nhieu kieu DoS) -> chon cach gop model va nguong
  - Test   : thu Ba, thu Nam, thu Sau -> chi dung de cham diem cuoi cung
  (Thu Ba chi co brute force SSH/FTP - loai ma muc flow khong phan biet duoc -> khong hop de chon model.)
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


def load_cicids(train_day: str = "Monday", val_day: str = "Wednesday"):
    files = sorted(cicids_dir().rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"Khong co file CSV trong {cicids_dir()} (giai nen MachineLearningCSV.zip vao day)")
    parts = {"train": [], "val": [], "test": []}
    for f in files:
        df = read_flow_csv(f)
        if LABEL_COL not in df.columns:
            log.warning("Bo qua %s: khong co cot Label", f.name)
            continue
        df["day_file"] = f.name
        name = f.name.lower()
        role = "train" if train_day.lower() in name else "val" if val_day.lower() in name else "test"
        parts[role].append(df)
        log.info("Doc %-58s %8d dong -> %s", f.name, len(df), role)
    for role, lst in parts.items():
        if not lst:
            raise ValueError(f"Khong co file nao cho phan '{role}' (train={train_day}, val={val_day})")
    return tuple(pd.concat(parts[r], ignore_index=True) for r in ("train", "val", "test"))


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
