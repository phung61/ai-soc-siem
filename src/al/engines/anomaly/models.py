"""Bo phat hien bat thuong: Isolation Forest + Autoencoder, chon cach gop tren ngay kiem dinh.

1. Moi model cho mot "diem tho" khac thang do -> doi thanh PHAN VI so voi traffic BENIGN
   (Monday giu lai): 0.99 = bat thuong hon 99% traffic binh thuong.
2. Cach gop (mode): iforest | autoencoder | mean | max.
3. Tren NGAY KIEM DINH (khong dung de thi): voi moi mode, dat nguong sao cho chi bao nham
   target_fpr traffic binh thuong, roi chon mode bat duoc nhieu tan cong nhat.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np

from al.common.logging_setup import get_logger

log = get_logger("anomaly.models")
_GRID = np.linspace(0, 1, 2001)
MODES = ("iforest", "autoencoder", "mean", "max")


def _calib(scores: np.ndarray) -> np.ndarray:
    return np.quantile(scores, _GRID)


def _to_pct(scores: np.ndarray, grid: np.ndarray) -> np.ndarray:
    idx = np.searchsorted(grid, scores, side="right")
    return np.clip(idx / len(grid), 0.0, 1.0)


class AnomalyDetector:
    def __init__(self, use_autoencoder: bool = True, seed: int = 42):
        self.use_ae = use_autoencoder
        self.seed = seed
        self.iforest = None
        self.ae = None
        self.grid_if = self.grid_ae = self.grid_comb = None
        self.mode = "mean"
        self.threshold = None
        self._calib_parts = None

    @property
    def modes(self) -> tuple[str, ...]:
        return MODES if self.ae is not None else ("iforest",)

    # ---------------- train
    def fit(self, x_train: np.ndarray, x_calib: np.ndarray, epochs: int = 50):
        from sklearn.ensemble import IsolationForest
        log.info("Train Isolation Forest tren %d flow BENIGN...", len(x_train))
        self.iforest = IsolationForest(n_estimators=200, max_samples=512, n_jobs=-1,
                                       random_state=self.seed).fit(x_train)
        if self.use_ae:
            self._fit_ae(x_train, x_calib, epochs)
        s_if, s_ae = self._raw_scores(x_calib)
        self.grid_if = _calib(s_if)
        self.grid_ae = _calib(s_ae) if s_ae is not None else None
        self._calib_parts = self._parts(s_if, s_ae)
        return self

    def _fit_ae(self, x_train, x_calib, epochs):
        import tensorflow as tf
        tf.random.set_seed(self.seed)
        d = x_train.shape[1]
        inp = tf.keras.Input(shape=(d,))
        h = tf.keras.layers.Dense(64, activation="relu")(inp)
        h = tf.keras.layers.Dense(32, activation="relu")(h)
        z = tf.keras.layers.Dense(16, activation="relu")(h)
        h = tf.keras.layers.Dense(32, activation="relu")(z)
        h = tf.keras.layers.Dense(64, activation="relu")(h)
        out = tf.keras.layers.Dense(d, activation="linear")(h)
        self.ae = tf.keras.Model(inp, out, name="flow_autoencoder")
        self.ae.compile(optimizer=tf.keras.optimizers.Adam(1e-3), loss="mse")
        log.info("Train Autoencoder %d-64-32-16-32-64-%d (toi da %d epoch, dung som sau 5 epoch)...",
                 d, d, epochs)
        self.ae.fit(x_train, x_train, validation_data=(x_calib, x_calib), epochs=epochs,
                    batch_size=1024, verbose=2,
                    callbacks=[tf.keras.callbacks.EarlyStopping(patience=5, restore_best_weights=True)])

    # ---------------- diem
    def _raw_scores(self, x):
        s_if = -self.iforest.score_samples(x)
        s_ae = None
        if self.ae is not None:
            rec = self.ae.predict(x, batch_size=4096, verbose=0)
            s_ae = np.mean((x - rec) ** 2, axis=1)
        return s_if, s_ae

    def _parts(self, s_if, s_ae) -> dict:
        p = {"iforest": _to_pct(s_if, self.grid_if)}
        if s_ae is not None:
            p["autoencoder"] = _to_pct(s_ae, self.grid_ae)
        return p

    @staticmethod
    def combine(parts: dict, mode: str) -> np.ndarray:
        if mode in ("iforest", "autoencoder"):
            return parts[mode]
        if mode == "mean":
            return (parts["iforest"] + parts["autoencoder"]) / 2
        if mode == "max":
            return np.maximum(parts["iforest"], parts["autoencoder"])
        raise ValueError(f"Cach gop khong hop le: {mode}")

    def parts(self, x) -> dict:
        return self._parts(*self._raw_scores(x))

    # ---------------- chon cach gop + nguong tren ngay kiem dinh
    def select(self, parts_val: dict, y_val: np.ndarray, target_fpr: float, force_mode: str | None = None):
        from sklearn.metrics import roc_auc_score
        ben = y_val == 0
        table = {}
        for m in self.modes:
            s = self.combine(parts_val, m)
            thr = float(np.quantile(s[ben], 1 - target_fpr))
            pred = s >= thr
            table[m] = {"threshold": thr, "recall": float(pred[~ben].mean()), "fpr": float(pred[ben].mean()),
                        "roc_auc": float(roc_auc_score(y_val, s))}
        best = force_mode or max(table, key=lambda k: (table[k]["recall"], table[k]["roc_auc"]))
        self.mode, self.threshold = best, table[best]["threshold"]
        self.grid_comb = _calib(self.combine(self._calib_parts, best))
        log.info("Chon cach gop '%s' (nguong %.4f)", best, self.threshold)
        return table

    def score(self, x: np.ndarray) -> dict:
        p = self.parts(x)
        comb = self.combine(p, self.mode)
        return {"score": _to_pct(comb, self.grid_comb), "combined": comb, "parts": p,
                "iforest": p["iforest"], "autoencoder": p.get("autoencoder"),
                "is_anomaly": comb >= self.threshold}

    # ---------------- luu / nap
    def save(self, d: Path):
        joblib.dump(self.iforest, d / "iforest.joblib")
        if self.ae is not None:
            self.ae.save(d / "autoencoder.keras")
        np.savez(d / "calibration.npz", grid_if=self.grid_if, grid_comb=self.grid_comb,
                 grid_ae=self.grid_ae if self.grid_ae is not None else np.array([]),
                 threshold=np.array([self.threshold]), mode=np.array([self.mode]))

    @classmethod
    def load(cls, d: Path) -> "AnomalyDetector":
        cal = np.load(d / "calibration.npz")
        m = cls(use_autoencoder=(d / "autoencoder.keras").exists())
        m.iforest = joblib.load(d / "iforest.joblib")
        if m.use_ae:
            import tensorflow as tf
            m.ae = tf.keras.models.load_model(d / "autoencoder.keras")
            m.grid_ae = cal["grid_ae"]
        m.grid_if, m.grid_comb = cal["grid_if"], cal["grid_comb"]
        m.threshold = float(cal["threshold"][0])
        m.mode = str(cal["mode"][0]) if "mode" in cal.files else "mean"   # model cu: gop trung binh
        return m
