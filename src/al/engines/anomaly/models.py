"""Bo phat hien bat thuong ket hop Isolation Forest + Autoencoder.

Moi model cho mot "diem tho" khac thang do. De gop lai, diem tho duoc doi thanh
PHAN VI so voi traffic BENIGN dung de hieu chinh (calibration):
  0.99 = bat thuong hon 99% traffic binh thuong.
Diem cuoi = trung binh 2 phan vi; nguong = phan vi threshold_quantile (mac dinh 0.99, ~1% bao nham).
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np

from al.common.logging_setup import get_logger

log = get_logger("anomaly.models")
_GRID = np.linspace(0, 1, 2001)


def _calib(scores: np.ndarray) -> np.ndarray:
    return np.quantile(scores, _GRID)


def _to_pct(scores: np.ndarray, grid: np.ndarray) -> np.ndarray:
    # np.interp can x tang dan; grid la quantile nen tang (co the bang nhau) -> dung searchsorted
    idx = np.searchsorted(grid, scores, side="right")
    return np.clip(idx / len(grid), 0.0, 1.0)


class AnomalyDetector:
    def __init__(self, use_autoencoder: bool = True, seed: int = 42):
        self.use_ae = use_autoencoder
        self.seed = seed
        self.iforest = None
        self.ae = None
        self.grid_if = self.grid_ae = self.grid_comb = None
        self.threshold = None

    # ---------------- train
    def fit(self, x_train: np.ndarray, x_calib: np.ndarray, epochs: int = 20, threshold_q: float = 0.99):
        from sklearn.ensemble import IsolationForest
        log.info("Train Isolation Forest tren %d flow BENIGN...", len(x_train))
        self.iforest = IsolationForest(n_estimators=200, max_samples=512, n_jobs=-1,
                                       random_state=self.seed).fit(x_train)
        if self.use_ae:
            self._fit_ae(x_train, x_calib, epochs)
        s_if, s_ae = self._raw_scores(x_calib)
        self.grid_if = _calib(s_if)
        if s_ae is not None:
            self.grid_ae = _calib(s_ae)
        comb = self._combine(s_if, s_ae)
        self.grid_comb = _calib(comb)
        self.threshold = float(np.quantile(comb, threshold_q))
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
        log.info("Train Autoencoder %d-64-32-16-32-64-%d (toi da %d epoch)...", d, d, epochs)
        self.ae.fit(x_train, x_train, validation_data=(x_calib, x_calib), epochs=epochs,
                    batch_size=1024, verbose=2,
                    callbacks=[tf.keras.callbacks.EarlyStopping(patience=3, restore_best_weights=True)])

    # ---------------- score
    def _raw_scores(self, x):
        s_if = -self.iforest.score_samples(x)          # cang cao cang bat thuong
        s_ae = None
        if self.ae is not None:
            rec = self.ae.predict(x, batch_size=4096, verbose=0)
            s_ae = np.mean((x - rec) ** 2, axis=1)
        return s_if, s_ae

    def _combine(self, s_if, s_ae):
        p_if = _to_pct(s_if, self.grid_if)
        if s_ae is None:
            return p_if
        return (p_if + _to_pct(s_ae, self.grid_ae)) / 2

    def score(self, x: np.ndarray) -> dict:
        s_if, s_ae = self._raw_scores(x)
        p_if = _to_pct(s_if, self.grid_if)
        p_ae = _to_pct(s_ae, self.grid_ae) if s_ae is not None else None
        comb = self._combine(s_if, s_ae)
        return {"score": _to_pct(comb, self.grid_comb), "combined": comb,
                "iforest": p_if, "autoencoder": p_ae, "is_anomaly": comb >= self.threshold}

    # ---------------- luu / nap
    def save(self, d: Path):
        joblib.dump(self.iforest, d / "iforest.joblib")
        if self.ae is not None:
            self.ae.save(d / "autoencoder.keras")
        np.savez(d / "calibration.npz", grid_if=self.grid_if, grid_comb=self.grid_comb,
                 grid_ae=self.grid_ae if self.grid_ae is not None else np.array([]),
                 threshold=np.array([self.threshold]))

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
        return m
