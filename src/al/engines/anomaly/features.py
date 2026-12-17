"""Chuan hoa ten cot va tien xu ly flow - DUNG CHUNG cho train va inference.

CICIDS2017 (MachineLearningCSV) dung ten cot cua CICFlowMeter V3, vi du " Total Fwd Packets".
CICFlowMeter V4 (Java) va ban Python dung ten viet tat, vi du "Tot Fwd Pkts" / "tot_fwd_pkts".
Moi ten deu duoc dua ve MOT ten chuan (ten V3 dang snake_case) truoc khi vao model.
"""
from __future__ import annotations

import re

import numpy as np
import pandas as pd

LABEL_COL = "label"
META_COLS = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp"]
# Cot dinh danh, khong dung lam feature (port la "ten dich vu", khong phai dai luong)
EXCLUDE = {"destination_port", "dst_port", "src_port", "protocol", "fwd_header_length_1", "flow_id"}

# Ten V4 / Python cicflowmeter (da chuan hoa) -> ten chuan V3
ALIASES = {
    "source_ip": "src_ip", "destination_ip": "dst_ip", "source_port": "src_port",
    "tot_fwd_pkts": "total_fwd_packets", "tot_bwd_pkts": "total_backward_packets",
    "totlen_fwd_pkts": "total_length_of_fwd_packets", "totlen_bwd_pkts": "total_length_of_bwd_packets",
    "flow_byts_s": "flow_bytes_s", "flow_pkts_s": "flow_packets_s",
    "fwd_iat_tot": "fwd_iat_total", "bwd_iat_tot": "bwd_iat_total",
    "fwd_header_len": "fwd_header_length", "bwd_header_len": "bwd_header_length",
    "fwd_pkts_s": "fwd_packets_s", "bwd_pkts_s": "bwd_packets_s",
    "pkt_len_min": "min_packet_length", "pkt_len_max": "max_packet_length",
    "pkt_len_mean": "packet_length_mean", "pkt_len_std": "packet_length_std",
    "pkt_len_var": "packet_length_variance",
    "fin_flag_cnt": "fin_flag_count", "syn_flag_cnt": "syn_flag_count", "rst_flag_cnt": "rst_flag_count",
    "psh_flag_cnt": "psh_flag_count", "ack_flag_cnt": "ack_flag_count", "urg_flag_cnt": "urg_flag_count",
    "ece_flag_cnt": "ece_flag_count", "cwr_flag_count": "cwe_flag_count", "cwe_flag_cnt": "cwe_flag_count",
    "pkt_size_avg": "average_packet_size",
    "fwd_seg_size_avg": "avg_fwd_segment_size", "bwd_seg_size_avg": "avg_bwd_segment_size",
    "fwd_byts_b_avg": "fwd_avg_bytes_bulk", "fwd_pkts_b_avg": "fwd_avg_packets_bulk",
    "fwd_blk_rate_avg": "fwd_avg_bulk_rate", "bwd_byts_b_avg": "bwd_avg_bytes_bulk",
    "bwd_pkts_b_avg": "bwd_avg_packets_bulk", "bwd_blk_rate_avg": "bwd_avg_bulk_rate",
    "subflow_fwd_pkts": "subflow_fwd_packets", "subflow_fwd_byts": "subflow_fwd_bytes",
    "subflow_bwd_pkts": "subflow_bwd_packets", "subflow_bwd_byts": "subflow_bwd_bytes",
    "init_fwd_win_byts": "init_win_bytes_forward", "init_bwd_win_byts": "init_win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd", "fwd_seg_size_min": "min_seg_size_forward",
}
for _p in ("fwd", "bwd"):
    for _s in ("max", "min", "mean", "std"):
        ALIASES[f"{_p}_pkt_len_{_s}"] = f"{_p}_packet_length_{_s}"


def norm_name(col: str) -> str:
    s = re.sub(r"[^0-9a-zA-Z]+", "_", str(col).strip().lower()).strip("_")
    return ALIASES.get(s, s)


def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.rename(columns={c: norm_name(c) for c in df.columns})
    df = df.loc[:, ~df.columns.duplicated()]       # bo cot trung (vd Fwd Header Length lap lai)
    if "destination_port" in df.columns and "dst_port" not in df.columns:
        df = df.rename(columns={"destination_port": "dst_port"})
    return df


def normalize_label(v) -> str:
    """'Web Attack \x96 Brute Force' (Windows-1252) -> 'Web Attack - Brute Force'"""
    return re.sub(r"\s*[^\x20-\x7e]+\s*", " - ", str(v)).strip()


class FlowPreprocessor:
    """inf/NaN -> 0, am -> 0, log1p, chuan hoa (mean/std hoc tu traffic BENIGN luc train).
    Luu cung model (joblib) -> inference dung y het."""

    def __init__(self, features: list[str]):
        self.features = list(features)
        self.mean_: np.ndarray | None = None
        self.std_: np.ndarray | None = None
        self.q01_ = self.q99_ = None     # de kiem tra do lech du lieu lab

    def _raw(self, df: pd.DataFrame) -> np.ndarray:
        missing = [f for f in self.features if f not in df.columns]
        if missing:
            raise ValueError(f"Thieu {len(missing)} cot feature: {missing[:8]}...")
        x = np.array(df[self.features].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float64), copy=True)
        x[~np.isfinite(x)] = 0.0
        return np.clip(x, 0.0, None)

    def fit(self, df: pd.DataFrame) -> "FlowPreprocessor":
        raw = self._raw(df)
        self.q01_, self.q99_ = np.quantile(raw, 0.01, axis=0), np.quantile(raw, 0.99, axis=0)
        z = np.log1p(raw)
        self.mean_, self.std_ = z.mean(axis=0), z.std(axis=0)
        self.std_[self.std_ < 1e-6] = 1.0
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        z = (np.log1p(self._raw(df)) - self.mean_) / self.std_
        return np.clip(z, -10, 10).astype(np.float32)

    def drift_report(self, df: pd.DataFrame) -> pd.DataFrame:
        """Ti le gia tri nam ngoai khoang [p1, p99] cua traffic BENIGN luc train (ky vong ~2%)."""
        raw = self._raw(df)
        out = ((raw < self.q01_) | (raw > self.q99_)).mean(axis=0)
        med = np.median(raw, axis=0)
        return pd.DataFrame({"feature": self.features, "ngoai_khoang_train": out,
                             "median_lab": med}).sort_values("ngoai_khoang_train", ascending=False)
