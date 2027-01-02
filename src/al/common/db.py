"""Ket noi PostgreSQL va schema dung chung cho 3 module.

Luong du lieu:
  flows  -> anomaly_results            (Module 1)
  files  -> malware_results            (Module 3)
  alerts -> alert_labels, alert_results (Module 2, dung ket qua Module 1 & 3 lam ngu canh)
Moi bang du lieu deu co cot `source` de phan biet CICIDS2017 / EMBER / LAB / SURICATA / WAZUH / DEMO.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
from functools import lru_cache

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    insert,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Engine

from al.common.config import get_settings

JSONType = JSON().with_variant(JSONB(), "postgresql")
metadata = MetaData()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _source_col() -> Column:
    return Column("source", String(16), nullable=False)


def _source_check(table: str) -> CheckConstraint:
    allowed = ",".join(f"'{s}'" for s in get_settings().sources)
    return CheckConstraint(f"source IN ({allowed})", name=f"ck_{table}_source")


def _ts(name: str, **kw) -> Column:
    return Column(name, DateTime(timezone=True), **kw)


# ----------------------------- Module 1: Anomaly -----------------------------
flows = Table(
    "flows", metadata,
    Column("id", BigInteger, primary_key=True),
    _source_col(),
    _ts("ingested_at", nullable=False, default=utcnow),
    _ts("flow_ts"),
    Column("src_ip", String(45)), Column("src_port", Integer),
    Column("dst_ip", String(45)), Column("dst_port", Integer),
    Column("protocol", Integer),
    Column("features", JSONType, nullable=False),
    Column("label", String(64)),                 # nhan goc neu co (de danh gia)
    Column("file_name", String(255)),            # file CSV nguon
    Column("processed", Boolean, nullable=False, default=False),
    _source_check("flows"),
    Index("ix_flows_processed", "processed"),
    Index("ix_flows_ts", "flow_ts"),
)

anomaly_results = Table(
    "anomaly_results", metadata,
    Column("id", BigInteger, primary_key=True),
    Column("flow_id", BigInteger, ForeignKey("flows.id", ondelete="CASCADE"), nullable=False),
    _source_col(),
    _ts("created_at", nullable=False, default=utcnow),
    Column("score", Float, nullable=False),      # 0..1, cang cao cang bat thuong
    Column("iforest_score", Float),
    Column("ae_score", Float),
    Column("is_anomaly", Boolean, nullable=False),
    Column("model_version", String(32), nullable=False),
    _source_check("anomaly_results"),
    Index("ix_anom_created", "created_at"),
)

# ----------------------------- Module 3: Malware -----------------------------
files = Table(
    "files", metadata,
    Column("id", BigInteger, primary_key=True),
    _source_col(),
    Column("sha256", String(64), nullable=False, unique=True),
    Column("file_name", String(255)),
    Column("host", String(255)),                 # agent/may phat hien file
    Column("orig_path", Text),                   # duong dan goc tren endpoint
    Column("size_bytes", BigInteger),
    Column("file_type", String(32)),             # PE / NOT_PE / ...
    Column("stored_path", Text),                 # vi tri trong data/quarantine
    Column("status", String(16), nullable=False, default="pending"),  # pending/done/unsupported/error
    _ts("first_seen", nullable=False, default=utcnow),
    _ts("updated_at", nullable=False, default=utcnow),
    _source_check("files"),
    Index("ix_files_status", "status"),
)

malware_results = Table(
    "malware_results", metadata,
    Column("id", BigInteger, primary_key=True),
    Column("file_id", BigInteger, ForeignKey("files.id", ondelete="CASCADE"), nullable=False),
    Column("sha256", String(64), nullable=False),
    _ts("created_at", nullable=False, default=utcnow),
    Column("probability", Float, nullable=False),
    Column("verdict", String(16), nullable=False),   # malicious / benign
    Column("model_version", String(32), nullable=False),
    Column("details", JSONType),
    Index("ix_mal_sha256", "sha256"),
)

# ----------------------------- Module 2: Alert -------------------------------
alerts = Table(
    "alerts", metadata,
    Column("id", BigInteger, primary_key=True),
    _source_col(),
    _ts("ingested_at", nullable=False, default=utcnow),
    Column("alert_uid", String(128), nullable=False, unique=True),   # id alert cua Wazuh
    _ts("alert_ts"),
    Column("agent_id", String(16)), Column("agent_name", String(128)), Column("agent_ip", String(45)),
    Column("rule_id", String(16)), Column("rule_level", Integer),
    Column("rule_description", Text),
    Column("rule_groups", JSONType),
    Column("mitre_tactics", JSONType), Column("mitre_techniques", JSONType),
    Column("src_ip", String(45)), Column("dst_ip", String(45)), Column("dst_port", Integer),
    Column("suricata_severity", Integer),
    Column("sha256", String(64)),
    Column("raw", JSONType, nullable=False),
    Column("processed", Boolean, nullable=False, default=False),
    _source_check("alerts"),
    Index("ix_alerts_processed", "processed"),
    Index("ix_alerts_ts", "alert_ts"),
)

alert_labels = Table(
    "alert_labels", metadata,
    Column("alert_id", BigInteger, ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("label_rule", String(2)),             # P1/P2/P3 do quy tac goi y
    Column("label_final", String(2)),            # P1/P2/P3 do analyst duyet
    Column("reviewer", String(64)),
    _ts("reviewed_at"),
    Column("note", Text),
    CheckConstraint("label_rule IN ('P1','P2','P3')", name="ck_label_rule"),
    CheckConstraint("label_final IS NULL OR label_final IN ('P1','P2','P3')", name="ck_label_final"),
)

alert_results = Table(
    "alert_results", metadata,
    Column("id", BigInteger, primary_key=True),
    Column("alert_id", BigInteger, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False),
    _ts("created_at", nullable=False, default=utcnow),
    Column("priority", String(2), nullable=False),
    Column("proba", JSONType),                   # {"P1":..,"P2":..,"P3":..}
    Column("anomaly_score", Float), Column("malware_prob", Float), Column("ti_score", Float),
    Column("method", String(16), nullable=False),    # model / rules
    Column("model_version", String(32)),
    Index("ix_alert_res_alert", "alert_id"),
)

ti_cache = Table(
    "ti_cache", metadata,
    Column("indicator", String(255), primary_key=True),
    Column("ind_type", String(16), primary_key=True),   # ip / sha256 / domain
    Column("score", Float),                              # 0..1
    Column("provider", String(32), nullable=False),
    Column("details", JSONType),
    _ts("fetched_at", nullable=False, default=utcnow),
)

# ----------------------------- He thong --------------------------------------
model_registry = Table(
    "model_registry", metadata,
    Column("id", Integer, primary_key=True),
    Column("module", String(16), nullable=False),   # anomaly / alert / malware
    Column("version", String(32), nullable=False),
    Column("path", Text, nullable=False),
    _ts("trained_at", nullable=False, default=utcnow),
    Column("dataset", Text),
    Column("metrics", JSONType),
    Column("is_active", Boolean, nullable=False, default=False),
    UniqueConstraint("module", "version", name="uq_model_version"),
)

job_runs = Table(
    "job_runs", metadata,
    Column("id", BigInteger, primary_key=True),
    Column("job", String(64), nullable=False),
    _ts("started_at", nullable=False, default=utcnow),
    _ts("finished_at"),
    Column("status", String(16), nullable=False, default="running"),  # running/ok/error
    Column("rows", Integer),
    Column("message", Text),
    Index("ix_job_runs_job", "job", "started_at"),
)

collector_state = Table(
    "collector_state", metadata,
    Column("name", String(64), primary_key=True),
    Column("value", Text),
    _ts("updated_at", nullable=False, default=utcnow),
)


# ----------------------------- Helpers ---------------------------------------
@lru_cache(maxsize=1)
def get_engine() -> Engine:
    return create_engine(get_settings().db_url, pool_pre_ping=True, future=True)


def init_db() -> list[str]:
    """Tao cac bang con thieu (an toan khi chay lai nhieu lan)."""
    eng = get_engine()
    metadata.create_all(eng)
    return sorted(metadata.tables)


class JobRun:
    """Ghi lai moi lan chay job vao bang job_runs (dung trong `with job_run(...)`)."""

    def __init__(self):
        self.rows = 0
        self.message = ""


@contextlib.contextmanager
def job_run(name: str):
    eng = get_engine()
    with eng.begin() as c:
        run_id = c.execute(insert(job_runs).values(job=name).returning(job_runs.c.id)).scalar_one()
    jr = JobRun()
    status = "ok"
    try:
        yield jr
    except Exception as e:
        status, jr.message = "error", f"{type(e).__name__}: {e}"[:2000]
        raise
    finally:
        with eng.begin() as c:
            c.execute(update(job_runs).where(job_runs.c.id == run_id).values(
                finished_at=utcnow(), status=status, rows=jr.rows, message=jr.message or None))
