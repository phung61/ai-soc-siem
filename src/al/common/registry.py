"""Quan ly phien ban model: models/<module>/<version>/ + bang model_registry.

- Moi lan train tao mot thu muc version moi (vYYYYMMDD-HHMMSS), khong ghi de ban cu.
- File models/<module>/ACTIVE chua version dang dung -> doc duoc ca khi DB loi.
- settings.yaml: models.<module>.active = latest (dung ACTIVE) hoac mot version cu the.
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from sqlalchemy import select, update

from al.common.config import get_settings
from al.common.db import get_engine, model_registry, utcnow

MODULES = ("anomaly", "alert", "malware")


def new_version() -> str:
    return datetime.now().strftime("v%Y%m%d-%H%M%S")


def module_dir(module: str) -> Path:
    if module not in MODULES:
        raise ValueError(f"Module khong hop le: {module}")
    return get_settings().path("models") / module


def version_dir(module: str, version: str) -> Path:
    return module_dir(module) / version


def write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def register(module: str, version: str, dataset: str, metrics: dict, activate: bool = True) -> None:
    path = version_dir(module, version)
    with get_engine().begin() as c:
        c.execute(model_registry.insert().values(
            module=module, version=version, path=str(path), trained_at=utcnow(),
            dataset=dataset, metrics=metrics, is_active=False))
    if activate:
        set_active(module, version)


def set_active(module: str, version: str) -> None:
    path = version_dir(module, version)
    if not path.is_dir():
        raise FileNotFoundError(f"Khong co model {module}/{version} tai {path}")
    with get_engine().begin() as c:
        c.execute(update(model_registry).where(model_registry.c.module == module).values(is_active=False))
        c.execute(update(model_registry).where(
            (model_registry.c.module == module) & (model_registry.c.version == version)).values(is_active=True))
    (module_dir(module) / "ACTIVE").write_text(version + "\n", encoding="utf-8")


def active_version(module: str) -> str:
    wanted = str(get_settings().get(f"models.{module}.active", "latest"))
    if wanted != "latest":
        return wanted
    f = module_dir(module) / "ACTIVE"
    if not f.exists():
        raise FileNotFoundError(f"Chua co model {module} nao duoc kich hoat (hay train truoc)")
    return f.read_text(encoding="utf-8").strip()


def list_models(module: str | None = None) -> list[dict]:
    q = select(model_registry).order_by(model_registry.c.module, model_registry.c.trained_at)
    if module:
        q = q.where(model_registry.c.module == module)
    with get_engine().connect() as c:
        return [dict(r._mapping) for r in c.execute(q)]
