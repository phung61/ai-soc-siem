"""Doc cau hinh tu config/settings.yaml va bi mat tu config/.env.

Thu muc goc du an xac dinh theo thu tu:
  1. bien moi truong AL_BASE_DIR
  2. thu muc chua src/ (cai bang `pip install -e .`)
Nho vay khi chuyen VM sang may khac, code khong can sua.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from dotenv import dotenv_values


def _default_base_dir() -> Path:
    env = os.environ.get("AL_BASE_DIR")
    if env:
        return Path(env).resolve()
    # src/al/common/config.py -> parents[3] = thu muc goc du an
    return Path(__file__).resolve().parents[3]


class Settings:
    def __init__(self, base_dir: Path, data: dict, secrets: dict):
        self.base_dir = base_dir
        self._data = data
        self._secrets = secrets

    def get(self, dotted: str, default: Any = None) -> Any:
        """settings.get("models.malware.threshold")"""
        node: Any = self._data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def path(self, key: str) -> Path:
        """Duong dan tuyet doi cho paths.<key>."""
        rel = self.get(f"paths.{key}")
        if rel is None:
            raise KeyError(f"Khong co paths.{key} trong settings.yaml")
        p = Path(rel)
        return p if p.is_absolute() else self.base_dir / p

    def secret(self, name: str) -> str | None:
        """Bien moi truong that uu tien hon file .env."""
        return os.environ.get(name) or self._secrets.get(name)

    @property
    def db_url(self) -> str:
        name = self.get("database.url_env", "AL_DB_URL")
        url = self.secret(name)
        if not url:
            raise RuntimeError(f"Chua khai bao {name} trong config/.env")
        return url

    @property
    def sources(self) -> list[str]:
        return list(self.get("sources", []))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    base = _default_base_dir()
    cfg_file = Path(os.environ.get("AL_CONFIG", base / "config" / "settings.yaml"))
    if not cfg_file.exists():
        raise FileNotFoundError(f"Khong tim thay file cau hinh: {cfg_file}")
    with open(cfg_file, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    env_file = base / "config" / ".env"
    secrets = dotenv_values(env_file) if env_file.exists() else {}
    return Settings(base, data, secrets)


def mask_url(url: str) -> str:
    """An mat khau khi in ra man hinh/log."""
    if "://" in url and "@" in url:
        scheme, rest = url.split("://", 1)
        creds, host = rest.rsplit("@", 1)
        user = creds.split(":", 1)[0]
        return f"{scheme}://{user}:***@{host}"
    return url
