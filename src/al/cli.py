"""Lenh quan tri AL:  al info | al init | al health"""
from __future__ import annotations

import argparse
import shutil
import sys

from sqlalchemy import func, select, text

from al import __version__
from al.common.config import get_settings, mask_url
from al.common.logging_setup import get_logger

DIR_KEYS = ["raw", "processed", "incoming", "quarantine", "models", "logs", "backups"]
SUB_DIRS = {
    "raw": ["cicids2017", "ember", "lab"],
    "incoming": ["flows", "wazuh", "files"],
    "models": ["anomaly", "alert", "malware"],
}


def cmd_info(_args) -> int:
    s = get_settings()
    print(f"AI-SOC AL v{__version__}  (giai doan {s.get('app.phase')})")
    print(f"Thu muc goc : {s.base_dir}")
    try:
        print(f"Database    : {mask_url(s.db_url)}")
    except RuntimeError as e:
        print(f"Database    : LOI - {e}")
    print(f"Nguon hop le: {', '.join(s.sources)}")
    for k in DIR_KEYS:
        print(f"  {k:11}: {s.path(k)}")
    return 0


def cmd_init(_args) -> int:
    log = get_logger("init")
    s = get_settings()
    for k in DIR_KEYS:
        base = s.path(k)
        base.mkdir(parents=True, exist_ok=True)
        for sub in SUB_DIRS.get(k, []):
            (base / sub).mkdir(exist_ok=True)
    s.path("quarantine").chmod(0o700)   # file nghi ngo: chi chu so huu truy cap
    log.info("Da tao cau truc thu muc du lieu")

    from al.common.db import init_db
    tables = init_db()
    log.info("Database san sang, %d bang: %s", len(tables), ", ".join(tables))
    return 0


def cmd_health(_args) -> int:
    s = get_settings()
    ok = True
    # Database
    try:
        from al.common.db import get_engine, metadata
        eng = get_engine()
        with eng.connect() as c:
            ver = c.execute(text("select version()")).scalar().split(",")[0]
            print(f"[OK]   Database: {ver}")
            for name, tbl in sorted(metadata.tables.items()):
                try:
                    n = c.execute(select(func.count()).select_from(tbl)).scalar()
                    print(f"         {name:16} {n:>10} dong")
                except Exception:
                    ok = False
                    print(f"[LOI]    {name:16} chua tao (chay: al init)")
                    c.rollback()
    except Exception as e:
        ok = False
        print(f"[LOI]  Database: {e}")
    # Thu muc
    for k in DIR_KEYS:
        p = s.path(k)
        print(f"[{'OK' if p.is_dir() else 'LOI':4}] Thu muc {k:11} {p}")
        ok &= p.is_dir()
    # O dia
    du = shutil.disk_usage(s.base_dir)
    free_gb = du.free / 1024**3
    print(f"[{'OK' if free_gb > 20 else 'CANH BAO':4}] O dia trong: {free_gb:.1f} GB")
    print("=> KET QUA:", "BINH THUONG" if ok else "CO LOI")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="al", description="Quan tri AI Layer cua AI-SOC")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="Xem cau hinh dang dung").set_defaults(func=cmd_info)
    sub.add_parser("init", help="Tao thu muc du lieu va bang database").set_defaults(func=cmd_init)
    sub.add_parser("health", help="Kiem tra suc khoe he thong").set_defaults(func=cmd_health)
    args = p.parse_args(argv)
    try:
        return args.func(args)
    except Exception as e:
        get_logger("cli").error("%s: %s", type(e).__name__, e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
