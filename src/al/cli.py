"""Lenh quan tri AL.

  al info | al init | al health
  al models list | al models activate <module> <version>
  al malware download | sample | train | scan | run
  al anomaly train | ingest | run | check
  al alert train | score
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")   # an log C++ cua TensorFlow

import contextlib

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


# ------------------------------------------------------------------ models
def cmd_models_list(args) -> int:
    from al.common.registry import list_models
    rows = list_models(args.module)
    if not rows:
        print("Chua co model nao.")
    for r in rows:
        auc = (r["metrics"] or {}).get("roc_auc")
        print(f"{'*' if r['is_active'] else ' '} {r['module']:8} {r['version']:18} "
              f"{r['trained_at']:%Y-%m-%d %H:%M}  auc={auc if auc is None else round(auc, 4)}  {r['dataset']}")
    return 0


def cmd_models_activate(args) -> int:
    from al.common.registry import set_active
    set_active(args.module, args.version)
    print(f"Da kich hoat {args.module} {args.version}")
    return 0


# ------------------------------------------------------------------ malware
def _csv(v: str) -> list[str]:
    return [x.strip() for x in v.split(",") if x.strip()]


def cmd_malware_download(args) -> int:
    from al.engines.malware.dataset import download
    download(_csv(args.types), _csv(args.splits))
    return 0


def cmd_malware_sample(args) -> int:
    from al.engines.malware.dataset import build_sample
    build_sample("train", _csv(args.types), args.train_rows, seed=args.seed)
    build_sample("test", _csv(args.types), args.test_rows, seed=args.seed)
    return 0


def cmd_malware_train(args) -> int:
    from al.engines.malware.train import train
    v = train(rounds=args.rounds, early_stop=args.early_stop, activate=not args.no_activate)
    from al.common.registry import read_json, version_dir
    m = read_json(version_dir("malware", v) / "metrics.json")
    print(f"\n=== Model {v} - danh gia tren tap test ({m['rows']} file) ===")
    print(f"ROC-AUC {m['roc_auc']:.4f} | PR-AUC {m['pr_auc']:.4f}")
    print(f"Nguong {m['threshold']:.4f}: accuracy {m['accuracy']:.4f}, precision {m['precision']:.4f}, "
          f"recall {m['recall']:.4f}, F1 {m['f1']:.4f}")
    print(f"Detection rate @FPR 1%  : {m['fpr_1pct']['detection_rate']:.4f}")
    print(f"Detection rate @FPR 0.1%: {m['fpr_0.1pct']['detection_rate']:.4f}")
    for ft, v2 in m.get("per_file_type", {}).items():
        print(f"  {ft:8} AUC {v2['roc_auc']:.4f} ({v2['rows']} file)")
    return 0


def cmd_malware_scan(args) -> int:
    from pathlib import Path

    from al.engines.malware.infer import scan_paths
    res = scan_paths([Path(p) for p in args.paths], args.source, force=args.force)
    print(f"Da xu ly {len(res)} file")
    return 0


def cmd_malware_run(_args) -> int:
    from al.engines.malware.infer import run_incoming
    print(f"Da xu ly {run_incoming()} file trong incoming/files")
    return 0


def cmd_malware_watch(args) -> int:
    import time

    from al.engines.malware.infer import run_incoming
    print(f"[Module 3] Theo doi incoming/files moi {args.interval}s. Ctrl+C de dung.")
    while True:
        try:
            n = run_incoming()
            if n:
                print(f"Da xu ly {n} file")
        except KeyboardInterrupt:
            return 0
        except Exception as e:
            print(f"Loi vong lap (bo qua): {e}")
        time.sleep(args.interval)


# ------------------------------------------------------------------ anomaly
def cmd_anomaly_train(args) -> int:
    from al.common.registry import read_json, version_dir
    from al.engines.anomaly.train import per_attack_table, train
    v = train(max_train=args.max_train, max_test_benign=args.test_benign, max_test_attack=args.test_attack,
              use_autoencoder=not args.no_autoencoder, epochs=args.epochs, target_fpr=args.target_fpr,
              val_day=args.val_day, force_mode=args.mode, activate=not args.no_activate)
    m = read_json(version_dir("anomaly", v) / "metrics.json")
    print(f"\n=== Model {v} ===")
    print(f"[1] Chon cach gop tren ngay kiem dinh ({m['val_day']}), nguong cho bao nham {m['target_fpr']:.0%}:")
    print(f"    {'Cach gop':12} {'ROC-AUC':>8} {'Recall':>8} {'FPR':>8}")
    for name, x in m["selection_val"].items():
        mark = "  <= chon" if name == m["chosen_mode"] else ""
        print(f"    {name:12} {x['roc_auc']:8.4f} {x['recall']:8.4f} {x['fpr']:8.4f}{mark}")
    t = m["test"][m["chosen_mode"]]
    print(f"\n[2] Ket qua THI (ngay chua dung de train/chon; {t['benign']} benign, {t['attack']} attack):")
    print(f"    {'Cach gop':12} {'ROC-AUC':>8} {'PR-AUC':>8} {'Precision':>10} {'Recall':>8} {'F1':>8} {'FPR':>8}")
    for name, x in m["test"].items():
        mark = "  <= chon" if name == m["chosen_mode"] else ""
        print(f"    {name:12} {x['roc_auc']:8.4f} {x['pr_auc']:8.4f} {x['precision']:10.4f} "
              f"{x['recall']:8.4f} {x['f1']:8.4f} {x['fpr']:8.4f}{mark}")
    print(f"\n[3] Ty le phat hien theo kieu tan cong tren tap thi (cach gop '{m['chosen_mode']}'):")
    print(per_attack_table(m).to_string(index=False, float_format=lambda f: f"{f:.4f}"))
    return 0


def cmd_anomaly_ingest(args) -> int:
    from pathlib import Path

    from al.engines.anomaly.infer import ingest_csv
    # Thu muc incoming mac dinh: file da nap duoc doi ten .csv.done de khong nap lai
    paths = [Path(p) for p in args.paths] or [get_settings().path("incoming") / "flows"]
    print(f"Da nap {ingest_csv(paths, args.source, move_done=not args.paths)} flow")
    return 0


def cmd_anomaly_run(_args) -> int:
    from al.engines.anomaly.infer import run
    print(f"Da cham diem {run()} flow")
    return 0


def cmd_anomaly_watch(args) -> int:
    import time

    from al.engines.anomaly.infer import ingest_csv, run
    inc = get_settings().path("incoming") / "flows"
    print(f"[Module 1] Theo doi {inc} moi {args.interval}s. Ctrl+C de dung.")
    while True:
        try:
            with contextlib.suppress(Exception):
                ingest_csv([inc], args.source, move_done=True)
            n = run()
            if n:
                print(f"Da cham {n} flow")
        except KeyboardInterrupt:
            return 0
        except Exception as e:
            print(f"Loi vong lap (bo qua): {e}")
        time.sleep(args.interval)


def cmd_anomaly_check(args) -> int:
    from pathlib import Path

    from al.engines.anomaly.infer import check_drift
    rep = check_drift(Path(args.csv))
    bad = rep[rep["ngoai_khoang_train"] > 0.2]
    print(rep.head(15).to_string(index=False, float_format=lambda f: f"{f:.3f}"))
    print(f"\n{len(bad)}/{len(rep)} feature co >20% gia tri nam ngoai khoang [p1, p99] cua luc train.")
    print("Ky vong voi traffic binh thuong: ~2%. Nhieu feature lech manh -> nghi CICFlowMeter/don vi khac.")
    return 0


def cmd_alert_train(args) -> int:
    from al.common.registry import read_json, version_dir
    from al.engines.alert.train import train
    v = train(args.eve, source=args.source, test_size=args.test_size, activate=not args.no_activate)
    m = read_json(version_dir("alert", v) / "metrics.json")
    print(f"\n=== Module 2 (Alert) {v} - danh gia ({m['n_test']} canh bao test) ===")
    print(f"Phan bo nhan: {m['label_distribution']}")
    print(f"{'Model':14} {'Macro-F1':>9} {'Accuracy':>9} {'Recall P1':>10} {'Precision P1':>13}")
    for name in ("xgboost", "random_forest"):
        x = m[name]
        mark = "  <= chon" if name == m["best_model"] else ""
        print(f"{name:14} {x['macro_f1']:9.4f} {x['accuracy']:9.4f} {x['recall_P1']:10.4f} {x['precision_P1']:13.4f}{mark}")
    print("\nTheo tung muc (model duoc chon):")
    b = m[m["best_model"]]
    for c in ["P1", "P2", "P3"]:
        pc = b["per_class"][c]
        print(f"  {c}: precision {pc['precision']:.3f}  recall {pc['recall']:.3f}  f1 {pc['f1']:.3f}  (n={pc['support']})")
    return 0


def cmd_alert_score(args) -> int:
    from al.engines.alert.infer import ingest_and_score
    n = ingest_and_score(args.eve, source=args.source, max_rows=args.max_rows)
    print(f"Da cham {n} canh bao, ghi vao database")
    return 0


def cmd_alert_pull(args) -> int:
    from al.engines.alert.wazuh_indexer import ingest_from_indexer
    n = ingest_from_indexer(since_minutes=args.since, source=args.source, max_rows=args.max_rows)
    print(f"Da lay va cham {n} canh bao tu Wazuh Indexer ({args.since} phut gan nhat)")
    return 0


def cmd_alert_watch(args) -> int:
    from al.engines.alert.wazuh_indexer import watch_indexer
    return watch_indexer(interval=args.interval, since_minutes=args.since, source=args.source)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="al", description="Quan tri AI Layer cua AI-SOC")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="Xem cau hinh dang dung").set_defaults(func=cmd_info)
    sub.add_parser("init", help="Tao thu muc du lieu va bang database").set_defaults(func=cmd_init)
    sub.add_parser("health", help="Kiem tra suc khoe he thong").set_defaults(func=cmd_health)

    pm = sub.add_parser("models", help="Quan ly phien ban model").add_subparsers(dest="sub", required=True)
    x = pm.add_parser("list", help="Liet ke model (* = dang dung)")
    x.add_argument("module", nargs="?", choices=["anomaly", "alert", "malware"])
    x.set_defaults(func=cmd_models_list)
    x = pm.add_parser("activate", help="Chon version model dang dung")
    x.add_argument("module", choices=["anomaly", "alert", "malware"]); x.add_argument("version")
    x.set_defaults(func=cmd_models_activate)

    mw = sub.add_parser("malware", help="Module 3 - Malware Analysis").add_subparsers(dest="sub", required=True)
    x = mw.add_parser("download", help="Tai EMBER2024 tu HuggingFace")
    x.add_argument("--types", default="Win64", help="Win32,Win64,Dot_Net (phan cach dau phay)")
    x.add_argument("--splits", default="train,test")
    x.set_defaults(func=cmd_malware_download)
    x = mw.add_parser("sample", help="Lay mau + vector hoa feature (vua RAM)")
    x.add_argument("--types", default="Win64")
    x.add_argument("--train-rows", type=int, default=300_000)
    x.add_argument("--test-rows", type=int, default=100_000)
    x.add_argument("--seed", type=int, default=42)
    x.set_defaults(func=cmd_malware_sample)
    x = mw.add_parser("train", help="Train LightGBM + danh gia + luu version")
    x.add_argument("--rounds", type=int, default=1000)
    x.add_argument("--early-stop", type=int, default=50)
    x.add_argument("--no-activate", action="store_true", help="Khong tu kich hoat model moi")
    x.set_defaults(func=cmd_malware_train)
    x = mw.add_parser("scan", help="Cham diem file/thu muc (phan tich tinh)")
    x.add_argument("paths", nargs="+")
    x.add_argument("--source", default="LAB")
    x.add_argument("--force", action="store_true")
    x.set_defaults(func=cmd_malware_scan)
    mw.add_parser("run", help="Xu ly file trong data/incoming/files").set_defaults(func=cmd_malware_run)
    x = mw.add_parser("watch", help="Chay nen: quet incoming/files lien tuc + bao Telegram")
    x.add_argument("--interval", type=int, default=15, help="Chu ky quet (giay)")
    x.set_defaults(func=cmd_malware_watch)

    al2 = sub.add_parser("alert", help="Module 2 - Alert Classification").add_subparsers(dest="sub", required=True)
    x = al2.add_parser("train", help="Train XGBoost + Random Forest phan loai P1/P2/P3")
    x.add_argument("eve", help="Duong dan eve.json / alerts.json")
    x.add_argument("--source", default="SURICATA")
    x.add_argument("--test-size", type=float, default=0.25)
    x.add_argument("--no-activate", action="store_true")
    x.set_defaults(func=cmd_alert_train)
    x = al2.add_parser("score", help="Nap canh bao + cham P1/P2/P3 vao database")
    x.add_argument("eve")
    x.add_argument("--source", default="SURICATA")
    x.add_argument("--max-rows", type=int, default=None)
    x.set_defaults(func=cmd_alert_score)

    x = al2.add_parser("pull", help="Lay canh bao tu Wazuh Indexer (Phase 2) + cham diem")
    x.add_argument("--since", type=int, default=15, help="So phut gan nhat can lay")
    x.add_argument("--source", default="WAZUH")
    x.add_argument("--max-rows", type=int, default=5000)
    x.set_defaults(func=cmd_alert_pull)

    x = al2.add_parser("watch", help="Chay nen: nap model 1 lan, keo Wazuh lien tuc (on dinh nhat)")
    x.add_argument("--interval", type=int, default=30, help="Chu ky keo (giay)")
    x.add_argument("--since", type=int, default=1, help="Cua so lay moi lan (phut)")
    x.add_argument("--source", default="WAZUH")
    x.set_defaults(func=cmd_alert_watch)

    an = sub.add_parser("anomaly", help="Module 1 - Anomaly Detection").add_subparsers(dest="sub", required=True)
    x = an.add_parser("train", help="Train IF + Autoencoder tren CICIDS2017")
    x.add_argument("--max-train", type=int, default=400_000)
    x.add_argument("--test-benign", type=int, default=300_000)
    x.add_argument("--test-attack", type=int, default=300_000)
    x.add_argument("--epochs", type=int, default=50)
    x.add_argument("--val-day", default="Wednesday", help="Ngay dung de chon cach gop va nguong")
    x.add_argument("--target-fpr", type=float, default=None, help="Ty le bao nham muc tieu (mac dinh 0.01)")
    x.add_argument("--mode", choices=["iforest", "autoencoder", "mean", "max"], default=None,
                   help="Ep cach gop (mac dinh: tu chon tren ngay kiem dinh)")
    x.add_argument("--no-autoencoder", action="store_true")
    x.add_argument("--no-activate", action="store_true")
    x.set_defaults(func=cmd_anomaly_train)
    x = an.add_parser("ingest", help="Nap CSV CICFlowMeter vao DB (mac dinh data/incoming/flows)")
    x.add_argument("paths", nargs="*")
    x.add_argument("--source", default="LAB")
    x.set_defaults(func=cmd_anomaly_ingest)
    an.add_parser("run", help="Cham diem flow chua xu ly").set_defaults(func=cmd_anomaly_run)
    x = an.add_parser("watch", help="Chay nen: nap flow + cham diem lien tuc + bao Telegram")
    x.add_argument("--interval", type=int, default=15, help="Chu ky (giay)")
    x.add_argument("--source", default="SURICATA")
    x.set_defaults(func=cmd_anomaly_watch)
    x = an.add_parser("check", help="Kiem tra do lech CSV lab so voi luc train")
    x.add_argument("csv")
    x.set_defaults(func=cmd_anomaly_check)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("Da dung theo yeu cau.")
        return 130
    except Exception as e:
        get_logger("cli").error("%s: %s", type(e).__name__, e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
