"""
Experiment driver. Run from the project root (next to preprocess_nids.py):

  python -m train.run_ablation --stage strategies --strategies s0 s1 s2 s3 s4a s4b s5 --seeds 0 1 2 --trees lgbm rf
  python -m train.run_ablation --stage ports      --strategy s2 --port-modes raw binned drop --seeds 0 1 2
  python -m train.run_ablation --stage cv         --strategies s2 --seeds 0 --repeats 3 --trees lgbm
  python -m train.run_ablation --stage cv         --strategies s2 --seeds 0 --repeats 3 --exclude-tiny   # tiny-class ablation
  python -m train.run_ablation --stage loco       --strategy s2 --classes Infiltration "Web Attack - XSS" Bot --source cv
  python -m train.run_ablation --stage final      --strategy s2 --epochs 30
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd

from preprocess_nids import load_interim

from .baselines import fit_tree
from .calibrate import loco_unknown_test, mlp_outputs
from .config import STRATEGIES, TrainConfig
from .data import load_fixed, make_all_fold, make_cv_fold
from .evaluate import TINY_IDS, full_report, selection_score
from .export import export_all
from .train import train_mlp
from .utils import RunLogger, dump_json


def _data_files(cfg, port_modes):
    files = [cfg.interim_dir / "X_raw.npy", cfg.interim_dir / "meta.csv.gz"]
    for p in port_modes:
        d = Path(cfg.processed_root) / p
        files += [d / "schema.json", d / "X_train.npy", d / "y_train.npy"]
    return files


def _mlp_row(res, o):
    row = dict(best_epoch=res.best_epoch, val_macro_f1_ex_tiny=res.best_score, temperature=o["T"],
               reject_threshold=o["thr"], ece_before=o["ece_before"], ece_after=o["ece_after"],
               reject_known_test=float((o["probs_te"].max(1) < o["thr"]).mean()) if o["probs_te"] is not None else np.nan)
    if o["probs_mon"] is not None:
        row["monday_rejected"] = float((o["probs_mon"].max(1) < o["thr"]).mean())
    return row


# ---------------------------------------------------------------- fixed split (strategies / ports)
def stage_fixed(cfg, strategies, port_modes, seeds, trees, root):
    rows = []
    for port in port_modes:
        c = replace(cfg, port_mode=port)
        fold = load_fixed(c)
        for strat in strategies:
            for seed in seeds:
                res = train_mlp(fold, c, seed, strat, verbose=False)
                o = mlp_outputs(res, fold, c)
                d = root / f"{port}_{strat}_s{seed}"
                summ = full_report(fold.y_te, o["probs_te"], o["probs_mon"], d, c.n_boot, seed)
                res.history.to_csv(d / "history.csv", index=False)
                rows.append(dict(port=port, method=f"mlp-{strat}", seed=seed, **_mlp_row(res, o), **summ))
                print(f"{port} mlp-{strat} seed{seed}: macroF1(ex-tiny)={summ['macro_f1_ex_tiny']:.4f}")
                pd.DataFrame(rows).to_csv(root / "summary.csv", index=False)
        for kind in trees:
            for seed in seeds:
                tm = fit_tree(kind, fold, c, seed)
                pm = tm.predict_proba(fold.X_mon) if fold.X_mon is not None else None
                summ = full_report(fold.y_te, tm.predict_proba(fold.X_te), pm, root / f"{port}_{tm.name}_s{seed}", c.n_boot, seed)
                rows.append(dict(port=port, method=tm.name, seed=seed, **summ))
                print(f"{port} {tm.name} seed{seed}: macroF1(ex-tiny)={summ['macro_f1_ex_tiny']:.4f}")
                pd.DataFrame(rows).to_csv(root / "summary.csv", index=False)
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- repeated stratified CV (primary evaluation)
def stage_cv(cfg, strategies, port_modes, seeds, repeats, folds, trees, exclude_tiny, root):
    X_raw, meta = load_interim(cfg.interim_dir.parent)
    rows = []
    for port in port_modes:
        c = replace(cfg, port_mode=port)
        for r in range(repeats):
            acc = defaultdict(lambda: defaultdict(list))
            for k in range(folds):
                fold = make_cv_fold(X_raw, meta, r, k, c, train_exclude=TINY_IDS if exclude_tiny else ())
                print(f"[{port}] repeat {r} fold {k}: train {len(fold.y_tr):,} val {len(fold.y_val):,} test {len(fold.y_te):,}")
                for strat in strategies:
                    for seed in seeds:
                        res = train_mlp(fold, c, seed, strat, verbose=False)
                        o = mlp_outputs(res, fold, c)
                        a = acc[(f"mlp-{strat}", seed)]
                        a["y"].append(fold.y_te); a["p"].append(o["probs_te"]); a["epoch"].append(res.best_epoch)
                        if o["probs_mon"] is not None:
                            a["mon_far"].append(float((o["probs_mon"].argmax(1) != 0).mean()))
                for kind in trees:
                    for seed in seeds:
                        tm = fit_tree(kind, fold, c, seed)
                        a = acc[(tm.name, seed)]
                        a["y"].append(fold.y_te); a["p"].append(tm.predict_proba(fold.X_te))
                        if fold.X_mon is not None:
                            a["mon_far"].append(float((tm.predict_proba(fold.X_mon).argmax(1) != 0).mean()))
                del fold
            for (method, seed), a in acc.items():           # pooled out-of-fold report: all 11 Heartbleed rows count
                y, p = np.concatenate(a["y"]), np.concatenate(a["p"])
                d = root / f"{port}_{'notiny_' if exclude_tiny else ''}{method}_r{r}_s{seed}"
                summ = full_report(y, p, None, d, c.n_boot, seed)
                rows.append(dict(port=port, method=method, seed=seed, repeat=r, tiny_in_train=not exclude_tiny, n_folds=folds,
                                 monday_far_mean=float(np.mean(a["mon_far"])) if a["mon_far"] else np.nan,
                                 monday_far_std=float(np.std(a["mon_far"])) if a["mon_far"] else np.nan,
                                 best_epoch_median=float(np.median(a["epoch"])) if a["epoch"] else np.nan, **summ))
                print(f"  {port} {method} r{r} s{seed}: macroF1 all={summ['macro_f1_all']:.4f} ex-tiny={summ['macro_f1_ex_tiny']:.4f}")
            del acc
            pd.DataFrame(rows).to_csv(root / "cv_summary.csv", index=False)
    df = pd.DataFrame(rows)
    metrics = ["macro_f1_all", "macro_f1_ex_tiny", "weighted_f1", "detection_rate", "false_alarm_rate", "monday_far_mean"]
    agg = df.groupby(["port", "method", "tiny_in_train"])[metrics].agg(["mean", "std"]).round(4)
    agg.to_csv(root / "cv_aggregate.csv")
    print("\n", agg.to_string())
    return df


# ---------------------------------------------------------------- leave-one-class-out unknown detection
def stage_loco(cfg, classes, source, strategy, seeds, root):
    if source == "fixed":
        fold = load_fixed(cfg)
    else:
        X_raw, meta = load_interim(cfg.interim_dir.parent)
        fold = make_cv_fold(X_raw, meta, 0, 0, cfg)
    rows = [loco_unknown_test(fold, cfg, name, seed, strategy) for name in classes for seed in seeds]
    df = pd.DataFrame(rows)
    df.to_csv(root / "loco_unknown.csv", index=False)
    print(df.round(4).to_string(index=False))
    return df


# ---------------------------------------------------------------- final model + export
def stage_final(cfg, strategy, epochs, seed, root):
    X_raw, meta = load_interim(cfg.interim_dir.parent)
    fold = make_all_fold(X_raw, meta, cfg)
    res = train_mlp(fold, cfg, seed, strategy, fixed_epochs=epochs)
    o = mlp_outputs(res, fold, cfg)
    info = dict(strategy=strategy, epochs=epochs, seed=seed, temperature=o["T"], reject_threshold=o["thr"],
                ece_before=o["ece_before"], ece_after=o["ece_after"],
                val_macro_f1_ex_tiny=float(selection_score(fold.y_val, o["probs_val"].argmax(1))))
    if o["probs_mon"] is not None:
        info["monday_false_alarm_rate"] = float((o["probs_mon"].argmax(1) != 0).mean())
        info["monday_rejected"] = float((o["probs_mon"].max(1) < o["thr"]).mean())
    dump_json(info, root / "final_info.json")
    export_all(res.model, cfg, fold, root / "export", o["T"], o["thr"], X_raw_sample=X_raw.iloc[:2000])
    print(info, "\nNOTE: report CV numbers, not this model's validation score, as the performance estimate.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["strategies", "ports", "cv", "loco", "final"])
    ap.add_argument("--strategy", default="s1", choices=list(STRATEGIES))
    ap.add_argument("--strategies", nargs="+", default=["s0", "s1", "s2", "s3", "s4a", "s4b", "s5"])
    ap.add_argument("--port-modes", nargs="+", default=["raw"], choices=["raw", "binned", "drop"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0])
    ap.add_argument("--trees", nargs="*", default=[], choices=["lgbm", "hgb", "rf"])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--exclude-tiny", action="store_true", help="CV: train without the 3 tiny classes (ablation)")
    ap.add_argument("--classes", nargs="+", default=["Infiltration", "Web Attack - XSS", "Bot"])
    ap.add_argument("--source", default="cv", choices=["cv", "fixed"])
    ap.add_argument("--epochs", type=int, default=30, help="final stage: epochs chosen from CV (best_epoch_median)")
    ap.add_argument("--batchnorm", action="store_true")
    ap.add_argument("--max-epochs", type=int, default=60)
    ap.add_argument("--batch-size", type=int, default=2048)
    ap.add_argument("--n-boot", type=int, default=200)
    ap.add_argument("--processed", default="output/processed")
    ap.add_argument("--interim", default="output/interim")
    ap.add_argument("--out", default="runs")
    ap.add_argument("--device", default="auto")
    a = ap.parse_args()

    cfg = TrainConfig(processed_root=Path(a.processed), interim_dir=Path(a.interim), out_dir=Path(a.out),
                      strategy=a.strategy, seeds=tuple(a.seeds), batchnorm=a.batchnorm, max_epochs=a.max_epochs,
                      batch_size=a.batch_size, n_boot=a.n_boot, device=a.device, port_mode=a.port_modes[0])
    root = cfg.out_dir / a.stage
    RunLogger(root, cfg, _data_files(cfg, a.port_modes), extra=vars(a))
    if a.stage == "strategies":
        stage_fixed(cfg, a.strategies, a.port_modes[:1], a.seeds, a.trees, root)
    elif a.stage == "ports":
        stage_fixed(cfg, [a.strategy], a.port_modes, a.seeds, a.trees, root)
    elif a.stage == "cv":
        stage_cv(cfg, a.strategies, a.port_modes, a.seeds, a.repeats, a.folds, a.trees, a.exclude_tiny, root)
    elif a.stage == "loco":
        stage_loco(cfg, a.classes, a.source, a.strategy, a.seeds, root)
    else:
        stage_final(cfg, a.strategy, a.epochs, a.seeds[0], root)


if __name__ == "__main__":
    main()
