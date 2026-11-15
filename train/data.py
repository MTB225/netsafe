"""Data access: the fixed split, CV folds (pipeline refit per fold), and the all-data final fold."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from preprocess_nids import Config as PreConfig, LABEL_TO_ID, build_pipeline  # noqa: F401

from .config import TrainConfig


@dataclass
class Fold:
    name: str
    X_tr: np.ndarray
    y_tr: np.ndarray
    X_val: np.ndarray
    y_val: np.ndarray
    X_te: np.ndarray | None
    y_te: np.ndarray | None
    X_mon: np.ndarray | None
    y_mon: np.ndarray | None
    feature_names: list = field(default_factory=list)
    pipeline: object = None


def _f32(df):
    return np.ascontiguousarray(df.to_numpy(np.float32))


def load_fixed(cfg: TrainConfig) -> Fold:
    """The 70/15/15 split written by preprocess_nids.py (12 large+medium classes; tiny ones are CV-only)."""
    d = Path(cfg.processed_root) / cfg.port_mode
    schema = json.load(open(d / "schema.json"))
    ld = lambda n: np.load(d / n)
    has_mon = (d / "X_monday_holdout.npy").exists()
    return Fold("fixed", ld("X_train.npy"), ld("y_train.npy").astype(np.int64),
                ld("X_val.npy"), ld("y_val.npy").astype(np.int64),
                ld("X_test.npy"), ld("y_test.npy").astype(np.int64),
                ld("X_monday_holdout.npy") if has_mon else None,
                ld("y_monday_holdout.npy").astype(np.int64) if has_mon else None,
                schema["output_columns"])


def make_cv_fold(X_raw, meta, repeat, fold_k, cfg: TrainConfig, pre_cfg=None, train_exclude=()) -> Fold:
    """One CV fold. The pipeline is fitted on the inner-train rows ONLY (not on inner-val, test or Monday)."""
    pre_cfg = pre_cfg or PreConfig()
    col = meta[f"cv_r{repeat}"].to_numpy()
    y = meta["label_id"].to_numpy().astype(np.int64)
    tr_all = np.flatnonzero((col >= 0) & (col != fold_k))
    te = np.flatnonzero(col == fold_k)
    mon = np.flatnonzero(meta["split"].to_numpy() == "monday_holdout")
    if len(train_exclude):
        tr_all = tr_all[~np.isin(y[tr_all], list(train_exclude))]
    tr, va = train_test_split(tr_all, test_size=cfg.val_frac, stratify=y[tr_all],
                              random_state=cfg.seeds[0] + 100 * repeat + fold_k)
    pipe = build_pipeline(pre_cfg, cfg.port_mode)
    Xtr = pipe.fit_transform(X_raw.iloc[tr])
    return Fold(f"cv_r{repeat}_f{fold_k}", _f32(Xtr), y[tr], _f32(pipe.transform(X_raw.iloc[va])), y[va],
                _f32(pipe.transform(X_raw.iloc[te])), y[te],
                _f32(pipe.transform(X_raw.iloc[mon])) if len(mon) else None, y[mon] if len(mon) else None,
                list(Xtr.columns), pipe)


def make_all_fold(X_raw, meta, cfg: TrainConfig, pre_cfg=None, val_frac=0.10) -> Fold:
    """Final model: every non-Monday row; a small stratified slice is kept only for calibration/threshold."""
    pre_cfg = pre_cfg or PreConfig()
    y = meta["label_id"].to_numpy().astype(np.int64)
    dev = np.flatnonzero(meta["split"].to_numpy() != "monday_holdout")
    mon = np.flatnonzero(meta["split"].to_numpy() == "monday_holdout")
    tr, va = train_test_split(dev, test_size=val_frac, stratify=y[dev], random_state=cfg.seeds[0])
    pipe = build_pipeline(pre_cfg, cfg.port_mode)
    Xtr = pipe.fit_transform(X_raw.iloc[tr])
    return Fold("final", _f32(Xtr), y[tr], _f32(pipe.transform(X_raw.iloc[va])), y[va], None, None,
                _f32(pipe.transform(X_raw.iloc[mon])) if len(mon) else None, y[mon] if len(mon) else None,
                list(Xtr.columns), pipe)


def oversample_rare(X, y, feature_names, target, noise, seed, n_classes):
    """s6 (EXPERIMENTAL): replicate classes with <target rows up to `target`, jittering continuous columns."""
    rng = np.random.default_rng(seed)
    cont = np.array(["__" not in n for n in feature_names])
    counts = np.bincount(y, minlength=n_classes)
    Xs, ys = [X], [y]
    for c in np.flatnonzero((counts > 0) & (counts < target)):
        src = np.flatnonzero(y == c)
        pick = rng.choice(src, target - len(src), replace=True)
        extra = X[pick].copy()
        extra[:, cont] += rng.normal(0, noise, size=(len(pick), int(cont.sum()))).astype(np.float32)
        Xs.append(extra)
        ys.append(np.full(len(pick), c, dtype=y.dtype))
    return np.concatenate(Xs), np.concatenate(ys)
