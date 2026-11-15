"""Tree baselines on the same folds/metrics (#1). If the MLP can't beat these, report that."""
from __future__ import annotations

import numpy as np

from preprocess_nids import CANONICAL_LABELS, LABEL_TO_ID

from .config import TrainConfig
from .data import Fold
from .models import class_weights

K = len(CANONICAL_LABELS)


class TreeModel:
    def __init__(self, est, name):
        self.est, self.name = est, name

    def predict_proba(self, X) -> np.ndarray:
        out = np.zeros((len(X), K), dtype=np.float32)
        out[:, self.est.classes_] = self.est.predict_proba(X)
        return out


def fit_tree(kind: str, fold: Fold, cfg: TrainConfig, seed: int) -> TreeModel:
    """kind: lgbm | hgb | rf. All use the same capped inverse-sqrt sample weights as MLP strategy s1."""
    X, y = fold.X_tr, fold.y_tr
    if kind == "rf":                                   # RF is slow on millions of rows: cap big classes once
        rng = np.random.default_rng(seed)
        keep = []
        for c in np.unique(y):
            ii = np.flatnonzero(y == c)
            if CANONICAL_LABELS[c] in cfg.cap_classes and len(ii) > cfg.cap_per_epoch:
                ii = rng.choice(ii, cfg.cap_per_epoch, replace=False)
            keep.append(ii)
        keep = np.sort(np.concatenate(keep))
        X, y = X[keep], y[keep]
    w = class_weights(np.bincount(y, minlength=K), cfg.weight_ceiling)[y]

    if kind == "lgbm":
        try:
            import lightgbm as lgb
        except ImportError:
            print("lightgbm not installed -> falling back to HistGradientBoosting")
            kind = "hgb"
    if kind == "lgbm":
        est = lgb.LGBMClassifier(objective="multiclass", n_estimators=500, learning_rate=0.1, num_leaves=63,
                                 subsample=0.8, subsample_freq=1, colsample_bytree=0.8, random_state=seed,
                                 n_jobs=-1, verbose=-1, deterministic=True, force_row_wise=True)
        est.fit(X, y, sample_weight=w, eval_set=[(fold.X_val, fold.y_val)],
                callbacks=[lgb.early_stopping(20, verbose=False)])      # early stop on val logloss
    elif kind == "hgb":
        from sklearn.ensemble import HistGradientBoostingClassifier
        est = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, early_stopping=True,
                                             random_state=seed).fit(X, y, sample_weight=w)
    elif kind == "rf":
        from sklearn.ensemble import RandomForestClassifier
        est = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=seed).fit(X, y, sample_weight=w)
    else:
        raise ValueError(kind)
    return TreeModel(est, kind)
