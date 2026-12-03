"""Preprocessing spec: flatten the fitted pipeline to JSON, and re-apply it with pandas/numpy only (no torch, no pickle)."""
from __future__ import annotations

import numpy as np
import pandas as pd

BIN_SEP = "__"


def pipeline_to_spec(pipe, output_columns) -> dict:
    """Flatten the fitted sklearn pipeline into plain JSON so deployment never has to unpickle it."""
    s = pipe.named_steps
    if s["scale"].kind != "robust":
        raise NotImplementedError("JSON spec supports the RobustScaler variant only; use the joblib pipeline from a trusted source")
    w = s["winsorize"]
    sc = s["scale"]
    return dict(
        raw_columns=s["select"].columns_, port_mode=s["port"].mode,
        sentinel=s["sentinels"].sentinel_, neg_cols=s["sentinels"].neg_cols_,
        drop=list(s["constants"].drop_) + list(s["prune_corr"].drop_),
        medians={k: float(v) for k, v in s["impute"].medians_.items()},
        clip_cols=list(w.cols_), clip_lo={c: float(w.lo_[c]) for c in w.cols_} if w.cols_ else {},
        clip_hi={c: float(w.hi_[c]) for c in w.cols_} if w.cols_ else {},
        log_cols=list(s["log1p"].cols_), scale_cols=list(sc.cols_),
        scale_center=sc.scaler_.center_.tolist(), scale_scale=sc.scaler_.scale_.tolist(),
        output_columns=list(output_columns))


def apply_spec(df: pd.DataFrame, spec: dict, port_col="Destination Port") -> np.ndarray:
    """Re-implementation of the pipeline using only pandas/numpy and the JSON spec."""
    X = df[spec["raw_columns"]].astype(np.float32).copy()
    mode = spec["port_mode"]
    if mode != "raw":
        port = X.pop(port_col)
        if mode == "binned":
            X[f"{port_col}{BIN_SEP}wellknown"] = (port < 1024).astype(np.float32)
            X[f"{port_col}{BIN_SEP}registered"] = ((port >= 1024) & (port < 49152)).astype(np.float32)
            X[f"{port_col}{BIN_SEP}ephemeral"] = (port >= 49152).astype(np.float32)
    X = X.replace([np.inf, -np.inf], np.nan)
    flags = {}
    for c in spec["sentinel"]:
        flags[f"{c}{BIN_SEP}was_neg1"] = (X[c] == -1).astype(np.float32)
        X[c] = X[c].clip(lower=-1)
    for c in spec["neg_cols"]:
        flags[f"{c}{BIN_SEP}was_neg"] = (X[c] < 0).astype(np.float32)
    plain = [c for c in X.columns if c not in spec["sentinel"] and BIN_SEP not in c]
    X[plain] = X[plain].clip(lower=0)
    X = pd.concat([X, pd.DataFrame(flags, index=X.index)], axis=1).drop(columns=spec["drop"])
    X = X.fillna(spec["medians"])
    if spec["clip_cols"]:
        X[spec["clip_cols"]] = X[spec["clip_cols"]].clip(lower=pd.Series(spec["clip_lo"]),
                                                         upper=pd.Series(spec["clip_hi"]), axis=1)
    if spec["log_cols"]:
        X[spec["log_cols"]] = np.log1p(X[spec["log_cols"]].clip(lower=0))
    X[spec["scale_cols"]] = (X[spec["scale_cols"]] - np.array(spec["scale_center"])) / np.array(spec["scale_scale"])
    return X[spec["output_columns"]].to_numpy(np.float32)
