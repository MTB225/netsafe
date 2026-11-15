#!/usr/bin/env python3
"""
CICIDS2017 preprocessing for an MLP-based NIDS.

Run:   python preprocess_nids.py --input input --output output --port-modes raw binned drop
Import: from preprocess_nids import load_interim, cv_fold_data, build_pipeline, Config

Stages (item numbers refer to the checklist):
  1. load        : latin-1, stripped headers/labels, explicit 15-label map (#1-#5)
  2. audit       : Inf/NaN per class, negatives per class (#6, #7)
  3. duplicates  : exact + near-duplicate audit BEFORE any split (#10, #11)
  4. split       : Monday holdout, tiered 70/15/15, repeated stratified k-fold (#13-#15)
  5. pipeline    : ONE sklearn Pipeline fitted on training rows only (#6-#9, #16-#18)
  6. importance  : tree-model shortcut check (#19)
  Everything removed/changed is written to logs/cleaning_log.csv (#12).

Audit columns (source_file, label_raw, row_in_file) live in `meta`, never in X.
"""
from __future__ import annotations

import argparse
import json
import re
import warnings
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score, f1_score
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import QuantileTransformer, RobustScaler
from sklearn.tree import DecisionTreeClassifier

warnings.simplefilter("ignore", pd.errors.PerformanceWarning)

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #
ID_COLUMNS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Timestamp", "Unnamed: 0"]
DUP_HEADER_PAIR = ("Fwd Header Length", "Fwd Header Length.1")
EXPECTED_N_FEATURES = 77
PORT_COL = "Destination Port"
SENTINEL_COLS = ["Init_Win_bytes_forward", "Init_Win_bytes_backward"]  # -1 means "no SYN seen"
BIN_SEP = "__"  # columns containing this are binary flags / one-hots (never clipped/logged/scaled)

CANONICAL_LABELS = [
    "Benign", "DoS Hulk", "PortScan", "DDoS", "DoS GoldenEye", "FTP-Patator",
    "SSH-Patator", "DoS slowloris", "DoS Slowhttptest", "Bot",
    "Web Attack - Brute Force", "Web Attack - XSS", "Web Attack - SQL Injection",
    "Infiltration", "Heartbleed",
]
LABEL_TO_ID = {l: i for i, l in enumerate(CANONICAL_LABELS)}
PROTECTED_CLASSES = {"Heartbleed", "Infiltration", "Web Attack - SQL Injection"}  # never lose rows


def _key(s: str) -> str:
    """Lower-case alphanumerics only -> immune to the '\x96' / '�' / 'ï¿½' encoding mess."""
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


_RAW_LABELS = {
    "BENIGN": "Benign", "DoS Hulk": "DoS Hulk", "PortScan": "PortScan", "DDoS": "DDoS",
    "DoS GoldenEye": "DoS GoldenEye", "FTP-Patator": "FTP-Patator", "SSH-Patator": "SSH-Patator",
    "DoS slowloris": "DoS slowloris", "DoS Slowhttptest": "DoS Slowhttptest", "Bot": "Bot",
    "Web Attack Brute Force": "Web Attack - Brute Force", "Web Attack XSS": "Web Attack - XSS",
    "Web Attack Sql Injection": "Web Attack - SQL Injection",
    "Infiltration": "Infiltration", "Heartbleed": "Heartbleed",
}
LABEL_KEY_MAP = {_key(k): v for k, v in _RAW_LABELS.items()}
assert set(LABEL_KEY_MAP.values()) == set(CANONICAL_LABELS)


@dataclass
class Config:
    input_dir: Path = Path("input")
    output_dir: Path = Path("output")
    port_modes: tuple = ("raw",)            # subset of raw / binned / drop  (#18)
    seed: int = 42
    # duplicates
    drop_exact_duplicates: bool = True      # protected classes are never dropped
    near_dup_sig_digits: int = 3
    # transforms (#16)
    clip_quantiles: tuple | None = (0.001, 0.999)   # None disables clipping
    log1p_skew_threshold: float = 1.0
    scaler: str = "robust"                  # robust | quantile
    robust_quantile_range: tuple = (5.0, 95.0)
    # redundancy (#9)
    prune_correlated: bool = True
    corr_threshold: float = 0.99
    corr_method: str = "spearman"
    corr_sample: int = 300_000
    # splitting
    large_min: int = 5000                   # > large_min  -> large
    tiny_max: int = 100                     # < tiny_max   -> tiny, otherwise medium
    n_cv_splits: int = 5
    n_cv_repeats: int = 3
    # importance check (#19)
    run_importance: bool = True
    importance_cap_per_class: int = 20_000
    shortcut_top1: float = 0.30
    shortcut_top2: float = 0.50


# --------------------------------------------------------------------------- #
# Cleaning log (#12)
# --------------------------------------------------------------------------- #
class CleaningLog:
    def __init__(self):
        self.rows: list[dict] = []

    def add(self, rule, reason, label, n_rows, action, detail=""):
        self.rows.append(dict(rule=rule, reason=reason, label=label, rows=int(n_rows),
                              action=action, detail=detail))

    def add_by_class(self, rule, reason, counts: pd.Series, action, detail=""):
        for lab in CANONICAL_LABELS:                   # zeros are logged too
            self.add(rule, reason, lab, counts.get(lab, 0), action, detail)

    def save(self, path: Path):
        pd.DataFrame(self.rows).to_csv(path, index=False)


def per_class(codes: np.ndarray, mask: np.ndarray) -> pd.Series:
    return pd.Series(np.bincount(codes[mask], minlength=len(CANONICAL_LABELS)), index=CANONICAL_LABELS)


# --------------------------------------------------------------------------- #
# 1. Loading
# --------------------------------------------------------------------------- #
def load_all(cfg: Config, log: CleaningLog):
    files = sorted(p for p in cfg.input_dir.iterdir() if p.suffix.lower() == ".csv")
    if not files:
        raise FileNotFoundError(f"No CSV files in {cfg.input_dir.resolve()}")

    Xs, metas, feature_cols = [], [], None
    for p in files:
        df = pd.read_csv(p, encoding="latin-1", low_memory=False)       # (#1)
        df.columns = df.columns.str.strip()
        if "Label" not in df.columns:
            raise KeyError(f"{p.name}: no 'Label' column")

        raw = df["Label"].astype(str).str.strip()
        keys = raw.map(_key)
        unknown = sorted(set(raw[~keys.isin(LABEL_KEY_MAP)]))
        if unknown:                                                      # (#2) no pass-through
            raise ValueError(f"{p.name}: unmapped labels {unknown}")
        label = pd.Categorical(keys.map(LABEL_KEY_MAP), categories=CANONICAL_LABELS)

        ids = [c for c in ID_COLUMNS if c in df.columns]
        feats = df.drop(columns=["Label", *ids])
        if feature_cols is None:
            feature_cols = list(feats.columns)
        elif list(feats.columns) != feature_cols:
            raise ValueError(f"{p.name}: columns differ from the first file")

        cols, n_unparseable = {}, 0
        for c in feats.columns:                                          # (#4) float32
            s = pd.to_numeric(feats[c], errors="coerce")                 # 'Infinity' -> inf
            n_unparseable += int((s.isna() & feats[c].notna()).sum())
            cols[c] = s.to_numpy(dtype=np.float32)
        Xs.append(pd.DataFrame(cols))
        metas.append(pd.DataFrame({"source_file": p.name, "label_raw": raw.to_numpy(),
                                   "label": label, "row_in_file": np.arange(len(df))}))
        log.add("load", f"dropped identifier columns {ids}; {n_unparseable} unparseable cells -> NaN",
                "ALL", 0, "columns removed", p.name)
        print(f"loaded {p.name}: {len(df):,} rows")
        del df, feats

    X = pd.concat(Xs, ignore_index=True)
    meta = pd.concat(metas, ignore_index=True)
    meta["source_file"] = meta["source_file"].astype("category")
    meta["label"] = pd.Categorical(meta["label"].astype(str), categories=CANONICAL_LABELS)

    a, b = DUP_HEADER_PAIR                                               # (#3)
    if b in X.columns:
        if a in X.columns and X[a].equals(X[b]):
            X = X.drop(columns=[b])
            log.add("load", f"'{b}' identical to '{a}'", "ALL", 0, "column dropped")
        else:
            print(f"WARNING: '{b}' differs from '{a}' - kept both")
    if X.shape[1] != EXPECTED_N_FEATURES:
        print(f"WARNING: {X.shape[1]} features, expected {EXPECTED_N_FEATURES}")
    print(f"Total {len(X):,} rows x {X.shape[1]} features")
    return X, meta


# --------------------------------------------------------------------------- #
# 2. Invalid / degenerate value audit (#6, #7)
# --------------------------------------------------------------------------- #
def audit_invalid(X, meta, log, log_dir):
    codes = meta["label"].cat.codes.to_numpy()
    class_n = per_class(codes, np.ones(len(codes), bool))
    any_bad, recs = np.zeros(len(X), bool), []
    for c in X.columns:
        v = X[c].to_numpy()
        inf, nan = np.isinf(v), np.isnan(v)
        if inf.any() or nan.any():
            ni, nn = per_class(codes, inf), per_class(codes, nan)
            recs += [dict(column=c, label=l, n_inf=ni[l], n_nan=nn[l], class_rows=class_n[l])
                     for l in CANONICAL_LABELS if ni[l] or nn[l]]
        any_bad |= inf | nan
    pd.DataFrame(recs, columns=["column", "label", "n_inf", "n_nan", "class_rows"]).to_csv(
        log_dir / "inf_nan_by_class.csv", index=False)
    log.add_by_class("invalid_values", "row has >=1 Inf/NaN (mostly Flow Bytes/s, Flow Packets/s)",
                     per_class(codes, any_bad),
                     "KEPT: Inf->NaN, median-imputed (train median) inside pipeline")
    print(f"rows with Inf/NaN: {int(any_bad.sum()):,}")


def audit_negatives(X, meta, log, log_dir):
    codes = meta["label"].cat.codes.to_numpy()
    sent_rows = np.zeros(len(X), bool)
    neg_rows = np.zeros(len(X), bool)
    recs = []
    with np.errstate(invalid="ignore"):
        for c in X.columns:
            v = X[c].to_numpy()
            if c in SENTINEL_COLS:
                m1, mo = v == -1, v < -1
                sent_rows |= m1
                neg_rows |= mo
                n1, no = per_class(codes, m1), per_class(codes, mo)
                recs += [dict(column=c, label=l, n_minus1=n1[l], n_below_minus1=no[l],
                              treatment="keep -1 + '__was_neg1' flag") for l in CANONICAL_LABELS
                         if n1[l] or no[l]]
            else:
                m = v < 0
                if m.any():
                    neg_rows |= m
                    n = per_class(codes, m)
                    recs += [dict(column=c, label=l, n_negative=n[l],
                                  treatment="clip to 0 + '__was_neg' flag") for l in CANONICAL_LABELS if n[l]]
    pd.DataFrame(recs).to_csv(log_dir / "negatives_by_class.csv", index=False)
    log.add_by_class("sentinel_-1", "Init_Win_bytes_* == -1 (no SYN observed)", per_class(codes, sent_rows),
                     "KEPT as -1 + binary flag")
    log.add_by_class("negative_values", "negative value in a non-sentinel feature (IAT/duration/etc.)",
                     per_class(codes, neg_rows), "KEPT: clipped to 0 + binary flag column")


# --------------------------------------------------------------------------- #
# 3. Duplicates (#10, #11)
# --------------------------------------------------------------------------- #
def round_sig(a: np.ndarray, sig: int) -> np.ndarray:
    finite = np.isfinite(a)
    a = np.where(finite, a, 0.0)
    with np.errstate(divide="ignore", invalid="ignore"):
        mag = np.floor(np.log10(np.abs(a)))
    mag = np.where(np.isfinite(mag), mag, 0.0)
    scale = 10.0 ** (sig - 1 - mag)
    return np.where(finite, np.round(a * scale) / scale, -1e30)


def audit_duplicates(X, meta, cfg, log, log_dir):
    """Exact duplicates (same features AND label), per file / across files, per class."""
    h = pd.util.hash_pandas_object(X, index=False).to_numpy()
    codes = meta["label"].cat.codes.to_numpy()
    d = pd.DataFrame({"h": h, "lab": codes, "file": meta["source_file"].cat.codes.to_numpy()})
    dup_all = d.duplicated(["h", "lab"]).to_numpy()
    dup_file = d.duplicated(["h", "lab", "file"]).to_numpy()
    within, total = per_class(codes, dup_file), per_class(codes, dup_all)
    cross = total - within

    nun = d.groupby("h")["lab"].transform("nunique").to_numpy()
    conflict = per_class(codes, nun > 1)              # identical features, different labels

    log.add_by_class("exact_dup_within_file", "same features+label already seen in the same file", within,
                     "counted")
    log.add_by_class("exact_dup_cross_file", "same features+label already seen in another file", cross,
                     "counted")
    log.add_by_class("label_conflict", "identical features appear under >1 label", conflict,
                     "REPORTED ONLY - not removed (decide manually)")
    print(f"exact duplicates: within-file {int(within.sum()):,}, cross-file {int(cross.sum()):,}, "
          f"label-conflict rows {int(conflict.sum()):,}")

    if cfg.drop_exact_duplicates and dup_all.any():
        protected = meta["label"].isin(PROTECTED_CLASSES).to_numpy()
        drop = dup_all & ~protected
        log.add_by_class("exact_dup_removed", "exact duplicate (kept first occurrence)",
                         per_class(codes, drop), "ROWS REMOVED (protected classes never dropped)")
        keep = ~drop
        X, meta = X[keep].reset_index(drop=True), meta[keep].reset_index(drop=True)
    return X, meta


def audit_near_duplicates(X, meta, cfg, log, log_dir):
    """Hash rows after rounding to N significant digits. Reported only, never removed."""
    chunks = []
    for s in range(0, len(X), 250_000):
        a = round_sig(X.iloc[s:s + 250_000].to_numpy(dtype=np.float64), cfg.near_dup_sig_digits)
        chunks.append(pd.util.hash_pandas_object(pd.DataFrame(a), index=False).to_numpy())
    h = np.concatenate(chunks)
    exact = pd.util.hash_pandas_object(X, index=False).to_numpy()
    d = pd.DataFrame({"near": h, "exact": exact, "label": meta["label"].astype(str).to_numpy()})
    g = d.groupby("label")
    t = pd.DataFrame({"rows": g.size(), "unique_exact": g["exact"].nunique(),
                      "unique_near": g["near"].nunique()}).reindex(CANONICAL_LABELS).fillna(0).astype(int)
    t["near_dup_fraction"] = (1 - t["unique_near"] / t["rows"].replace(0, np.nan)).round(4)
    t.to_csv(log_dir / "near_duplicates_by_class.csv")
    for lab, r in t.iterrows():
        log.add("near_duplicates", f"rows collapsing to the same hash at {cfg.near_dup_sig_digits} sig. digits",
                lab, r["rows"] - r["unique_near"], "REPORTED ONLY",
                f"{r['unique_near']} unique near-flows of {r['rows']} rows")
    print("near-duplicate summary (unique flows per class):\n", t.to_string())


# --------------------------------------------------------------------------- #
# 4. Splitting (#13-#15)
# --------------------------------------------------------------------------- #
def assign_tiers(counts: pd.Series, cfg: Config) -> dict:
    return {l: ("large" if n > cfg.large_min else "tiny" if n < cfg.tiny_max else "medium")
            for l, n in counts.items()}


def make_splits(meta: pd.DataFrame, cfg: Config, log_dir: Path) -> pd.DataFrame:
    meta = meta.copy()
    meta["label_id"] = meta["label"].map(LABEL_TO_ID).astype(np.int16)

    is_mon = meta["source_file"].astype(str).str.lower().str.startswith("monday").to_numpy()
    if is_mon.any() and not (meta.loc[is_mon, "label"] == "Benign").all():
        raise ValueError("Monday file contains non-benign rows - holdout assumption broken")
    dev_counts = meta.loc[~is_mon, "label"].value_counts().reindex(CANONICAL_LABELS).fillna(0).astype(int)
    tiers = assign_tiers(dev_counts, cfg)
    pd.DataFrame({"rows_dev_pool": dev_counts, "tier": pd.Series(tiers)}).to_csv(log_dir / "class_tiers.csv")
    print("class tiers:\n", pd.DataFrame({"n": dev_counts, "tier": pd.Series(tiers)}).to_string())
    if dev_counts[dev_counts > 0].min() < cfg.n_cv_splits:
        raise ValueError("A class has fewer rows than n_cv_splits")

    tier_of_row = meta["label"].astype(str).map(tiers).to_numpy()
    split = np.full(len(meta), "", dtype=object)
    split[is_mon] = "monday_holdout"
    split[~is_mon & (tier_of_row == "tiny")] = "cv_only"                 # no fixed test set
    pool = np.flatnonzero(~is_mon & (tier_of_row != "tiny"))
    y = meta["label"].astype(str).to_numpy()
    tr, rest = train_test_split(pool, test_size=0.30, stratify=y[pool], random_state=cfg.seed)
    va, te = train_test_split(rest, test_size=0.50, stratify=y[rest], random_state=cfg.seed)
    split[tr], split[va], split[te] = "train", "val", "test"
    meta["split"] = split

    # repeated stratified k-fold over the whole development pool (all classes, no Monday)
    dev = np.flatnonzero(~is_mon)
    for r in range(cfg.n_cv_repeats):
        col = np.full(len(meta), -1, dtype=np.int8)
        skf = StratifiedKFold(cfg.n_cv_splits, shuffle=True, random_state=cfg.seed + r)
        for k, (_, test_i) in enumerate(skf.split(dev, y[dev])):
            col[dev[test_i]] = k
        meta[f"cv_r{r}"] = col
    return meta


# --------------------------------------------------------------------------- #
# 5. Pipeline steps (every step is fitted on training rows only)
# --------------------------------------------------------------------------- #
def _is_binary(c: str) -> bool:
    return BIN_SEP in c


class _Step(BaseEstimator, TransformerMixin):
    def _note(self, **kw):
        self.log_.append({"step": type(self).__name__, **kw})


class FeatureSelector(_Step):
    """Pins the raw input contract: exactly these columns, in this order. Audit columns can't leak in."""
    def fit(self, X, y=None):
        self.columns_, self.log_ = list(X.columns), []
        return self

    def transform(self, X):
        missing = [c for c in self.columns_ if c not in X.columns]
        if missing:
            raise KeyError(f"Missing raw feature columns: {missing}")
        return X[self.columns_].astype(np.float32).copy()


class PortEncoder(_Step):
    """Destination Port variants (#18): raw | binned (well-known/registered/ephemeral) | drop."""
    def __init__(self, mode="raw"):
        self.mode = mode

    def fit(self, X, y=None):
        if self.mode not in ("raw", "binned", "drop"):
            raise ValueError(self.mode)
        self.log_ = []
        self._note(column=PORT_COL, decision=self.mode, reason="ablation variant")
        return self

    def transform(self, X):
        if self.mode == "raw" or PORT_COL not in X.columns:
            return X
        X = X.copy()
        port = X.pop(PORT_COL)
        if self.mode == "binned":
            X[f"{PORT_COL}{BIN_SEP}wellknown"] = (port < 1024).astype(np.float32)
            X[f"{PORT_COL}{BIN_SEP}registered"] = ((port >= 1024) & (port < 49152)).astype(np.float32)
            X[f"{PORT_COL}{BIN_SEP}ephemeral"] = (port >= 49152).astype(np.float32)
        return X


class SentinelNegativeHandler(_Step):
    """
    Rule (documented, #7):
      * +/-Inf -> NaN (imputed later with the training median)
      * Init_Win_bytes_*: -1 is a sentinel -> kept, plus a '<col>__was_neg1' flag
      * every other feature: negatives are measurement artefacts -> clipped to 0, and a
        '<col>__was_neg' flag is added for columns that had negatives in the TRAINING data
    """
    def fit(self, X, y=None):
        self.sentinel_ = [c for c in SENTINEL_COLS if c in X.columns]
        self.neg_cols_ = [c for c in X.columns if c not in self.sentinel_ and not _is_binary(c)
                          and bool((X[c] < 0).any())]
        self.log_ = []
        for c in self.sentinel_:
            self._note(column=c, decision="keep -1 + flag", reason="sentinel")
        for c in self.neg_cols_:
            self._note(column=c, decision="clip to 0 + flag", reason=f"{int((X[c] < 0).sum())} negatives in train")
        return self

    def transform(self, X):
        X = X.copy()
        X.replace([np.inf, -np.inf], np.nan, inplace=True)
        flags = {}
        for c in self.sentinel_:
            flags[f"{c}{BIN_SEP}was_neg1"] = (X[c] == -1).astype(np.float32)
            X[c] = X[c].clip(lower=-1)
        for c in self.neg_cols_:
            flags[f"{c}{BIN_SEP}was_neg"] = (X[c] < 0).astype(np.float32)
        plain = [c for c in X.columns if c not in self.sentinel_ and not _is_binary(c)]
        X[plain] = X[plain].clip(lower=0)
        return pd.concat([X, pd.DataFrame(flags, index=X.index)], axis=1)


class ConstantColumnDropper(_Step):
    """#8: all-zero / constant / all-NaN columns, decided on training rows only."""
    def fit(self, X, y=None):
        nun = X.nunique(dropna=True)
        self.drop_, self.log_ = [], []
        for c in nun.index[nun <= 1]:
            s = X[c].dropna()
            why = "all_nan" if s.empty else "all_zero" if (s == 0).all() else "constant"
            self.drop_.append(c)
            self._note(column=c, decision="dropped", reason=why)
        return self

    def transform(self, X):
        return X.drop(columns=self.drop_)


class CorrelationPruner(_Step):
    """#9 (optional): drop the later column of any pair with |corr| > threshold; choices logged."""
    def __init__(self, enabled=True, threshold=0.99, method="spearman", sample=300_000, seed=42):
        self.enabled, self.threshold, self.method, self.sample, self.seed = enabled, threshold, method, sample, seed

    def fit(self, X, y=None):
        self.drop_, self.log_ = [], []
        if not self.enabled:
            return self
        cols = [c for c in X.columns if not _is_binary(c)]
        S = X[cols]
        if len(S) > self.sample:
            S = S.sample(self.sample, random_state=self.seed)
        corr = S.corr(method=self.method).abs().to_numpy()
        kept: list[int] = []
        for j, c in enumerate(cols):
            partner = next((i for i in kept if corr[i, j] > self.threshold), None)
            if partner is None:
                kept.append(j)
            else:
                self.drop_.append(c)
                self._note(column=c, decision="dropped", reason=f"|{self.method} corr|={corr[partner, j]:.4f} with '{cols[partner]}'")
        return self

    def transform(self, X):
        return X.drop(columns=self.drop_)


class MedianImputer(_Step):
    def fit(self, X, y=None):
        self.medians_ = X.median(skipna=True).fillna(0.0)
        miss = X.isna().sum()
        self.log_ = []
        for c in miss.index[miss > 0]:
            self._note(column=c, decision="median impute", reason=f"{int(miss[c])} NaN/Inf in train, median={self.medians_[c]:.6g}")
        return self

    def transform(self, X):
        return X.fillna(self.medians_).astype(np.float32)


class Winsorizer(_Step):
    """Clip continuous columns to train-learned quantiles. Binary flags and the raw port are exempt."""
    def __init__(self, quantiles=(0.001, 0.999)):
        self.quantiles = quantiles

    def fit(self, X, y=None):
        self.cols_ = [c for c in X.columns if not _is_binary(c) and c != PORT_COL] if self.quantiles else []
        self.log_ = []
        if self.cols_:
            q = X[self.cols_].quantile(list(self.quantiles))
            self.lo_, self.hi_ = q.iloc[0], q.iloc[1]
            self._note(column="*", decision=f"clip to train quantiles {self.quantiles}", reason=f"{len(self.cols_)} columns")
        return self

    def transform(self, X):
        if not self.cols_:
            return X
        X = X.copy()
        X[self.cols_] = X[self.cols_].clip(lower=self.lo_, upper=self.hi_, axis=1).astype(np.float32)
        return X

    def report(self, X_before, labels):
        """Per class: share of rows with >=1 clipped value (rare classes can live entirely in the tails)."""
        if not self.cols_:
            return pd.Series(dtype=float)
        S = X_before[self.cols_]
        hit = (S.lt(self.lo_, axis=1) | S.gt(self.hi_, axis=1)).any(axis=1)
        return hit.groupby(np.asarray(labels)).mean().round(4)


class SkewLog1p(_Step):
    """log1p on non-negative, heavily right-skewed columns (skew measured on clipped train data)."""
    def __init__(self, skew_threshold=1.0):
        self.skew_threshold = skew_threshold

    def fit(self, X, y=None):
        cand = [c for c in X.columns if not _is_binary(c) and c != PORT_COL and X[c].min() >= 0]
        sk = X[cand].skew()
        self.cols_ = list(sk.index[sk > self.skew_threshold])
        self.log_ = [dict(step="SkewLog1p", column=c, decision="log1p", reason=f"skew={sk[c]:.2f}") for c in self.cols_]
        return self

    def transform(self, X):
        X = X.copy()
        X[self.cols_] = np.log1p(X[self.cols_].clip(lower=0)).astype(np.float32)
        return X


class FeatureScaler(_Step):
    """RobustScaler (default) or QuantileTransformer on continuous columns; flags pass through."""
    def __init__(self, kind="robust", quantile_range=(5.0, 95.0), seed=42):
        self.kind, self.quantile_range, self.seed = kind, quantile_range, seed

    def fit(self, X, y=None):
        self.cols_ = [c for c in X.columns if not _is_binary(c)]
        if self.kind == "robust":
            self.scaler_ = RobustScaler(quantile_range=self.quantile_range)
        elif self.kind == "quantile":
            self.scaler_ = QuantileTransformer(n_quantiles=min(1000, len(X)), output_distribution="normal",
                                               subsample=500_000, random_state=self.seed)
        else:
            raise ValueError(self.kind)
        self.scaler_.fit(X[self.cols_])
        self.log_ = [dict(step="FeatureScaler", column="*", decision=self.kind, reason=f"{len(self.cols_)} columns")]
        return self

    def transform(self, X):
        X = X.copy()
        X[self.cols_] = self.scaler_.transform(X[self.cols_]).astype(np.float32)
        return X


def build_pipeline(cfg: Config, port_mode: str) -> Pipeline:
    """#17: the single artefact that is saved and reused verbatim at deployment."""
    return Pipeline([
        ("select", FeatureSelector()),
        ("port", PortEncoder(port_mode)),
        ("sentinels", SentinelNegativeHandler()),
        ("constants", ConstantColumnDropper()),
        ("prune_corr", CorrelationPruner(cfg.prune_correlated, cfg.corr_threshold, cfg.corr_method,
                                         cfg.corr_sample, cfg.seed)),
        ("impute", MedianImputer()),
        ("winsorize", Winsorizer(cfg.clip_quantiles)),
        ("log1p", SkewLog1p(cfg.log1p_skew_threshold)),
        ("scale", FeatureScaler(cfg.scaler, cfg.robust_quantile_range, cfg.seed)),
    ])


def feature_decision_log(pipe: Pipeline, mode: str) -> pd.DataFrame:
    rows = [dict(port_mode=mode, **r) for _, step in pipe.steps for r in getattr(step, "log_", [])]
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------- #
# 6. Shortcut check (#19)
# --------------------------------------------------------------------------- #
def stratified_cap(y: np.ndarray, cap: int, seed: int) -> np.ndarray:
    rng, out = np.random.default_rng(seed), []
    for cls in np.unique(y):
        ii = np.flatnonzero(y == cls)
        out.append(rng.choice(ii, cap, replace=False) if len(ii) > cap else ii)
    return np.sort(np.concatenate(out))


def importance_check(Xtr, ytr, Xva, yva, cfg, out_dir, mode):
    names = list(Xtr.columns)
    i = stratified_cap(ytr, cfg.importance_cap_per_class, cfg.seed)
    A, ya = Xtr.to_numpy()[i], ytr[i]
    rf = RandomForestClassifier(n_estimators=100, n_jobs=-1, class_weight="balanced_subsample",
                                random_state=cfg.seed).fit(A, ya)
    imp = pd.Series(rf.feature_importances_, index=names).sort_values(ascending=False)
    v = stratified_cap(yva, cfg.importance_cap_per_class // 4, cfg.seed)
    V, yv = Xva.to_numpy()[v], yva[v]
    full_f1 = f1_score(yv, rf.predict(V), average="macro")

    probes = []
    for f in imp.index[:5]:                      # can ONE feature recover most of the performance?
        j = names.index(f)
        dt = DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=cfg.seed)
        dt.fit(A[:, [j]], ya)
        p = dt.predict(V[:, [j]])
        probes.append(dict(feature=f, importance=imp[f], single_feat_macro_f1=f1_score(yv, p, average="macro"),
                           single_feat_bal_acc=balanced_accuracy_score(yv, p)))
    probes = pd.DataFrame(probes)
    suspect = bool(imp.iloc[0] > cfg.shortcut_top1 or imp.iloc[:2].sum() > cfg.shortcut_top2)
    imp.to_csv(out_dir / "feature_importance.csv", header=["importance"])
    probes.to_csv(out_dir / "shortcut_probes.csv", index=False)
    print(f"[{mode}] RF macro-F1 (val sample) {full_f1:.3f}; top1={imp.iloc[0]:.3f}, top2={imp.iloc[:2].sum():.3f}"
          f" -> {'SHORTCUT SUSPECT' if suspect else 'no dominant feature'}")
    print(probes.round(3).to_string(index=False))
    return suspect


# --------------------------------------------------------------------------- #
# Per-port-mode run + reusable helpers
# --------------------------------------------------------------------------- #
def run_port_mode(mode, X, meta, cfg, out_dir, log_dir):
    print(f"\n=== port mode: {mode} ===")
    d = out_dir / "processed" / mode
    d.mkdir(parents=True, exist_ok=True)
    idx = {s: np.flatnonzero(meta["split"].to_numpy() == s) for s in ("train", "val", "test", "monday_holdout")}
    y = meta["label_id"].to_numpy()

    pipe = build_pipeline(cfg, mode)
    Xtr = pipe.fit_transform(X.iloc[idx["train"]])               # fitted on train ONLY
    names = list(Xtr.columns)
    outs = {"train": Xtr}
    for s in ("val", "test", "monday_holdout"):
        if len(idx[s]):
            outs[s] = pipe.transform(X.iloc[idx[s]])
    for s, arr in outs.items():
        np.save(d / f"X_{s}.npy", arr.to_numpy(np.float32))
        np.save(d / f"y_{s}.npy", y[idx[s]])
    joblib.dump(pipe, d / "pipeline.joblib", compress=3)
    json.dump({"raw_input_columns": pipe.named_steps["select"].columns_, "output_columns": names,
               "label_to_id": LABEL_TO_ID}, open(d / "schema.json", "w"), indent=2)
    feature_decision_log(pipe, mode).to_csv(log_dir / f"feature_decisions_{mode}.csv", index=False)
    print(f"{len(names)} model features; shapes: " + ", ".join(f"{k}={v.shape}" for k, v in outs.items()))

    # how much of each class sits in the clipped tails (rare classes can vanish into 99.9th pct)
    if cfg.clip_quantiles:
        s = stratified_cap(y[idx["train"]], 20_000, cfg.seed)
        pos = [n for n, _ in pipe.steps].index("winsorize")
        before = pipe[:pos].transform(X.iloc[idx["train"][s]])
        rep = pipe.named_steps["winsorize"].report(before, meta["label"].astype(str).to_numpy()[idx["train"][s]])
        rep.to_csv(log_dir / f"clip_share_by_class_{mode}.csv", header=["share_rows_with_clipped_value"])
        print("share of rows with >=1 clipped value, per class:\n", rep.to_string())

    if cfg.run_importance:
        importance_check(Xtr, y[idx["train"]], outs["val"], y[idx["val"]], cfg, log_dir, mode)


def load_interim(out_dir: Path):
    """Raw (pre-pipeline) features + meta with split / CV-fold columns."""
    out_dir = Path(out_dir)
    names = json.load(open(out_dir / "interim" / "feature_names.json"))
    X = pd.DataFrame(np.load(out_dir / "interim" / "X_raw.npy"), columns=names)
    meta = pd.read_csv(out_dir / "interim" / "meta.csv.gz")
    return X, meta


def cv_fold_data(X_raw, meta, repeat, fold, port_mode, cfg: Config):
    """
    One CV fold with a FRESH pipeline fitted on that fold's training rows only.
    Also returns the Monday (all-benign) holdout transformed by the same pipeline, so the
    false-alarm rate is measured with every fold's model.
    """
    col = meta[f"cv_r{repeat}"].to_numpy()
    tr, te = np.flatnonzero((col >= 0) & (col != fold)), np.flatnonzero(col == fold)
    mon = np.flatnonzero(meta["split"].to_numpy() == "monday_holdout")
    y = meta["label_id"].to_numpy()
    pipe = build_pipeline(cfg, port_mode)
    Xtr = pipe.fit_transform(X_raw.iloc[tr])
    return dict(pipeline=pipe, X_train=Xtr, y_train=y[tr], X_test=pipe.transform(X_raw.iloc[te]), y_test=y[te],
                X_monday=pipe.transform(X_raw.iloc[mon]) if len(mon) else None, y_monday=y[mon])


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="input")
    ap.add_argument("--output", default="output")
    ap.add_argument("--port-modes", nargs="+", default=["raw"], choices=["raw", "binned", "drop"])
    ap.add_argument("--keep-duplicates", action="store_true", help="audit exact duplicates but do not drop")
    ap.add_argument("--no-correlation-pruning", action="store_true")
    ap.add_argument("--no-importance", action="store_true")
    ap.add_argument("--scaler", default="robust", choices=["robust", "quantile"])
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    cfg = Config(input_dir=Path(a.input), output_dir=Path(a.output), port_modes=tuple(a.port_modes),
                 seed=a.seed, drop_exact_duplicates=not a.keep_duplicates,
                 prune_correlated=not a.no_correlation_pruning, run_importance=not a.no_importance,
                 scaler=a.scaler)

    out, log_dir = cfg.output_dir, cfg.output_dir / "logs"
    (out / "interim").mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    log = CleaningLog()

    X, meta = load_all(cfg, log)
    print("\nClass counts (raw):\n", meta["label"].value_counts().reindex(CANONICAL_LABELS).to_string())
    audit_invalid(X, meta, log, log_dir)
    audit_negatives(X, meta, log, log_dir)
    X, meta = audit_duplicates(X, meta, cfg, log, log_dir)      # BEFORE splitting
    audit_near_duplicates(X, meta, cfg, log, log_dir)
    meta = make_splits(meta, cfg, log_dir)

    np.save(out / "interim" / "X_raw.npy", X.to_numpy(np.float32))
    json.dump(list(X.columns), open(out / "interim" / "feature_names.json", "w"), indent=2)
    meta.to_csv(out / "interim" / "meta.csv.gz", index=False)
    print("\nsplit sizes:\n", meta.groupby(["split"], observed=True).size().to_string())

    for mode in cfg.port_modes:
        run_port_mode(mode, X, meta, cfg, out, log_dir)

    log.save(log_dir / "cleaning_log.csv")
    print(f"\nCleaning log: {log_dir / 'cleaning_log.csv'}")
    print("""
LIMITATIONS: the dataset has no usable timestamps/flow IDs, so no grouped or temporal split is possible.
Each rare class most likely comes from one attack session, so random-split / k-fold scores are OPTIMISTIC.
Report per-class results (esp. Heartbleed, SQLi, Infiltration) and the Monday false-alarm rate alongside macro metrics.""")


if __name__ == "__main__":
    # Re-import under the real module name so joblib pickles the pipeline classes as
    # `preprocess_nids.X` (not `__main__.X`), which keeps pipeline.joblib loadable elsewhere.
    import preprocess_nids
    preprocess_nids.main()
