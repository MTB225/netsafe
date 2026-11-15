"""Shared evaluation for MLP and tree baselines (#10-#14). Everything works from a confusion matrix."""
from __future__ import annotations

import warnings
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_curve

from preprocess_nids import CANONICAL_LABELS, LABEL_TO_ID

from .utils import dump_json

K = len(CANONICAL_LABELS)
TINY_NAMES = ["Web Attack - SQL Injection", "Infiltration", "Heartbleed"]
TINY_IDS = np.array([LABEL_TO_ID[n] for n in TINY_NAMES])
RARE_FOR_PR = ["Bot", "Web Attack - Brute Force", "Web Attack - XSS", *TINY_NAMES]
GROUPS = {   # expected confusions (#13)
    "Hulk/GoldenEye/DDoS": ["DoS Hulk", "DoS GoldenEye", "DDoS"],
    "slowloris/Slowhttptest": ["DoS slowloris", "DoS Slowhttptest"],
    "web attacks": ["Web Attack - Brute Force", "Web Attack - XSS", "Web Attack - SQL Injection"],
}


def confusion(y, pred, k=K):
    return np.bincount(y.astype(np.int64) * k + pred.astype(np.int64), minlength=k * k).reshape(k, k)


def _div(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    return np.divide(a, b, out=np.zeros(np.broadcast(a, b).shape), where=b > 0)


def prf(cm):
    tp, sup, pn = np.diag(cm).astype(float), cm.sum(1).astype(float), cm.sum(0).astype(float)
    p, r = _div(tp, pn), _div(tp, sup)
    return p, r, _div(2 * p * r, p + r), sup


def macro_views(cm) -> dict:
    """Macro-F1 over classes that have support: all, excluding the three tiny classes, and weighted (#11)."""
    _, _, f, sup = prf(cm)
    present = sup > 0
    ex = present & ~np.isin(np.arange(K), TINY_IDS)
    if not ex.any():
        ex = present
    return dict(macro_f1_all=float(f[present].mean()), macro_f1_ex_tiny=float(f[ex].mean()),
                weighted_f1=float((f * sup).sum() / sup.sum()), accuracy=float(np.diag(cm).sum() / cm.sum()))


def selection_score(y, pred) -> float:
    """Checkpoint-selection metric (#8): macro-F1 excluding tiny classes."""
    return macro_views(confusion(y, pred))["macro_f1_ex_tiny"]


def wilson(k, n, z=1.96):
    k, n = np.asarray(k, float), np.asarray(n, float)
    with np.errstate(divide="ignore", invalid="ignore"):
        p = k / n
        den = 1 + z * z / n
        centre = (p + z * z / (2 * n)) / den
        half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    ok = n > 0
    return np.where(ok, centre - half, np.nan), np.where(ok, centre + half, np.nan)


def bootstrap_f1(y, pred, n_boot, seed=0):
    """Row-bootstrap 95% CI for per-class F1 and for macro-F1 (ex-tiny)."""
    if n_boot <= 0:
        return np.full(K, np.nan), np.full(K, np.nan), (np.nan, np.nan)
    rng, n = np.random.default_rng(seed), len(y)
    code = y.astype(np.int64) * K + pred.astype(np.int64)
    f1s, macro = np.empty((n_boot, K)), np.empty(n_boot)
    for b in range(n_boot):
        cm = np.bincount(code[rng.integers(0, n, n)], minlength=K * K).reshape(K, K)
        _, _, f, sup = prf(cm)
        f1s[b] = np.where(sup > 0, f, np.nan)
        macro[b] = macro_views(cm)["macro_f1_ex_tiny"]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        lo, hi = np.nanpercentile(f1s, [2.5, 97.5], axis=0)
    return lo, hi, tuple(np.percentile(macro, [2.5, 97.5]))


def per_class_table(y, pred, n_boot=200, seed=0):
    cm = confusion(y, pred)
    p, r, f, sup = prf(cm)
    tp, pn = np.diag(cm), cm.sum(0)
    plo, phi = wilson(tp, pn)
    rlo, rhi = wilson(tp, sup)
    flo, fhi, macro_ci = bootstrap_f1(y, pred, n_boot, seed)
    df = pd.DataFrame(dict(cls=CANONICAL_LABELS, support=sup.astype(int), predicted=pn.astype(int),
                           precision=p, precision_lo=plo, precision_hi=phi,
                           recall=r, recall_lo=rlo, recall_hi=rhi, f1=f, f1_lo=flo, f1_hi=fhi))
    mask = df["support"] == 0
    df.loc[mask, df.columns.difference(["cls", "support", "predicted"])] = np.nan
    return df, cm, macro_ci


def group_confusion(cm):
    rows = []
    for name, members in GROUPS.items():
        ids = [LABEL_TO_ID[m] for m in members]
        sup = cm[ids].sum()
        if sup == 0:
            continue
        sub = cm[np.ix_(ids, ids)]
        rows.append(dict(group=name, rows=int(sup), correct=np.trace(sub) / sup,
                         confused_within_group=(sub.sum() - np.trace(sub)) / sup,
                         predicted_outside_group=1 - sub.sum() / sup))
    inf, ben = LABEL_TO_ID["Infiltration"], LABEL_TO_ID["Benign"]
    if cm[inf].sum():
        rows.append(dict(group="Infiltration->Benign", rows=int(cm[inf].sum()), correct=cm[inf, inf] / cm[inf].sum(),
                         confused_within_group=cm[inf, ben] / cm[inf].sum(), predicted_outside_group=np.nan))
    if cm[ben].sum():
        rows.append(dict(group="Benign->Infiltration", rows=int(cm[ben].sum()), correct=np.nan,
                         confused_within_group=cm[ben, inf] / cm[ben].sum(), predicted_outside_group=np.nan))
    return pd.DataFrame(rows)


def binary_view(y, pred, pred_mon=None) -> dict:
    """Benign vs any attack (#12). A rejected/unknown flow (-1) counts as an alert."""
    atk = y != 0
    out = dict(detection_rate=float((pred[atk] != 0).mean()) if atk.any() else np.nan,
               false_alarm_rate=float((pred[~atk] != 0).mean()) if (~atk).any() else np.nan)
    if pred_mon is not None and len(pred_mon):
        out["monday_false_alarm_rate"] = float((pred_mon != 0).mean())
    return out


def plot_pr(y, probs, path):
    aps, fig = {}, plt.figure(figsize=(7, 5))
    for name in RARE_FOR_PR:
        c = LABEL_TO_ID[name]
        t = y == c
        if t.sum() == 0:
            continue
        pr, rc, _ = precision_recall_curve(t, probs[:, c])
        aps[name] = float(average_precision_score(t, probs[:, c]))
        plt.plot(rc, pr, label=f"{name} (AP={aps[name]:.2f}, n={int(t.sum())})")
    plt.xlabel("recall"); plt.ylabel("precision"); plt.legend(fontsize=7); plt.grid(alpha=.3)
    plt.tight_layout(); fig.savefig(path, dpi=130); plt.close(fig)
    return aps


def plot_confusion(cm, path):
    norm = _div(cm, cm.sum(1, keepdims=True))
    fig = plt.figure(figsize=(9, 8))
    plt.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    plt.xticks(range(K), CANONICAL_LABELS, rotation=90, fontsize=7)
    plt.yticks(range(K), CANONICAL_LABELS, fontsize=7)
    plt.xlabel("predicted"); plt.ylabel("true"); plt.colorbar(fraction=.04)
    plt.tight_layout(); fig.savefig(path, dpi=130); plt.close(fig)
    return norm


def full_report(y, probs, probs_mon=None, out_dir=None, n_boot=200, seed=0) -> dict:
    """Per-class P/R/F1 + CIs, three macro-F1s, confusion, expected-confusion groups, binary view, PR curves."""
    pred = probs.argmax(1)
    table, cm, macro_ci = per_class_table(y, pred, n_boot, seed)
    summary = {**macro_views(cm), "macro_f1_ex_tiny_lo": macro_ci[0], "macro_f1_ex_tiny_hi": macro_ci[1],
               **binary_view(y, pred, probs_mon.argmax(1) if probs_mon is not None else None), "n_test": int(len(y))}
    if out_dir is not None:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        table.to_csv(out / "per_class.csv", index=False)
        norm = plot_confusion(cm, out / "confusion.png")
        pd.DataFrame(norm, index=CANONICAL_LABELS, columns=CANONICAL_LABELS).to_csv(out / "confusion_row_normalised.csv")
        group_confusion(cm).to_csv(out / "expected_confusions.csv", index=False)
        for k, v in plot_pr(y, probs, out / "pr_curves.png").items():
            summary[f"ap_{k}"] = v
        dump_json(summary, out / "summary.json")
    return summary
