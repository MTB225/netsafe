"""Temperature scaling, rejection threshold and leave-one-class-out unknown test (#16)."""
from __future__ import annotations

from dataclasses import replace

import numpy as np
import torch
import torch.nn.functional as F

from preprocess_nids import LABEL_TO_ID

from .config import TrainConfig
from .data import Fold
from .train import get_device, predict_logits, train_mlp


def fit_temperature(logits: np.ndarray, y: np.ndarray, t_min=0.05, t_max=20.0) -> float:
    """One scalar T minimising validation NLL (T>1 softens over-confident logits).
    T is bounded to [t_min, t_max] (near-separable validation sets would otherwise drive T -> 0)."""
    lg, yt = torch.from_numpy(logits).float(), torch.from_numpy(y).long()
    lo, hi = float(np.log(t_min)), float(np.log(t_max))
    log_t = torch.zeros(1, requires_grad=True)
    opt = torch.optim.LBFGS([log_t], lr=0.5, max_iter=100, line_search_fn="strong_wolfe")

    def closure():
        opt.zero_grad()
        loss = F.cross_entropy(lg / log_t.clamp(lo, hi).exp(), yt)
        loss.backward()
        return loss
    opt.step(closure)
    t = float(log_t.detach().clamp(lo, hi).exp())
    return t if np.isfinite(t) else 1.0


def softmax(logits, T=1.0) -> np.ndarray:
    z = logits / T
    z = z - z.max(1, keepdims=True)
    e = np.exp(z)
    return (e / e.sum(1, keepdims=True)).astype(np.float32)


def ece(probs, y, bins=15) -> float:
    conf, pred = probs.max(1), probs.argmax(1)
    edges, total = np.linspace(0, 1, bins + 1), 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            total += m.mean() * abs((pred[m] == y[m]).mean() - conf[m].mean())
    return float(total)


def choose_threshold(probs_val: np.ndarray, keep: float = 0.95) -> float:
    """Reject flows whose max-probability is below the (1-keep) quantile of validation confidences."""
    return float(np.quantile(probs_val.max(1), 1 - keep))


def mlp_outputs(res, fold: Fold, cfg: TrainConfig) -> dict:
    """Calibrated probabilities for val/test/Monday plus the rejection threshold."""
    dev = get_device(cfg)
    lv = predict_logits(res.model, fold.X_val, dev)
    T = fit_temperature(lv, fold.y_val)
    pv = softmax(lv, T)
    out = dict(T=T, thr=choose_threshold(pv, cfg.reject_keep),
               ece_before=ece(softmax(lv), fold.y_val), ece_after=ece(pv, fold.y_val), probs_val=pv)
    for name, X in (("te", fold.X_te), ("mon", fold.X_mon)):
        out[f"probs_{name}"] = softmax(predict_logits(res.model, X, dev), T) if X is not None else None
    return out


def loco_unknown_test(fold: Fold, cfg: TrainConfig, class_name: str, seed: int, strategy=None) -> dict:
    """Train without `class_name`; how many of its flows does the rejection threshold catch?
    Note: the preprocessing pipeline of `fold` was fitted with that class present (minor leakage)."""
    c = LABEL_TO_ID[class_name]
    parts = [(fold.X_tr, fold.y_tr), (fold.X_val, fold.y_val)] + ([(fold.X_te, fold.y_te)] if fold.X_te is not None else [])
    X_unk = np.concatenate([X[y == c] for X, y in parts])         # unseen by the model by construction
    if len(X_unk) == 0:
        return dict(cls=class_name, n_unknown=0)
    drop = lambda X, y: (X[y != c], y[y != c])
    f2 = replace(fold, name=f"{fold.name}_no_{c}")
    f2.X_tr, f2.y_tr = drop(fold.X_tr, fold.y_tr)
    f2.X_val, f2.y_val = drop(fold.X_val, fold.y_val)
    if fold.X_te is not None:
        f2.X_te, f2.y_te = drop(fold.X_te, fold.y_te)
    res = train_mlp(f2, cfg, seed, strategy, verbose=False)
    o = mlp_outputs(res, f2, cfg)
    pu = softmax(predict_logits(res.model, X_unk, get_device(cfg)), o["T"])
    thr = o["thr"]
    out = dict(cls=class_name, n_unknown=len(X_unk), threshold=thr, temperature=o["T"],
               unknown_rejected=float((pu.max(1) < thr).mean()),
               unknown_predicted_benign_confidently=float(((pu.max(1) >= thr) & (pu.argmax(1) == 0)).mean()))
    if o["probs_te"] is not None:
        out["known_test_rejected"] = float((o["probs_te"].max(1) < thr).mean())
    if o["probs_mon"] is not None:
        out["monday_rejected"] = float((o["probs_mon"].max(1) < thr).mean())
    return out
