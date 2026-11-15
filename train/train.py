"""MLP training loop with AdamW, plateau scheduler and early stopping on validation macro-F1 (#2, #4-#8)."""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F

from preprocess_nids import CANONICAL_LABELS, LABEL_TO_ID

from .config import STRATEGIES, WEIGHTED, TrainConfig
from .data import Fold, oversample_rare
from .evaluate import selection_score
from .models import MLP, FocalLoss, class_weights
from .utils import set_determinism

K = len(CANONICAL_LABELS)


@dataclass
class TrainResult:
    model: nn.Module
    history: pd.DataFrame
    best_epoch: int
    best_score: float
    strategy: str
    seed: int
    class_weights: np.ndarray | None


def get_device(cfg: TrainConfig):
    if cfg.device == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    return torch.device(cfg.device)


@torch.no_grad()
def predict_logits(model, X, device, bs=65536) -> np.ndarray:
    model.eval()
    out = [model(torch.from_numpy(X[s:s + bs]).to(device)).float().cpu().numpy() for s in range(0, len(X), bs)]
    return np.concatenate(out) if out else np.zeros((0, K), np.float32)


def _epoch_indices(strategy, n, cls_idx, cap_ids, cfg, rng, sample_p):
    if strategy == "s2":                                   # fresh random cap on big classes each epoch (#5)
        parts = []
        for c, ii in cls_idx.items():
            parts.append(rng.choice(ii, cfg.cap_per_epoch, replace=False) if c in cap_ids and len(ii) > cfg.cap_per_epoch else ii)
        idx = np.concatenate(parts)
        rng.shuffle(idx)
        return idx
    if strategy == "s3":
        return rng.choice(n, size=min(n, cfg.epoch_samples), replace=True, p=sample_p)
    return rng.permutation(n)


def train_mlp(fold: Fold, cfg: TrainConfig, seed: int, strategy: str | None = None,
              fixed_epochs: int | None = None, verbose: bool = True) -> TrainResult:
    """Only fold.X_tr is rebalanced; validation/test/Monday are never touched."""
    strategy = strategy or cfg.strategy
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy}; choose from {list(STRATEGIES)}")
    set_determinism(seed)
    dev, rng = get_device(cfg), np.random.default_rng(seed)

    Xtr, ytr = fold.X_tr, fold.y_tr
    if strategy == "s6":
        Xtr, ytr = oversample_rare(Xtr, ytr, fold.feature_names, cfg.oversample_target, cfg.oversample_noise, seed, K)

    counts = np.bincount(ytr, minlength=K)
    cap_ids = {LABEL_TO_ID[n] for n in cfg.cap_classes}
    eff = counts.copy()
    if strategy == "s2":
        for c in cap_ids:
            eff[c] = min(eff[c], cfg.cap_per_epoch)        # weights follow the capped counts, no double correction
    w = class_weights(eff, cfg.weight_ceiling) if strategy in WEIGHTED else None
    w_t = torch.from_numpy(w).to(dev) if w is not None else None

    if strategy in ("s4a", "s4b"):
        loss_fn = FocalLoss(w_t if strategy == "s4b" else None, cfg.focal_gamma)
    elif strategy == "s5":
        loss_fn = nn.CrossEntropyLoss(weight=w_t, label_smoothing=cfg.label_smoothing)
    else:
        loss_fn = nn.CrossEntropyLoss(weight=w_t)

    cls_idx = {int(c): np.flatnonzero(ytr == c) for c in np.flatnonzero(counts)}
    sample_p = None
    if strategy == "s3":
        sample_p = counts[ytr].astype(np.float64) ** (-cfg.sampler_power)
        sample_p /= sample_p.sum()

    model = MLP(Xtr.shape[1], K, cfg.hidden, cfg.dropout, cfg.batchnorm).to(dev)
    opt = torch.optim.AdamW(model.parameters(), lr=cfg.lr, weight_decay=cfg.weight_decay)
    sched = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, mode="max", factor=cfg.sched_factor,
                                                       patience=cfg.sched_patience)
    Xt, yt = torch.from_numpy(Xtr).to(dev), torch.from_numpy(ytr).to(dev)

    best, best_state, best_epoch, bad, hist = -1.0, None, 0, 0, []
    n_epochs = fixed_epochs or cfg.max_epochs
    for ep in range(1, n_epochs + 1):
        model.train()
        idx = torch.from_numpy(_epoch_indices(strategy, len(ytr), cls_idx, cap_ids, cfg, rng, sample_p)).to(dev)
        tot, nb = 0.0, 0
        for s in range(0, len(idx), cfg.batch_size):
            b = idx[s:s + cfg.batch_size]
            if len(b) < 2:                                  # BatchNorm cannot train on a single row
                continue
            opt.zero_grad(set_to_none=True)
            loss = loss_fn(model(Xt[b]), yt[b])
            loss.backward()
            opt.step()
            tot += loss.item()
            nb += 1
        logits = predict_logits(model, fold.X_val, dev)
        score = selection_score(fold.y_val, logits.argmax(1))
        vloss = float(F.cross_entropy(torch.from_numpy(logits), torch.from_numpy(fold.y_val)))
        sched.step(score)
        hist.append(dict(epoch=ep, train_loss=tot / max(nb, 1), val_loss=vloss, val_macro_f1_ex_tiny=score,
                         lr=opt.param_groups[0]["lr"]))
        if verbose:
            print(f"[{strategy} seed{seed}] ep{ep:3d} loss {tot / max(nb, 1):.4f} val_macroF1 {score:.4f}")
        if score > best + 1e-6:
            best, best_epoch, bad = score, ep, 0
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
        else:
            bad += 1
            if fixed_epochs is None and bad >= cfg.patience:
                break
    if fixed_epochs is None and best_state is not None:     # checkpoint = best val macro-F1, not val loss (#8)
        model.load_state_dict(best_state)
    else:
        best_epoch = n_epochs
    return TrainResult(model, pd.DataFrame(hist), best_epoch, best, strategy, seed, w)
