from __future__ import annotations

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F


class MLP(nn.Module):
    def __init__(self, n_in, n_classes, hidden=(256, 128, 64), dropout=0.2, batchnorm=False):
        super().__init__()
        layers, d = [], n_in
        for h in hidden:
            layers.append(nn.Linear(d, h))
            if batchnorm:
                layers.append(nn.BatchNorm1d(h))
            layers += [nn.ReLU(), nn.Dropout(dropout)]
            d = h
        layers.append(nn.Linear(d, n_classes))
        self.net = nn.Sequential(*layers)

    def forward(self, x):
        return self.net(x)


def class_weights(counts: np.ndarray, ceiling: float = 50.0) -> np.ndarray:
    """Inverse-sqrt frequency, capped (#4). Absent classes get weight 0."""
    w = np.zeros(len(counts), dtype=np.float32)
    present = counts > 0
    w[present] = np.minimum(np.sqrt(counts.max() / counts[present]), ceiling)
    return w


class FocalLoss(nn.Module):
    def __init__(self, weight=None, gamma=2.0):
        super().__init__()
        self.register_buffer("weight", weight)
        self.gamma = gamma

    def forward(self, logits, y):
        logp = F.log_softmax(logits, dim=1)
        nll = F.nll_loss(logp, y, weight=self.weight, reduction="none")
        pt = torch.exp(-F.nll_loss(logp, y, reduction="none"))
        return ((1.0 - pt) ** self.gamma * nll).mean()
