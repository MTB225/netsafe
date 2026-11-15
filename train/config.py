from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

STRATEGIES = {
    "s0": "plain cross-entropy",
    "s1": "inverse-sqrt class weights (capped)",
    "s2": "per-epoch cap on big classes + recomputed s1 weights",
    "s3": "softened class-balanced sampler (no loss weights)",
    "s4a": "focal loss, no weights",
    "s4b": "focal loss + s1 weights",
    "s5": "label smoothing + s1 weights",
    "s6": "s1 weights + noisy oversampling of small classes (EXPERIMENTAL)",
}
WEIGHTED = {"s1", "s2", "s4b", "s5", "s6"}


@dataclass
class TrainConfig:
    # data
    processed_root: Path = Path("output/processed")
    interim_dir: Path = Path("output/interim")
    out_dir: Path = Path("runs")
    port_mode: str = "raw"                 # raw | binned | drop
    val_frac: float = 0.12                 # inner validation carved from each CV fold's training rows
    # model (#2)
    hidden: tuple = (256, 128, 64)
    dropout: float = 0.2
    batchnorm: bool = False
    batch_size: int = 2048
    max_epochs: int = 60
    patience: int = 10                     # early stopping on val macro-F1 (ex-tiny)
    lr: float = 1e-3
    weight_decay: float = 1e-4
    sched_factor: float = 0.5
    sched_patience: int = 4
    seeds: tuple = (0, 1, 2, 3, 4)
    device: str = "auto"
    # imbalance (#4-#7)
    strategy: str = "s1"
    weight_ceiling: float = 50.0
    cap_per_epoch: int = 30_000
    cap_classes: tuple = ("Benign", "DoS Hulk", "DDoS", "PortScan")
    sampler_power: float = 0.5             # s3: class prob ~ n_c^power (0 = fully balanced)
    epoch_samples: int = 200_000           # s3 samples per epoch
    focal_gamma: float = 2.0
    label_smoothing: float = 0.1
    oversample_target: int = 500           # s6
    oversample_noise: float = 0.05         # s6, in scaled feature units
    # evaluation (#10, #16)
    n_boot: int = 200
    reject_keep: float = 0.95              # keep 95% of validation rows when setting the rejection threshold
