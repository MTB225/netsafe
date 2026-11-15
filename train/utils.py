"""Determinism, checksums and per-run logging (#17)."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import platform
import random
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import numpy as np

os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")   # needed for deterministic CUDA matmuls


def set_determinism(seed: int):
    import torch
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    torch.use_deterministic_algorithms(True, warn_only=True)


def sha256_file(path, chunk=1 << 22) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def env_info() -> dict:
    libs = ["torch", "numpy", "pandas", "scikit-learn", "scipy", "lightgbm", "onnx", "onnxruntime", "joblib"]
    versions = {}
    for lib in libs:
        try:
            versions[lib] = metadata.version(lib)
        except metadata.PackageNotFoundError:
            versions[lib] = None
    try:
        import torch
        cuda = dict(available=torch.cuda.is_available(), version=torch.version.cuda)
    except Exception:
        cuda = None
    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        commit = None
    return dict(python=sys.version, platform=platform.platform(), libs=versions, cuda=cuda, git_commit=commit)


def _json_default(o):
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    return str(o)


def dump_json(obj, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, default=_json_default)


class RunLogger:
    """Writes config.json, env.json and data_checksums.json once per stage invocation."""

    def __init__(self, run_dir, cfg, data_files=(), extra=None):
        self.dir = Path(run_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        dump_json({"config": dataclasses.asdict(cfg), "extra": extra or {}}, self.dir / "config.json")
        dump_json(env_info(), self.dir / "env.json")
        dump_json({str(p): sha256_file(p) for p in data_files if Path(p).exists()}, self.dir / "data_checksums.json")

    def log(self, name, obj):
        dump_json(obj, self.dir / f"{name}.json")
