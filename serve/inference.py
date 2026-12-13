"""Model loading and prediction, shared by the HTTP backend (serve.app) and the NIPS (nips.*)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import numpy as np
import onnxruntime as ort

from .cicflow_adapter import to_cicids

EXPORT_DIR = Path(os.environ.get("NIDS_EXPORT_DIR", "runs/final/export"))
BIN_SEP, PORT_COL = "__", "Destination Port"
LABELS = ["Benign", "DoS Hulk", "PortScan", "DDoS", "DoS GoldenEye", "FTP-Patator", "SSH-Patator",
          "DoS slowloris", "DoS Slowhttptest", "Bot", "Web Attack - Brute Force", "Web Attack - XSS",
          "Web Attack - SQL Injection", "Infiltration", "Heartbleed"]          # same order as training ids

SPEC = json.load(open(EXPORT_DIR / "preprocessing_spec.json"))
CFG = json.load(open(EXPORT_DIR / "deploy_config.json"))
SESSION = ort.InferenceSession(str(EXPORT_DIR / "mlp.onnx"), providers=["CPUExecutionProvider"])
TEMPERATURE = float(CFG["temperature"])


def _columns(data, names) -> dict:
    """{column: float32 array} from a pandas DataFrame or a list of row dicts (pandas itself is not needed)."""
    if hasattr(data, "columns"):
        return {c: np.array(data[c], dtype=np.float32) for c in names}
    return {c: np.array([row[c] for row in data], dtype=np.float32) for c in names}


def preprocess(data, spec: dict) -> np.ndarray:
    """Same steps as the training pipeline, from the JSON spec (NumPy only, so the desktop build stays small)."""
    X = _columns(data, spec["raw_columns"])
    mode = spec["port_mode"]
    if mode != "raw":
        port = X.pop(PORT_COL)
        if mode == "binned":
            X[f"{PORT_COL}{BIN_SEP}wellknown"] = (port < 1024).astype(np.float32)
            X[f"{PORT_COL}{BIN_SEP}registered"] = ((port >= 1024) & (port < 49152)).astype(np.float32)
            X[f"{PORT_COL}{BIN_SEP}ephemeral"] = (port >= 49152).astype(np.float32)
    for c, v in X.items():
        v[np.isinf(v)] = np.nan
    flags = {}
    for c in spec["sentinel"]:
        flags[f"{c}{BIN_SEP}was_neg1"] = (X[c] == -1).astype(np.float32)
        X[c] = np.maximum(X[c], -1)                       # np.maximum keeps NaN, like pandas clip
    for c in spec["neg_cols"]:
        flags[f"{c}{BIN_SEP}was_neg"] = (X[c] < 0).astype(np.float32)
    for c in X:
        if c not in spec["sentinel"] and BIN_SEP not in c:
            X[c] = np.maximum(X[c], 0)
    X.update(flags)
    for c in spec["drop"]:
        del X[c]
    for c, m in spec["medians"].items():
        if c in X:
            X[c] = np.where(np.isnan(X[c]), np.float32(m), X[c])
    for c in spec["clip_cols"]:
        X[c] = np.clip(X[c], np.float32(spec["clip_lo"][c]), np.float32(spec["clip_hi"][c]))
    for c in spec["log_cols"]:
        X[c] = np.log1p(np.maximum(X[c], 0))
    for c, center, scale in zip(spec["scale_cols"], spec["scale_center"], spec["scale_scale"]):
        X[c] = (X[c].astype(np.float64) - center) / scale
    return np.column_stack([X[c] for c in spec["output_columns"]]).astype(np.float32)


def predict_probs(data) -> np.ndarray:
    logits = SESSION.run(None, {"features": preprocess(data, SPEC)})[0] / TEMPERATURE
    logits -= logits.max(1, keepdims=True)
    e = np.exp(logits)
    return e / e.sum(1, keepdims=True)


def predict_flow(flow: dict) -> tuple[str, float]:
    """One flow dict from the Python cicflowmeter -> (label, confidence)."""
    row = to_cicids(flow)
    missing = [c for c in SPEC["raw_columns"] if c not in row]
    if missing:
        raise KeyError(f"adapter cannot supply columns: {missing}")
    p = predict_probs([row])[0]
    k = int(p.argmax())
    return LABELS[k], float(p[k])
