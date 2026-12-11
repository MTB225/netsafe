"""MLP scoring of finished flows + a small history so the UI can show real neuron activations."""
from __future__ import annotations

import os
import threading
from collections import deque
from pathlib import Path

import numpy as np

from nips.engine import flow_key_from_flow


class FlowScorer:
    """Callable used by the NIPS as its predictor: flow dict (Python cicflowmeter) -> (label, confidence)."""

    def __init__(self, model_dir, history: int = 300):
        os.environ["NIDS_EXPORT_DIR"] = str(model_dir)        # serve.inference reads this when it is imported
        from serve import inference as inf                    # raises if the model files are missing
        from serve.cicflow_adapter import to_cicids
        self.inf, self.to_cicids = inf, to_cicids
        self.model_dir = model_dir
        self._ring: deque = deque(maxlen=history)
        self._lock = threading.Lock()
        self._weights = None

    def __call__(self, flow: dict):
        inf = self.inf
        row = self.to_cicids(flow)
        missing = [c for c in inf.SPEC["raw_columns"] if c not in row]
        if missing:
            raise KeyError(f"adapter cannot supply columns: {missing}")
        x = inf.preprocess([row], inf.SPEC)
        logits = inf.SESSION.run(None, {"features": x})[0][0] / inf.TEMPERATURE
        e = np.exp(logits - logits.max())
        p = e / e.sum()
        k = int(p.argmax())
        label, conf = inf.LABELS[k], float(p[k])
        with self._lock:
            self._ring.appendleft(dict(id=flow_key_from_flow(flow), ts=float(flow.get("_now", 0)), src=flow.get("src_ip"),
                                       dst=flow.get("dst_ip"), dst_port=flow.get("dst_port"), label=label,
                                       confidence=round(conf, 4), x=x[0]))
        return label, conf

    def recent(self, n: int = 50) -> list[dict]:
        with self._lock:
            return [{k: v for k, v in r.items() if k != "x"} for r in list(self._ring)[:n]]

    def _load_weights(self):
        """Layer weights: from mlp_weights.npz (written by the desktop build), else straight from mlp.onnx."""
        npz = Path(self.model_dir) / "mlp_weights.npz"
        if npz.exists():
            with np.load(npz) as z:
                n = len(z.files) // 2
                return [z[f"W{k}"] for k in range(n)], [z[f"b{k}"] for k in range(n)]
        from viz.neuron_viz import weights_from_onnx          # needs the onnx package
        return weights_from_onnx(Path(self.model_dir) / "mlp.onnx")

    def activations(self, flow_id: str) -> dict | None:
        """Real activations of every layer for one scored flow (input, hidden layers after ReLU, logits)."""
        with self._lock:
            rec = next((r for r in self._ring if r["id"] == flow_id), None)
        if rec is None:
            return None
        if self._weights is None:
            self._weights = self._load_weights()
        Ws, bs = self._weights
        a, layers = rec["x"].astype(np.float32), []
        layers.append(a)
        for k, (W, b) in enumerate(zip(Ws, bs)):
            a = a @ W.T + b
            if k < len(Ws) - 1:
                a = np.maximum(a, 0)
            layers.append(a)
        z = layers[-1] / self.inf.TEMPERATURE
        probs = np.exp(z - z.max())
        probs /= probs.sum()
        return dict(id=flow_id, label=rec["label"], confidence=rec["confidence"], sizes=[len(l) for l in layers],
                    layers=[np.round(l, 4).tolist() for l in layers], probs=np.round(probs, 4).tolist(),
                    feature_names=self.inf.SPEC["output_columns"], classes=self.inf.LABELS)
