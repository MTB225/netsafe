"""Hardened export (#18): state_dict (weights_only load), ONNX, JSON preprocessing spec (no pickle), checksums."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch

from .models import MLP
from .utils import dump_json, sha256_file

from .preprocess_spec import BIN_SEP, apply_spec, pipeline_to_spec  # noqa: F401


def export_all(model, cfg, fold, out_dir, temperature, threshold, X_raw_sample: pd.DataFrame | None = None) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    model = model.cpu().eval()
    n_in = len(fold.feature_names)

    # 1. weights: state_dict only, verified to round-trip through weights_only=True
    torch.save(model.state_dict(), out / "mlp_state_dict.pt")
    chk = MLP(n_in, 15, cfg.hidden, cfg.dropout, cfg.batchnorm)
    chk.load_state_dict(torch.load(out / "mlp_state_dict.pt", weights_only=True, map_location="cpu"))

    # 2. ONNX (raw logits; temperature/threshold are applied by the caller, see deploy_config.json)
    onnx_ok = False
    try:
        dummy = torch.zeros(2, n_in)
        torch.onnx.export(model, dummy, str(out / "mlp.onnx"), input_names=["features"], output_names=["logits"],
                          dynamic_axes={"features": {0: "batch"}, "logits": {0: "batch"}}, opset_version=17, dynamo=False)
        import onnxruntime as ort
        sess = ort.InferenceSession(str(out / "mlp.onnx"))
        x = np.random.default_rng(0).normal(size=(64, n_in)).astype(np.float32)
        with torch.no_grad():
            ref = model(torch.from_numpy(x)).numpy()
        onnx_ok = bool(np.allclose(sess.run(None, {"features": x})[0], ref, atol=1e-4))
    except Exception as e:                                      # ONNX is optional
        print(f"ONNX export skipped/failed: {e}")

    # 3. preprocessing as JSON (+ equivalence check against the fitted pipeline)
    spec_ok = None
    try:
        spec = pipeline_to_spec(fold.pipeline, fold.feature_names)
        dump_json(spec, out / "preprocessing_spec.json")
        if X_raw_sample is not None:
            spec_ok = bool(np.allclose(apply_spec(X_raw_sample, spec), fold.pipeline.transform(X_raw_sample).to_numpy(),
                                       atol=1e-4))
    except NotImplementedError as e:
        print(e)
    dump_json(dict(temperature=temperature, reject_threshold=threshold, n_features=n_in,
                   feature_names=fold.feature_names, hidden=cfg.hidden, batchnorm=cfg.batchnorm,
                   onnx_matches_torch=onnx_ok, json_preprocessing_matches_pipeline=spec_ok,
                   note="Preprocess -> logits -> softmax(logits/temperature) -> reject if max prob < reject_threshold"),
              out / "deploy_config.json")

    # 4. trusted-environment pickle (joblib) kept for convenience
    import joblib
    joblib.dump(fold.pipeline, out / "pipeline.joblib", compress=3)

    # 5. checksums for every artefact
    dump_json({p.name: sha256_file(p) for p in sorted(out.iterdir()) if p.is_file() and p.name != "manifest.json"},
              out / "manifest.json")
    return out
