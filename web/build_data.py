"""
Builds the files that the web demo loads:
    data/model.json     weights, preprocessing spec and calibration
    data/samples.json   flows for the four built-in replays
    samples/*.csv       two small files for trying the upload

Run from the project root after exporting a new final model:
    python web/build_data.py
"""
import base64
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
EXPORT = ROOT / "runs" / "final" / "export"
INTERIM = ROOT / "output" / "interim"
sys.path.insert(0, str(ROOT))

DDOS_ID = 3
SEED = 2017


def packFloats(array):
    raw = np.ascontiguousarray(array, dtype="<f4").tobytes()
    return base64.b64encode(raw).decode("ascii")


def buildModel():
    from viz.neuron_viz import weights_from_onnx

    spec = json.loads((EXPORT / "preprocessing_spec.json").read_text())
    config = json.loads((EXPORT / "deploy_config.json").read_text())
    weights, biases = weights_from_onnx(EXPORT / "mlp.onnx")
    layers = []
    for w, b in zip(weights, biases):
        layers.append({"rows": w.shape[0], "cols": w.shape[1],
                       "weights": packFloats(w), "bias": packFloats(b)})
    model = {"spec": spec, "temperature": config["temperature"],
             "rejectThreshold": config["reject_threshold"],
             "layers": layers}
    (WEB / "data" / "model.json").write_text(json.dumps(model))
    return spec


def pickRows(meta):
    y = meta["label_id"].to_numpy().astype(np.int64)
    split = meta["split"].to_numpy()

    # same 10% slice that make_all_fold kept out of training
    dev = np.flatnonzero(split != "monday_holdout")
    _, held = train_test_split(dev, test_size=0.10, stratify=y[dev],
                               random_state=0)
    held = np.sort(held)
    rng = np.random.default_rng(SEED)

    # up to 20 flows of every class
    perClass = []
    for c in range(15):
        rows = held[y[held] == c]
        count = min(20, len(rows))
        perClass.append(rng.choice(rows, count, replace=False))

    # flows around the moment the Friday DDoS starts
    isDdos = meta["source_file"].str.contains("DDos").to_numpy()
    friday = held[isDdos[held]]
    onset = np.flatnonzero(y[friday] == DDOS_ID)[0]

    monday = np.flatnonzero(split == "monday_holdout")
    return {
        "mixed": rng.choice(held, 500, replace=False),
        "classes": rng.permutation(np.concatenate(perClass)),
        "ddos": friday[max(0, onset - 100):onset + 300],
        "monday": np.sort(rng.choice(monday, 400, replace=False)),
    }


def shortNumber(value):
    # keeping full float32 precision without long decimals
    if np.isnan(value):
        return None
    if np.isinf(value):
        return "inf"
    if value == int(value):
        return int(value)
    return float(str(value))


def buildSamples(spec):
    meta = pd.read_csv(INTERIM / "meta.csv.gz")
    names = json.loads((INTERIM / "feature_names.json").read_text())
    X = np.load(INTERIM / "X_raw.npy", mmap_mode="r")

    # leaving out raw columns that the pipeline drops without reading
    skip = set(spec["drop"]) - set(spec["neg_cols"])
    columns = [c for c in spec["raw_columns"] if c not in skip]
    where = [names.index(c) for c in columns]

    replays = {}
    for name, rows in pickRows(meta).items():
        values = np.asarray(X[rows])
        flows = [[shortNumber(v) for v in row] for row in values[:, where]]
        labels = meta["label_id"].to_numpy()[rows].tolist()
        replays[name] = {"labels": labels, "flows": flows}

        # full 77 columns so the csv looks like a CICIDS2017 file
        if name in ("mixed", "classes"):
            table = pd.DataFrame(values, columns=names)
            table["Label"] = meta["label"].to_numpy()[rows]
            table.to_csv(WEB / "samples" / f"cicids2017_{name}.csv",
                         index=False)

    data = {"columns": columns, "replays": replays}
    text = json.dumps(data, separators=(",", ":"))
    (WEB / "data" / "samples.json").write_text(text)
    for name, r in replays.items():
        print(name, len(r["flows"]), "flows")


if __name__ == "__main__":
    for folder in ("data", "samples"):
        (WEB / folder).mkdir(parents=True, exist_ok=True)
    buildSamples(buildModel())
