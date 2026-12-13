"""Checks that the lean code paths give the same answers as the originals. Run with the normal (full) Python:

    python packaging/check_parity.py [path to a CICIDS2017 csv ...]

Compares the NumPy preprocessing with the pandas version in train/preprocess_spec.py, and the small
scipy replacement used in the desktop build with the real scipy.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "packaging")]

from serve import inference as inf                      # noqa: E402
from train.preprocess_spec import apply_spec            # noqa: E402


def probs(x):
    z = inf.SESSION.run(None, {"features": x})[0] / inf.TEMPERATURE
    e = np.exp(z - z.max(1, keepdims=True))
    return e / e.sum(1, keepdims=True)


def compare(name, df):
    ref, new = apply_spec(df, inf.SPEC), inf.preprocess(df, inf.SPEC)
    rows = inf.preprocess(df.head(500).to_dict("records"), inf.SPEC)
    pr, pn = probs(ref), probs(new)
    same = (pr.argmax(1) == pn.argmax(1)).all()
    dx, dp = np.abs(ref - new).max(), np.abs(pr - pn).max()
    ok = same and dx < 1e-5 and dp < 1e-4 and np.array_equal(rows, new[:500]) and np.isfinite(new).all()
    print(f"{'PASS' if ok else 'FAIL'}  {name}: {len(df)} rows, classes predicted {sorted(set(pn.argmax(1).tolist()))}, "
          f"max input diff {dx:.2e}, max probability diff {dp:.2e}, same labels {bool(same)}")
    return ok


ok = True
cols = inf.SPEC["raw_columns"]
rng = np.random.default_rng(0)
junk = pd.DataFrame(rng.normal(0, 1e4, (20000, len(cols))), columns=cols)
junk = junk.mask(rng.random(junk.shape) < .1).mask(rng.random(junk.shape) < .03, np.inf).mask(rng.random(junk.shape) < .05, -1.0)
ok &= compare("random values with NaN, inf and -1", junk)
for f in sys.argv[1:]:
    df = pd.read_csv(f, skipinitialspace=True, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()
    ok &= compare(Path(f).name, df[cols].apply(pd.to_numeric, errors="coerce"))

from scipy import stats                                 # noqa: E402
from scipy_shim import mode                             # noqa: E402
bad = 0
for i in range(3000):
    a = rng.integers(0, 6, rng.integers(1, 12)) if i % 2 else rng.random(rng.integers(1, 12)).round(1)
    a = a.tolist() if i % 3 else a
    bad += float(stats.mode(a)[0]) != float(mode(a)[0])
print(f"{'FAIL' if bad else 'PASS'}  scipy.stats.mode replacement: {bad} differences in 3000 samples")
sys.exit(0 if ok and not bad else 1)
