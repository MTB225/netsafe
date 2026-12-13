"""PyInstaller runtime hook: a stand-in for the one scipy function cicflowmeter uses (scipy.stats.mode).

The real scipy would add about 100 MB to the app. cicflowmeter only does stats.mode(values)[0].
"""
import sys
import types
from importlib.machinery import ModuleSpec

import numpy as np


def mode(a):
    """(most common value, its count); the smallest value wins a tie, as in scipy."""
    values, counts = np.unique(np.asarray(a), return_counts=True)
    k = int(counts.argmax())
    return values[k], counts[k]


if getattr(sys, "frozen", False):
    scipy, stats = types.ModuleType("scipy"), types.ModuleType("scipy.stats")
    stats.mode = mode
    scipy.__spec__, stats.__spec__ = ModuleSpec("scipy", None), ModuleSpec("scipy.stats", None)   # for find_spec()
    scipy.stats = stats
    sys.modules["scipy"], sys.modules["scipy.stats"] = scipy, stats
