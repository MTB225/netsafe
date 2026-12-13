"""Entry point of the packaged app. One NetSafe.exe plays three parts:

    NetSafe.exe                          the desktop UI (frontend/main.py)
    NetSafe.exe -m backend --port N      the backend; this is how the UI starts it (sys.executable -m backend)
    NetSafe.exe --check result.json      checks the packaged model and capture libraries, writes a report, exits
"""
import json
import os
import sys
import traceback


def _ensure_streams():
    """A windowed exe has no console: give print() and uvicorn somewhere to write."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w"))


def self_check(out: str) -> int:
    """Push one small flow through the real path: packets -> cicflowmeter -> NumPy preprocessing -> ONNX -> layers."""
    r = {"frozen": bool(getattr(sys, "frozen", False)), "ok": False}
    try:
        import numpy as np
        from scapy.layers.inet import IP, TCP
        from scapy.packet import Raw

        from backend.config import model_dir
        from backend.scoring import FlowScorer
        from backend.sources import list_interfaces
        from nips.engine import PacketInfo
        from nips.ml import FlowML

        me, other, done, errors = "10.0.0.2", "203.0.113.77", [], []
        scorer = FlowScorer(model_dir())
        ml = FlowML(scorer, lambda flow, label, conf: done.append((label, conf)), expire=15, close_grace=1,
                    on_error=errors.append)
        for dt, inbound, flags, data in ((0, True, "S", b""), (.01, False, "SA", b""), (.02, True, "A", b""),
                                         (.03, True, "PA", b"GET / HTTP/1.1\r\n\r\n"), (.1, False, "PA", b"ok"),
                                         (.2, True, "FA", b""), (.21, False, "FA", b"")):
            s, d, sp, dp = (other, me, 40000, 8080) if inbound else (me, other, 8080, 40000)
            raw = bytes(IP(src=s, dst=d) / TCP(sport=sp, dport=dp, flags=flags, seq=1, ack=1, window=8192) / Raw(load=data))
            ml.feed(PacketInfo(9000.0 + dt, s, d, sp, dp, "tcp", flags, data, len(raw), inbound, raw=lambda raw=raw: raw))
        ml.tick(9005.0)
        r["errors"] = errors
        r["label"], r["confidence"] = done[0]
        act = scorer.activations(scorer.recent(1)[0]["id"])
        r["layers"], r["input"] = act["sizes"], act["layers"][0]
        k = int(np.argmax(act["probs"]))
        r["activations_match"] = act["classes"][k] == r["label"] and abs(act["probs"][k] - r["confidence"]) < 1e-3
        r["interfaces"] = len(list_interfaces())
        import pydivert
        r["pydivert"] = pydivert.__version__
        r["not_bundled"] = {m: m not in sys.modules for m in ("torch", "sklearn", "pandas", "onnx")}
        r["ok"] = r["activations_match"] and not errors
    except Exception:
        r["traceback"] = traceback.format_exc()
    with open(out, "w") as f:
        json.dump(r, f, indent=1)
    return 0 if r["ok"] else 1


def main() -> int:
    _ensure_streams()
    if sys.argv[1:3] == ["-m", "backend"]:
        del sys.argv[1:3]
        from backend.__main__ import main as backend_main
        return backend_main() or 0
    if sys.argv[1:2] == ["--check"]:
        return self_check(sys.argv[2])
    import main as ui                     # frontend/main.py
    return ui.main()


if __name__ == "__main__":
    sys.exit(main())
