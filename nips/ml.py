"""
Anomaly layer: rebuilds CICFlowMeter flows from packets and scores each finished flow with the MLP.
Only flows started by a remote host are fed in (see engine.NIPS). Uses the Python `cicflowmeter` package's
FlowSession directly, with our own virtual clock instead of its background thread.
"""
from __future__ import annotations

import os
import sys


def _ensure_scipy_mode() -> None:
    """cicflowmeter imports scipy only for scipy.stats.mode. The real scipy adds ~100 MB, so the packaged app
    ships a tiny stand-in (packaging/scipy_shim.py) that only runs when frozen. When running from source in a
    venv without scipy, install the same stand-in here, otherwise importing cicflowmeter fails with
    'No module named scipy' and capture can never start."""
    try:
        import scipy.stats  # noqa: F401
        return
    except Exception:
        pass
    import types
    from importlib.machinery import ModuleSpec

    import numpy as np

    def mode(a):
        """(most common value, its count); smallest value wins a tie, like scipy.stats.mode."""
        arr = np.asarray(a)
        if arr.size == 0:
            return np.array(0), np.array(0)
        values, counts = np.unique(arr, return_counts=True)
        k = int(counts.argmax())
        return values[k], counts[k]

    scipy = sys.modules.get("scipy") or types.ModuleType("scipy")
    stats = types.ModuleType("scipy.stats")
    stats.mode = mode
    scipy.__spec__ = ModuleSpec("scipy", None)
    stats.__spec__ = ModuleSpec("scipy.stats", None)
    scipy.stats = stats
    sys.modules["scipy"], sys.modules["scipy.stats"] = scipy, stats


_ensure_scipy_mode()

from scapy.layers.inet import IP

import cicflowmeter.flow_session as _fs
from cicflowmeter.features.context import PacketDirection, get_packet_flow_key
from cicflowmeter.flow_session import FlowSession


class _Sink:
    def __init__(self, fn):
        self.fn = fn

    def write(self, data):
        self.fn(data)


class FlowML:
    def __init__(self, predictor, on_result, expire=15.0, close_grace=2.0, on_error=None, max_flows=3000):
        """predictor(flow_dict) -> (label, confidence). on_result(flow_dict, label, confidence).
        max_flows caps how many flows are tracked at once: under a flood the flow table (and the per-packet
        cicflowmeter garbage collection, which is O(flows)) must not grow without bound or the capture
        process runs out of memory and is killed. New flows past the cap are dropped from scoring only."""
        _fs.EXPIRED_UPDATE = expire         # the package closes a flow after this many seconds of silence
        self.predictor, self.on_result, self.on_error = predictor, on_result, on_error or (lambda e: None)
        self.close_grace = close_grace
        self.max_flows = max_flows
        self.dropped = 0
        self.fed = self.scored = self.errors = 0      # diagnostics (shown in backend.log)
        self.session = FlowSession(output_mode="csv", output=os.devnull)
        self.session.output_writer = _Sink(self._flow_done)
        self.closing: dict = {}             # flow key -> (time of last FIN/RST, [keys in both directions])
        self.now = 0.0

    def feed(self, p):
        try:
            self._feed(p)
        except Exception as e:                       # a bad packet must never stop the packet loop
            self._fail("feeding a packet", e)

    def _fail(self, what, e):
        self.errors += 1
        if self.errors <= 20:                        # report the first few with a traceback, then just count
            import traceback
            print(f"[ml] {what} failed: {type(e).__name__}: {e}", flush=True)
            traceback.print_exc()
            self.on_error(f"ML {what} failed: {type(e).__name__}: {e}")

    def _feed(self, p):
        self.fed += 1
        pkt = IP(p.raw())
        pkt.time = p.ts
        self.now = max(self.now, p.ts)
        if len(self.session.flows) >= self.max_flows:
            # overloaded (typically a flood): keep feeding flows we already track so they finish and drain,
            # but drop packets that would open a NEW flow. Bounds memory and keeps the capture thread alive.
            kf = get_packet_flow_key(pkt, PacketDirection.FORWARD)
            kr = get_packet_flow_key(pkt, PacketDirection.REVERSE)
            if (kf, 0) not in self.session.flows and (kr, 0) not in self.session.flows:
                self.dropped += 1
                return
        self.session.process(pkt)
        if "F" in p.flags or "R" in p.flags:       # a closing flow does not need to wait for the full silence timer
            kf = get_packet_flow_key(pkt, PacketDirection.FORWARD)
            kr = get_packet_flow_key(pkt, PacketDirection.REVERSE)
            self.closing[kf] = (p.ts, (kf, kr))

    def tick(self, now: float):
        self.now = max(self.now, now)
        for k in [k for k, (t, _) in self.closing.items() if now - t >= self.close_grace]:
            _, keys = self.closing.pop(k)
            for fk in keys:
                for count in range(3):
                    with self.session._lock:
                        flow = self.session.flows.pop((fk, count), None)
                    if flow is not None:
                        try:
                            data = flow.get_data()
                        except Exception as e:
                            self._fail("building a flow's features", e)
                            continue
                        self._flow_done(data)
        try:
            self.session.garbage_collect(now)
        except Exception as e:
            self._fail("closing idle flows", e)

    def flush(self):
        """Score every flow that is still open (end of capture)."""
        self.session.flush_flows()

    def _flow_done(self, flow: dict):
        flow["_now"] = self.now
        try:
            label, conf = self.predictor(flow)
        except Exception as e:                       # a bad flow must never stop the packet loop
            self._fail("scoring a flow", e)
            return
        self.scored += 1
        self.on_result(flow, label, conf)
