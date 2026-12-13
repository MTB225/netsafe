"""Application tier: owns the capture state machine, the NIPS engine and the path from packets to the database."""
from __future__ import annotations

import json
import queue
import threading
import time

from nips.engine import ALLOW, NIPS, PacketInfo, Verdict, flow_key

from .categories import category, info_text, proto_label
from .config import DEFAULT_PORT, DEFAULT_SETTINGS, model_dir, project_root
from .sources import DemoSource, DivertSource, ScapySource, interface_is_loopback, list_interfaces
from .store import Store

MAX_STORED_PPS = 600         # hard ceiling on packets stored per second. A flood can arrive at thousands of
                             # packets/sec; without this cap the UI pulls them all into memory and the app is
                             # killed (the attack still shows clearly at 600/sec). See _handle.
MAX_STORED_DROP_PPS = 400    # of that ceiling, reserve room so dropped/flagged packets stay visible under a flood


class CaptureEngine:
    def __init__(self, store: Store, api_port: int = DEFAULT_PORT):
        self.store = store
        self.api_port = api_port          # our own UI <-> backend traffic on loopback is never analysed
        self.state = "stopped"            # stopped | running | paused
        self.error: str | None = None
        self.mode, self.source_name, self.interface = "monitor", "", ""
        self.started_at: float | None = None
        self.nips: NIPS | None = None
        self.scorer = None
        self.scorer_error: str | None = None
        self.ml_errors = 0
        self._source = None
        self._events: queue.SimpleQueue = queue.SimpleQueue()
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._sec, self._sec_count, self._sec_drops = 0, 0, 0
        self._start_lock = threading.Lock()  # a second Start while the first is still loading waits for it

    # ------------------------------------------------------------------ model
    def load_scorer(self):
        if self.scorer is not None:
            return self.scorer
        try:
            from .scoring import FlowScorer
            self.scorer, self.scorer_error = FlowScorer(model_dir()), None
        except Exception as e:
            self.scorer, self.scorer_error = None, f"model not loaded: {e}"
        return self.scorer

    # ------------------------------------------------------------------ control
    @property
    def enforcing(self) -> bool:
        return self.state != "stopped" and self.mode == "enforce" and self.source_name == "divert"

    def start(self, s: dict):
        with self._start_lock:
            self._start(s)

    def _start(self, s: dict):
        if self.state == "running":
            return
        if self.state == "paused":
            self.state = "running"
            return
        mode, source = s["mode"], s["source"]
        if source == "auto":
            source = "divert" if mode == "enforce" else "scapy"
        if mode == "enforce" and source == "scapy":
            raise RuntimeError("enforce mode needs the 'divert' source (inline). Use monitor mode with 'scapy'.")
        predictor = None
        if s["ml_enabled"] and source != "demo":
            predictor = self.load_scorer()
        rules_file = project_root() / "nips" / "rules.json"
        cfg = json.loads(rules_file.read_text()) if rules_file.exists() else {}
        cfg["block_seconds"] = s["block_seconds"]
        cfg["allowlist"] = list(cfg.get("allowlist", [])) + list(s["allowlist"]) + self.store.ips_by_status("allowed")
        cfg["static_blocklist"] = list(cfg.get("static_blocklist", [])) + self.store.ips_by_status("quarantined")
        # Loopback traffic is examined when capturing on the loopback adapter, and always with WinDivert (which
        # sees every adapter, loopback included), so the single-machine 127.0.0.2 demo also works in enforce mode.
        loopback = source == "divert" or (source == "scapy" and interface_is_loopback(s["interface"]))
        cfg["ignore_loopback"] = not loopback
        cfg.setdefault("ml", {}).update(block_conf=s["ml_block_conf"], alert_conf=s["ml_alert_conf"],
                                        score_outbound=bool(s.get("ml_score_outbound", True)))

        self._stop.clear()
        self._events = queue.SimpleQueue()
        try:
            self.nips = NIPS(cfg, enforce=(mode == "enforce"), predictor=predictor, on_event=self._events.put)
        except Exception as e:                   # e.g. a missing package (cicflowmeter needs scipy)
            self.nips = None
            raise RuntimeError(f"could not set up the NIPS: {type(e).__name__}: {e}. "
                               f"Is the backend running in the right Python environment?") from e
        if source == "demo":
            src = DemoSource(self._handle)
        elif source == "divert":
            src = DivertSource(self._handle)
        else:
            src = ScapySource(self._handle, s["interface"])
        try:
            src.start()
        except Exception as e:
            self.nips = None
            hint = " (run as administrator; install Npcap / pydivert)" if source != "demo" else ""
            raise RuntimeError(f"could not start the {source} capture: {e}{hint}") from e
        self._source, self.source_name, self.mode, self.interface = src, source, mode, s["interface"]
        self.error, self.started_at, self.state = None, time.time(), "running"
        for target in (self._tick_loop, self._event_loop):
            t = threading.Thread(target=target, daemon=True, name=target.__name__)
            t.start()
            self._threads.append(t)

    def pause(self):
        if self.state == "running":
            self.state = "paused"

    def stop(self):
        if self.state == "stopped":
            return
        self.state = "stopped"
        self._stop.set()
        if self._source is not None:
            self._source.stop()
        if self.nips is not None:
            self.nips.flush()                       # score the flows that are still open
        self._events.put(None)
        for t in self._threads:
            t.join(timeout=3)
        self._threads = []
        self.store.flush()
        self._source = None

    # ------------------------------------------------------------------ packet path
    def _handle(self, p: PacketInfo) -> Verdict:
        if self.state != "running" or self.nips is None:
            return ALLOW                                      # paused: inline sources reinject untouched
        if p.src.startswith("127.") and self.api_port in (p.sport, p.dport):
            return ALLOW                                      # our own UI <-> backend traffic
        v = self.nips.process(p)
        now_s = int(time.time())
        if now_s != self._sec:
            self._sec, self._sec_count, self._sec_drops = now_s, 0, 0
        self._sec_count += 1
        # Cap how many packets we store (and therefore stream to the UI) each second, so a flood at thousands
        # of packets/sec can't exhaust the UI's memory. Dropped/flagged packets get a reserved share so the
        # attack stays visible even while benign traffic is being shed.
        if v.would_drop:
            self._sec_drops += 1
            store_it = self._sec_drops <= MAX_STORED_DROP_PPS or self._sec_count <= MAX_STORED_PPS
        else:
            store_it = self._sec_count <= MAX_STORED_PPS
        if store_it:
            level = "threat" if v.would_drop else ("info" if p.proto == "udp" else "normal")
            info = info_text(p.proto, p.sport, p.dport, p.flags, len(p.payload))
            if v.would_drop:
                info += f" [{v.rule}]" + (" DROPPED" if v.drop else " (monitor)")
            self.store.add_packet(dict(
                ts=p.ts, src=p.src, dst=p.dst, src_port=p.sport, dst_port=p.dport,
                proto=proto_label(p.proto, p.sport, p.dport), length=p.size, info=info, level=level,
                flow_id=flow_key(p.proto, p.src, p.sport, p.dst, p.dport), direction="in" if p.inbound else "out",
                verdict="drop" if v.drop else "would_drop" if v.would_drop else "allow", rule=v.rule))
        return v

    # ------------------------------------------------------------------ background threads
    def _tick_loop(self):
        last_tick, last_diag, last_line = 0.0, 0.0, None
        while not self._stop.wait(0.25):
            self.store.flush()
            now = time.time()
            if now - last_tick >= 1.0 and self.nips is not None:
                last_tick = now
                try:
                    self.nips.tick(now)
                except Exception as e:
                    self.error = f"tick failed: {e}"
                    import traceback
                    print(f"[capture] tick failed: {type(e).__name__}: {e}", flush=True)
                    traceback.print_exc()
            if now - last_diag >= 10 and self.nips is not None:     # one status line in backend.log when it changes
                last_diag = now
                line = self._diag_line()
                if line != last_line:
                    last_line = line
                    print(time.strftime("[%H:%M:%S] ") + line, flush=True)

    def _diag_line(self) -> str:
        n = self.nips
        b = sorted(n.blocked)
        parts = [f"packets={n.stats.get('packets', 0)} blocked={b[:3]}{'...' if len(b) > 3 else ''}"]
        for name, m in (("ml_in", n.ml), ("ml_out", n.ml_out)):
            if m is None:
                parts.append(f"{name}=off")
            else:
                parts.append(f"{name}: fed={m.fed} open={len(m.session.flows)} scored={m.scored} "
                             f"capped={m.dropped} errors={m.errors}")
        if self.scorer is not None:
            from collections import Counter
            ring = f"{len(self.scorer._ring)} {dict(Counter(r['label'] for r in list(self.scorer._ring)))}"
        else:
            ring = "no model"
        parts.append(f"visualisation_flows={ring}")
        if self.error:
            parts.append(f"error={self.error}")
        return " | ".join(parts)

    def _event_loop(self):
        while True:
            ev = self._events.get()
            if ev is None:
                break
            try:
                self.store.flush()                          # make sure the flow's packets are in the database
                self.store.add_event(ev)
                if ev["kind"] == "error":
                    self.ml_errors += 1
                elif ev["kind"] in ("block", "alert") and ev.get("layer") in ("rule", "ml", "static"):
                    self._make_threat(ev)
            except Exception as e:
                self.error = f"event handling failed: {e}"

    def _make_threat(self, ev: dict):
        flow = ev.get("flow") or f"ip-{ev['ip']}-{ev['rule']}-{int(ev['ts'])}"
        self.store.add_threat(dict(
            id=flow, ts=ev["ts"], src=ev["ip"], dst=ev.get("dst") or "", type=category(ev["rule"], ev["layer"]),
            label=ev["rule"], confidence=ev.get("confidence", 1.0), packets=self.store.count_packets(flow),
            status="new", action="blocked" if ev["kind"] == "block" else "alert", layer=ev["layer"],
            detail=ev.get("detail", "")))
        self.store.mark_flow_level(flow, "threat")

    # ------------------------------------------------------------------ actions from the UI
    def quarantine(self, ip: str, seconds: float | None = None) -> bool:
        return bool(self.nips and self.nips.block_ip(ip, seconds, "quarantine", "quarantined by the user"))

    def allow(self, ip: str):
        if self.nips:
            self.nips.allow_ip(ip)

    # ------------------------------------------------------------------ status
    def status(self) -> dict:
        n = self.nips
        return dict(state=self.state, mode=self.mode, source=self.source_name, interface=self.interface,
                    enforcing=self.enforcing, started_at=self.started_at, error=self.error,
                    model_loaded=self.scorer is not None, model_error=self.scorer_error, ml_errors=self.ml_errors,
                    last_packet_id=self.store.last_packet_id(),
                    nips=n.summary() if n is not None else {}, interfaces_found=len(list_interfaces()))
