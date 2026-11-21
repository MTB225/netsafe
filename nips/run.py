"""
Windows NIPS runner: sits in the packet path with WinDivert (via pydivert) and drops hostile inbound packets.

    pip install pydivert requests
    python -m nips.run --mode monitor --allow 192.168.1.1          # safe: logs what WOULD be dropped
    python -m nips.run --mode enforce --allow 192.168.1.1          # really drops packets

Run in an Administrator terminal. If this program stops or crashes, WinDivert releases the packets and traffic
flows normally again (fail-open). Only IPv4 TCP/UDP is inspected.
"""
import argparse
import json
import queue
import threading
import time
from pathlib import Path

from .engine import NIPS, PacketInfo


class EventSink:
    """Console + JSON-lines log + (optional) POST to the backend dashboard."""

    def __init__(self, log_path, backend=None):
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        self.f = open(log_path, "a", buffering=1)
        self.q = queue.Queue(maxsize=1000)
        self.backend = backend.rstrip("/") + "/nips/event" if backend else None
        if self.backend:
            threading.Thread(target=self._post_loop, daemon=True).start()

    def __call__(self, ev):
        self.f.write(json.dumps(ev) + "\n")
        tag = ev["kind"].upper()
        print(f"[{ev['time']}] {tag:7s} {ev.get('ip', ''):15s} {ev.get('layer', '')}/{ev.get('rule', '')}  "
              f"{ev.get('detail', '')}" + ("  (monitor: not dropped)" if ev["kind"] == "block" and not ev.get("enforced") else ""))
        if self.backend:
            try:
                self.q.put_nowait(ev)
            except queue.Full:
                pass

    def _post_loop(self):
        import requests
        while True:
            ev = self.q.get()
            try:
                requests.post(self.backend, json=ev, timeout=1)
            except Exception:
                pass                                  # dashboard is optional


def to_info(pkt) -> PacketInfo:
    tcp = pkt.tcp
    if tcp:
        flags = "".join(c for c, on in (("F", tcp.fin), ("S", tcp.syn), ("R", tcp.rst), ("P", tcp.psh),
                                        ("A", tcp.ack), ("U", tcp.urg)) if on)
        proto = "tcp"
    else:
        flags, proto = "", "udp"
    return PacketInfo(ts=time.time(), src=pkt.src_addr, dst=pkt.dst_addr, sport=pkt.src_port or 0,
                      dport=pkt.dst_port or 0, proto=proto, flags=flags, payload=bytes(pkt.payload or b""),
                      size=len(pkt.raw), inbound=pkt.is_inbound, raw=lambda: bytes(pkt.raw))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["monitor", "enforce"], default="monitor")
    ap.add_argument("--rules", default="nips/rules.json")
    ap.add_argument("--allow", nargs="*", default=[], help="IPs/CIDRs that are never blocked (gateway, DNS, your admin PC)")
    ap.add_argument("--no-ml", action="store_true", help="rules only, no MLP layer")
    ap.add_argument("--backend", default="http://127.0.0.1:8000", help="dashboard backend (events are optional there)")
    ap.add_argument("--log", default="logs/nips_events.jsonl")
    ap.add_argument("--filter", default="ip and (tcp or udp)")
    a = ap.parse_args()

    cfg = json.load(open(a.rules)) if Path(a.rules).exists() else {}
    cfg["allowlist"] = list(cfg.get("allowlist", [])) + a.allow
    predictor = None
    if not a.no_ml:
        try:
            from serve.inference import predict_flow
            predictor = predict_flow
        except Exception as e:
            print(f"MLP layer disabled ({e}). Set NIDS_EXPORT_DIR to the folder with mlp.onnx.")
    nips = NIPS(cfg, enforce=(a.mode == "enforce"), predictor=predictor, on_event=EventSink(a.log, a.backend))

    try:
        import pydivert
    except ImportError:
        raise SystemExit("pip install pydivert   (Windows only; run this terminal as Administrator)")

    stop = threading.Event()

    def ticker():
        while not stop.wait(1.0):
            try:
                nips.tick(time.time())
            except Exception as e:
                print("tick error:", e)
    threading.Thread(target=ticker, daemon=True).start()

    print(f"NIPS running in {a.mode.upper()} mode, ML layer {'on' if predictor else 'off'}. Ctrl+C to stop.")
    try:
        with pydivert.WinDivert(a.filter) as w:
            try:
                w.set_param(pydivert.Param.QUEUE_LENGTH, 8192)
            except Exception:
                pass
            for pkt in w:
                drop = False
                try:
                    drop = nips.process(to_info(pkt)).drop
                except Exception as e:             # fail open: an engine bug must never cut the network
                    print("engine error (packet allowed):", e)
                if not drop:
                    w.send(pkt)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        print("\nsummary:", nips.summary())


if __name__ == "__main__":
    main()
