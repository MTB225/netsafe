"""Data model, demo traffic simulator and the illustrative demo visualisation model.

CAPTURE SOURCES
---------------
The UI only talks to a *capture source*: any object with a `tick()` method that
returns a `Batch`. Two exist:

* `sources.BackendSource` mirrors the real backend (python -m backend). Default.
* `SimulatedSource` below generates fake traffic so the app runs standalone
  (`python main.py --demo`).

Optional source methods (start/pause/stop/set_status/remove/clear_*) let the
controller forward user actions; SimulatedSource implements them as no-ops.
"""
from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Dict, List

# packet levels: normal (gray) / info (green) / warn (yellow) / threat (red)
# UI threat categories, same list and order as backend/categories.py (the 15 model labels map onto these)
CATEGORIES = ["DoS", "Port Scan", "Brute Force", "Botnet", "Infiltration", "Web Attack", "Exploit", "Blocklist"]
THREAT_TYPES = ["DoS", "Port Scan", "Brute Force", "Botnet", "Infiltration"]   # the simulator's subset


@dataclass
class Packet:
    id: int
    ts: float
    src: str
    dst: str
    src_port: int
    dst_port: int
    proto: str
    length: int
    info: str
    level: str
    flow_id: str
    direction: str = ""      # in | out (backend only)
    verdict: str = "allow"   # allow | would_drop | drop
    rule: str = ""           # NIPS rule that matched, if any


@dataclass
class Threat:
    id: str  # flow id - the model flags FLOWS, not single packets
    ts: float
    src: str
    dst: str
    type: str
    confidence: float
    packets: int
    status: str = "new"  # new | quarantined | allowed
    label: str = ""      # raw model label or rule name, e.g. "DoS Hulk", "port_scan"
    action: str = "alert"  # alert | blocked
    layer: str = ""      # ml | rule | static
    detail: str = ""


@dataclass
class Batch:
    packets: List[Packet] = field(default_factory=list)  # oldest first
    threats: List[Threat] = field(default_factory=list)


@dataclass
class Stats:
    total_packets: int = 0
    total_threats: int = 0
    total_bytes: int = 0
    accumulated: float = 0.0  # seconds of finished capture time
    running_since: float | None = None
    sessions: int = 0
    by_type: Dict[str, int] = field(default_factory=dict)

    def capture_seconds(self) -> float:
        extra = (time.time() - self.running_since) if self.running_since else 0.0
        return self.accumulated + max(0.0, extra)


@dataclass
class SimSettings:
    rate: int = 12  # packets per second
    threat_level: str = "medium"  # low | medium | high


TICK_SECONDS = 0.4
THREAT_CHANCE = {"low": 0.04, "medium": 0.10, "high": 0.25}
INTERNAL = ["192.168.1.12", "192.168.1.20", "192.168.1.34", "192.168.1.57", "10.0.0.4"]
EXTERNAL = ["142.250.74.206", "151.101.1.69", "104.18.32.7", "8.8.8.8", "1.1.1.1",
            "13.107.42.14", "172.217.16.142"]
ATTACKERS = ["203.0.113.45", "198.51.100.23", "185.220.101.9", "45.155.205.12", "91.240.118.7"]


class SimulatedSource:
    """Generates plausible fake traffic with occasional malicious flows."""

    is_backend = False
    online = True

    def __init__(self) -> None:
        self.settings = SimSettings()
        self._pid = 0
        self._flows = 0

    # the controller forwards user actions to the source; the simulator has nothing to do
    def start(self, resume: bool) -> dict:
        return {}

    def pause(self) -> None: ...
    def pause_polling(self) -> None: ...
    def stop(self) -> None: ...
    def set_status(self, threat_ids, status) -> list: return [False] * len(threat_ids)
    def remove(self, threat_ids) -> None: ...
    def clear_packets(self) -> None: ...
    def clear_threats(self) -> None: ...
    def reset_stats(self) -> None: ...
    def close(self) -> None: ...

    def _next_id(self) -> int:
        self._pid += 1
        return self._pid

    def tick(self) -> Batch:
        base = self.settings.rate * TICK_SECONDS
        count = int(base) + (1 if random.random() < base % 1 else 0)
        batch = Batch()
        for _ in range(count):
            batch.packets.append(self._normal_packet())
        if random.random() < THREAT_CHANCE.get(self.settings.threat_level, 0.1):
            packets, threat = self._threat_flow()
            batch.packets.extend(packets)
            batch.threats.append(threat)
        return batch

    def _normal_packet(self) -> Packet:
        roll = random.random()
        internal, external = random.choice(INTERNAL), random.choice(EXTERNAL)
        outbound = random.random() < 0.55
        src, dst = (internal, external) if outbound else (external, internal)
        eph = random.randint(49152, 65000)
        pid, ts, flow = self._next_id(), time.time(), f"f-{src}-{dst}"
        if roll < 0.55:
            return Packet(pid, ts, src, dst, eph if outbound else 443, 443 if outbound else eph,
                          "TLS", random.randint(66, 1514), "Application Data", "normal", flow)
        if roll < 0.75:
            sp, dp = (eph, 80) if outbound else (80, eph)
            return Packet(pid, ts, src, dst, sp, dp, "TCP", random.randint(54, 1460),
                          f"{sp} > {dp} [ACK]", "normal", flow)
        if roll < 0.92:
            return Packet(pid, ts, src, dst, eph if outbound else 53, 53 if outbound else eph,
                          "DNS", random.randint(70, 220),
                          "Standard query A" if outbound else "Standard query response", "info", flow)
        return Packet(pid, ts, src, dst, 0, 0, "ICMP", random.randint(60, 98),
                      "Echo (ping) request" if outbound else "Echo (ping) reply", "info", flow)

    def _threat_flow(self):
        self._flows += 1
        ttype = random.choice(THREAT_TYPES)
        src, dst = random.choice(ATTACKERS), random.choice(INTERNAL)
        flow, ts = f"flow-{self._flows}", time.time()
        dport = 22 if ttype == "Brute Force" else random.randint(1, 1024) if ttype == "Port Scan" else 443
        n = random.randint(3, 5)
        packets = []
        for i in range(n):
            packets.append(Packet(
                self._next_id(), ts + i * 0.001, src, dst, random.randint(1024, 65000), dport, "TCP",
                60 if ttype == "DoS" else random.randint(54, 400),
                "[SYN] Seq=0 Win=64240" if ttype == "DoS" else f"[{ttype}] suspicious pattern",
                "warn" if i == 0 else "threat", flow))
        return packets, Threat(flow, ts, src, dst, ttype, 0.8 + random.random() * 0.19, n,
                               label=ttype, layer="ml")


# ------------------------------------------------------- demo visualisation
# Used only in --demo mode. With the backend, the Visualisation dialog draws the
# real activations of the trained 61-256-128-64-15 MLP (GET /model/activations).
INPUT_LABELS = ["DURATION", "PKT RATE", "PKT SIZE", "SYN RATIO", "PORTS"]
OUTPUT_LABELS = ["BENIGN", "DoS", "PORT SCAN"]


@dataclass
class FlowParams:
    duration: int = 45
    pps: int = 25
    size: int = 700
    syn: int = 4
    ports: int = 2


PRESETS = {
    "NORMAL": FlowParams(45, 25, 700, 4, 2),
    "SYN FLOOD": FlowParams(20, 4200, 60, 92, 1),
    "PORT SCAN": FlowParams(15, 300, 60, 70, 800),
}


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return min(hi, max(lo, v))


def _matrix(rows: int, cols: int, rng: random.Random):
    return [[rng.random() * 2 - 1 for _ in range(cols)] for _ in range(rows)]


_rng = random.Random(20240611)
W1 = _matrix(6, 5, _rng)
W2 = _matrix(4, 6, _rng)
W3 = _matrix(3, 4, _rng)


def _layer(w, x):
    return [1 / (1 + math.exp(-2.2 * sum(wi * xi for wi, xi in zip(row, x)))) for row in w]


def forward(p: FlowParams) -> dict:
    """Illustrative stand-in for the trained flow classifier.

    Replace with a call into your real model to show real activations."""
    inputs = [
        _clamp(math.log10(max(1, p.duration)) / math.log10(600)),
        _clamp(math.log10(max(1, p.pps)) / math.log10(5000)),
        _clamp((p.size - 40) / 1460),
        _clamp(p.syn / 100),
        _clamp(math.log10(max(1, p.ports)) / 3),
    ]
    rate, syn, ports = inputs[1], inputs[3], inputs[4]
    h1 = _layer(W1, inputs)
    h2 = _layer(W2, h1)
    dos = _clamp((rate - 0.6) / 0.3) * (0.4 + 0.6 * syn)
    scan = _clamp((ports - 0.4) / 0.4) * (0.5 + 0.5 * syn)
    logits = [2 * (1 - max(dos, scan)), 3 * dos, 3 * scan]
    exps = [math.exp(v) for v in logits]
    total = sum(exps)
    out = [e / total for e in exps]
    best = max(range(3), key=lambda i: out[i])
    return {"inputs": inputs, "h1": h1, "h2": h2, "out": out,
            "label": OUTPUT_LABELS[best], "confidence": out[best]}
