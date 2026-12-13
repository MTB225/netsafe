"""
NIPS decision engine. Pure Python, no OS hooks: feed it PacketInfo objects, it returns a Verdict.

Layers, in order:
  1. blocklist   - source IPs blocked earlier (by a rule, by the MLP, or listed in rules.json)
  2. conntrack   - packets of connections that WE started are always allowed (stateful, like a firewall)
  3. rules       - thresholds (port scan, connection flood, brute force, packet flood) and payload signatures,
                   applied only to UNSOLICITED inbound traffic (connections started by a remote host)
  4. MLP         - flows started by a remote host are rebuilt into CICFlowMeter features; when a flow ends,
                   the MLP scores it, and an attack verdict blocks the source for later packets (reactive)
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import Counter, defaultdict, deque
from copy import deepcopy
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import unquote_plus

DEFAULT_CONFIG = {
    "block_seconds": 300,
    "allowlist": [],                    # IPs/CIDRs that are never blocked (add your gateway and DNS server)
    "static_blocklist": [],
    "ignore_loopback": True,            # False when capturing on the loopback adapter (single-machine demos)
    "protected_ports": [21, 22, 23, 3389],
    "portscan": {"distinct_ports": 15, "window": 10},
    "conn_flood": {"count": 100, "window": 5},
    "bruteforce": {"count": 8, "window": 30},
    "packet_flood": {"count": 2000, "window": 2},
    "tcp_idle_timeout": 120,
    "udp_idle_timeout": 180,
    "max_connections": 200000,
    "signatures": [
        {"name": "sqli_union", "pattern": r"union\s+(all\s+)?select", "action": "block"},
        {"name": "sqli_tautology", "pattern": r"['\"]\s*or\s+['\"]?(\w+)['\"]?\s*=\s*['\"]?\1\b", "action": "block"},
        {"name": "sqli_sleep", "pattern": r"(sleep|benchmark|pg_sleep)\s*\(\s*\d+", "action": "block"},
        {"name": "xss_script_tag", "pattern": r"<\s*script", "action": "block"},
        {"name": "xss_event_handler", "pattern": r"\bon(error|load|mouseover)\s*=", "action": "block"},
        {"name": "path_traversal", "pattern": r"(\.\./){2,}|/etc/passwd|cmd\.exe", "action": "block"},
        {"name": "shellshock", "pattern": r"\(\)\s*\{\s*:;\s*\}", "action": "block"},
    ],
    "ml": {"enabled": True, "block_conf": 0.90, "alert_conf": 0.60, "expire": 15, "close_grace": 2,
           "score_outbound": True,    # also score flows WE started (shown in the UI only, never alerted or blocked)
           "viz_sample": 40},         # how many flows of an ALREADY-blocked attacker to still score for the UI
}


def merge_config(user: dict | None) -> dict:
    cfg = deepcopy(DEFAULT_CONFIG)
    for k, v in (user or {}).items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


def flow_key(proto: str, ip1: str, port1: int, ip2: str, port2: int) -> str:
    """Direction-independent id of a connection; the same string is used for its packets and its threat."""
    a, b = f"{ip1}:{port1}", f"{ip2}:{port2}"
    return f"{proto}|{min(a, b)}|{max(a, b)}"


def flow_key_from_flow(flow: dict) -> str:
    """Same id, built from a flow dict of the Python cicflowmeter."""
    proto = {6: "tcp", 17: "udp"}.get(flow.get("protocol"), str(flow.get("protocol")))
    return flow_key(proto, flow.get("src_ip"), flow.get("src_port"), flow.get("dst_ip"), flow.get("dst_port"))


@dataclass
class PacketInfo:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: str                          # "tcp" | "udp"
    flags: str                          # TCP flags as letters, e.g. "S", "SA", "PA"
    payload: bytes
    size: int
    inbound: bool
    raw: Optional[Callable[[], bytes]] = None     # returns the IP packet bytes (only called when the MLP needs it)


@dataclass
class Verdict:
    drop: bool = False                  # the caller must drop this packet (enforce mode only)
    would_drop: bool = False            # the engine judges it hostile (also true in monitor mode)
    layer: str = ""                     # blocklist | rule | ""
    rule: str = ""


ALLOW = Verdict()


class NIPS:
    def __init__(self, config: dict | None = None, enforce: bool = False, predictor=None, on_event=None):
        self.cfg = merge_config(config)
        self.enforce = enforce
        self.on_event = on_event or (lambda ev: None)
        self.lock = threading.RLock()
        self.stats = Counter()
        self.allow = [ipaddress.ip_network(x, strict=False) for x in self.cfg["allowlist"]]
        self._ign: dict[str, bool] = {}
        self.blocked: dict[str, dict] = {}
        for ip in self.cfg["static_blocklist"]:
            self.blocked[ip] = dict(until=float("inf"), since=0.0, layer="static", rule="static_blocklist", dropped=0)
        self.conn: dict[tuple, list] = {}                      # key -> [remote_initiated, last_ts]
        self.new_conns: dict[str, deque] = defaultdict(lambda: deque(maxlen=4000))   # src -> (ts, dport)
        self.pkts: dict[str, deque] = defaultdict(lambda: deque(maxlen=20000))       # src -> ts
        self.sigs = [(s["name"], re.compile(s["pattern"], re.I), s.get("action", "block")) for s in self.cfg["signatures"]]
        self._nc_window = max(self.cfg[k]["window"] for k in ("portscan", "conn_flood", "bruteforce"))
        self.ml = None
        self.ml_out = None              # flows started by this machine: scored for the UI, never acted on
        mlc = self.cfg["ml"]
        if predictor is not None and mlc["enabled"]:
            from .ml import FlowML
            on_error = lambda e: self._event("error", ts=time.time(), detail=str(e))
            self.ml = FlowML(predictor, self._ml_result, expire=mlc["expire"], close_grace=mlc["close_grace"],
                             on_error=on_error)
            if mlc.get("score_outbound", True):
                self.ml_out = FlowML(predictor, lambda *_: None, expire=mlc["expire"],
                                     close_grace=mlc["close_grace"], on_error=on_error)

    # ------------------------------------------------------------------ public API
    def process(self, p: PacketInfo) -> Verdict:
        with self.lock:
            return self._process(p)

    def tick(self, now: float):
        """Call about once a second: expires blocks and state, and lets the MLP layer close finished flows."""
        with self.lock:
            for ip in [ip for ip, b in self.blocked.items() if now >= b["until"]]:
                self._unblock(ip, now)
            if self.ml:
                self.ml.tick(now)
            if self.ml_out:
                self.ml_out.tick(now)
            self._expire_conns(now)
            cutoff = now - self._nc_window
            for src in list(self.new_conns):
                q = self.new_conns[src]
                while q and q[0][0] < cutoff:
                    q.popleft()
                if not q:
                    del self.new_conns[src]
            cutoff = now - self.cfg["packet_flood"]["window"]
            for src in list(self.pkts):
                q = self.pkts[src]
                while q and q[0] < cutoff:
                    q.popleft()
                if not q:
                    del self.pkts[src]

    def summary(self) -> dict:
        with self.lock:
            return dict(self.stats, blocked_now=sorted(self.blocked), tracked_connections=len(self.conn))

    # ------------------------------------------------------------------ internals
    def _ignored(self, ip: str) -> bool:
        r = self._ign.get(ip)
        if r is None:
            a = ipaddress.ip_address(ip)
            r = bool((a.is_loopback and self.cfg["ignore_loopback"]) or a.is_multicast or a.is_unspecified or ip == "255.255.255.255"
                     or any(a in n for n in self.allow))
            if len(self._ign) < 50000:
                self._ign[ip] = r
        return r

    def _process(self, p: PacketInfo) -> Verdict:
        now = p.ts
        self.stats["packets"] += 1
        remote = p.src if p.inbound else p.dst
        if self._ignored(remote):
            return ALLOW

        if p.inbound:                                                   # 1. blocklist
            b = self.blocked.get(p.src)
            if b is not None:
                if now >= b["until"]:
                    self._unblock(p.src, now)
                else:
                    b["dropped"] += 1
                    self.stats["would_drop"] += 1
                    self._viz_sample(p, b, p.sport)           # keep the attack visible in the Visualisation
                    return Verdict(drop=self.enforce, would_drop=True, layer="blocklist", rule=b["rule"])

        lport, rport = (p.dport, p.sport) if p.inbound else (p.sport, p.dport)      # 2. conntrack
        key = (p.proto, remote, rport, lport)
        c = self.conn.get(key)
        new = c is None
        if new:
            if len(self.conn) >= self.cfg["max_connections"]:
                self._expire_conns(now, force=True)
            midstream = p.proto == "tcp" and not ("S" in p.flags and "A" not in p.flags)
            c = self.conn[key] = [p.inbound and not midstream, now]     # mid-stream TCP = already established
        else:
            c[1] = now
        if not c[0]:
            blk = self.blocked.get(remote)
            if blk is not None:
                self._viz_sample(p, blk, p.dport)                      # reply side of a sampled blocked flow
            elif self.ml_out is not None and p.raw is not None:
                self.ml_out.feed(p)                                     # scored for display only
            return ALLOW                                                # connection started by us (or mid-stream)
        if not p.inbound:                                               # our reply inside a remote-started flow
            self._feed_ml(p)
            return ALLOW

        hit = self._check_rules(p, now, new)                            # 3. rules on unsolicited inbound
        if hit:
            name, detail, action = hit
            extra = dict(flow=flow_key(p.proto, p.src, p.sport, p.dst, p.dport), dst=p.dst, confidence=1.0)
            if action == "block":
                self._block(p.src, now, "rule", name, detail, **extra)
                self.stats["would_drop"] += 1
                self._feed_ml(p)                                        # so the flagged flow reaches the Visualisation
                return Verdict(drop=self.enforce, would_drop=True, layer="rule", rule=name)
            self._event("alert", ts=now, ip=p.src, layer="rule", rule=name, detail=detail, **extra)
        self._feed_ml(p)                                                # 4. MLP
        return ALLOW

    def _check_rules(self, p: PacketInfo, now: float, new: bool):
        cfg, src = self.cfg, p.src
        pf = cfg["packet_flood"]
        q = self.pkts[src]
        q.append(now)
        while q and q[0] < now - pf["window"]:
            q.popleft()
        if len(q) >= pf["count"]:
            return "packet_flood", f"{len(q)} packets in {pf['window']}s", "block"
        if new:
            nc = self.new_conns[src]
            nc.append((now, p.dport))
            while nc and nc[0][0] < now - self._nc_window:
                nc.popleft()
            ps, cf, bf = cfg["portscan"], cfg["conn_flood"], cfg["bruteforce"]
            ports = {d for t, d in nc if now - t <= ps["window"]}
            if len(ports) >= ps["distinct_ports"]:
                return "port_scan", f"{len(ports)} distinct ports in {ps['window']}s", "block"
            n = sum(1 for t, _ in nc if now - t <= cf["window"])
            if n >= cf["count"]:
                return "conn_flood", f"{n} new connections in {cf['window']}s", "block"
            if p.dport in cfg["protected_ports"]:
                n = sum(1 for t, d in nc if d == p.dport and now - t <= bf["window"])
                if n >= bf["count"]:
                    return "bruteforce", f"{n} connections to port {p.dport} in {bf['window']}s", "block"
        if p.proto == "tcp" and p.payload:
            pl = p.payload
            if len(pl) >= 8 and pl[0] == 0x18 and pl[1] == 3 and pl[5] == 1:          # TLS heartbeat request
                rec_len = int.from_bytes(pl[3:5], "big")
                hb_len = int.from_bytes(pl[6:8], "big")
                if hb_len + 3 + 16 > rec_len:                                           # claims more data than it carries
                    return "heartbleed", f"heartbeat claims {hb_len} bytes, record holds {rec_len}", "block"
            text = unquote_plus(pl[:4096].decode("latin-1"))
            for name, rx, action in self.sigs:
                m = rx.search(text)
                if m:
                    return name, f"matched {m.group(0)[:60]!r}", action
        return None

    def _block(self, ip, now, layer, rule, detail, seconds=None, **extra):
        if ip in self.blocked:
            return
        seconds = seconds or self.cfg["block_seconds"]
        self.blocked[ip] = dict(until=now + seconds, since=now, layer=layer, rule=rule, dropped=0)
        self.stats["blocks"] += 1
        self._event("block", ts=now, ip=ip, layer=layer, rule=rule, detail=detail, seconds=seconds,
                    enforced=self.enforce, **extra)

    # ---- manual control (used by the backend API: Quarantine / Allow buttons)
    def block_ip(self, ip: str, seconds: float | None = None, rule: str = "quarantine", detail: str = "") -> bool:
        with self.lock:
            if self._ignored(ip) or ip in self.blocked:
                return False
            self._block(ip, time.time(), "manual", rule, detail or "blocked by the user", seconds)
            return True

    def allow_ip(self, ip: str) -> None:
        """Never block this address again (until restart), and lift an existing block."""
        with self.lock:
            self.allow.append(ipaddress.ip_network(ip, strict=False))
            self._ign.clear()
            if ip in self.blocked:
                self._unblock(ip, time.time())

    def unblock_ip(self, ip: str) -> bool:
        with self.lock:
            if ip not in self.blocked:
                return False
            self._unblock(ip, time.time())
            return True

    def flush(self):
        """End of capture: close every open flow so the MLP scores them."""
        with self.lock:
            if self.ml:
                self.ml.flush()
            if self.ml_out:
                self.ml_out.flush()

    def _unblock(self, ip, now):
        b = self.blocked.pop(ip, None)
        if b:
            self._event("unblock", ts=now, ip=ip, layer=b["layer"], rule=b["rule"],
                        detail=f"{b['dropped']} packets matched while blocked")

    def _expire_conns(self, now, force=False):
        tcp_t, udp_t = self.cfg["tcp_idle_timeout"], self.cfg["udp_idle_timeout"]
        for k in [k for k, c in self.conn.items() if now - c[1] > (tcp_t if k[0] == "tcp" else udp_t)]:
            del self.conn[k]
        if force and len(self.conn) >= self.cfg["max_connections"]:
            self.conn.clear()

    def _viz_sample(self, p: PacketInfo, b: dict, attacker_port: int):
        """Feed a small, bounded sample of an already-blocked attacker's flows to the MLP so the attack still
        shows in the Visualisation. Capped per block (viz_sample) and backed by FlowML's own flow-table cap,
        so a flood can never overload scoring or memory the way feeding everything did."""
        if self.ml is None or p.raw is None:
            return
        ports = b.get("viz_ports")
        if ports is None:
            ports = b["viz_ports"] = set()
        if attacker_port in ports:
            self.ml.feed(p)                                            # a flow we are already sampling
        elif len(ports) < self.cfg["ml"].get("viz_sample", 40):
            ports.add(attacker_port)
            self.ml.feed(p)

    def _feed_ml(self, p: PacketInfo):
        if self.ml is not None and p.raw is not None:
            self.ml.feed(p)

    def _ml_result(self, flow: dict, label: str, conf: float):
        if label == "Benign":
            return
        src, mlc = flow.get("src_ip"), self.cfg["ml"]
        now = float(flow.get("_now", time.time()))
        detail = f"{label} ({conf:.2f}), {flow.get('tot_fwd_pkts')}+{flow.get('tot_bwd_pkts')} packets"
        extra = dict(flow=flow_key_from_flow(flow), dst=flow.get("dst_ip"), confidence=round(conf, 4))
        blk = self.blocked.get(src)
        if blk is not None:                     # already blocked (e.g. by the conn_flood rule): report the MLP's
            if not blk.get("ml_reported") and conf >= mlc["alert_conf"]:   # verdict once, not for every flood flow
                blk["ml_reported"] = True
                self._event("block", ts=now, ip=src, layer="ml", rule=label, detail=detail,
                            enforced=self.enforce, **extra)
            return
        if src and not self._ignored(src) and conf >= mlc["block_conf"]:
            self._block(src, now, "ml", label, detail, **extra)
        elif conf >= mlc["alert_conf"]:
            self._event("alert", ts=now, ip=src, layer="ml", rule=label, detail=detail, **extra)

    def _event(self, kind, ts, **kw):
        self.stats[f"event_{kind}"] += 1
        self.on_event(dict(kind=kind, time=time.strftime("%H:%M:%S", time.localtime(ts)), ts=ts,
                           mode="enforce" if self.enforce else "monitor", **kw))
