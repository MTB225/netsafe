"""Packet sources. Each one calls handler(PacketInfo) -> Verdict for every packet.

  ScapySource  - passive capture through Npcap (monitor mode, needs admin on Windows)
  DivertSource - inline interception through WinDivert (can drop packets, needs admin)
  DemoSource   - generated traffic with attack scenarios (no network, no admin; for demos and tests)
"""
from __future__ import annotations

import heapq
import itertools
import random
import threading
import time

from nips.engine import PacketInfo

SERVER_IPS = ["142.250.74.206", "151.101.1.69", "104.18.32.7", "13.107.42.14", "172.217.16.142"]


# ------------------------------------------------------------------ interfaces
KIND_ORDER = ["ethernet", "wifi", "wsl", "hyper-v", "virtualbox", "vmware", "loopback", "other"]


def _iface_ips(i) -> list[str]:
    """IPv4 addresses of a scapy interface (Windows interfaces can have several)."""
    ips = []
    ip = getattr(i, "ip", None)
    if ip:
        ips.append(ip)
    v = getattr(i, "ips", None)
    if isinstance(v, dict):
        ips += [x for x in v.get(4, []) if x and x not in ips]
    return [x for x in ips if x not in ("0.0.0.0", "")]


def is_loopback_iface(i) -> bool:
    text = " ".join(str(getattr(i, a, "") or "") for a in ("name", "description", "network_name")).lower()
    return "loopback" in text or i.name == "lo" or "127.0.0.1" in _iface_ips(i)


def _kind(i) -> str:
    if is_loopback_iface(i):
        return "loopback"
    t = f"{i.name} {getattr(i, 'description', '') or ''}".lower()
    for kind, words in (("wsl", ("wsl",)), ("virtualbox", ("virtualbox",)), ("vmware", ("vmware", "vmnet")),
                        ("hyper-v", ("hyper-v", "vethernet")),
                        ("wifi", ("wi-fi", "wifi", "wireless", "802.11", "wlan")),
                        ("other", ("bluetooth", "vpn", "tap-", "wan miniport")),
                        ("ethernet", ("ethernet", "gbe"))):
        if any(w in t for w in words):
            return kind
    return "other"


def _all_ifaces(refresh: bool = False) -> list:
    from scapy.all import conf
    if refresh:
        try:
            conf.ifaces.reload()            # picks up adapters created after start-up (vEthernet (WSL), VMs)
        except Exception:
            pass
    return list(conf.ifaces.values())


def list_interfaces(refresh: bool = False) -> list[dict]:
    """Adapters a live capture can listen on: friendly name (Wi-Fi, vEthernet (WSL), Npcap Loopback Adapter...),
    driver description, IPv4 address and a kind. Adapters without an address are left out (they see no traffic)."""
    try:
        ifaces = _all_ifaces(refresh)
    except Exception:
        return []
    out, seen = [], set()
    for i in ifaces:
        try:
            loop = is_loopback_iface(i)
            if not loop and hasattr(i, "is_valid") and not i.is_valid():
                continue
            ips = _iface_ips(i) or (["127.0.0.1"] if loop else [])
            if not ips or i.name in seen:
                continue
            seen.add(i.name)
            out.append({"name": i.name, "description": getattr(i, "description", None) or i.name,
                        "ip": ips[0], "kind": _kind(i), "loopback": loop})
        except Exception:
            continue
    out.sort(key=lambda d: (KIND_ORDER.index(d["kind"]), d["name"].lower()))
    return out


def find_interface(name: str):
    for i in _all_ifaces():
        if name in (i.name, getattr(i, "description", None), getattr(i, "network_name", None)):
            return i
    raise ValueError(f"network adapter '{name}' not found (is it connected? for WSL / a VM, start it first)")


def interface_is_loopback(name: str) -> bool:
    try:
        return bool(name) and is_loopback_iface(find_interface(name))
    except Exception:
        return False


# ------------------------------------------------------------------ scapy (passive)
def packet_to_info(pkt, local_ips: set[str]) -> PacketInfo | None:
    from scapy.layers.inet import IP, TCP, UDP
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if TCP in pkt:
        l4, proto, flags = pkt[TCP], "tcp", str(pkt[TCP].flags)
    elif UDP in pkt:
        l4, proto, flags = pkt[UDP], "udp", ""
    else:
        return None
    raw = bytes(ip)
    return PacketInfo(ts=float(pkt.time), src=ip.src, dst=ip.dst, sport=l4.sport, dport=l4.dport, proto=proto,
                      flags=flags, payload=bytes(l4.payload), size=len(raw),
                      inbound=(ip.dst in local_ips and ip.src not in local_ips), raw=lambda: raw)


class ScapySource:
    name = "scapy"

    def __init__(self, handler, interface: str):
        self.handler, self.interface = handler, interface
        self._sniffer = None

    def start(self):
        from scapy.all import AsyncSniffer, get_working_ifaces
        iface = find_interface(self.interface) if self.interface else None
        if iface is None:
            local = {ip for i in get_working_ifaces() for ip in _iface_ips(i)}
        elif is_loopback_iface(iface):
            # on loopback only 127.0.0.1 is "us": an attacker bound to 127.0.0.2 (any other 127.x) counts as
            # remote, so its traffic is inbound and goes through the rules and the MLP like a real attack
            local = {"127.0.0.1"}
        else:
            local = set(_iface_ips(iface))

        fails = [0]

        def on_packet(pkt):
            try:
                info = packet_to_info(pkt, local)
                if info is not None:
                    self.handler(info)
            except Exception as e:                    # never stop capturing, but say what went wrong
                fails[0] += 1
                if fails[0] <= 5:
                    import traceback
                    print(f"[capture] packet handling failed: {type(e).__name__}: {e}", flush=True)
                    traceback.print_exc()

        self._sniffer = AsyncSniffer(iface=iface, prn=on_packet, store=False, filter="ip and (tcp or udp)")
        self._sniffer.start()

    def stop(self):
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass


# ------------------------------------------------------------------ WinDivert (inline)
class DivertSource:
    name = "divert"

    def __init__(self, handler, flt: str = "ip and (tcp or udp)"):
        self.handler, self.flt = handler, flt
        self._w = None
        self._thread = None

    def start(self):
        import pydivert                       # ImportError if pydivert is not installed (Windows only)
        self._w = pydivert.WinDivert(self.flt)
        self._w.open()
        try:
            self._w.set_param(pydivert.Param.QUEUE_LENGTH, 8192)
        except Exception:
            pass
        self._thread = threading.Thread(target=self._loop, daemon=True, name="divert")
        self._thread.start()

    @staticmethod
    def _to_info(pkt) -> PacketInfo:
        tcp = pkt.tcp
        if tcp:
            flags = "".join(c for c, on in (("F", tcp.fin), ("S", tcp.syn), ("R", tcp.rst), ("P", tcp.psh),
                                            ("A", tcp.ack), ("U", tcp.urg)) if on)
            proto = "tcp"
        else:
            flags, proto = "", "udp"
        return PacketInfo(ts=time.time(), src=pkt.src_addr, dst=pkt.dst_addr, sport=pkt.src_port or 0,
                          dport=pkt.dst_port or 0, proto=proto, flags=flags, payload=bytes(pkt.payload or b""),
                          size=len(pkt.raw), inbound=DivertSource._inbound(pkt), raw=lambda: bytes(pkt.raw))

    @staticmethod
    def _inbound(pkt) -> bool:
        # WinDivert marks every loopback packet as outbound, so an attacker on 127.0.0.2 would look like
        # traffic we started and skip the rules. Use the same convention as the scapy loopback capture:
        # on loopback only 127.0.0.1 is "us", any other 127.x is a remote host.
        if pkt.src_addr.startswith("127.") and pkt.dst_addr.startswith("127."):
            return pkt.dst_addr == "127.0.0.1" and pkt.src_addr != "127.0.0.1"
        return pkt.is_inbound

    def _loop(self):
        w = self._w
        while True:
            try:
                pkt = w.recv()
            except Exception:                 # the handle was closed by stop()
                break
            drop = False
            try:
                drop = self.handler(self._to_info(pkt)).drop
            except Exception:                 # fail open: a bug must never cut the network
                pass
            if not drop:
                try:
                    w.send(pkt)
                except Exception:
                    pass

    def stop(self):
        if self._w is not None:
            try:
                self._w.close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)


# ------------------------------------------------------------------ demo traffic
class DemoSource:
    """Plausible normal traffic plus an attack scenario every few seconds. Nothing touches the network."""
    name = "demo"
    LOCAL = "192.168.1.50"

    def __init__(self, handler, speed: float = 1.0, attack_every: float = 8.0, seed: int | None = None):
        self.handler, self.speed, self.attack_every = handler, speed, attack_every
        self.rng = random.Random(seed)
        self._stop = threading.Event()
        self._thread = None
        self._heap: list = []
        self._seq = itertools.count()
        self.scenarios = ["port_scan", "sql_injection", "ssh_bruteforce", "heartbleed", "syn_flood"]

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True, name="demo-source")
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    # -- helpers
    def _pkt(self, src, dst, sport, dport, flags="A", payload=b"", inbound=True, proto="tcp"):
        return PacketInfo(time.time(), src, dst, sport, dport, proto, flags if proto == "tcp" else "", payload,
                          40 + len(payload), inbound, raw=None)

    def _later(self, delay, pkt_fn):
        heapq.heappush(self._heap, (time.time() + delay / self.speed, next(self._seq), pkt_fn))

    def _loop(self):
        conns: list[tuple[int, str]] = []
        next_attack = time.time() + 2.0 / self.speed
        while not self._stop.wait(0.05 / self.speed):
            now, r = time.time(), self.rng
            if r.random() < 0.15 and len(conns) < 8:                       # new outbound connection
                sport, srv = r.randint(49152, 65000), r.choice(SERVER_IPS)
                conns.append((sport, srv))
                self.handler(self._pkt(self.LOCAL, srv, sport, 443, "S", inbound=False))
                self.handler(self._pkt(srv, self.LOCAL, 443, sport, "SA"))
                self.handler(self._pkt(self.LOCAL, srv, sport, 443, "A", inbound=False))
            for sport, srv in r.sample(conns, min(len(conns), 3)):          # data on open connections
                self.handler(self._pkt(srv, self.LOCAL, 443, sport, "PA", b"x" * r.randint(0, 1200)))
                self.handler(self._pkt(self.LOCAL, srv, sport, 443, "A", inbound=False))
            if conns and r.random() < 0.04:                                 # close one
                sport, srv = conns.pop(r.randrange(len(conns)))
                self.handler(self._pkt(self.LOCAL, srv, sport, 443, "FA", inbound=False))
                self.handler(self._pkt(srv, self.LOCAL, 443, sport, "FA"))
            if r.random() < 0.15:                                           # DNS
                sport = r.randint(49152, 65000)
                self.handler(self._pkt(self.LOCAL, "8.8.8.8", sport, 53, payload=b"q" * 30, inbound=False, proto="udp"))
                self.handler(self._pkt("8.8.8.8", self.LOCAL, 53, sport, payload=b"a" * 60, proto="udp"))
            if now >= next_attack:
                self._start_scenario(r.choice(self.scenarios))
                next_attack = now + self.attack_every * r.uniform(0.7, 1.3) / self.speed
            while self._heap and self._heap[0][0] <= now:                   # scheduled attack packets
                self.handler(heapq.heappop(self._heap)[2]())

    def _start_scenario(self, name):
        r = self.rng
        atk = f"203.0.113.{r.randint(2, 250)}"
        syn = lambda dport, sport: (lambda: self._pkt(atk, self.LOCAL, sport, dport, "S"))
        if name == "port_scan":
            for i, port in enumerate(range(20, 50)):
                self._later(0.04 * i, syn(port, 40000 + i))
        elif name == "syn_flood":
            for i in range(160):
                self._later(0.01 * i, syn(80, 10000 + i))
        elif name == "ssh_bruteforce":
            for i in range(10):
                self._later(0.15 * i, syn(22, 20000 + i))
        elif name == "sql_injection":
            self._later(0.0, syn(80, 41000))
            self._later(0.2, lambda: self._pkt(atk, self.LOCAL, 41000, 80, "PA",
                                               b"GET /item?id=1' OR '1'='1 HTTP/1.1\r\nHost: x\r\n\r\n"))
        elif name == "heartbleed":
            self._later(0.0, syn(443, 42000))
            self._later(0.2, lambda: self._pkt(atk, self.LOCAL, 42000, 443, "PA", bytes([0x18, 3, 2, 0, 3, 1, 0x40, 0])))
