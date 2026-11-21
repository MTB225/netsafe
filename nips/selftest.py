"""
Offline test of the NIPS engine with synthetic attack traffic (no admin rights, no WinDivert, no network):
    python -m nips.selftest
"""
import sys

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from .engine import NIPS, PacketInfo

ME = "10.0.0.2"
results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS  " if cond else "FAIL  ") + name)


def pk(src, dst, sport, dport, flags="S", payload=b"", inbound=True, t=0.0, proto="tcp"):
    l4 = TCP(sport=sport, dport=dport, flags=flags, seq=1, ack=1, window=8192) if proto == "tcp" else UDP(sport=sport, dport=dport)
    ip = IP(src=src, dst=dst) / l4 / Raw(load=payload)
    raw = bytes(ip)
    return PacketInfo(t, src, dst, sport, dport, proto, flags if proto == "tcp" else "", payload, len(raw), inbound,
                      raw=lambda: raw)


def mk(enforce=True, **cfg):
    events = []
    return NIPS(cfg or None, enforce=enforce, on_event=events.append), events


def inbound(atk, dport, flags="S", payload=b"", t=0.0, sport=40000):
    return pk(atk, ME, sport, dport, flags, payload, True, t)


def run():
    # 1. traffic we started is never touched, however heavy
    n, ev = mk()
    n.process(pk(ME, "198.51.100.10", 50000, 443, "S", inbound=False, t=0.0))
    drops = sum(n.process(pk("198.51.100.10", ME, 443, 50000, "SA" if i == 0 else "A", t=0.001 * i)).drop for i in range(5000))
    check("established (outbound-started) traffic is never dropped", drops == 0 and not ev)

    # 2. mid-stream packets (NIPS started after the connection) are treated as established
    n, ev = mk()
    drops = sum(n.process(pk("198.51.100.77", ME, 443, 51000, "A", t=0.0003 * i)).drop for i in range(3000))
    check("mid-stream TCP from an unknown connection is not a flood", drops == 0 and not ev)

    # 3. port scan -> block, later packets dropped; monitor mode never drops
    for enforce in (True, False):
        n, ev = mk(enforce)
        verdicts = [n.process(inbound("203.0.113.5", port, t=0.1 * port, sport=40000 + port)) for port in range(1, 31)]
        blk = [e for e in ev if e["kind"] == "block"]
        again = n.process(inbound("203.0.113.5", 9999, t=4.0, sport=41111))
        if enforce:
            check("port scan blocked (rule port_scan) and later packets dropped",
                  blk and blk[0]["rule"] == "port_scan" and again.drop and any(v.drop for v in verdicts))
        else:
            check("monitor mode flags the scan but drops nothing",
                  blk and blk[0]["rule"] == "port_scan" and not again.drop and again.would_drop
                  and not any(v.drop for v in verdicts))

    # 4. connection / SYN flood
    n, ev = mk()
    for i in range(150):
        n.process(inbound("203.0.113.6", 80, t=0.006 * i, sport=10000 + i))
    check("SYN flood blocked (conn_flood)", any(e["rule"] == "conn_flood" for e in ev if e["kind"] == "block"))

    # 5. brute force on a protected port, slower than the flood limits
    n, ev = mk()
    for i in range(10):
        n.process(inbound("203.0.113.7", 22, t=2.0 * i, sport=20000 + i))
    check("SSH brute force blocked (bruteforce)", any(e["rule"] == "bruteforce" for e in ev if e["kind"] == "block"))

    # 6-8. payload signatures
    cases = [
        ("SQL injection", b"GET /item?id=1' OR '1'='1 HTTP/1.1\r\nHost: x\r\n\r\n", "sqli_tautology"),
        ("URL-encoded XSS", b"GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\n\r\n", "xss_script_tag"),
        ("Heartbleed heartbeat", bytes([0x18, 3, 2, 0, 3, 1, 0x40, 0]), "heartbleed"),
    ]
    for i, (label, payload, rule) in enumerate(cases):
        atk = f"203.0.113.{10 + i}"
        n, ev = mk()
        n.process(inbound(atk, 80, "S", t=0.0))
        v = n.process(inbound(atk, 80, "PA", payload, t=0.1))
        check(f"{label} blocked ({rule}) and packet dropped", v.drop and any(e["rule"] == rule for e in ev))

    # 9. legitimate requests and heartbeats pass
    n, ev = mk()
    n.process(inbound("198.51.100.1", 80, "S", t=0.0))
    v1 = n.process(inbound("198.51.100.1", 80, "PA", b"GET /index.html?id=5 HTTP/1.1\r\nHost: x\r\n\r\n", t=0.1))
    v2 = n.process(inbound("198.51.100.1", 443, "S", t=0.2, sport=40001))
    v3 = n.process(inbound("198.51.100.1", 443, "PA", bytes([0x18, 3, 2, 0, 35, 1, 0, 16]) + b"x" * 32, t=0.3, sport=40001))
    check("normal web request and a valid heartbeat are allowed", not (v1.drop or v2.drop or v3.drop) and not ev)

    # 10. allowlist
    n, ev = mk(allowlist=["203.0.113.50/32"])
    for port in range(1, 40):
        n.process(inbound("203.0.113.50", port, t=0.1 * port, sport=40000 + port))
    check("allowlisted address is never blocked", not ev)

    # 11. blocks expire
    n, ev = mk(block_seconds=30)
    for port in range(1, 20):
        n.process(inbound("203.0.113.9", port, t=0.1 * port, sport=40000 + port))
    blocked = n.process(inbound("203.0.113.9", 80, t=5.0, sport=45000)).drop
    n.tick(40.0)
    after = n.process(inbound("203.0.113.9", 80, t=41.0, sport=45001))
    check("block expires after block_seconds", blocked and not after.drop and any(e["kind"] == "unblock" for e in ev))

    # 12-14. MLP layer (stub predictor stands in for the real model)
    scored = []

    def stub(flow):
        scored.append(flow["dst_port"])
        if flow["dst_port"] == 8080 and flow["tot_fwd_pkts"] >= 3:
            return "DoS Hulk", 0.97
        if flow["dst_port"] == 8081:
            return "Bot", 0.70
        return "Benign", 0.99

    events = []
    n = NIPS(None, enforce=True, predictor=stub, on_event=events.append)
    t = 5000.0

    def conversation(atk, port, t):
        seq = [inbound(atk, port, "S", t=t, sport=40000), pk(ME, atk, port, 40000, "SA", inbound=False, t=t + .01),
               inbound(atk, port, "A", t=t + .02)]
        seq += [inbound(atk, port, "PA", b"GET / HTTP/1.1\r\n\r\n", t=t + .03 + .01 * i) for i in range(3)]
        seq += [pk(ME, atk, port, 40000, "PA", b"ok", inbound=False, t=t + .1), inbound(atk, port, "FA", t=t + .2),
                pk(ME, atk, port, 40000, "FA", inbound=False, t=t + .21), inbound(atk, port, "A", t=t + .22)]
        return [n.process(x) for x in seq]

    vs = conversation("203.0.113.20", 8080, t)
    conversation("203.0.113.21", 8081, t + 1)
    n.process(pk(ME, "198.51.100.10", 50001, 443, "S", inbound=False, t=t + 2))          # a flow WE started
    n.process(pk("198.51.100.10", ME, 443, 50001, "SA", t=t + 2.01))
    n.tick(t + 4)
    blk = [e for e in events if e["kind"] == "block" and e["layer"] == "ml"]
    check("MLP layer blocks a remote-started flow it scores as an attack", blk and blk[0]["ip"] == "203.0.113.20")
    check("later packets from that source are dropped", n.process(inbound("203.0.113.20", 80, t=t + 5, sport=41000)).drop)
    check("low-confidence MLP verdict only raises an alert",
          any(e["kind"] == "alert" and e["ip"] == "203.0.113.21" for e in events) and "203.0.113.21" not in n.blocked)
    check("flows we started are never sent to the MLP", 443 not in scored)

    bad = [name for name, ok in results if not ok]
    print(f"\n{len(results) - len(bad)}/{len(results)} checks passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    run()
