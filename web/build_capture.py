"""
Writes samples/generated_attack.pcap, a small made-up capture for the demo,
and data/capture.json, the same capture with long packets cut short.
No packet is ever sent, scapy only writes them to the file.

It holds normal web and DNS traffic, a DoS Hulk style burst (same shape as
"loopback tests/dos_hulk.py"), a port scan and one SQL injection request.

    python web/build_capture.py
"""
import base64
import json
import random
import struct
from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

SERVER = "192.168.1.50"
START = 1798100000.0
WEB = Path(__file__).resolve().parent
SNAP_LENGTH = 200               # bytes kept of each packet for the page

rng = random.Random(7)
packets = []


def addPacket(when, src, dst, layer, data=b""):
    p = Ether() / IP(src=src, dst=dst) / layer
    if data:
        p = p / Raw(data)
    p.time = START + when
    packets.append(p)


# one full TCP conversation: handshake, request, reply, close
def addRequest(when, client, server, sport, request, replySize,
               window, delay, segment=1448):
    def fromClient(flags, data=b""):
        nonlocal when
        when += delay * rng.uniform(0.6, 1.4)
        tcp = TCP(sport=sport, dport=80, flags=flags, window=window)
        addPacket(when, client, server, tcp, data)

    def fromServer(flags, data=b""):
        nonlocal when
        when += delay * rng.uniform(0.6, 1.4)
        tcp = TCP(sport=80, dport=sport, flags=flags, window=28960)
        addPacket(when, server, client, tcp, data)

    fromClient("S")
    fromServer("SA")
    fromClient("A")
    fromClient("PA", request)
    while replySize > 0:
        fromServer("A", b"x" * min(replySize, segment))
        replySize -= segment
    fromClient("A")
    fromServer("FA")
    fromClient("FA")


# pcap file by hand, because the page only needs the start of each packet
def shortCapture():
    data = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, SNAP_LENGTH, 1)
    for p in packets:
        frame = bytes(p)
        cut = frame[:SNAP_LENGTH]
        seconds = int(p.time)
        micros = round((p.time - seconds) * 1000000)
        data += struct.pack("<IIII", seconds, micros, len(cut), len(frame))
        data += cut
    return base64.b64encode(data).decode("ascii")


def main():
    page = b"GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n"

    # normal browsing and DNS lookups through the whole capture
    for i in range(40):
        when = i * 1.5 + rng.random()
        client = f"192.168.1.{rng.randint(100, 120)}"
        port = 50000 + i
        dns = UDP(sport=port, dport=53)
        addPacket(when, client, "192.168.1.1", dns, b"q" * 30)
        reply = UDP(sport=53, dport=port)
        addPacket(when + 0.02, "192.168.1.1", client, reply, b"a" * 90)
        addRequest(when + 0.05, client, "198.51.100.20", port, page,
                   rng.randint(400, 9000), 64240, 0.03)

    # Hulk style burst, 30 connections a second for 5 seconds
    # (big segments because the original test runs on loopback)
    for i in range(150):
        addRequest(20 + i / 30, "203.0.113.66", SERVER, 40000 + i, page,
                   12000, 29200, 0.0004, 8192)

    # port scan, closed ports answer with a reset
    for i in range(60):
        when = 40 + i * 0.05
        port = 20 + i
        syn = TCP(sport=45000 + i, dport=port, flags="S", window=1024)
        addPacket(when, "203.0.113.99", SERVER, syn)
        rst = TCP(sport=port, dport=45000 + i, flags="RA", window=0)
        addPacket(when + 0.0001, SERVER, "203.0.113.99", rst)

    attack = (b"GET /item?id=1'%20OR%20'1'='1 HTTP/1.1\r\n"
              b"Host: shop.example\r\n\r\n")
    addRequest(50, "203.0.113.12", SERVER, 41000, attack, 900, 64240, 0.02)

    packets.sort(key=lambda p: p.time)
    wrpcap(str(WEB / "samples" / "generated_attack.pcap"), packets)
    text = json.dumps({"pcap": shortCapture()})
    (WEB / "data" / "capture.json").write_text(text)
    print(len(packets), "packets written")


if __name__ == "__main__":
    main()
