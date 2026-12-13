"""
DoS Hulk test-traffic generator for the NETSAFE demo (loopback only: 127.0.0.2 -> 127.0.0.1:80).

This is a RATE-LIMITED generator, not a stress tool. It opens a steady, capped number of short
HTTP connections per second, each a small GET that reads the full ~12 KB reply and closes. That
per-flow shape (small request, large fast reply on port 80) is what the MLP learned DoS Hulk from,
so NETSAFE's Visualisation classifies the flows as DoS Hulk, while the conn_flood rule also fires.

The rate is deliberately low so the demo is reliable: it comfortably crosses NETSAFE's conn_flood
threshold (100 new connections in 5 s) and gives the model plenty of flows to score, without
flooding the capture pipeline or the host. Raising RATE far above the default risks overwhelming
the machine; keep it modest.

Run (loopback needs Npcap with loopback support; port 80 needs admin):
  1. python dos_target.py        # in its own admin terminal
  2. start NETSAFE via run_netsafe.bat, pick the loopback adapter, press Start
  3. python dos_hulk.py          # this generator
"""
import socket
import time

TARGET = ("127.0.0.1", 80)
BIND_IP = "127.0.0.2"       # attacker identity; looks "inbound" to NETSAFE
RATE = 30                   # connections per second (keep modest; this is enough to detect)
DURATION = 10               # seconds
CLIENT_WINDOW = 29200       # TCP window in our SYN (see one_request)
REQUEST = b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: Mozilla/5.0\r\n\r\n"


def one_request() -> bool:
    """True if the full reply arrived; False if the connection failed (e.g. NETSAFE dropped it in enforce mode)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Windows advertises the receive buffer as the TCP window in the SYN. CICIDS2017's Hulk attacker
        # (Linux) advertised 29200; the model leans heavily on this "Init_Win_bytes_forward" value, and the
        # Windows default (65535) makes it read the flow as Benign.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, CLIENT_WINDOW)
        s.bind((BIND_IP, 0))
        s.settimeout(2.0)
        s.connect(TARGET)
        s.sendall(REQUEST)
        # read the whole ~12 KB reply then close: gives the flow the large-fast-reply shape the model
        # recognises as DoS Hulk
        got = 0
        while got < 12000:
            chunk = s.recv(8192)
            if not chunk:
                break
            got += len(chunk)
        return got >= 12000
    except OSError:
        return False
    finally:
        s.close()


def main() -> None:
    interval = 1.0 / RATE
    end = time.time() + DURATION
    sent = failed = 0
    print(f"generating ~{RATE} conn/s to {TARGET[0]}:{TARGET[1]} from {BIND_IP} for {DURATION}s")
    sec, sec_ok, sec_fail = int(time.time()), 0, 0
    while time.time() < end:
        start = time.time()
        ok = one_request()
        sent += 1
        failed += not ok
        sec_ok, sec_fail = sec_ok + ok, sec_fail + (not ok)
        if int(time.time()) != sec:                    # one line per second: shows the moment blocking starts
            print(f"  {time.strftime('%H:%M:%S')}  answered={sec_ok}  failed/blocked={sec_fail}")
            sec, sec_ok, sec_fail = int(time.time()), 0, 0
        slack = interval - (time.time() - start)
        if slack > 0:
            time.sleep(slack)
    print(f"done ({sent} connections, {failed} failed or blocked)")


if __name__ == "__main__":
    main()
