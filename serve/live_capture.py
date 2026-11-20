"""
Sniff live traffic with the Python CICFlowMeter and POST each finished flow to the backend.

    python -m serve.live_capture --list                       # show interface names
    python -m serve.live_capture --iface "Wi-Fi"              # start (run the terminal as Administrator)

Windows needs Npcap installed (https://npcap.com). Linux/macOS: run with sudo.
This calls the package from Python on purpose: the `cicflowmeter` command in v0.4.2 passes its arguments
in the wrong order and crashes before it starts.
"""
import argparse

import cicflowmeter.flow_session as flow_session
from cicflowmeter.sniffer import create_sniffer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true", help="list network interfaces and exit")
    ap.add_argument("--iface", help="interface name exactly as shown by --list")
    ap.add_argument("--url", default="http://127.0.0.1:8000/ingest")
    ap.add_argument("--expire", type=float, default=15.0,
                    help="seconds of silence before an unfinished flow is closed and sent (package default: 240)")
    a = ap.parse_args()

    if a.list:
        from scapy.all import conf
        print(conf.ifaces)
        return
    if not a.iface:
        ap.error("--iface is required")

    flow_session.EXPIRED_UPDATE = a.expire          # the package only sends flows after this much silence
    sniffer, session = create_sniffer(input_file=None, input_interface=a.iface, output_mode="url", output=a.url)
    sniffer.start()
    print(f"capturing on {a.iface} -> {a.url}   (Ctrl+C to stop)")
    try:
        sniffer.join()
    except KeyboardInterrupt:
        sniffer.stop()
    finally:
        session._gc_stop.set()
        session.flush_flows()


if __name__ == "__main__":
    main()
