"""Names shown in the UI: threat categories, protocol labels and packet info text."""
from __future__ import annotations

CATEGORIES = ["DoS", "Port Scan", "Brute Force", "Botnet", "Infiltration", "Web Attack", "Exploit", "Blocklist"]

_MODEL = {
    "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS", "DDoS": "DoS",
    "PortScan": "Port Scan",
    "FTP-Patator": "Brute Force", "SSH-Patator": "Brute Force", "Web Attack - Brute Force": "Brute Force",
    "Bot": "Botnet", "Infiltration": "Infiltration",
    "Web Attack - XSS": "Web Attack", "Web Attack - SQL Injection": "Web Attack", "Heartbleed": "Exploit",
}
_RULE = {
    "port_scan": "Port Scan", "conn_flood": "DoS", "packet_flood": "DoS", "bruteforce": "Brute Force",
    "heartbleed": "Exploit", "path_traversal": "Exploit", "shellshock": "Exploit",
    "static_blocklist": "Blocklist",
}


def category(rule: str, layer: str) -> str:
    """Map a model label or a rule name to one of CATEGORIES."""
    if layer == "ml":
        return _MODEL.get(rule, "Infiltration")
    if rule in _RULE:
        return _RULE[rule]
    if rule.startswith(("sqli", "xss")):
        return "Web Attack"
    return "Exploit"


_SERVICES = {20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
             123: "NTP", 143: "IMAP", 443: "TLS", 445: "SMB", 3389: "RDP", 8080: "HTTP"}
_FLAG_NAMES = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG"}


def proto_label(proto: str, sport: int, dport: int) -> str:
    svc = _SERVICES.get(dport) or _SERVICES.get(sport)
    if svc and proto == "tcp" and svc in ("DNS", "NTP"):
        return "TCP"
    return svc or proto.upper()


def info_text(proto: str, sport: int, dport: int, flags: str, payload_len: int) -> str:
    if proto == "tcp":
        names = ", ".join(_FLAG_NAMES[f] for f in "SFRPUA" if f in flags) or "none"
        return f"{sport} > {dport} [{names}] Len={payload_len}"
    return f"{sport} > {dport} Len={payload_len}"
