import time


def fmt_clock(ts: float, ms: bool = False) -> str:
    lt = time.localtime(ts)
    base = time.strftime("%H:%M:%S", lt)
    return f"{base}.{int((ts % 1) * 1000):03d}" if ms else base


def fmt_duration(seconds: float) -> str:
    t = max(0, int(seconds))
    return f"{t // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d}"


def fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 ** 2:
        return f"{n / 1024:.1f} KB"
    if n < 1024 ** 3:
        return f"{n / 1024 ** 2:.1f} MB"
    return f"{n / 1024 ** 3:.2f} GB"


def fmt_number(n: int) -> str:
    return f"{n:,}"


ADAPTER_KIND = {"ethernet": "ETHERNET", "wifi": "WI-FI", "wsl": "WSL", "hyper-v": "HYPER-V",
                "virtualbox": "VIRTUALBOX", "vmware": "VMWARE", "loopback": "LOOPBACK", "other": ""}


def adapter_label(iface: dict | None) -> str:
    """'Wi-Fi  192.168.1.5' for an adapter from the backend's /interfaces, 'Default adapter' for none."""
    if not iface or not iface.get("name"):
        return "Default adapter"
    return f"{iface['name']}  {iface['ip']}" if iface.get("ip") else str(iface["name"])
