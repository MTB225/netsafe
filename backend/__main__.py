"""Run the backend:  python -m backend   (127.0.0.1 only)"""
import argparse
import os
import secrets
import socket
import subprocess
import sys
import time

import faulthandler
import threading
import traceback

import uvicorn

from .api import create_app
from .config import DEFAULT_PORT, app_home


def _install_crash_logging():
    """Record why the backend dies. faulthandler catches native crashes (scapy/Npcap/onnxruntime segfaults)
    and OS kills by dumping every thread's stack; the excepthooks catch uncaught Python errors in any thread.
    Everything goes to <app_home>/crash.log so a mid-scan death leaves a trace behind."""
    try:
        f = open(app_home() / "crash.log", "a", buffering=1)
        f.write(f"\n--- backend started {__import__('time').strftime('%Y-%m-%d %H:%M:%S')} ---\n")
        faulthandler.enable(file=f, all_threads=True)

        def _hook(exc_type, exc, tb):
            f.write("UNCAUGHT EXCEPTION:\n")
            traceback.print_exception(exc_type, exc, tb, file=f)

        sys.excepthook = _hook
        if hasattr(threading, "excepthook"):
            threading.excepthook = lambda a: _hook(a.exc_type, a.exc_value, a.exc_traceback)
    except Exception:
        pass


def _pids_on_port(port: int) -> list[int]:
    """PIDs listening on 127.0.0.1:<port> (Windows netstat), excluding this process. Best effort."""
    pids = set()
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
            local = parts[1]
            if local.endswith(f":{port}") and (local.startswith("127.0.0.1:") or local.startswith("0.0.0.0:")):
                try:
                    pid = int(parts[4])
                    if pid and pid != os.getpid():
                        pids.add(pid)
                except ValueError:
                    pass
    return list(pids)


def _free_port(port: int) -> bool:
    """Kill a stale backend still holding the port (e.g. after a crash), so we can rebind. Windows only."""
    if os.name != "nt":
        return False
    killed = False
    for pid in _pids_on_port(port):
        try:
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, timeout=5)
            killed = True
            print(f"freed port {port}: stopped stale process {pid}")
        except Exception:
            pass
    if killed:
        time.sleep(0.5)
    return killed


def _make_socket(port: int):
    """A listening socket on 127.0.0.1:<port>, owned exclusively by this process.

    On Windows SO_REUSEADDR does NOT evict a live listener - it can let two sockets bind the same port, which
    leaves two backends fighting over it (the source of the token/offline confusion). So on Windows we instead
    kill any process already on the port first, then bind with SO_EXCLUSIVEADDRUSE so nothing can share it.
    On other platforms SO_REUSEADDR is the right choice (rebinds a port in TIME_WAIT at once)."""
    for attempt in (1, 2, 3):
        if os.name == "nt":
            _free_port(port)                                      # evict any stale/other backend deterministically
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name == "nt":
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except (AttributeError, OSError):
                pass
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            sock.listen(128)
            sock.set_inheritable(True)
            return sock
        except OSError as e:
            sock.close()
            if attempt < 3 and getattr(e, "winerror", None) in (10048, 10013):
                time.sleep(0.4)
                continue
            raise


def main():
    _install_crash_logging()
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--no-auth", action="store_true", help="development only: do not require the token")
    a = ap.parse_args()
    token = None if a.no_auth else (os.environ.get("NETSAFE_TOKEN") or secrets.token_urlsafe(24))
    if token:
        # Always publish the live token, even when the UI started us and passed it in. If this backend is later
        # reused by a fresh UI (or outlives the UI that launched it, e.g. after a crash), the UI reads token.txt
        # to authenticate; a stale token.txt is what causes "missing or wrong X-NetSafe-Token".
        try:
            (app_home() / "token.txt").write_text(token)
        except Exception:
            pass
    try:
        sock = _make_socket(a.port)
    except OSError as e:
        print(f"could not bind port {a.port}: {e}. Another program may be using it; "
              f"close it or run:  netstat -ano | findstr :{a.port}   then  taskkill /F /PID <pid>")
        sys.exit(1)
    print(f"NetSafe backend on http://127.0.0.1:{a.port}  (token {'disabled' if not token else 'in ' + str(app_home() / 'token.txt')})")
    server = uvicorn.Server(uvicorn.Config(create_app(token, port=a.port), log_level="warning"))
    server.run(sockets=[sock])


if __name__ == "__main__":
    main()
