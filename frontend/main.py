"""NetSafe - Network Intrusion Detection and Prevention System (desktop UI).

    python frontend/main.py              connect to the backend, start it if it is not running
    python frontend/main.py --demo       simulated traffic, no backend needed
    python frontend/main.py --no-launch  only connect to a backend you started yourself

Run from the project root (D:\\NIDS). For live capture run the terminal as
Administrator: the backend started by the UI inherits its rights.
"""
import argparse
import atexit
import importlib.util
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from netsafe import theme
from netsafe.controller import CaptureController
from netsafe.main_window import MainWindow

DEFAULT_URL = "http://127.0.0.1:8765"
# what `python -m backend` needs in this interpreter. scipy is intentionally omitted: cicflowmeter only uses
# scipy.stats.mode, which nips.ml shims when scipy is absent (see _ensure_scipy_mode), so a slim venv is fine.
BACKEND_MODULES = ("fastapi", "uvicorn", "numpy", "onnxruntime", "scapy", "cicflowmeter")


def missing_backend_modules() -> list:
    return [m for m in BACKEND_MODULES if importlib.util.find_spec(m) is None]


def resource_path(*parts: str) -> str:
    """Bundled read-only files: next to this script, or inside the PyInstaller bundle when frozen."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, *parts)


def project_root() -> Path:
    """The folder holding backend/, nips/, serve/ (the parent of frontend/)."""
    return Path(os.path.dirname(os.path.abspath(__file__))).parent


def app_home() -> Path:
    """Same data folder as backend/config.py: %APPDATA%\\NetSafe on Windows."""
    env = os.environ.get("NETSAFE_HOME")
    if env:
        base = Path(env)
    elif os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home())) / "NetSafe"
    else:
        base = Path.home() / ".netsafe"
    base.mkdir(parents=True, exist_ok=True)
    return base


def launch_backend(port: int, token: str) -> subprocess.Popen:
    """Start `python -m backend` in the project root with our token; its output goes to backend.log."""
    log = open(app_home() / "backend.log", "a", buffering=1)
    log.write(f"\n--- started by the UI {time.strftime('%Y-%m-%d %H:%M:%S')} ---\n")
    env = {**os.environ, "NETSAFE_TOKEN": token}
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    proc = subprocess.Popen([sys.executable, "-m", "backend", "--port", str(port)], cwd=str(project_root()),
                            env=env, stdout=log, stderr=subprocess.STDOUT, creationflags=flags)

    def _stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
    atexit.register(_stop)
    return proc


def make_source(args):
    """Returns (source, warning or None)."""
    from netsafe.sources import BackendClient, BackendError, BackendSource
    client = BackendClient(args.url)
    warning = None
    reuse = False
    if client.health() is not None:
        # a backend is already running (started by hand, or left over from a previous run): use the token it
        # published, then confirm that token actually works before trusting it
        token_file = app_home() / "token.txt"
        client.token = os.environ.get("NETSAFE_TOKEN") or (
            token_file.read_text().strip() if token_file.exists() else None)
        try:
            client.get("/state")                       # authed probe: does our token match this backend?
            reuse = True
            print(f"NetSafe: using the backend already running at {args.url}")
        except BackendError:
            # stale/orphaned backend with a different token (common after a crash). Start a fresh one; the
            # backend frees the old listener on the port as it binds.
            print("NetSafe: a backend is running but its token does not match; starting a fresh one")
    if not reuse and not args.no_launch:
        missing = missing_backend_modules()
        if missing:
            warning = f"Wrong Python? Missing {', '.join(missing)}, so the backend can't capture"
            print(f"NetSafe: {sys.prefix} is missing {', '.join(missing)}. Use the project's Python "
                  f"or run: pip install -r requirements.txt")
        client.token = secrets.token_urlsafe(24)
        port = int(args.url.rsplit(":", 1)[-1].split("/")[0])
        launch_backend(port, client.token)
        print(f"NetSafe: starting the backend on {args.url} (log: {app_home() / 'backend.log'})")
    elif not reuse:
        print(f"NetSafe: no backend at {args.url} yet; the UI connects when it comes up")
    return BackendSource(client), warning


def main() -> int:
    ap = argparse.ArgumentParser(description="NetSafe desktop UI")
    ap.add_argument("--demo", action="store_true", help="simulated traffic, no backend")
    ap.add_argument("--url", default=os.environ.get("NETSAFE_URL", DEFAULT_URL), help="backend address")
    ap.add_argument("--no-launch", action="store_true", help="do not start the backend")
    args, qt_args = ap.parse_known_args()

    if os.name == "nt":
        # own taskbar identity, so Windows shows the NetSafe icon instead of python.exe's
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("NetSafe.Desktop")
        except Exception:
            pass
    app = QApplication([sys.argv[0]] + qt_args)
    app.setApplicationName("NetSafe")
    app.setWindowIcon(QIcon(resource_path("netsafe_icon.png")))
    theme.load_fonts(resource_path("fonts"))

    source, warning = (None, None) if args.demo else make_source(args)
    controller = CaptureController(source=source)
    window = MainWindow(controller)
    window.show()
    if warning:
        QTimer.singleShot(1500, lambda: controller.notice.emit(warning, True))
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
