"""Paths and defaults. Everything the backend writes goes to one 'home' folder (the data tier)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

VERSION = "0.1.0"
DEFAULT_PORT = 8765


def project_root() -> Path:
    """Folder that holds the bundled read-only files (the PyInstaller bundle when frozen)."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))


def app_home() -> Path:
    """Writable folder: database, logs, token. %APPDATA%\\NetSafe on Windows."""
    env = os.environ.get("NETSAFE_HOME")
    if env:
        base = Path(env)
    elif os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home())) / "NetSafe"
    else:
        base = Path.home() / ".netsafe"
    base.mkdir(parents=True, exist_ok=True)
    return base


def model_dir() -> Path:
    """Folder with mlp.onnx, preprocessing_spec.json, deploy_config.json."""
    env = os.environ.get("NIDS_EXPORT_DIR")
    if env:
        return Path(env)
    for cand in (project_root() / "model", project_root() / "runs" / "final" / "export"):
        if (cand / "mlp.onnx").exists():
            return cand
    return project_root() / "model"


DEFAULT_SETTINGS = {
    "mode": "monitor",            # monitor = log only; enforce = drop packets (needs source "divert" + admin rights)
    "source": "auto",             # auto | scapy | divert | demo
    "interface": "",              # interface name as listed by /interfaces (scapy source)
    "block_seconds": 300,
    "allowlist": [],              # IPs / CIDRs that are never blocked (router, DNS server, your admin PC)
    "ml_enabled": True,
    "ml_block_conf": 0.90,
    "ml_alert_conf": 0.60,
    "ml_score_outbound": True,    # score flows this PC started too (Visualisation only; never alerts or blocks)
}
