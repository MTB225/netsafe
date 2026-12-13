"""Capture source backed by the NetSafe backend (python -m backend on 127.0.0.1).

The UI thread never waits on the network for packets: a background thread polls
/packets and /threats and queues what it finds, and `tick()` only drains that
queue. Actions (start, quarantine, settings...) are short blocking calls with a
small timeout; a failed call is reported through `last_error`.
"""
from __future__ import annotations

import json
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from .model import CATEGORIES, Batch, Packet, Threat

POLL_SECONDS = 0.4
HEALTH_SECONDS = 2.0


class BackendError(RuntimeError):
    pass


class BackendClient:
    """Tiny JSON client for the backend REST API (stdlib only, no extra dependency)."""

    def __init__(self, base_url: str = "http://127.0.0.1:8765", token: Optional[str] = None,
                 timeout: float = 2.5) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(self, method: str, path: str, body: Any = None, params: Optional[dict] = None,
                timeout: Optional[float] = None) -> Any:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("X-NetSafe-Token", self.token)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read() or b"{}").get("detail", e.reason)
            except Exception:
                detail = e.reason
            if isinstance(detail, list):          # pydantic validation errors
                detail = "; ".join(str(d.get("msg", d)) for d in detail)
            raise BackendError(f"{detail}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise BackendError(f"backend unreachable ({getattr(e, 'reason', e)})") from None
        return json.loads(raw) if raw else None

    def get(self, path: str, **params) -> Any:
        return self.request("GET", path, params=params)

    def post(self, path: str, body: Any = None) -> Any:
        return self.request("POST", path, body)

    def put(self, path: str, body: Any) -> Any:
        return self.request("PUT", path, body)

    def delete(self, path: str) -> Any:
        return self.request("DELETE", path)

    def health(self) -> Optional[dict]:
        try:
            return self.request("GET", "/health", timeout=0.8)
        except BackendError:
            return None


# ------------------------------------------------------------------ JSON -> model
def packet_from_json(d: dict) -> Packet:
    return Packet(id=int(d["id"]), ts=float(d.get("ts") or time.time()), src=d.get("src") or "?",
                  dst=d.get("dst") or "?", src_port=int(d.get("src_port") or 0), dst_port=int(d.get("dst_port") or 0),
                  proto=d.get("proto") or "?", length=int(d.get("length") or 0), info=d.get("info") or "",
                  level=d.get("level") if d.get("level") in ("normal", "info", "warn", "threat") else "normal",
                  flow_id=d.get("flow_id") or "", direction=d.get("direction") or "",
                  verdict=d.get("verdict") or "allow", rule=d.get("rule") or "")


def threat_from_json(d: dict) -> Threat:
    status = d.get("status") if d.get("status") in ("new", "quarantined", "allowed") else "new"
    ttype = d.get("type") if d.get("type") in CATEGORIES else (d.get("type") or "Exploit")
    return Threat(id=str(d["id"]), ts=float(d.get("ts") or time.time()), src=d.get("src") or "?",
                  dst=d.get("dst") or "", type=ttype, confidence=float(d.get("confidence") or 0.0),
                  packets=int(d.get("packets") or 0), status=status, label=d.get("label") or "",
                  action=d.get("action") or "alert", layer=d.get("layer") or "", detail=d.get("detail") or "")


class BackendSource:
    """Capture source that mirrors the backend. Same `tick() -> Batch` contract as SimulatedSource."""

    is_backend = True

    def __init__(self, client: BackendClient) -> None:
        self.client = client
        self.online = False
        self.version = ""
        self.backend_state: Dict[str, Any] = {}
        self.last_error: Optional[str] = None
        self._queue: "queue.SimpleQueue[Batch]" = queue.SimpleQueue()
        self._polling = threading.Event()
        self._closing = threading.Event()
        self._since_packet: Optional[int] = None
        self._since_threat = 0
        self._next_health = 0.0
        self._state_epoch = 0.0            # a /state reply older than our last action is stale
        self._thread = threading.Thread(target=self._run, daemon=True, name="netsafe-poll")
        self._thread.start()

    # ---------------------------------------------------------------- lifecycle
    def close(self) -> None:
        self._closing.set()

    def _run(self) -> None:
        while not self._closing.wait(POLL_SECONDS):
            now = time.time()
            if now >= self._next_health or not self.online:
                self._next_health = now + HEALTH_SECONDS
                h = self.client.health()
                self.online = h is not None
                if h:
                    self.version = h.get("version", "")
                    try:
                        t0 = time.time()
                        st = self.client.get("/state")
                        if t0 >= self._state_epoch:
                            self.backend_state = st
                    except BackendError as e:
                        self.last_error = str(e)
                if not self.online:
                    continue
            if self._polling.is_set():
                try:
                    self._poll_once()
                except BackendError as e:
                    self.online = False
                    self.last_error = str(e)

    def _poll_once(self) -> None:
        batch = Batch()
        while True:
            r = self.client.get("/packets", since=self._since_packet, limit=2000)
            rows = r.get("packets", [])
            batch.packets.extend(packet_from_json(d) for d in rows)
            self._since_packet = r.get("last_id", self._since_packet)
            if len(rows) < 2000 or len(batch.packets) >= 6000:
                break
        r = self.client.get("/threats", since=self._since_threat, limit=500)
        batch.threats.extend(threat_from_json(d) for d in r.get("threats", []))
        self._since_threat = r.get("last_seq", self._since_threat)
        if batch.packets or batch.threats:
            self._queue.put(batch)

    def tick(self) -> Batch:
        out = Batch()
        while True:
            try:
                b = self._queue.get_nowait()
            except queue.Empty:
                break
            out.packets.extend(b.packets)
            out.threats.extend(b.threats)
        return out

    # ---------------------------------------------------------------- capture control
    def start(self, resume: bool) -> dict:
        if not resume:
            # a fresh session only shows what arrives from now on
            st = self.client.get("/state")
            self._since_packet = int(st.get("last_packet_id") or 0)
            th = self.client.get("/threats", since=0, limit=2000)
            last = th.get("last_seq", 0)
            while len(th.get("threats", [])) >= 2000:
                th = self.client.get("/threats", since=last, limit=2000)
                last = th.get("last_seq", last)
            self._since_threat = last
        self._state_epoch = time.time()
        # the first start loads the model, cicflowmeter and scapy: allow it time
        st = self.client.request("POST", "/capture/start", timeout=90)
        self.backend_state = st
        self._polling.set()
        return st

    def pause_polling(self) -> None:
        self._polling.clear()

    def pause(self) -> None:
        self._polling.clear()
        self._state_epoch = time.time()
        self.backend_state = self.client.post("/capture/pause")

    def stop(self) -> None:
        self._polling.clear()
        self._state_epoch = time.time()
        self.backend_state = self.client.post("/capture/stop")
        try:                                   # pick up what the final flush scored
            self._poll_once()
        except BackendError:
            pass

    # ---------------------------------------------------------------- threat actions
    def set_status(self, threat_ids: List[str], status: str) -> List[bool]:
        enforced = []
        for tid in threat_ids:
            r = self.client.post(f"/threats/{urllib.parse.quote(tid, safe='')}/status", {"status": status})
            enforced.append(bool(r.get("enforced")))
        return enforced

    def remove(self, threat_ids: List[str]) -> None:
        for tid in threat_ids:
            self.client.delete(f"/threats/{urllib.parse.quote(tid, safe='')}")

    # ---------------------------------------------------------------- data management
    def clear_packets(self) -> None:
        self.client.delete("/packets")

    def clear_threats(self) -> None:
        self.client.delete("/threats")

    def reset_stats(self) -> None:
        self.client.post("/stats/reset")

    # ---------------------------------------------------------------- settings / model
    def get_settings(self) -> dict:
        return self.client.get("/settings")

    def put_settings(self, values: dict) -> dict:
        return self.client.put("/settings", values)

    def interfaces(self, refresh: bool = False) -> list:
        return self.client.get("/interfaces", refresh="true" if refresh else None)

    def recent_flows(self, n: int = 50) -> list:
        return self.client.get("/model/flows", n=n)

    def activations(self, flow_id: str) -> dict:
        return self.client.get("/model/activations", flow_id=flow_id)

    def backend_stats(self) -> dict:
        return self.client.get("/stats")
