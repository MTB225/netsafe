"""Application tier: REST API on 127.0.0.1 for the NetSafe UI (all calls need the X-NetSafe-Token header)."""
from __future__ import annotations

import hmac
import ipaddress
from pathlib import Path
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, field_validator

from .categories import CATEGORIES
from .capture import CaptureEngine
from .config import DEFAULT_PORT, DEFAULT_SETTINGS, VERSION, app_home
from .sources import list_interfaces
from .store import Store


class SettingsIn(BaseModel):
    mode: Optional[Literal["monitor", "enforce"]] = None
    source: Optional[Literal["auto", "scapy", "divert", "demo"]] = None
    interface: Optional[str] = None
    block_seconds: Optional[int] = Field(None, ge=10, le=86400)
    allowlist: Optional[List[str]] = None
    ml_enabled: Optional[bool] = None
    ml_block_conf: Optional[float] = Field(None, ge=0.5, le=1.0)
    ml_alert_conf: Optional[float] = Field(None, ge=0.3, le=1.0)
    ml_score_outbound: Optional[bool] = None

    @field_validator("allowlist")
    @classmethod
    def _valid_networks(cls, v):
        for item in v or []:
            ipaddress.ip_network(item, strict=False)           # raises ValueError for bad entries
        return v


class StatusIn(BaseModel):
    status: Literal["quarantined", "allowed", "new"]


def create_app(token: str | None = None, db_path: str | Path | None = None, port: int = DEFAULT_PORT) -> FastAPI:
    store = Store(db_path or app_home() / "netsafe.db")
    engine = CaptureEngine(store, api_port=port)
    app = FastAPI(title="NetSafe backend", version=VERSION)
    app.state.store, app.state.engine = store, engine

    def auth(x_netsafe_token: str | None = Header(None)):
        if token and not hmac.compare_digest(x_netsafe_token or "", token):
            raise HTTPException(401, "missing or wrong X-NetSafe-Token")

    api = APIRouter(dependencies=[Depends(auth)])

    def settings() -> dict:
        return store.get_settings(DEFAULT_SETTINGS)

    @app.get("/health")
    def health():
        return {"status": "ok", "version": VERSION, "state": engine.state}

    @api.get("/meta")
    def meta():
        return {"version": VERSION, "categories": CATEGORIES}

    @api.get("/state")
    def state():
        return engine.status()

    @api.get("/interfaces")
    def interfaces(refresh: bool = False):
        """Capture adapters. refresh=true re-reads them from Npcap (e.g. after starting WSL or a VM)."""
        return list_interfaces(refresh)

    @api.get("/settings")
    def get_settings():
        return settings()

    @api.put("/settings")
    def put_settings(body: SettingsIn):
        store.put_settings({k: v for k, v in body.model_dump().items() if v is not None})
        return {**settings(), "restart_required": engine.state != "stopped"}

    @api.post("/capture/start")
    def start(body: Optional[SettingsIn] = None):
        if body is not None:
            store.put_settings({k: v for k, v in body.model_dump().items() if v is not None})
        try:
            engine.start(settings())
        except RuntimeError as e:
            engine.error = str(e)
            raise HTTPException(409, str(e))
        return engine.status()

    @api.post("/capture/pause")
    def pause():
        engine.pause()
        return engine.status()

    @api.post("/capture/stop")
    def stop():
        engine.stop()
        return engine.status()

    @api.get("/packets")
    def packets(since: Optional[int] = None, limit: int = 500):
        rows = store.packets(since, max(1, min(int(limit), 2000)))
        return {"packets": rows, "last_id": rows[-1]["id"] if rows else (since or store.last_packet_id())}

    @api.delete("/packets")
    def clear_packets():
        store.clear_packets()
        return {"ok": True}

    @api.get("/threats")
    def threats(since: int = 0, limit: int = 500):
        rows = store.threats(since, max(1, min(limit, 2000)))
        return {"threats": rows, "last_seq": rows[-1]["seq"] if rows else since}

    @api.post("/threats/{tid}/status")
    def threat_status(tid: str, body: StatusIn):
        t = store.get_threat(tid)
        if t is None:
            raise HTTPException(404, "unknown threat")
        if body.status == "quarantined":
            engine.quarantine(t["src"])
        elif body.status == "allowed":
            engine.allow(t["src"])
        store.set_threat_status(tid, body.status)
        return {"ok": True, "status": body.status, "enforced": engine.enforcing}

    @api.delete("/threats/{tid}")
    def delete_threat(tid: str):
        store.delete_threat(tid)
        return {"ok": True}

    @api.delete("/threats")
    def clear_threats():
        store.delete_threat(None)
        return {"ok": True}

    @api.get("/stats")
    def stats():
        return {**store.stats(), "blocked_now": sorted(engine.nips.blocked) if engine.nips else []}

    @api.post("/stats/reset")
    def reset_stats():
        store.reset_counters()
        return {"ok": True}

    @api.get("/events")
    def events(since: int = 0, limit: int = 200):
        return store.events(since, min(limit, 1000))

    @api.get("/model/flows")
    def model_flows(n: int = 50):
        if engine.scorer is None:
            raise HTTPException(503, engine.scorer_error or "model not loaded (start a capture with ml_enabled)")
        return engine.scorer.recent(n)

    @api.get("/model/activations")
    def model_activations(flow_id: str):
        if engine.scorer is None:
            raise HTTPException(503, engine.scorer_error or "model not loaded")
        a = engine.scorer.activations(flow_id)
        if a is None:
            raise HTTPException(404, "flow not in the recent scored flows")
        return a

    app.include_router(api)

    @app.on_event("shutdown")
    def _shutdown():
        engine.stop()
        store.close()

    return app
