"""
Local NIDS backend. Loads the exported model once and serves predictions over HTTP.
Needs only: fastapi, uvicorn, onnxruntime, pandas, numpy  (no torch, no pickle).

Run from the project root:
    set NIDS_EXPORT_DIR=runs\\final\\export        (Windows cmd; default is runs/final/export)
    uvicorn serve.app:app --host 127.0.0.1 --port 8000
Docs page:  http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import os
import time
from collections import deque
from typing import Any

import numpy as np
import pandas as pd
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .cicflow_adapter import to_cicids
from .inference import LABELS, SPEC, predict_probs

REJECT_BELOW = float(os.environ["NIDS_REJECT_BELOW"]) if os.environ.get("NIDS_REJECT_BELOW") else None
RECENT: deque = deque(maxlen=300)          # newest first, shown on the live page
NIPS_EVENTS: deque = deque(maxlen=300)     # newest first, posted by the NIPS


class PredictRequest(BaseModel):
    flows: list[dict[str, float | None]] = Field(..., description="Each flow: CICFlowMeter feature name -> value")
    reject_below: float | None = Field(None, ge=0, le=1, description="Optional: flows with confidence below this are 'unknown'")


app = FastAPI(title="NIDS MLP backend")


@app.get("/health")
def health():
    return {"status": "ok", "n_features": len(SPEC["output_columns"]), "port_mode": SPEC["port_mode"]}


@app.get("/features")
def features():
    return {"required_columns": SPEC["raw_columns"]}


@app.post("/predict")
def predict(req: PredictRequest):
    if not req.flows:
        raise HTTPException(422, "no flows given")
    df = pd.DataFrame(req.flows)
    df.columns = df.columns.str.strip()
    missing = [c for c in SPEC["raw_columns"] if c not in df.columns]
    if missing:
        raise HTTPException(422, f"missing feature columns: {missing}")
    probs = predict_probs(df)
    out = []
    for p in probs:
        k = int(p.argmax())
        label = LABELS[k]
        if req.reject_below is not None and p[k] < req.reject_below:
            label = "unknown"
        top3 = np.argsort(p)[::-1][:3]
        out.append({"label": label, "predicted_class": LABELS[k], "confidence": round(float(p[k]), 4),
                    "is_attack": label != "Benign", "top3": {LABELS[i]: round(float(p[i]), 4) for i in top3}})
    return {"results": out}


# ----------------------------------------------------------------------------------------------
# Live mode: the Python `cicflowmeter` package POSTs one flow (JSON) here when the flow ends.
# ----------------------------------------------------------------------------------------------
@app.post("/ingest")
def ingest(payload: Any = Body(...)):
    flows = payload if isinstance(payload, list) else [payload]
    results = []
    for f in flows:
        row = to_cicids(f)
        missing = [c for c in SPEC["raw_columns"] if c not in row]
        if missing:
            raise HTTPException(422, f"adapter cannot supply columns: {missing}")
        p = predict_probs(pd.DataFrame([row]))[0]
        k = int(p.argmax())
        label = "unknown" if REJECT_BELOW is not None and p[k] < REJECT_BELOW else LABELS[k]
        entry = {"time": time.strftime("%H:%M:%S"), "src": f"{f.get('src_ip')}:{f.get('src_port')}",
                 "dst": f"{f.get('dst_ip')}:{f.get('dst_port')}", "protocol": f.get("protocol"),
                 "duration_s": round(float(f.get("flow_duration") or 0), 3), "label": label,
                 "confidence": round(float(p[k]), 4), "is_attack": label != "Benign"}
        RECENT.appendleft(entry)
        results.append(entry)
    return {"results": results}


@app.post("/nips/event")
def nips_event(ev: Any = Body(...)):
    NIPS_EVENTS.appendleft(ev)
    return {"ok": True}


@app.get("/nips/events")
def nips_events(n: int = 100):
    return list(NIPS_EVENTS)[:n]


@app.get("/recent")
def recent(n: int = 100):
    return list(RECENT)[:n]


PAGE = """<!doctype html><meta charset=utf-8><title>NIDS live</title>
<style>body{font:14px system-ui;margin:20px;background:#111;color:#eee}
table{border-collapse:collapse;width:100%}td,th{padding:4px 8px;border-bottom:1px solid #333;text-align:left}
.attack td{background:#4a1515}.benign td{color:#9c9}h2 span{font-weight:400;color:#aaa;font-size:14px}</style>
<h2>NIPS actions <span id=nstats></span></h2>
<table><thead><tr><th>time<th>event<th>source IP<th>layer<th>rule<th>detail<th>enforced</tr></thead>
<tbody id=nrows></tbody></table>
<h2>Flows <span id=stats></span></h2>
<table><thead><tr><th>time<th>source<th>destination<th>proto<th>duration (s)<th>prediction<th>confidence</tr></thead>
<tbody id=rows></tbody></table>
<script>
async function tick(){
  const d = await (await fetch('/recent?n=100')).json();
  const atk = d.filter(x=>x.is_attack).length;
  document.getElementById('stats').textContent = `(last ${d.length}: ${atk} flagged, ${d.length-atk} benign)`;
  document.getElementById('rows').innerHTML = d.map(x =>
    `<tr class="${x.is_attack?'attack':'benign'}"><td>${x.time}<td>${x.src}<td>${x.dst}<td>${x.protocol}<td>${x.duration_s}<td>${x.label}<td>${x.confidence}</tr>`).join('');
}
async function ntick(){
  const d = await (await fetch('/nips/events?n=50')).json();
  const b = d.filter(x=>x.kind==='block').length;
  document.getElementById('nstats').textContent = `(${b} blocks in last ${d.length} events)`;
  document.getElementById('nrows').innerHTML = d.map(x =>
    `<tr class="${x.kind==='block'?'attack':''}"><td>${x.time}<td>${x.kind}<td>${x.ip||''}<td>${x.layer||''}<td>${x.rule||''}<td>${x.detail||''}<td>${x.enforced===undefined?'':x.enforced}</tr>`).join('');
}
tick(); ntick(); setInterval(tick, 1000); setInterval(ntick, 1000);
</script>"""


@app.get("/", response_class=HTMLResponse)
def live_page():
    return PAGE
