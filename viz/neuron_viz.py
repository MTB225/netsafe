"""
Build an interactive, self-contained HTML viewer of the trained MLP (no server, no internet needed).

    python -m viz.neuron_viz --export runs/final/export --interim output/interim --out neuron_viz.html

What it does: loads the exported weights, takes a few real flows per class from the raw data, prepares them with
the SAME preprocessing the deployed model uses, and embeds weights + samples in one HTML file. The browser runs
the forward pass itself, so you can edit inputs and watch the neurons react.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from train.preprocess_spec import apply_spec

LABELS = ["Benign", "DoS Hulk", "PortScan", "DDoS", "DoS GoldenEye", "FTP-Patator", "SSH-Patator", "DoS slowloris",
          "DoS Slowhttptest", "Bot", "Web Attack - Brute Force", "Web Attack - XSS", "Web Attack - SQL Injection",
          "Infiltration", "Heartbleed"]


def weights_from_onnx(path):
    """Read the Linear layers from mlp.onnx (Gemm, or MatMul+Add). Returns weights as (out, in) arrays."""
    import onnx
    from onnx import numpy_helper
    m = onnx.load(str(path))
    init = {i.name: numpy_helper.to_array(i) for i in m.graph.initializer}
    nodes, Ws, bs = list(m.graph.node), [], []
    for n, node in enumerate(nodes):
        if node.op_type == "Gemm":
            trans_b = next((at.i for at in node.attribute if at.name == "transB"), 0)
            W = init[node.input[1]]
            W = W if trans_b else W.T
            b = init[node.input[2]] if len(node.input) > 2 else np.zeros(W.shape[0])
        elif node.op_type == "MatMul" and node.input[1] in init:
            W, b = init[node.input[1]].T, None
            if n + 1 < len(nodes) and nodes[n + 1].op_type == "Add":
                cand = [i for i in nodes[n + 1].input if i in init]
                b = init[cand[0]] if cand else None
            b = np.zeros(W.shape[0]) if b is None else b
        else:
            continue
        Ws.append(np.asarray(W, np.float32))
        bs.append(np.asarray(b, np.float32))
    if not Ws or any(Ws[k].shape[1] != Ws[k - 1].shape[0] for k in range(1, len(Ws))):
        raise ValueError("could not read a plain stack of Linear layers from the ONNX file")
    return Ws, bs


def weights_from_state_dict(path):
    import torch
    sd = torch.load(path, weights_only=True, map_location="cpu")
    if any("running_mean" in k for k in sd):
        raise SystemExit("This viewer supports the MLP without BatchNorm only.")
    keys = sorted((k for k in sd if k.endswith(".weight") and sd[k].ndim == 2), key=lambda k: int(k.split(".")[1]))
    return ([sd[k].numpy().astype(np.float32) for k in keys],
            [sd[k.replace("weight", "bias")].numpy().astype(np.float32) for k in keys])


def load_weights(export_dir: Path):
    """ONNX first (needs only the onnx package); the PyTorch state_dict is the fallback."""
    onnx_path, pt_path = export_dir / "mlp.onnx", export_dir / "mlp_state_dict.pt"
    if onnx_path.exists():
        try:
            return weights_from_onnx(onnx_path)
        except Exception as e:
            print(f"reading mlp.onnx failed ({e}); trying mlp_state_dict.pt")
    return weights_from_state_dict(pt_path)


def forward(x, Ws, bs, T):
    a = x
    for k, (W, b) in enumerate(zip(Ws, bs)):
        a = a @ W.T + b
        if k < len(Ws) - 1:
            a = np.maximum(a, 0)
    z = a / T
    z -= z.max(1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(1, keepdims=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", default="runs/final/export")
    ap.add_argument("--interim", default="output/interim")
    ap.add_argument("--per-class", type=int, default=20)
    ap.add_argument("--out", default="neuron_viz.html")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--dump-expected", help="(testing) write python-side probabilities to this JSON file")
    a = ap.parse_args()

    exp, inter = Path(a.export), Path(a.interim)
    spec = json.load(open(exp / "preprocessing_spec.json"))
    cfg = json.load(open(exp / "deploy_config.json"))
    Ws, bs = load_weights(exp)
    sizes = [Ws[0].shape[1]] + [W.shape[0] for W in Ws]
    if sizes[0] != len(spec["output_columns"]):
        raise SystemExit(f"weights expect {sizes[0]} inputs but the preprocessing spec gives {len(spec['output_columns'])}")

    names = json.load(open(inter / "feature_names.json"))
    X_raw = np.load(inter / "X_raw.npy", mmap_mode="r")
    meta = pd.read_csv(inter / "meta.csv.gz", usecols=["label_id"])
    rng = np.random.default_rng(a.seed)
    idx, ys = [], []
    for c in range(len(LABELS)):
        rows = np.flatnonzero(meta["label_id"].to_numpy() == c)
        if len(rows):
            pick = np.sort(rng.choice(rows, min(a.per_class, len(rows)), replace=False))
            idx += list(pick)
            ys += [c] * len(pick)
    df = pd.DataFrame(np.asarray(X_raw[np.array(idx)]), columns=names)
    X = apply_spec(df, spec)
    probs = forward(X, Ws, bs, cfg["temperature"])
    acc = float((probs.argmax(1) == np.array(ys)).mean())
    print(f"{len(X)} sample flows, {sizes} layers; model accuracy on these samples: {acc:.3f}")

    try:                                                   # check against the deployed ONNX file
        import onnxruntime as ort
        s = ort.InferenceSession(str(exp / "mlp.onnx"), providers=["CPUExecutionProvider"])
        lg = s.run(None, {"features": X})[0] / cfg["temperature"]
        lg -= lg.max(1, keepdims=True)
        ref = np.exp(lg) / np.exp(lg).sum(1, keepdims=True)
        print(f"check vs mlp.onnx: max difference {np.abs(ref - probs).max():.2e}")
    except Exception as e:
        print("ONNX check skipped:", e)

    data = dict(classes=LABELS, features=spec["output_columns"], layers=sizes, temperature=cfg["temperature"],
                W=[np.round(W, 5).tolist() for W in Ws], b=[np.round(b, 5).tolist() for b in bs],
                samples=[dict(x=np.round(x, 5).tolist(), y=int(y)) for x, y in zip(X, ys)])
    html = TEMPLATE.replace("__DATA__", json.dumps(data, separators=(",", ":")))
    Path(a.out).write_text(html, encoding="utf-8")
    if a.dump_expected:
        json.dump(dict(probs=probs.tolist(), y=ys), open(a.dump_expected, "w"))
    print(f"wrote {a.out} ({len(html) / 1e6:.2f} MB) - open it in a browser")


TEMPLATE = r'''<!doctype html>
<html><head><meta charset="utf-8"><title>MLP neuron viewer</title>
<style>
:root{--bg:#0e1117;--panel:#161b22;--line:#2a313c;--text:#e6edf3;--dim:#8b949e;--acc:#ffd166;--good:#3fb950;--bad:#f85149}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:13px system-ui,Segoe UI,sans-serif}
header{display:flex;gap:18px;align-items:center;padding:10px 16px;border-bottom:1px solid var(--line)}
header h1{font-size:16px;margin:0}
.tab{background:none;border:1px solid var(--line);color:var(--dim);padding:5px 12px;border-radius:6px;cursor:pointer}
.tab.on{color:var(--text);border-color:var(--acc)}
.layout{display:grid;grid-template-columns:290px 1fr 310px;gap:12px;padding:12px;align-items:start}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px}
.panel h3{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--dim)}
select,button.act{background:#0d1117;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:5px 8px;margin:2px 0}
button.act{cursor:pointer}
#net{position:relative;display:flex;gap:30px;align-items:flex-start;overflow:auto;padding:6px 4px 14px}
.layer .t{font-size:11px;color:var(--dim);margin-bottom:6px;white-space:nowrap}
.grid{display:grid;gap:2px}
.cell{width:14px;height:14px;border-radius:3px;background:#161b22;border:1px solid #232a34;cursor:pointer}
.cell.sel{outline:2px solid #fff;z-index:2}
.out{width:190px}
.orow{position:relative;height:20px;margin-bottom:3px;border:1px solid #232a34;border-radius:3px;overflow:hidden;cursor:pointer}
.orow .bar{position:absolute;inset:0 auto 0 0;background:#3a4a63}
.orow.pred .bar{background:#8a6d1f}
.orow.sel{outline:2px solid #fff}
.orow span{position:relative;padding:2px 5px;font-size:11px;white-space:nowrap}
#links{position:absolute;left:0;top:0;pointer-events:none;overflow:visible}
#pred{font-size:13px;margin:6px 0}
.ok{color:var(--good)}.no{color:var(--bad)}
.srow{display:grid;grid-template-columns:1fr 90px 46px;gap:6px;align-items:center;margin:1px 0;font-size:11px}
.srow input{width:90px}
#sliders{max-height:300px;overflow:auto;margin-top:6px}
#info table{width:100%;border-collapse:collapse;font-size:12px}
#info td{padding:2px 4px;border-bottom:1px solid #20262e}
.pos{color:var(--good)}.neg{color:var(--bad)}
.help{color:var(--dim);font-size:12px;line-height:1.5}
#fp{display:none;padding:12px}
.fpwrap{display:flex;gap:6px;margin:4px 0 14px}
.fpl{display:flex;flex-direction:column;font-size:10px;color:var(--dim);text-align:right;padding-top:0}
.fpl div{cursor:pointer;white-space:nowrap}.fpl div:hover{color:var(--text)}
canvas{border:1px solid var(--line);image-rendering:pixelated}
</style></head><body>
<header><h1>MLP neuron viewer</h1>
<button class="tab on" id="tabNet">Network</button><button class="tab" id="tabFp">Class fingerprints</button>
<span class="help" id="hdrinfo"></span></header>

<div id="netview" class="layout">
 <aside>
  <div class="panel"><h3>Sample flow</h3>
   <select id="cls"></select> <select id="ex"></select>
   <div id="pred"></div>
   <button class="act" id="anim">&#9654; Animate forward pass</button><br>
   <label class="help"><input type="checkbox" id="showlinks" checked> show strongest connections</label>
   <details><summary class="help">Edit inputs (what-if)</summary><button class="act" id="reset">Reset to sample</button><div id="sliders"></div></details>
  </div>
  <div class="panel help" style="margin-top:10px"><h3>How to read</h3>
   Each square is one neuron. Bright = strongly active (ReLU output). Inputs are the prepared flow features:
   orange = above typical, blue = below. Click any neuron to see which neurons feed it (green = pushes it up,
   red = pushes it down) and where it sends its signal. The output column shows the 15 class probabilities.</div>
 </aside>
 <main class="panel"><div id="net"><svg id="links"></svg></div></main>
 <aside class="panel" id="info"><h3>Neuron inspector</h3><div class="help">Click a neuron.</div></aside>
</div>

<div id="fp"><div class="help">Each row is a class, each column a neuron. A bright cell means this neuron is more active for that class than for the others
(each neuron is scaled across classes; neurons are sorted by the class they prefer). Click a row label to open a sample of that class.</div>
 <div id="fpinfo" class="help" style="height:18px;margin:6px 0"></div><div id="fpbody"></div></div>

<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
const L = D.layers, NL = L.length, W = D.W, B = D.b;
const $ = id => document.getElementById(id);
let x = null, base = null, acts = null, sel = null, level = NL, cur = null, timer = null;
const cells = [], orows = [];

function forward(x0){
  const a = [Float32Array.from(x0)];
  for (let k = 0; k < W.length; k++){
    const out = new Float32Array(L[k+1]), inp = a[k], last = k === W.length - 1;
    for (let j = 0; j < out.length; j++){
      let s = B[k][j]; const row = W[k][j];
      for (let i = 0; i < inp.length; i++) s += row[i] * inp[i];
      out[j] = last ? s : Math.max(0, s);
    }
    a.push(out);
  }
  return a;
}
function softmax(z){
  const T = D.temperature, m = Math.max(...z); const e = Array.from(z, v => Math.exp((v - m) / T));
  const s = e.reduce((p, c) => p + c, 0); return e.map(v => v / s);
}
const pct = (arr, q) => { const s = Array.from(arr).sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(q * s.length))]; };

// scale per layer = 99th percentile over all samples (so colours are comparable between flows)
const scale = [];
(function(){
  const vals = L.map(() => []);
  for (const s of D.samples){ const a = forward(s.x); for (let l = 0; l < NL - 1; l++) for (const v of a[l]) vals[l].push(l === 0 ? Math.abs(v) : v); }
  for (let l = 0; l < NL - 1; l++) scale[l] = Math.max(1e-6, pct(vals[l], 0.99));
})();

function colHidden(v, s){ const t = Math.pow(Math.min(1, v / s), 0.7), a = [22,27,34], b = [255,209,102];
  return `rgb(${a.map((c, i) => Math.round(c + (b[i] - c) * t)).join(',')})`; }
function colInput(v, s){ const t = Math.min(1, Math.abs(v) / s), a = [22,27,34], b = v >= 0 ? [255,140,60] : [80,150,255];
  return `rgb(${a.map((c, i) => Math.round(c + (b[i] - c) * t)).join(',')})`; }
const lname = l => l === 0 ? 'Input' : l === NL - 1 ? 'Output' : 'Hidden ' + l;
const nname = (l, i) => l === 0 ? D.features[i] : l === NL - 1 ? D.classes[i] : `${lname(l)} #${i}`;

function build(){
  const net = $('net');
  for (let l = 0; l < NL - 1; l++){
    const box = document.createElement('div'); box.className = 'layer';
    box.innerHTML = `<div class="t">${lname(l)} &middot; ${L[l]} ${l === 0 ? 'features' : 'neurons (ReLU)'}</div>`;
    const g = document.createElement('div'); g.className = 'grid';
    g.style.gridTemplateColumns = `repeat(${Math.min(16, Math.ceil(Math.sqrt(L[l])))},14px)`;
    cells[l] = [];
    for (let i = 0; i < L[l]; i++){
      const c = document.createElement('div'); c.className = 'cell'; c.onclick = () => select(l, i);
      g.appendChild(c); cells[l].push(c);
    }
    box.appendChild(g); net.appendChild(box);
  }
  const box = document.createElement('div'); box.className = 'layer out';
  box.innerHTML = `<div class="t">Output &middot; ${L[NL-1]} classes (probability)</div>`;
  for (let i = 0; i < L[NL-1]; i++){
    const r = document.createElement('div'); r.className = 'orow';
    r.innerHTML = `<div class="bar"></div><span>${D.classes[i]}</span>`; r.onclick = () => select(NL - 1, i);
    box.appendChild(r); orows.push(r);
  }
  net.appendChild(box);
  const sl = $('sliders');
  const lo = D.features.map((_, i) => Math.min(...D.samples.map(s => s.x[i]))), hi = D.features.map((_, i) => Math.max(...D.samples.map(s => s.x[i])));
  D.features.forEach((f, i) => {
    const pad = (hi[i] - lo[i]) * 0.15 || 1, r = document.createElement('div'); r.className = 'srow';
    r.innerHTML = `<span title="${f}">${f.length > 26 ? f.slice(0, 25) + '…' : f}</span><input type="range" min="${lo[i] - pad}" max="${hi[i] + pad}" step="${(hi[i] - lo[i] + 2 * pad) / 300}" value="0"><span class="v">0</span>`;
    r.querySelector('input').oninput = e => { x[i] = +e.target.value; r.querySelector('.v').textContent = x[i].toFixed(2); run(); };
    sl.appendChild(r);
  });
  const cs = $('cls');
  const present = [...new Set(D.samples.map(s => s.y))];
  present.forEach(c => cs.add(new Option(D.classes[c], c)));
  cs.onchange = () => fillExamples(+cs.value); $('ex').onchange = () => load(+$('ex').value);
}
function fillExamples(c, pick){
  const ids = D.samples.map((s, i) => [s, i]).filter(([s]) => s.y === c).map(([, i]) => i), ex = $('ex');
  ex.innerHTML = ''; ids.forEach((id, n) => ex.add(new Option('example ' + (n + 1), id)));
  load(pick !== undefined ? pick : ids[0]); ex.value = cur;
}
function load(idx){
  cur = idx; base = D.samples[idx].x.slice(); x = base.slice(); $('cls').value = D.samples[idx].y;
  document.querySelectorAll('.srow').forEach((r, i) => { r.querySelector('input').value = x[i]; r.querySelector('.v').textContent = x[i].toFixed(2); });
  run();
}
function run(){ acts = forward(x); paint(); if (sel) inspect(sel[0], sel[1]); }

function paint(){
  for (let l = 0; l < NL - 1; l++) for (let i = 0; i < L[l]; i++){
    const c = cells[l][i], v = acts[l][i];
    c.style.background = l > level ? '' : (l === 0 ? colInput(v, scale[0]) : colHidden(v, scale[l]));
    c.title = `${nname(l, i)} = ${v.toFixed(3)}`;
  }
  const p = softmax(acts[NL - 1]), top = p.indexOf(Math.max(...p));
  orows.forEach((r, i) => { r.classList.toggle('pred', i === top && level >= NL - 1);
    r.querySelector('.bar').style.width = level >= NL - 1 ? (p[i] * 100) + '%' : '0%';
    r.title = `${D.classes[i]}: ${(p[i] * 100).toFixed(2)}%`; });
  const y = D.samples[cur].y, same = top === y;
  $('pred').innerHTML = `True: <b>${D.classes[y]}</b><br>Predicted: <b class="${same ? 'ok' : 'no'}">${D.classes[top]}</b> (${(p[top] * 100).toFixed(1)}%)`;
  drawLinks();
}

function contrib(l, i){ // incoming contributions to neuron (l,i), l>=1
  const w = W[l-1][i], a = acts[l-1]; return Array.from(a, (v, j) => [j, w[j] * v, w[j]]).sort((p, q) => Math.abs(q[1]) - Math.abs(p[1]));
}
function outgoing(l, i){ // strongest weights from (l,i) to layer l+1
  return W[l].map((row, j) => [j, row[i]]).sort((p, q) => Math.abs(q[1]) - Math.abs(p[1]));
}
function select(l, i){ sel = [l, i]; inspect(l, i); drawLinks(); }
function inspect(l, i){
  document.querySelectorAll('.sel').forEach(e => e.classList.remove('sel'));
  (l === NL - 1 ? orows[i] : cells[l][i]).classList.add('sel');
  const rows = (arr, f) => arr.map(f).join('');
  const sg = v => `<span class="${v >= 0 ? 'pos' : 'neg'}">${v >= 0 ? '+' : ''}${v.toFixed(3)}</span>`;
  let h = `<h3>${lname(l)} &middot; ${nname(l, i)}</h3>`;
  if (l === 0){
    h += `<div>Value: <b>${acts[0][i].toFixed(3)}</b> (scaled)</div><div class="help">Excites most (Hidden 1):</div><table>` +
      rows(outgoing(0, i).slice(0, 6), ([j, w]) => `<tr><td>${nname(1, j)}</td><td>weight ${sg(w)}</td></tr>`) + '</table>';
  } else {
    const z = l === NL - 1 ? acts[l][i] : null;
    h += l === NL - 1 ? `<div>Logit <b>${z.toFixed(3)}</b> &middot; probability <b>${(softmax(acts[l])[i] * 100).toFixed(2)}%</b></div>`
                      : `<div>Activation: <b>${acts[l][i].toFixed(3)}</b> &middot; bias ${B[l-1][i].toFixed(3)}</div>`;
    h += `<div class="help">Strongest inputs (weight &times; activation):</div><table>` +
      rows(contrib(l, i).slice(0, 6), ([j, c, w]) => `<tr><td>${nname(l-1, j)}</td><td>${sg(c)}</td></tr>`) + '</table>';
    if (l < NL - 1) h += `<div class="help">Sends the strongest weights to:</div><table>` +
      rows(outgoing(l, i).slice(0, 5), ([j, w]) => `<tr><td>${nname(l+1, j)}</td><td>weight ${sg(w)}</td></tr>`) + '</table>';
  }
  $('info').innerHTML = h;
}
function drawLinks(){
  const svg = $('links'); svg.innerHTML = '';
  if (!sel || !$('showlinks').checked) return;
  const net = $('net'), nr = net.getBoundingClientRect();
  svg.setAttribute('width', net.scrollWidth); svg.setAttribute('height', net.scrollHeight);
  const el = (l, i) => l === NL - 1 ? orows[i] : cells[l][i];
  const pos = e => { const r = e.getBoundingClientRect(); return [r.left - nr.left + net.scrollLeft + r.width / 2, r.top - nr.top + net.scrollTop + r.height / 2]; };
  const line = (a, b, good, mag) => { const [x1, y1] = pos(a), [x2, y2] = pos(b), p = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    p.setAttribute('x1', x1); p.setAttribute('y1', y1); p.setAttribute('x2', x2); p.setAttribute('y2', y2);
    p.setAttribute('stroke', good ? '#3fb950' : '#f85149'); p.setAttribute('stroke-width', 0.6 + 2.4 * mag); p.setAttribute('stroke-opacity', 0.35 + 0.5 * mag); svg.appendChild(p); };
  const [l, i] = sel;
  if (l >= 1){ const c = contrib(l, i).slice(0, 8), m = Math.abs(c[0][1]) || 1; c.forEach(([j, v]) => line(el(l-1, j), el(l, i), v >= 0, Math.abs(v) / m)); }
  if (l < NL - 1){ const o = outgoing(l, i).slice(0, 5), m = Math.abs(o[0][1]) || 1; o.forEach(([j, w]) => line(el(l, i), el(l+1, j), w >= 0, Math.abs(w) / m)); }
}

function animate(){
  clearInterval(timer); level = -1; paint(); let k = -1;
  timer = setInterval(() => { k++; level = k; paint(); if (k >= NL - 1){ clearInterval(timer); level = NL; paint(); } }, 650);
}

// ---- class fingerprints
function buildFp(){
  const nC = D.classes.length, body = $('fpbody'); body.innerHTML = '';
  const byClass = D.classes.map(() => []); D.samples.forEach(s => byClass[s.y].push(forward(s.x)));
  const present = byClass.map((v, c) => v.length ? c : -1).filter(c => c >= 0);
  for (let l = 1; l < NL - 1; l++){
    const n = L[l], mean = present.map(c => { const m = new Float32Array(n); byClass[c].forEach(a => a[l].forEach((v, i) => m[i] += v / byClass[c].length)); return m; });
    const nrm = Array.from({length: n}, (_, i) => { const col = mean.map(m => m[i]), lo = Math.min(...col), hi = Math.max(...col); return col.map(v => (v - lo) / (hi - lo + 1e-6)); });
    const order = Array.from({length: n}, (_, i) => i).sort((a, b) => { const ca = nrm[a].indexOf(Math.max(...nrm[a])), cb = nrm[b].indexOf(Math.max(...nrm[b])); return ca - cb || Math.max(...nrm[b]) - Math.max(...nrm[a]); });
    const cw = Math.max(2, Math.floor(1024 / n)), rh = 20, wrap = document.createElement('div');
    wrap.innerHTML = `<div class="help"><b>${lname(l)}</b> (${n} neurons)</div>`;
    const row = document.createElement('div'); row.className = 'fpwrap';
    const lab = document.createElement('div'); lab.className = 'fpl';
    present.forEach(c => { const d = document.createElement('div'); d.style.height = rh + 'px'; d.style.lineHeight = rh + 'px'; d.textContent = D.classes[c]; d.onclick = () => showClass(c); lab.appendChild(d); });
    const cv = document.createElement('canvas'); cv.width = n * cw; cv.height = present.length * rh;
    const ctx = cv.getContext && cv.getContext('2d');
    if (ctx){ order.forEach((i, k) => present.forEach((c, r) => { ctx.fillStyle = colHidden(nrm[i][r], 1); ctx.fillRect(k * cw, r * rh, cw, rh - 1); })); }
    cv.onmousemove = e => { const b = cv.getBoundingClientRect(), k = Math.floor((e.clientX - b.left) / cw), r = Math.floor((e.clientY - b.top) / rh);
      if (order[k] !== undefined && present[r] !== undefined) $('fpinfo').textContent = `${lname(l)} #${order[k]} · ${D.classes[present[r]]} · mean activation ${mean[r][order[k]].toFixed(3)}`; };
    row.appendChild(lab); row.appendChild(cv); wrap.appendChild(row); body.appendChild(wrap);
  }
}
function showClass(c){ tab('net'); fillExamples(c); }
function tab(w){ $('netview').style.display = w === 'net' ? 'grid' : 'none'; $('fp').style.display = w === 'fp' ? 'block' : 'none';
  $('tabNet').classList.toggle('on', w === 'net'); $('tabFp').classList.toggle('on', w === 'fp'); if (w === 'fp' && !$('fpbody').children.length) buildFp(); else if (w === 'net') drawLinks(); }

$('tabNet').onclick = () => tab('net'); $('tabFp').onclick = () => tab('fp');
$('anim').onclick = animate; $('reset').onclick = () => load(cur); $('showlinks').onchange = drawLinks;
$('hdrinfo').textContent = `${L.join(' → ')} · ReLU · temperature ${D.temperature.toFixed(2)} · ${D.samples.length} real flows embedded`;
build(); fillExamples(D.samples[0].y);
window.__nn = {forward, softmax, D, select, load, tab, buildFp, run, get acts(){ return acts; }};
</script></body></html>
'''

if __name__ == "__main__":
    main()
