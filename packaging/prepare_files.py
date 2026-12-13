"""Collects the model files for the bundle in packaging/build/model and draws the app icon. Run by build.ps1."""
import json
import shutil
import struct
import sys
from pathlib import Path

import numpy as np
import onnxruntime as ort

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from viz.neuron_viz import weights_from_onnx            # noqa: E402

src, out = ROOT / "runs" / "final" / "export", HERE / "build" / "model"
out.mkdir(parents=True, exist_ok=True)
for f in ("mlp.onnx", "preprocessing_spec.json", "deploy_config.json"):
    shutil.copy2(src / f, out / f)

# the UI's layer view needs the weights; reading them here keeps the onnx package out of the app
Ws, bs = weights_from_onnx(src / "mlp.onnx")
np.savez(out / "mlp_weights.npz", **{f"W{k}": w for k, w in enumerate(Ws)}, **{f"b{k}": b for k, b in enumerate(bs)})
x = np.random.default_rng(0).normal(size=(64, Ws[0].shape[1])).astype(np.float32)
a = x
for k, (W, b) in enumerate(zip(Ws, bs)):
    a = a @ W.T + b
    a = np.maximum(a, 0) if k < len(Ws) - 1 else a
ref = ort.InferenceSession(str(src / "mlp.onnx"), providers=["CPUExecutionProvider"]).run(None, {"features": x})[0]
assert np.abs(a - ref).max() < 1e-3, "weights do not reproduce the ONNX model"

# icon: the NetSafe logo (frontend/netsafe.ico); falls back to drawing the cyan reticle of the UI
logo_ico = ROOT / "frontend" / "netsafe.ico"
if logo_ico.exists():
    shutil.copy2(logo_ico, HERE / "build" / "netsafe.ico")
else:
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QPointF, QRectF, Qt   # noqa: E402
    from PySide6.QtGui import QColor, QImage, QPainter, QPen                        # noqa: E402

    pngs = []
    for size in (16, 24, 32, 48, 64, 128, 256):
        img = QImage(size, size, QImage.Format.Format_ARGB32)
        img.fill(Qt.GlobalColor.transparent)
        p = QPainter(img)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(size / 256, size / 256)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#040b17"))
        p.drawRoundedRect(QRectF(4, 4, 248, 248), 52, 52)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor("#19d3e6"), 18))
        p.drawEllipse(QPointF(128, 128), 72, 72)
        for dx, dy in ((0, 1), (0, -1), (1, 0), (-1, 0)):
            p.drawLine(QPointF(128 + 54 * dx, 128 + 54 * dy), QPointF(128 + 100 * dx, 128 + 100 * dy))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#12b6ff"))
        p.drawEllipse(QPointF(128, 128), 20, 20)
        p.end()
        data = QByteArray()
        buf = QBuffer(data)
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        img.save(buf, "PNG")
        pngs.append((size, bytes(data.data())))
    offset, head, body = 6 + 16 * len(pngs), struct.pack("<HHH", 0, 1, len(pngs)), b""
    for size, png in pngs:
        head += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(png), offset + len(body))
        body += png
    (HERE / "build" / "netsafe.ico").write_bytes(head + body)
print("model files:", json.dumps({f.name: f.stat().st_size for f in sorted(out.iterdir())}))
