"""Statistics, Visualisation, Settings and Packet-details dialogs.

Visualisation and Settings come in two flavours: the backend versions (real MLP
activations, real capture settings) and the demo versions used with --demo.
`VisualisationDialog(...)` and `SettingsDialog(...)` pick the right one.
"""
from __future__ import annotations

import math
from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QPointF, QRectF, QTimer, Qt
from PySide6.QtGui import QColor, QFontMetricsF, QPainter, QPen
from PySide6.QtWidgets import QToolTip, QWidget

from . import theme
from .controller import CaptureController
from .model import (CATEGORIES, FlowParams, INPUT_LABELS, OUTPUT_LABELS, PRESETS, W1, W2, W3, Packet, forward)
from .widgets import HudButton, NeonDialog, NeonLineEdit, RowList, Stepper, draw_cells, mono, new_painter
from .format import adapter_label, fmt_bytes, fmt_clock, fmt_duration, fmt_number

AL = Qt.AlignmentFlag


# ------------------------------------------------------------------ statistics
class StatsDialog(NeonDialog):
    TYPES = CATEGORIES

    def __init__(self, controller: CaptureController, parent=None) -> None:
        super().__init__("STATISTICS", 640, 60 + 2 * 62 + 12 + 16 + 26 + len(self.TYPES) * 25 + 14, parent)
        self.c = controller
        self._timer = QTimer(self)
        self._timer.timeout.connect(self.update)
        self._timer.start(500)  # live capture clock

    def paint_content(self, p: QPainter) -> None:
        s = self.c.stats
        secs = s.capture_seconds()
        rate = s.total_packets / secs if secs >= 1 else 0.0
        ratio = s.total_threats / s.total_packets * 100 if s.total_packets else 0.0
        tiles = [
            ("TOTAL PACKETS", fmt_number(s.total_packets)),
            ("TOTAL THREATS", fmt_number(s.total_threats)),
            ("CAPTURE TIME", fmt_duration(secs)),
            ("DATA CAPTURED", fmt_bytes(s.total_bytes)),
            ("AVG PACKETS / SEC", f"{rate:.1f}"),
            ("SESSIONS | THREAT %", f"{s.sessions} | {ratio:.2f}%"),
        ]
        tw, th, gap = (640 - 40 - 24) / 3, 62, 12
        for i, (label, value) in enumerate(tiles):
            x = 20 + (i % 3) * (tw + gap)
            y = 60 + (i // 3) * (th + gap)
            r = QRectF(x, y, tw, th)
            p.setPen(QPen(QColor(25, 211, 230, 77), 1))
            p.setBrush(QColor(25, 211, 230, 18))
            p.drawRect(r)
            p.setFont(mono(10, 1.5))
            p.setPen(theme.TEXT_DIM)
            p.drawText(QRectF(x + 12, y + 8, tw - 24, 16), AL.AlignLeft, label)
            f = mono(22)
            fm = QFontMetricsF(f)
            while fm.horizontalAdvance(value) > tw - 24 and f.pixelSize() > 11:
                f.setPixelSize(f.pixelSize() - 1)
                fm = QFontMetricsF(f)
            p.setFont(f)
            p.setPen(theme.CYAN)
            p.drawText(QRectF(x + 12, y + 26, tw - 24, 30), AL.AlignLeft | AL.AlignVCenter, value)

        y0 = 60 + 2 * th + gap + 16
        p.setFont(mono(12, 2))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(20, y0, 300, 18), AL.AlignLeft, "THREATS BY TYPE")
        biggest = max([1] + [s.by_type.get(t, 0) for t in self.TYPES])
        for i, t in enumerate(self.TYPES):
            y = y0 + 26 + i * 25
            n = s.by_type.get(t, 0)
            p.setFont(mono(11, 1))
            p.setPen(theme.TEXT)
            p.drawText(QRectF(20, y, 110, 14), AL.AlignLeft | AL.AlignVCenter, t.upper())
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(255, 255, 255, 18))
            p.drawRect(QRectF(134, y + 2, 640 - 40 - 134 - 40, 10))
            p.setBrush(theme.DANGER)
            p.drawRect(QRectF(134, y + 2, (640 - 40 - 134 - 40) * n / biggest, 10))
            p.setFont(mono(12))
            p.setPen(theme.TEXT)
            p.drawText(QRectF(640 - 20 - 44, y, 44, 14), AL.AlignRight | AL.AlignVCenter, str(n))


# --------------------------------------------------------------- visualisation
class DemoNetworkView(QWidget):
    XS = [78, 190, 300, 404]
    W, H = 510, 240

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setFixedSize(self.W, 320)
        self.params = FlowParams()

    def set_params(self, params: FlowParams) -> None:
        self.params = params
        self.update()

    @staticmethod
    def _ys(n: int):
        top, bottom = 26, 240 - 26
        return [top + (bottom - top) * i / (n - 1) for i in range(n)]

    def paintEvent(self, _e) -> None:
        p = new_painter(self)
        r = forward(self.params)
        layers = [r["inputs"], r["h1"], r["h2"], r["out"]]
        pos = [self._ys(len(layer)) for layer in layers]
        for li, w in enumerate((W1, W2, W3)):
            for to, row in enumerate(w):
                for fr, wt in enumerate(row):
                    a = layers[li][fr]
                    col = QColor(theme.CYAN) if wt >= 0 else QColor("#ff6aa8")
                    col.setAlphaF(min(0.9, 0.05 + a * abs(wt) * 0.75))
                    p.setPen(QPen(col, 0.5 + abs(wt) * 1.2))
                    p.drawLine(self.XS[li], int(pos[li][fr]), self.XS[li + 1], int(pos[li + 1][to]))
        for li, layer in enumerate(layers):
            for i, a in enumerate(layer):
                fill = QColor(theme.CYAN)
                fill.setAlphaF(0.12 + a * 0.88)
                p.setPen(QPen(theme.CYAN, 1.2))
                p.setBrush(fill)
                rad = 9 if li == 3 else 7
                p.drawEllipse(QRectF(self.XS[li] - rad, pos[li][i] - rad, rad * 2, rad * 2))
        p.setFont(mono(10))
        for i, t in enumerate(INPUT_LABELS):
            p.setPen(theme.TEXT_DIM)
            p.drawText(QRectF(0, pos[0][i] - 8, self.XS[0] - 14, 16), AL.AlignRight | AL.AlignVCenter, t)
        for i, t in enumerate(OUTPUT_LABELS):
            p.setPen(theme.TEXT)
            p.drawText(QRectF(self.XS[3] + 16, pos[3][i] - 8, 120, 16), AL.AlignLeft | AL.AlignVCenter,
                       f"{t} {round(r['out'][i] * 100)}%")
        # verdict
        threat = r["label"] != "BENIGN"
        col = theme.DANGER if threat else theme.OK
        box = QRectF(0, 250, self.W, 44)
        p.setPen(QPen(col, 1))
        p.setBrush(QColor(255, 255, 255, 8))
        p.drawRect(box)
        p.setFont(mono(11, 2))
        p.setPen(theme.TEXT_DIM)
        p.drawText(box.adjusted(14, 0, 0, 0), AL.AlignLeft | AL.AlignVCenter, "MODEL VERDICT")
        p.setFont(mono(18, 1))
        p.setPen(col)
        p.drawText(box.adjusted(0, 0, -14, 0), AL.AlignRight | AL.AlignVCenter,
                   f"{r['label']}  {round(r['confidence'] * 100)}%")
        p.setFont(mono(9))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(0, 300, self.W, 14), AL.AlignLeft,
                   "Illustrative demo model - connect the trained flow classifier for real activations.")


SPECS = [
    # key, label, unit, min, max, mode, step
    ("duration", "FLOW DURATION", " s", 1, 600, "log", 0),
    ("pps", "PACKETS / SEC", "", 1, 5000, "log", 0),
    ("size", "AVG PACKET SIZE", " B", 40, 1500, "linear", 60),
    ("syn", "SYN RATIO", " %", 0, 100, "linear", 5),
    ("ports", "DISTINCT PORTS", "", 1, 1000, "log", 0),
]


def next_value(spec, v: int, direction: int) -> int:
    _, _, _, lo, hi, mode, step = spec
    if mode == "linear":
        n = v + direction * step
    elif direction > 0:
        n = max(v + 1, round(v * 1.5))
    else:
        n = min(v - 1, round(v / 1.5))
    return min(hi, max(lo, n))


class DemoVisualisationDialog(NeonDialog):
    def __init__(self, parent=None) -> None:
        super().__init__("VISUALISATION", 860, 410, parent)
        self.params = FlowParams(**vars(PRESETS["NORMAL"]))
        for i, name in enumerate(PRESETS):
            b = HudButton(name, font_px=10, spacing=1.5, parent=self)
            b.setGeometry(20 + i * 92, 60, 86, 26)
            b.clicked.connect(lambda _=False, n=name: self._preset(n))
        self.steppers = []
        for i, spec in enumerate(SPECS):
            st = Stepper(spec[1], 270, self)
            st.move(20, 98 + i * 46)
            st.decreased.connect(lambda sp=spec: self._step(sp, -1))
            st.increased.connect(lambda sp=spec: self._step(sp, +1))
            self.steppers.append(st)
        self.net = DemoNetworkView(self)
        self.net.move(330, 60)
        self._refresh()

    def _preset(self, name: str) -> None:
        self.params = FlowParams(**vars(PRESETS[name]))
        self._refresh()

    def _step(self, spec, direction: int) -> None:
        setattr(self.params, spec[0], next_value(spec, getattr(self.params, spec[0]), direction))
        self._refresh()

    def _refresh(self) -> None:
        for st, spec in zip(self.steppers, SPECS):
            v = getattr(self.params, spec[0])
            st.set_state(f"{v}{spec[2]}", v > spec[3], v < spec[4])
        self.net.set_params(self.params)


# -------------------------------------------------------------------- settings
class DemoSettingsDialog(NeonDialog):
    LEVELS = ["low", "medium", "high"]

    def __init__(self, controller: CaptureController, parent=None) -> None:
        super().__init__("SETTINGS", 520, 340, parent)
        self.c = controller
        self.rate = Stepper("PACKETS / SEC", 480, self)
        self.rate.move(20, 80)
        self.level = Stepper("THREAT FREQUENCY", 480, self)
        self.level.move(20, 126)
        self.rate.decreased.connect(lambda: self._set_rate(-2))
        self.rate.increased.connect(lambda: self._set_rate(+2))
        self.level.decreased.connect(lambda: self._set_level(-1))
        self.level.increased.connect(lambda: self._set_level(+1))
        for i, (text, fn) in enumerate((("Clear Packets", controller.clear_packets),
                                        ("Clear Threats", controller.clear_threats),
                                        ("Reset Stats", controller.reset_stats))):
            b = HudButton(text, parent=self)
            b.setGeometry(20 + i * 162, 232, 154, 28)
            b.clicked.connect(lambda _=False, f=fn: f())
        self._refresh()

    def _set_rate(self, delta: int) -> None:
        self.c.settings.rate = min(60, max(2, self.c.settings.rate + delta))
        self._refresh()

    def _set_level(self, delta: int) -> None:
        i = self.LEVELS.index(self.c.settings.threat_level)
        self.c.settings.threat_level = self.LEVELS[min(2, max(0, i + delta))]
        self._refresh()

    def _refresh(self) -> None:
        s = self.c.settings
        self.rate.set_state(str(s.rate), s.rate > 2, s.rate < 60)
        i = self.LEVELS.index(s.threat_level)
        self.level.set_state(s.threat_level.upper(), i > 0, i < 2)

    def paint_content(self, p: QPainter) -> None:
        p.setFont(mono(12, 2))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(20, 58, 300, 18), AL.AlignLeft, "TRAFFIC SIMULATION")
        p.drawText(QRectF(20, 208, 300, 18), AL.AlignLeft, "DATA")
        p.setFont(mono(10))
        p.drawText(QRectF(20, 292, 480, 30), AL.AlignLeft | Qt.TextFlag.TextWordWrap,
                   "NetSafe demo mode - simulated traffic. Run without --demo to use the real backend.")


# --------------------------------------------------------------- packet detail
class PacketDialog(NeonDialog):
    LEVELS = {"normal": "Normal", "info": "Informational", "warn": "Suspicious", "threat": "Threat"}

    VERDICTS = {"allow": "Allowed", "would_drop": "Would drop (monitor mode)", "drop": "Dropped"}

    def __init__(self, packet: Packet, parent=None) -> None:
        self.pk = packet
        self.rows = self._rows()
        super().__init__("PACKET DETAILS", 560, 60 + len(self.rows) * 28 + 24, parent)

    def _rows(self):
        k = self.pk
        ports = k.src_port > 0 or k.dst_port > 0
        rows = [
            ("PACKET #", str(k.id)), ("TIME", fmt_clock(k.ts, True)),
            ("SOURCE", f"{k.src}:{k.src_port}" if ports else k.src),
            ("DESTINATION", f"{k.dst}:{k.dst_port}" if ports else k.dst),
            ("PROTOCOL", k.proto + (f"  ({'inbound' if k.direction == 'in' else 'outbound'})" if k.direction else "")),
            ("LENGTH", f"{k.length} bytes"), ("FLOW", k.flow_id),
            ("CLASSIFICATION", self.LEVELS.get(k.level, k.level)),
        ]
        if k.verdict != "allow" or k.rule:
            rows.append(("NIPS VERDICT", self.VERDICTS.get(k.verdict, k.verdict) + (f"  [{k.rule}]" if k.rule else "")))
        rows.append(("INFO", k.info))
        return rows

    def paint_content(self, p: QPainter) -> None:
        fm = QFontMetricsF(mono(13))
        for i, (key, val) in enumerate(self.rows):
            val = fm.elidedText(val, Qt.TextElideMode.ElideMiddle, 366)
            y = 60 + i * 28
            p.setFont(mono(11, 1.5))
            p.setPen(theme.TEXT_DIM)
            p.drawText(QRectF(20, y, 150, 28), AL.AlignLeft | AL.AlignVCenter, key)
            p.setFont(mono(13))
            p.setPen(theme.TEXT)
            p.drawText(QRectF(170, y, 370, 28), AL.AlignLeft | AL.AlignVCenter, val)
            p.setPen(QPen(QColor(255, 255, 255, 15), 1))
            p.drawLine(20, y + 28, 540, y + 28)


# ============================================================ backend dialogs
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="netsafe-ui")


def _short_class(label: str) -> str:
    """'Web Attack - SQL Injection' -> 'SQL Injection', keeps the rest."""
    return label.split(" - ", 1)[1] if " - " in label else label


def _is_benign(label) -> bool:
    return str(label or "").strip().upper() == "BENIGN"


class ModelNetworkView(QWidget):
    """Real activations of the trained MLP for one scored flow, every neuron shown.

    Each layer is a grid of neurons (61 inputs, 256 / 128 / 64 hidden, 15 outputs);
    brightness is the activation. Hover a neuron to see its name and value.
    """
    W, H = 870, 340
    STEP = 14                       # grid pitch
    RAD = 5.0                       # neuron radius
    GRID_TOP = 40
    GRID_H = 16 * 14                # tallest grid: 16 rows
    GAP = 28
    OUT_LABEL_W = 160

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setFixedSize(self.W, self.H)
        self.setMouseTracking(True)
        self.data: dict | None = None
        self.message = "Loading..."
        self._layout: list = []      # per layer: (x0, y0, cols, rows, n)
        self._hover: tuple | None = None

    def set_data(self, data: dict | None, message: str = "") -> None:
        self.data, self.message = data, message
        self._hover = None
        self.update()

    @staticmethod
    def _shape(n: int, last: bool):
        if last:
            return 1, n                                  # outputs: one column, labelled
        cols = {256: 16, 128: 8, 64: 8}.get(n) or max(1, math.ceil(math.sqrt(n)))
        return cols, math.ceil(n / cols)

    def _compute_layout(self) -> None:
        sizes = [len(l) for l in self.data["layers"]]
        shapes = [self._shape(n, i == len(sizes) - 1) for i, n in enumerate(sizes)]
        widths = [c * self.STEP for c, _ in shapes]
        total = sum(widths) + self.GAP * (len(widths) - 1) + self.OUT_LABEL_W
        x = (self.W - total) / 2
        mid = self.GRID_TOP + self.GRID_H / 2
        self._layout = []
        for (cols, rows), w, n in zip(shapes, widths, sizes):
            h = rows * self.STEP
            self._layout.append((x, mid - h / 2, cols, rows, n))
            x += w + self.GAP

    def _center(self, li: int, i: int) -> QPointF:
        x0, y0, cols, _, _ = self._layout[li]
        return QPointF(x0 + (i % cols) * self.STEP + self.STEP / 2, y0 + (i // cols) * self.STEP + self.STEP / 2)

    def _values(self):
        """Per layer: (raw values, strengths 0..1). Output uses probabilities."""
        d = self.data
        layers = d["layers"][:-1] + [d["probs"]]
        out = []
        for li, vals in enumerate(layers):
            if li == 0:
                top = max(1e-6, max(abs(v) for v in vals))
                out.append((vals, [min(1.0, abs(v) / top) for v in vals]))
            elif li == len(layers) - 1:
                out.append((vals, [max(0.0, min(1.0, v)) for v in vals]))
            else:
                top = max(1e-6, max(vals))
                out.append((vals, [max(0.0, v) / top for v in vals]))
        return out

    def mouseMoveEvent(self, e) -> None:
        if not self.data or not self._layout:
            return
        pos = e.position()
        hit = None
        for li, (x0, y0, cols, rows, n) in enumerate(self._layout):
            if x0 <= pos.x() < x0 + cols * self.STEP and y0 <= pos.y() < y0 + rows * self.STEP:
                i = int((pos.y() - y0) // self.STEP) * cols + int((pos.x() - x0) // self.STEP)
                if i < n:
                    hit = (li, i)
                break
        if hit != self._hover:
            self._hover = hit
            self.setCursor(Qt.CursorShape.PointingHandCursor if hit else Qt.CursorShape.ArrowCursor)
            if hit:
                QToolTip.showText(e.globalPosition().toPoint(), self._describe(*hit), self)
            else:
                QToolTip.hideText()
            self.update()

    def leaveEvent(self, _e) -> None:
        self._hover = None
        self.update()

    def _describe(self, li: int, i: int) -> str:
        d = self.data
        last = len(self._layout) - 1
        if li == 0:
            names = d.get("feature_names") or []
            name = names[i] if i < len(names) else f"input {i}"
            return f"{name}\nstandardised value {d['layers'][0][i]:+.3f}"
        if li == last:
            classes = d.get("classes") or []
            name = classes[i] if i < len(classes) else f"class {i}"
            return f"{name}\nprobability {d['probs'][i] * 100:.2f}%  (logit {d['layers'][-1][i]:+.3f})"
        return f"H{li} neuron {i}\nactivation {d['layers'][li][i]:.4f}"

    def paintEvent(self, _e) -> None:
        p = new_painter(self)
        if not self.data:
            p.setPen(QPen(QColor(25, 211, 230, 60), 1))
            p.setBrush(QColor(25, 211, 230, 10))
            p.drawRect(QRectF(0.5, 0.5, self.W - 1, self.H - 1))
            p.setFont(mono(12, 1))
            p.setPen(theme.TEXT_DIM)
            p.drawText(QRectF(30, 0, self.W - 60, self.H), AL.AlignCenter | Qt.TextFlag.TextWordWrap, self.message)
            return
        d = self.data
        self._compute_layout()
        vals = self._values()
        last = len(vals) - 1
        # a few faint links between the strongest neurons of neighbouring layers
        tops = [sorted(range(len(s)), key=lambda i: -s[i])[:3] for _, s in vals]
        for li in range(last):
            for a in tops[li]:
                for b in tops[li + 1]:
                    s = vals[li][1][a] * vals[li + 1][1][b]
                    col = QColor(theme.CYAN)
                    col.setAlphaF(0.06 + 0.30 * s)
                    p.setPen(QPen(col, 1))
                    p.drawLine(self._center(li, a), self._center(li + 1, b))
        # neurons
        for li, (raw, strength) in enumerate(vals):
            rad = self.RAD + (1 if li == last else 0)
            for i, (v, a) in enumerate(zip(raw, strength)):
                edge = QColor("#ff6aa8") if (li == 0 and v < 0) else QColor(theme.CYAN)
                fill = QColor(edge)
                fill.setAlphaF(0.06 + a * 0.94)
                edge.setAlphaF(0.35 + a * 0.65)
                if self._hover == (li, i):
                    edge = QColor("#ffffff")
                p.setPen(QPen(edge, 1))
                p.setBrush(fill)
                p.drawEllipse(self._center(li, i), rad, rad)
        # captions
        sizes = [len(l) for l in d["layers"]]
        names = ["INPUT"] + [f"H{k}" for k in range(1, len(sizes) - 1)] + ["OUTPUT"]
        for li, (x0, _, cols, _, n) in enumerate(self._layout):
            cx = x0 + cols * self.STEP / 2 if li != last else x0 + self.STEP / 2
            p.setFont(mono(11, 1))
            p.setPen(theme.TEXT)
            p.drawText(QRectF(cx - 70, 0, 140, 16), AL.AlignCenter, names[li])
            p.setFont(mono(10))
            p.setPen(theme.TEXT_DIM)
            if 0 < li < last:
                active = sum(1 for v in d["layers"][li] if v > 0) / max(1, n)
                sub = f"{n} | {round(active * 100)}% active"
            else:
                sub = str(n)
            p.drawText(QRectF(cx - 70, 17, 140, 14), AL.AlignCenter, sub)
        # output labels, best class highlighted
        classes = d.get("classes") or []
        best = max(range(len(d["probs"])), key=lambda i: d["probs"][i])
        x0 = self._layout[last][0] + self.STEP + 8
        fm = QFontMetricsF(mono(10))
        p.setFont(mono(10))
        for i, pr in enumerate(d["probs"]):
            c = self._center(last, i)
            name = _short_class(classes[i]) if i < len(classes) else f"class {i}"
            p.setPen(theme.TEXT if i == best else theme.TEXT_DIM)
            txt = fm.elidedText(f"{pr * 100:5.1f}% {name}", Qt.TextElideMode.ElideRight, self.OUT_LABEL_W - 10)
            p.drawText(QRectF(x0, c.y() - 7, self.OUT_LABEL_W - 8, 14), AL.AlignLeft | AL.AlignVCenter, txt)
        # verdict
        label = d.get("label", "?")
        col = theme.OK if _is_benign(label) else theme.DANGER
        box = QRectF(0, self.H - 50, self.W, 44)
        p.setPen(QPen(col, 1))
        p.setBrush(QColor(255, 255, 255, 8))
        p.drawRect(box)
        p.setFont(mono(11, 2))
        p.setPen(theme.TEXT_DIM)
        p.drawText(box.adjusted(14, 0, 0, 0), AL.AlignLeft | AL.AlignVCenter, "MODEL VERDICT")
        p.setFont(mono(18, 1))
        p.setPen(col)
        p.drawText(box.adjusted(0, 0, -14, 0), AL.AlignRight | AL.AlignVCenter,
                   f"{label}  {round(float(d.get('confidence', 0)) * 100)}%")


class ModelVisualisationDialog(NeonDialog):
    """Pick a recently scored flow on the left, see the MLP's activations for it on the right."""

    def __init__(self, controller: CaptureController, parent=None) -> None:
        super().__init__("VISUALISATION", 1180, 420, parent)
        self.c = controller
        self.src = controller.source
        self.flows: list = []
        self.current: str | None = None
        self._pending = None
        self.btn_refresh = HudButton("Refresh", font_px=10, spacing=1.5, parent=self)
        self.btn_refresh.setGeometry(194, 56, 80, 24)
        self.btn_refresh.clicked.connect(self._load_flows)
        self.list = RowList(25, 21, self._paint_flow, lambda: self._list_msg, self)
        self.list.setGeometry(20, 88, 254, 310)
        self.list.clicked.connect(lambda f: self._select(f["id"]))
        self._list_msg = "Loading..."
        self.net = ModelNetworkView(self)
        self.net.move(292, 62)
        self._poll = QTimer(self)
        self._poll.timeout.connect(self._collect)
        self._poll.start(60)
        self._auto = QTimer(self)
        self._auto.timeout.connect(self._load_flows)
        self._auto.start(3000)
        self._load_flows()

    # ---- async calls so a slow backend never freezes the UI
    def _run_async(self, kind: str, fn, *args) -> None:
        if self._pending is not None and not self._pending[1].done():
            return
        self._pending = (kind, _pool.submit(fn, *args))

    def _collect(self) -> None:
        if self._pending is None or not self._pending[1].done():
            return
        kind, fut = self._pending
        self._pending = None
        try:
            result, err = fut.result(), None
        except Exception as e:
            result, err = None, str(e)
        if kind == "flows":
            self._got_flows(result, err)
        else:
            self._got_activations(result, err)

    def _load_flows(self) -> None:
        if not self.c.online:
            self._list_msg = "Backend offline"
            self.net.set_data(None, "Backend offline. Start it with:  python -m backend")
            self.list.update()
            return
        self._run_async("flows", self.src.recent_flows, 100)

    def _got_flows(self, flows, err) -> None:
        if err:
            self.flows = []
            self._list_msg = "No model"
            hint = ("" if "demo" not in str(self.src.backend_state.get("source", "")) else
                    "\n\nThe demo traffic source does not use the model. Pick 'scapy' or 'auto' in Settings.")
            self.net.set_data(None, f"{err}{hint}")
            self.list.set_items([])
            return
        seen, uniq = set(), []
        for f in flows or []:                 # a long flow can be scored more than once: keep the newest
            if f["id"] not in seen:
                seen.add(f["id"])
                uniq.append(f)
        self.flows = uniq
        self._list_msg = "No scored flows yet.\nA flow is scored once it ends."
        self.list.set_items(self.flows)
        ids = [f["id"] for f in self.flows]
        if self.current in ids:
            return
        wanted = next((t.id for t in self.c.threats if t.id in self.c.selected and t.id in ids), None)
        if wanted or ids:
            self._select(wanted or ids[0])
        else:
            self.net.set_data(None, "No scored flows yet.\n\nA flow is one connection between two programs "
                                    "(one download, one web page fetch). The MLP scores it about 2 s after the "
                                    "connection closes, or after 15 s with no packets."
                                    + ("" if self.src.backend_state.get("state") == "running"
                                       else "\n\nPress START to capture."))

    def _select(self, flow_id: str) -> None:
        self.current = flow_id
        self.list.update()
        self._pending = None            # a click wins over a background list refresh
        self._run_async("act", self.src.activations, flow_id)

    def _got_activations(self, data, err) -> None:
        if err:
            self.net.set_data(None, f"Could not load activations: {err}")
        else:
            self.net.set_data(data)

    def _paint_flow(self, p: QPainter, f: dict, w: float, h: float, hover: bool) -> None:
        col = QColor(theme.ROW_NORMAL if _is_benign(f.get("label")) else theme.ROW_THREAT)
        if hover:
            col = col.lighter(120)
        p.fillRect(QRectF(0, 0, w, h), col)
        if f["id"] == self.current:
            p.setPen(QPen(theme.CYAN, 1.5))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRect(QRectF(0.75, 0.75, w - 1.5, h - 1.5))
        draw_cells(p, [(fmt_clock(f["ts"]) if f.get("ts") else "--", 48, False),
                       (str(f.get("src") or "?"), 96, False),
                       (_short_class(f.get("label", "?")).upper(), 58, False),
                       (f"{round(float(f.get('confidence', 0)) * 100)}%", 30, True)], h)

    def paint_content(self, p: QPainter) -> None:
        p.setFont(mono(12, 2))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(20, 58, 200, 20), AL.AlignLeft | AL.AlignVCenter, "SCORED FLOWS")

    def done(self, r: int) -> None:
        self._poll.stop()
        self._auto.stop()
        super().done(r)


def _fmt_secs(s: int) -> str:
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min"
    return f"{s // 3600} h"


class BackendSettingsDialog(NeonDialog):
    SOURCES = ["auto", "scapy", "divert", "demo"]
    SOURCE_TXT = {"auto": "AUTO", "scapy": "SCAPY (PASSIVE)", "divert": "WINDIVERT (INLINE)", "demo": "DEMO TRAFFIC"}
    MODES = ["monitor", "enforce"]
    BLOCKS = [30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 86400]

    def __init__(self, controller: CaptureController, parent=None) -> None:
        super().__init__("SETTINGS", 760, 470, parent)
        self.c = controller
        self.src = controller.source
        self.s: dict = {}
        self.ifaces: list = [{"name": "", "description": "Default interface"}]
        self.message, self.msg_error = "", False
        self._ifaces_future = None

        def stepper(label, x, y, fn):
            st = Stepper(label, 340, self)
            st.move(x, y)
            st.decreased.connect(lambda: fn(-1))
            st.increased.connect(lambda: fn(+1))
            return st

        self.st_source = stepper("PACKET SOURCE", 20, 80, lambda d: self._cycle("source", self.SOURCES, d))
        self.st_iface = stepper("ADAPTER (SCAPY)", 20, 126, self._iface)
        self.st_mode = stepper("MODE", 20, 172, lambda d: self._cycle("mode", self.MODES, d))
        self.st_block = stepper("BLOCK DURATION", 20, 218, self._block)
        self.st_ml = stepper("MLP SCORING", 400, 80, self._ml)
        self.st_alert = stepper("ALERT CONFIDENCE", 400, 126, lambda d: self._conf("ml_alert_conf", d, 0.30))
        self.st_blockc = stepper("BLOCK CONFIDENCE", 400, 172, lambda d: self._conf("ml_block_conf", d, 0.50))
        self.st_out = stepper("SCORE FLOWS THIS PC STARTS", 400, 218, self._out)
        self.allow = NeonLineEdit(720, "e.g. 192.168.1.1, 10.0.0.0/8", self)
        self.allow.move(20, 296)
        for i, (text, fn) in enumerate((("Clear Packets", controller.clear_packets),
                                        ("Clear Threats", controller.clear_threats),
                                        ("Reset Stats", controller.reset_stats))):
            b = HudButton(text, parent=self)
            b.setGeometry(20 + i * 162, 362, 154, 28)
            b.clicked.connect(lambda _=False, f=fn: self._data(f))
        self.btn_apply = HudButton("Apply", "teal", parent=self)
        self.btn_apply.setGeometry(620, 358, 120, 34)
        self.btn_apply.clicked.connect(self._apply)
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._poll_ifaces)
        self._timer.start(100)
        self._load()

    # ---- load / save
    def _load(self) -> None:
        if not self.c.online:
            self._set_enabled(False)
            self._say("Backend offline. Start it with:  python -m backend", True)
            return
        try:
            self.s = self.src.get_settings()
        except Exception as e:
            self._set_enabled(False)
            self._say(f"Could not read the settings: {e}", True)
            return
        self.allow.setText(", ".join(self.s.get("allowlist") or []))
        self._ifaces_future = _pool.submit(self.src.interfaces)   # scapy can take a few seconds the first time
        self._refresh()
        if self.c.capture != "stopped":
            self._say("Capture is running: changes apply at the next start.", False)

    def _poll_ifaces(self) -> None:
        f = self._ifaces_future
        if f is None or not f.done():
            return
        self._ifaces_future = None
        try:
            found = f.result() or []
        except Exception:
            found = []
        self.ifaces = [{"name": "", "description": "Default interface"}] + found
        cur = self.s.get("interface", "")
        if cur and all(i["name"] != cur for i in self.ifaces):
            self.ifaces.append({"name": cur, "description": cur + " (not found)"})
        if not found and self.s.get("source") in ("auto", "scapy"):
            self._say("No capture interfaces found. Install Npcap (npcap.com) and run as administrator.", True)
        self._refresh()

    def _apply(self) -> None:
        if not self.s:
            return
        items = [x.strip() for x in self.allow.text().replace(";", ",").split(",") if x.strip()]
        body = {k: self.s[k] for k in ("mode", "source", "interface", "block_seconds",
                                      "ml_enabled", "ml_block_conf", "ml_alert_conf")}
        body["ml_score_outbound"] = bool(self.s.get("ml_score_outbound", True))
        body["allowlist"] = items
        if body["mode"] == "enforce" and body["source"] == "scapy":
            self._say("Enforce mode needs the WinDivert or Auto source.", True)
            return
        try:
            r = self.src.put_settings(body)
        except Exception as e:
            self._say(f"Not saved: {e}", True)
            return
        self.s = {**self.s, **{k: v for k, v in r.items() if k != "restart_required"}}
        self._say("Saved. Applies at the next capture start." if r.get("restart_required") else "Saved.", False)
        self._refresh()

    def _data(self, fn) -> None:
        fn()
        self._say("Done.", False)

    # ---- steppers
    def _cycle(self, key, options, d) -> None:
        i = options.index(self.s.get(key, options[0])) if self.s.get(key) in options else 0
        self.s[key] = options[min(len(options) - 1, max(0, i + d))]
        self._refresh()

    def _iface(self, d) -> None:
        names = [i["name"] for i in self.ifaces]
        i = names.index(self.s.get("interface", "")) if self.s.get("interface", "") in names else 0
        self.s["interface"] = names[min(len(names) - 1, max(0, i + d))]
        self._refresh()

    def _block(self, d) -> None:
        cur = int(self.s.get("block_seconds", 300))
        i = min(range(len(self.BLOCKS)), key=lambda k: abs(self.BLOCKS[k] - cur))
        self.s["block_seconds"] = self.BLOCKS[min(len(self.BLOCKS) - 1, max(0, i + d))]
        self._refresh()

    def _ml(self, _d) -> None:
        self.s["ml_enabled"] = not self.s.get("ml_enabled", True)
        self._refresh()

    def _out(self, _d) -> None:
        self.s["ml_score_outbound"] = not self.s.get("ml_score_outbound", True)
        self._refresh()

    def _conf(self, key, d, lo) -> None:
        v = round(float(self.s.get(key, 0.9)) + d * 0.05, 2)
        self.s[key] = min(1.0, max(lo, v))
        self._refresh()

    def _refresh(self) -> None:
        s = self.s
        if not s:
            return
        self._set_enabled(True)
        src = s.get("source", "auto")
        i = self.SOURCES.index(src) if src in self.SOURCES else 0
        self.st_source.set_state(self.SOURCE_TXT.get(src, src.upper()), i > 0, i < len(self.SOURCES) - 1)
        names = [x["name"] for x in self.ifaces]
        cur = s.get("interface", "")
        k = names.index(cur) if cur in names else 0
        desc = adapter_label(self.ifaces[k]) if k else "Default adapter"
        fm = QFontMetricsF(mono(17))
        self.st_iface.set_state(fm.elidedText(desc, Qt.TextElideMode.ElideRight, 266), k > 0, k < len(names) - 1)
        self.st_iface.setEnabled(src in ("auto", "scapy"))
        mode = s.get("mode", "monitor")
        self.st_mode.set_state(mode.upper(), mode != "monitor", mode != "enforce")
        b = int(s.get("block_seconds", 300))
        self.st_block.set_state(_fmt_secs(b), b > self.BLOCKS[0], b < self.BLOCKS[-1])
        on = bool(s.get("ml_enabled", True))
        self.st_ml.set_state("ON" if on else "OFF", on, not on)
        a, bc = float(s.get("ml_alert_conf", 0.6)), float(s.get("ml_block_conf", 0.9))
        self.st_alert.set_state(f"{round(a * 100)}%", a > 0.30 + 1e-9, a < 1.0 - 1e-9)
        self.st_blockc.set_state(f"{round(bc * 100)}%", bc > 0.50 + 1e-9, bc < 1.0 - 1e-9)
        out = bool(s.get("ml_score_outbound", True))
        self.st_out.set_state("ON (VIEW ONLY)" if out else "OFF", out, not out)
        for st in (self.st_alert, self.st_blockc, self.st_out):
            st.setEnabled(on)
        self.update()

    def _set_enabled(self, on: bool) -> None:
        for w in (self.st_source, self.st_iface, self.st_mode, self.st_block, self.st_ml, self.st_alert,
                  self.st_blockc, self.st_out, self.allow, self.btn_apply):
            w.setEnabled(on)

    def _say(self, text: str, error: bool) -> None:
        self.message, self.msg_error = text, error
        self.update()

    def paint_content(self, p: QPainter) -> None:
        p.setFont(mono(12, 2))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(20, 58, 340, 18), AL.AlignLeft, "CAPTURE")
        p.drawText(QRectF(400, 58, 340, 18), AL.AlignLeft, "DETECTION (MLP)")
        p.drawText(QRectF(20, 272, 720, 18), AL.AlignLeft, "ALLOWLIST - IPs / CIDRs that are never blocked")
        p.drawText(QRectF(20, 338, 300, 18), AL.AlignLeft, "DATA")
        p.setFont(mono(10))
        st = getattr(self.src, "backend_state", {}) or {}
        ver = getattr(self.src, "version", "")
        line = (f"Backend {('v' + ver) if ver else ''} {'online' if self.c.online else 'offline'} at "
                f"{self.src.client.base_url}")
        if st:
            line += " | model " + ("loaded" if st.get("model_loaded") else "not loaded yet")
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(20, 404, 720, 16), AL.AlignLeft, line)
        if self.message:
            p.setPen(theme.DANGER if self.msg_error else theme.OK)
            p.drawText(QRectF(20, 424, 720, 36), AL.AlignLeft | Qt.TextFlag.TextWordWrap, self.message)

    def done(self, r: int) -> None:
        self._timer.stop()
        super().done(r)


# ------------------------------------------------------------------ factories
def VisualisationDialog(controller: CaptureController, parent=None) -> NeonDialog:
    return ModelVisualisationDialog(controller, parent) if controller.backend else DemoVisualisationDialog(parent)


def SettingsDialog(controller: CaptureController, parent=None) -> NeonDialog:
    return BackendSettingsDialog(controller, parent) if controller.backend else DemoSettingsDialog(controller, parent)
