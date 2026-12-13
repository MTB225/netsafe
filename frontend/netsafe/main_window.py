"""The NetSafe main screen, painted on a 984x480 design canvas that scales
uniformly to the window size so it always matches the prototype."""
from __future__ import annotations

import math
import time

from PySide6.QtCore import QPointF, QRectF, QTimer, Qt
from PySide6.QtGui import (QColor, QLinearGradient, QPainter, QPainterPath, QPen)
from PySide6.QtWidgets import QWidget

from . import theme
from .adapter_picker import AdapterPicker
from .controller import CaptureController
from .dialogs import PacketDialog, SettingsDialog, StatsDialog, VisualisationDialog
from .format import fmt_clock
from .model import Packet, Threat
from .theme import DESIGN_H, DESIGN_W
from .widgets import HudButton, RowList, draw_cells, mono

AL = Qt.AlignmentFlag

LEFT_FRAME = [(10, 57), (310, 57), (330, 75), (420, 75), (420, 412), (402, 440), (226, 440),
              (218, 430), (20, 430), (20, 172), (10, 160)]
LEFT_TAB = [(10, 57), (310, 57), (330, 75), (10, 75)]
RIGHT_FRAME = [(460, 67), (640, 67), (650, 77), (950, 77), (950, 267), (472, 267), (460, 255)]
RIGHT_TAB = [(460, 67), (640, 67), (652, 92), (460, 92)]
BAR_FRAME = [(612, 320), (925, 320), (940, 334), (940, 378), (612, 378)]

RING_CENTER = QPointF(536, 357)

PACKET_BG = {"normal": theme.ROW_NORMAL, "info": theme.ROW_INFO,
             "warn": theme.ROW_WARN, "threat": theme.ROW_THREAT}
THREAT_BG = {"new": theme.ROW_THREAT, "quarantined": theme.ROW_QUARANTINE, "allowed": theme.ROW_ALLOWED}
NOTICE_SECONDS = 8.0
STATUS_TXT = {"new": "NEW", "quarantined": "QUARANTINED", "allowed": "ALLOWED"}


def poly(points) -> QPainterPath:
    path = QPainterPath()
    path.moveTo(*points[0])
    for pt in points[1:]:
        path.lineTo(*pt)
    path.closeSubpath()
    return path


class MainWindow(QWidget):
    def __init__(self, controller: CaptureController) -> None:
        super().__init__()
        self.c = controller
        self.scale_f = 1.0
        self.setWindowTitle("NetSafe")
        self.resize(DESIGN_W, DESIGN_H)
        self.setMinimumSize(738, 360)
        self._placed: list[tuple[QWidget, QRectF]] = []
        self._angle_outer = 0.0
        self._angle_inner = 0.0
        self._notice = ("", False, 0.0)    # (text, is_error, shown at)

        # ---- lists
        self.packet_list = RowList(31, 21, self._paint_packet,
                                   lambda: "Press START to begin capturing packets"
                                   if self.c.capture == "stopped" else "Waiting for packets...", self)
        self.threat_list = RowList(35, 21, self._paint_threat,
                                   lambda: "No threats detected" if self.c.capture == "stopped"
                                   else "Monitoring flows...", self)
        self._place(self.packet_list, 50, 93, 341, 329)
        self._place(self.threat_list, 481, 98, 451, 126)
        self.packet_list.clicked.connect(self._open_packet)
        self.threat_list.clicked.connect(lambda t: self.c.toggle_select(t.id))

        # ---- buttons
        self.btn_quarantine = HudButton("Quarantine", parent=self)
        self.btn_allow = HudButton("Allow", parent=self)
        self.btn_remove = HudButton("Remove", parent=self)
        self._place(self.btn_quarantine, 514, 229, 131, 27)
        self._place(self.btn_allow, 654, 229, 132, 27)
        self._place(self.btn_remove, 797, 229, 132, 27)
        self.btn_quarantine.clicked.connect(lambda: self.c.set_status("quarantined"))
        self.btn_allow.clicked.connect(lambda: self.c.set_status("allowed"))
        self.btn_remove.clicked.connect(self.c.remove_selected)

        self.btn_start = HudButton("Start", "teal", "play", parent=self)
        self.btn_pause = HudButton("Pause", "teal", "pause", parent=self)
        self.btn_stop = HudButton("Stop", "teal", "stop", parent=self)
        self._place(self.btn_start, 632, 329, 96, 40)
        self._place(self.btn_pause, 732, 329, 89, 40)
        self._place(self.btn_stop, 825, 329, 99, 40)
        self.btn_start.clicked.connect(self.c.start)
        self.btn_pause.clicked.connect(self.c.pause)
        self.btn_stop.clicked.connect(self.c.stop)

        self.adapter = AdapterPicker(self.c, self)          # which network adapter Start captures on
        self._place(self.adapter, 612, 382, 328, 22)

        self.btn_viz = HudButton("Visualisation", parent=self)
        self.btn_stats = HudButton("Statistics", parent=self)
        self._place(self.btn_viz, 627, 409, 145, 28)
        self._place(self.btn_stats, 797, 409, 132, 28)
        self.btn_viz.clicked.connect(lambda: self._run(VisualisationDialog(self.c, self)))
        self.btn_stats.clicked.connect(lambda: self._run(StatsDialog(self.c, self)))

        self.btn_gear = HudButton(kind="gear", parent=self)
        self._place(self.btn_gear, 895, 14, 50, 50)
        self.btn_gear.setToolTip("Settings")
        self.btn_gear.clicked.connect(self._open_settings)

        # ---- animation + state wiring
        self._anim = QTimer(self)
        self._anim.setInterval(33)
        self._anim.timeout.connect(self._spin)
        self.c.batch_applied.connect(self._on_batch)
        self.c.state_changed.connect(self._on_state)
        self.c.notice.connect(self._on_notice)
        self._notice_timer = QTimer(self)
        self._notice_timer.setSingleShot(True)
        self._notice_timer.timeout.connect(self.update)
        self._on_state()

    # ------------------------------------------------------------ layout
    def _place(self, w: QWidget, x: float, y: float, cw: float, ch: float) -> None:
        self._placed.append((w, QRectF(x, y, cw, ch)))

    def resizeEvent(self, _e) -> None:
        s = min(self.width() / DESIGN_W, self.height() / DESIGN_H)
        self.scale_f = s
        ox = (self.width() - DESIGN_W * s) / 2
        oy = (self.height() - DESIGN_H * s) / 2
        for w, r in self._placed:
            w.setGeometry(round(ox + r.x() * s), round(oy + r.y() * s), round(r.width() * s), round(r.height() * s))
            w.set_scale(s)  # type: ignore[attr-defined]

    # ------------------------------------------------------------ state
    def _on_batch(self, added_packets: int, added_threats: int) -> None:
        self.packet_list.set_items(self.c.packets, added_packets)
        self.threat_list.set_items(self.c.threats, added_threats)

    def _on_state(self) -> None:
        running = self.c.capture == "running"
        has_sel = bool(self.c.selected)
        self.btn_start.setEnabled(self.c.capture != "running" and not self.c.starting)
        self.btn_pause.setEnabled(running)
        self.btn_stop.setEnabled(self.c.capture != "stopped")
        for b in (self.btn_quarantine, self.btn_allow, self.btn_remove):
            b.setEnabled(has_sel)
        if running and not self._anim.isActive():
            self._anim.start()
        elif not running:
            self._anim.stop()
        self.threat_list.set_items(self.c.threats)
        self.packet_list.update()
        self.update()

    def _on_notice(self, text: str, error: bool) -> None:
        self._notice = (text, error, time.time())
        self._notice_timer.start(int(NOTICE_SECONDS * 1000) + 50)
        self.update()

    def closeEvent(self, e) -> None:
        self.c.shutdown()
        super().closeEvent(e)

    def _spin(self) -> None:
        self._angle_outer = (self._angle_outer + 0.5) % 360   # ~24 s per turn
        self._angle_inner = (self._angle_inner - 1.2) % 360   # ~9 s per turn, opposite way
        s = self.scale_f
        ox = (self.width() - DESIGN_W * s) / 2
        oy = (self.height() - DESIGN_H * s) / 2
        r = QRectF(ox + (RING_CENTER.x() - 75) * s, oy + (RING_CENTER.y() - 75) * s, 150 * s, 150 * s)
        self.update(r.toAlignedRect())

    def _open_settings(self) -> None:
        self._run(SettingsDialog(self.c, self))
        self.adapter.reload()                               # the dialog can change the adapter or the source

    def _open_packet(self, packet: Packet) -> None:
        self._run(PacketDialog(packet, self))

    def _run(self, dialog) -> None:
        # centre the dialog over the main window, run it modally
        g = self.geometry()
        dialog.move(g.x() + (g.width() - dialog.width()) // 2, g.y() + (g.height() - dialog.height()) // 2)
        dialog.exec()
        dialog.deleteLater()

    # ------------------------------------------------------------ row painters
    def _paint_packet(self, p: QPainter, pk: Packet, w: float, h: float, hover: bool) -> None:
        col = QColor(PACKET_BG[pk.level])
        if hover:
            col = col.lighter(120)
        p.fillRect(QRectF(0, 0, w, h), col)
        draw_cells(p, [(fmt_clock(pk.ts), 52, False), (pk.src, 84, False), (pk.dst, 84, False),
                       (pk.proto, 34, False), (str(pk.length), 34, True)], h)

    def _paint_threat(self, p: QPainter, t: Threat, w: float, h: float, hover: bool) -> None:
        col = QColor(THREAT_BG.get(t.status, theme.ROW_THREAT))
        if hover:
            col = col.lighter(120)
        p.fillRect(QRectF(0, 0, w, h), col)
        if t.id in self.c.selected:
            p.setPen(QPen(theme.CYAN, 1.5))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRect(QRectF(0.75, 0.75, w - 1.5, h - 1.5))
        draw_cells(p, [(fmt_clock(t.ts), 50, False), (f"{t.src} > {t.dst}", 160, False),
                       (t.type.upper(), 72, False), (f"{round(t.confidence * 100)}%", 34, True),
                       (STATUS_TXT.get(t.status, t.status.upper()), 74, True)], h)

    # ------------------------------------------------------------ painting
    def paintEvent(self, _e) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        g = QLinearGradient(0, 0, 0, self.height())
        g.setColorAt(0.0, theme.BG_TOP)
        g.setColorAt(0.5, theme.BG_MID)
        g.setColorAt(1.0, theme.BG_BOTTOM)
        p.fillRect(self.rect(), g)

        s = self.scale_f
        p.translate((self.width() - DESIGN_W * s) / 2, (self.height() - DESIGN_H * s) / 2)
        p.scale(s, s)

        self._paint_rings(p)
        self._paint_frames(p)
        self._paint_header(p)
        self._paint_status(p)
        self._paint_hud_ring(p)

    def _paint_rings(self, p: QPainter) -> None:
        c = QPointF(745, 272)
        ring = QColor("#1b4f8f")
        for r, alpha, width, dash in ((205, 90, 7, [0.2, 1.0]), (178, 56, 2, None),
                                      (160, 76, 10, [3.4, 1.2]), (130, 50, 2, None), (100, 40, 6, None)):
            col = QColor(ring)
            col.setAlpha(alpha)
            pen = QPen(col, width)
            if dash:
                pen.setDashPattern(dash)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(c, r, r)

    def _paint_frames(self, p: QPainter) -> None:
        for frame, tab, fill in ((LEFT_FRAME, LEFT_TAB, theme.PANEL_LEFT), (RIGHT_FRAME, RIGHT_TAB, theme.PANEL_RIGHT)):
            path = poly(frame)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(fill)
            p.drawPath(path)
            p.setBrush(theme.TAB_FILL)
            p.drawPath(poly(tab))
            glow = QColor(theme.CYAN)
            glow.setAlpha(64)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(glow, 5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            p.drawPath(path)
            p.setPen(QPen(theme.CYAN, 1.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            p.drawPath(path)
        # control bar
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(theme.BAR_BG)
        p.drawPath(poly(BAR_FRAME))
        edge = QPainterPath()
        edge.moveTo(925, 320)
        edge.lineTo(940, 334)
        edge.lineTo(940, 378)
        glow = QColor(theme.CYAN)
        glow.setAlpha(77)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(glow, 4))
        p.drawPath(edge)
        p.setPen(QPen(theme.CYAN, 1.2))
        p.drawPath(edge)

    def _paint_header(self, p: QPainter) -> None:
        tf = QFontTitle()
        title = QRectF(328, 14, 280, 52)
        glow = QColor(120, 200, 255, 50)
        p.setFont(tf)
        for dx, dy in ((-1, 0), (1, 0), (0, -1), (0, 1)):
            p.setPen(glow)
            p.drawText(title.translated(dx + 4, dy), AL.AlignCenter, "NETSAFE")
        p.setPen(QColor("#ffffff"))
        p.drawText(title.translated(4, 0), AL.AlignCenter, "NETSAFE")

        p.setFont(mono(16, 1))
        p.setPen(theme.TEXT)
        p.drawText(QRectF(40, 57, 250, 18), AL.AlignLeft | AL.AlignVCenter, "Packets Relay")
        p.setFont(mono(18, 1.5))
        p.drawText(QRectF(487, 71, 250, 20), AL.AlignLeft | AL.AlignVCenter, "Threats")

    def _paint_status(self, p: QPainter) -> None:
        """Backend indicator (top right, left of the gear) and the latest notice (bottom left)."""
        c = self.c
        if not c.backend:
            dot, line1 = theme.TEXT_DIM, "DEMO MODE"
            line2 = "SIMULATED TRAFFIC"
        elif c.online:
            dot, line1 = theme.OK, "BACKEND ONLINE"
            st = getattr(c.source, "backend_state", {}) or {}
            if st.get("state") in ("running", "paused"):
                mode = "ENFORCE" if st.get("enforcing") else "MONITOR"
                line2 = f"{mode} | {str(st.get('source', '')).upper()}"
                line2 += " | MLP" if st.get("model_loaded") else ""
            else:
                line2 = "IDLE"
        else:
            dot, line1, line2 = theme.DANGER, "BACKEND OFFLINE", "START: python -m backend"
        x, y = 650, 22
        glow = QColor(dot)
        glow.setAlpha(70)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(glow)
        p.drawEllipse(QPointF(x, y + 7), 7, 7)
        p.setBrush(dot)
        p.drawEllipse(QPointF(x, y + 7), 3.5, 3.5)
        p.setFont(mono(12, 1.5))
        p.setPen(theme.TEXT)
        p.drawText(QRectF(x + 14, y, 225, 16), AL.AlignLeft | AL.AlignVCenter, line1)
        p.setFont(mono(10, 1))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(x + 14, y + 17, 225, 14), AL.AlignLeft | AL.AlignVCenter, line2)

        text, error, at = self._notice
        if text and time.time() - at < NOTICE_SECONDS:
            p.setFont(mono(11, 0.5))
            fm_text = p.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, 580)
            p.setPen(theme.DANGER if error else theme.OK)
            p.drawText(QRectF(24, 446, 590, 22), AL.AlignLeft | AL.AlignVCenter, fm_text)

    def _paint_hud_ring(self, p: QPainter) -> None:
        c = RING_CENTER
        p.save()
        p.translate(c)
        # rotating tick ring
        p.save()
        p.rotate(self._angle_outer)
        p.setPen(QPen(QColor(30, 160, 224, 215), 1.2))
        for i in range(90):
            a = i / 90 * 2 * math.pi
            r1 = 61 if i % 5 == 0 else 63
            p.drawLine(QPointF(r1 * math.cos(a), r1 * math.sin(a)), QPointF(69 * math.cos(a), 69 * math.sin(a)))
        p.restore()
        # static discs and crosshair
        p.setBrush(QColor("#05192f"))
        p.setPen(QPen(QColor("#0d6fb8"), 8))
        p.drawEllipse(QPointF(0, 0), 56, 56)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor("#13b5ff"), 2))
        p.drawEllipse(QPointF(0, 0), 51.5, 51.5)
        p.setPen(QPen(QColor(19, 181, 255, 90), 1))
        p.drawEllipse(QPointF(0, 0), 60, 60)
        p.setBrush(QColor("#050e1a"))
        p.setPen(QPen(QColor("#0a4a80"), 3))
        p.drawEllipse(QPointF(0, 0), 44, 44)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(18, 182, 255, 140), 1))
        p.drawEllipse(QPointF(0, 0), 40, 40)
        p.setPen(QPen(QColor("#12b6ff"), 2))
        for a, b in (((-36, 0), (-8, 0)), ((8, 0), (36, 0)), ((0, -36), (0, -8)), ((0, 8), (0, 36))):
            p.drawLine(QPointF(*a), QPointF(*b))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#12b6ff"))
        p.drawEllipse(QPointF(0, 0), 3, 3)
        # rotating inner arcs
        p.rotate(self._angle_inner)
        p.setBrush(Qt.BrushStyle.NoBrush)
        for r, start, span, width, col in ((31, -60, 120, 3.5, "#19c6ff"), (31, 120, 120, 3.5, "#19c6ff"),
                                           (25, 20, 50, 2, "#4fe0ff"), (25, 200, 50, 2, "#4fe0ff")):
            pen = QPen(QColor(col), width)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            # Qt angles: counter-clockwise, 1/16 degree
            p.drawArc(QRectF(-r, -r, 2 * r, 2 * r), int(-start * 16), int(-span * 16))
        p.restore()


def QFontTitle():
    from PySide6.QtGui import QFont
    f = QFont(theme.FONT_TITLE)
    f.setPixelSize(31)
    f.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 9)
    return f
