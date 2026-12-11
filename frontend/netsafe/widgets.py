"""Reusable custom-painted widgets. Everything is drawn in 'design units' and
scaled with `ui_scale`, so the main window looks identical at any size."""
from __future__ import annotations

import math
from typing import Callable, List, Optional

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (QColor, QFont, QFontMetricsF, QLinearGradient, QPainter,
                           QPainterPath, QPen, QPolygonF)
from PySide6.QtWidgets import QAbstractButton, QDialog, QLineEdit, QWidget

from . import theme


def mono(px: int, spacing: float = 0.0, italic: bool = False) -> QFont:
    f = QFont(theme.FONT_MONO)
    f.setPixelSize(px)
    f.setItalic(italic)
    if spacing:
        f.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
    return f


def new_painter(w: QWidget, scale: float = 1.0) -> QPainter:
    p = QPainter(w)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
    p.scale(scale, scale)
    return p


def gear_path(cx: float, cy: float, scale: float = 1.0) -> QPainterPath:
    pts = []
    for i in range(8):
        base = i * 45
        for deg, r in ((base - 15, 19), (base - 10, 26), (base + 10, 26), (base + 15, 19)):
            a = math.radians(deg)
            pts.append(QPointF(cx + r * scale * math.cos(a), cy + r * scale * math.sin(a)))
    path = QPainterPath()
    path.setFillRule(Qt.FillRule.OddEvenFill)
    path.addPolygon(QPolygonF(pts))
    path.closeSubpath()
    path.addEllipse(QPointF(cx, cy), 9 * scale, 9 * scale)
    return path


class HudButton(QAbstractButton):
    """kind: 'dark' (brushed metal), 'teal' (transport) or 'gear'.
    icon: None | 'play' | 'pause' | 'stop'."""

    def __init__(self, text: str = "", kind: str = "dark", icon: Optional[str] = None,
                 font_px: int = 12, spacing: float = 2.2, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setText(text)
        self.kind, self.icon, self.font_px, self.spacing = kind, icon, font_px, spacing
        self.ui_scale = 1.0
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    def set_scale(self, s: float) -> None:
        self.ui_scale = s
        self.update()

    def paintEvent(self, _event) -> None:
        s = self.ui_scale
        p = new_painter(self, s)
        w, h = self.width() / s, self.height() / s
        enabled = self.isEnabled()
        p.setOpacity(1.0 if enabled else 0.38)
        down = self.isDown() and enabled
        hover = self.underMouse() and enabled
        if down:
            p.setOpacity(p.opacity() * 0.75)

        if self.kind == "gear":
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor("#f2f2f2") if not hover else QColor("#ffffff"))
            p.drawPath(gear_path(w / 2, h / 2, min(w, h) / 60))
            return

        if self.kind == "teal":
            rect = QRectF(0.75, 0.75, w - 1.5, h - 1.5)
            p.setBrush(theme.TEAL.lighter(112) if hover else theme.TEAL)
            p.setPen(QPen(theme.TEAL_EDGE, 1.5))
            p.drawRect(rect)
            self._draw_icon(p, 7, (h - 26) / 2)
            p.setFont(mono(12, 1.8))
            p.setPen(theme.TEAL_TEXT)
            p.drawText(QRectF(38, 0, w - 38, h), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                       self.text())
            return

        rect = QRectF(0.5, 0.5, w - 1, h - 1)
        g = QLinearGradient(0, 0, 0, h)
        top, bottom = theme.BTN_TOP, theme.BTN_BOTTOM
        if hover:
            top, bottom = top.lighter(125), bottom.lighter(125)
        g.setColorAt(0, top)
        g.setColorAt(1, bottom)
        p.setBrush(g)
        p.setPen(QPen(theme.BTN_EDGE, 1))
        p.drawRoundedRect(rect, 2, 2)
        p.setFont(mono(self.font_px, self.spacing))
        p.setPen(QColor("#d8e4e8"))
        p.drawText(QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter, self.text())

    def _draw_icon(self, p: QPainter, x: float, y: float) -> None:
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#ffffff"))
        if self.icon == "play":
            p.drawPolygon(QPolygonF([QPointF(x + 3, y + 2), QPointF(x + 24, y + 13), QPointF(x + 3, y + 24)]))
        elif self.icon == "pause":
            p.drawRect(QRectF(x + 4, y + 2, 7, 22))
            p.drawRect(QRectF(x + 15, y + 2, 7, 22))
        elif self.icon == "stop":
            p.drawRect(QRectF(x + 2, y + 2, 22, 22))


class RowList(QWidget):
    """A custom, scrollable list of colour-coded rows (newest first).

    * mouse wheel / trackpad scrolls
    * when new rows are prepended while the user has scrolled down, the view
      stays on the rows they were reading
    """
    clicked = Signal(object)

    def __init__(self, pitch: int, row_h: int, paint_row: Callable, empty_text: Callable[[], str],
                 parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.pitch, self.row_h = pitch, row_h
        self._paint_row, self._empty_text = paint_row, empty_text
        self.items: list = []
        self.offset = 0.0
        self.ui_scale = 1.0
        self.hover = -1
        self.setMouseTracking(True)

    def set_scale(self, s: float) -> None:
        self.ui_scale = s
        self.update()

    def set_items(self, items: list, added: int = 0) -> None:
        if added and self.offset > 0.5:
            self.offset += added * self.pitch
        self.items = items
        self._clamp()
        self.update()

    def _view_h(self) -> float:
        return self.height() / self.ui_scale

    def _max_offset(self) -> float:
        return max(0.0, len(self.items) * self.pitch - self._view_h())

    def _clamp(self) -> None:
        self.offset = min(self._max_offset(), max(0.0, self.offset))

    def _index_at(self, y_px: float) -> int:
        y = y_px / self.ui_scale + self.offset
        idx = int(y // self.pitch)
        if idx < 0 or idx >= len(self.items) or (y - idx * self.pitch) > self.row_h:
            return -1
        return idx

    def wheelEvent(self, e) -> None:
        pd = e.pixelDelta()
        dy = pd.y() if not pd.isNull() else e.angleDelta().y() / 120.0 * self.pitch * 1.5 * self.ui_scale
        self.offset -= dy / self.ui_scale
        self._clamp()
        self.update()
        e.accept()

    def mouseMoveEvent(self, e) -> None:
        idx = self._index_at(e.position().y())
        if idx != self.hover:
            self.hover = idx
            self.setCursor(Qt.CursorShape.PointingHandCursor if idx >= 0 else Qt.CursorShape.ArrowCursor)
            self.update()

    def leaveEvent(self, _e) -> None:
        self.hover = -1
        self.update()

    def mouseReleaseEvent(self, e) -> None:
        if e.button() == Qt.MouseButton.LeftButton:
            idx = self._index_at(e.position().y())
            if idx >= 0:
                self.clicked.emit(self.items[idx])

    def paintEvent(self, _e) -> None:
        s = self.ui_scale
        p = new_painter(self, s)
        w, h = self.width() / s, self.height() / s
        p.setClipRect(QRectF(0, 0, w, h))
        if not self.items:
            p.setFont(mono(12, 1))
            p.setPen(theme.TEXT_DIM)
            p.drawText(QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap,
                       self._empty_text())
            return
        first = int(self.offset // self.pitch)
        i = first
        while i < len(self.items):
            y = i * self.pitch - self.offset
            if y > h:
                break
            p.save()
            p.translate(0, y)
            self._paint_row(p, self.items[i], w, self.row_h, i == self.hover)
            p.restore()
            i += 1
        # thin scroll indicator
        if self._max_offset() > 0:
            total = len(self.items) * self.pitch
            bar_h = max(18.0, h * h / total)
            bar_y = (h - bar_h) * (self.offset / self._max_offset())
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(25, 211, 230, 110))
            p.drawRect(QRectF(w - 2.5, bar_y, 2.5, bar_h))


def draw_cells(p: QPainter, cells: list, h: float, pad: float = 8) -> None:
    """cells: (text, width, align_right) drawn left to right with 4-unit gaps."""
    p.setFont(mono(10))
    fm = QFontMetricsF(p.font())
    p.setPen(QColor(255, 255, 255, 225))
    x = pad
    for text, width, right in cells:
        shown = fm.elidedText(text, Qt.TextElideMode.ElideRight, width)
        flags = Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if right else Qt.AlignmentFlag.AlignLeft)
        p.drawText(QRectF(x, 0, width, h), flags, shown)
        x += width + 4


class NeonDialog(QDialog):
    """Frameless neon dialog with a chamfered outline, title bar, close button
    and drag-to-move. Subclasses add child widgets / paint their content in
    `paint_content` using dialog coordinates."""

    def __init__(self, title: str, width: int, height: int, parent: QWidget | None = None) -> None:
        super().__init__(parent, Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setModal(True)
        self.title = title
        self.setFixedSize(width, height)
        self._drag: QPointF | None = None
        self.setMouseTracking(True)          # hover cursor on the close button

    def _close_rect(self) -> QRectF:
        return QRectF(self.width() - 46, 10, 28, 28)

    def paint_content(self, p: QPainter) -> None:  # override
        pass

    def paintEvent(self, _e) -> None:
        p = new_painter(self)
        w, h = self.width(), self.height()
        path = QPainterPath()
        path.moveTo(1, 1)
        for x, y in ((w - 21, 1), (w - 1, 21), (w - 1, h - 1), (21, h - 1), (1, h - 21)):
            path.lineTo(x, y)
        path.closeSubpath()
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(4, 9, 18, 250))
        p.drawPath(path)
        glow = QColor(theme.CYAN)
        glow.setAlpha(64)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(glow, 5))
        p.drawPath(path)
        p.setPen(QPen(theme.CYAN, 1.5))
        p.drawPath(path)
        line = QColor(theme.CYAN)
        line.setAlpha(90)
        p.setPen(QPen(line, 1))
        p.drawLine(16, 46, w - 16, 46)
        p.setFont(mono(17, 3))
        p.setPen(theme.TEXT)
        p.drawText(QRectF(20, 8, w - 80, 34), Qt.AlignmentFlag.AlignVCenter, self.title)
        c = self._close_rect().adjusted(7, 7, -7, -7)
        p.setPen(QPen(theme.TEXT, 2))
        p.drawLine(c.topLeft(), c.bottomRight())
        p.drawLine(c.topRight(), c.bottomLeft())
        self.paint_content(p)

    def mousePressEvent(self, e) -> None:
        pos = e.position()
        if self._close_rect().contains(pos):
            self.reject()
        elif pos.y() < 46:
            self._drag = e.globalPosition() - QPointF(self.frameGeometry().topLeft())

    def mouseMoveEvent(self, e) -> None:
        if self._drag is not None:
            self.move((e.globalPosition() - self._drag).toPoint())
            return
        over = self._close_rect().contains(e.position())
        self.setCursor(Qt.CursorShape.PointingHandCursor if over else Qt.CursorShape.ArrowCursor)

    def mouseReleaseEvent(self, _e) -> None:
        self._drag = None


class Stepper(QWidget):
    """Label + value with [-] [+] buttons."""
    decreased = Signal()
    increased = Signal()

    def __init__(self, label: str, width: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.label, self.value = label, ""
        self.setFixedSize(width, 46)
        self.minus = HudButton("-", font_px=16, spacing=0, parent=self)
        self.plus = HudButton("+", font_px=16, spacing=0, parent=self)
        for i, b in enumerate((self.minus, self.plus)):
            b.setGeometry(width - 66 + i * 36, 9, 30, 28)
        self.minus.clicked.connect(self.decreased)
        self.plus.clicked.connect(self.increased)

    def set_state(self, value: str, can_dec: bool, can_inc: bool) -> None:
        self.value = value
        self.minus.setEnabled(can_dec)
        self.plus.setEnabled(can_inc)
        self.update()

    def paintEvent(self, _e) -> None:
        p = new_painter(self)
        p.setFont(mono(10, 1.5))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(0, 4, self.width() - 70, 16), Qt.AlignmentFlag.AlignLeft, self.label)
        p.setFont(mono(17))
        p.setPen(theme.CYAN)
        p.drawText(QRectF(0, 20, self.width() - 70, 24), Qt.AlignmentFlag.AlignLeft, self.value)


class NeonLineEdit(QLineEdit):
    """Single-line text input in the HUD style (dark field, cyan edge, mono font)."""

    def __init__(self, width: int, placeholder: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(width, 28)
        self.setPlaceholderText(placeholder)
        self.setFont(mono(12))
        self.setStyleSheet(
            "QLineEdit { background: rgba(25, 211, 230, 18); color: #f1f6f8;"
            " border: 1px solid rgba(25, 211, 230, 110); padding: 0 8px;"
            " selection-background-color: #0a9a9d; }"
            "QLineEdit:focus { border: 1px solid #19d3e6; }"
            "QLineEdit:disabled { color: #8fa7b3; border-color: rgba(143, 167, 179, 60); }")
