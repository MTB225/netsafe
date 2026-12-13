"""Adapter picker on the main screen: which network adapter the live capture listens on.

The choice is saved in the backend settings ("interface"), so it is remembered between runs and is
the same value the Settings dialog shows. It applies at the next Start, so the picker is locked while
a capture is running or paused.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from PySide6.QtCore import QPoint, QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QPen, QPolygonF
from PySide6.QtWidgets import QAbstractButton, QMenu

from . import theme
from .format import ADAPTER_KIND, adapter_label
from .widgets import mono, new_painter

AL = Qt.AlignmentFlag
REFRESH = "\x00refresh"
_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="netsafe-adapters")


def effective_source(settings: dict) -> str:
    src = settings.get("source", "auto")
    if src == "auto":
        return "divert" if settings.get("mode") == "enforce" else "scapy"
    return src


class AdapterPicker(QAbstractButton):
    def __init__(self, controller, parent=None) -> None:
        super().__init__(parent)
        self.c = controller
        self.ui_scale = 1.0
        self.ifaces: list[dict] = []
        self.settings: dict = {}
        self.loaded = False
        self._job = None
        self._menu_after = False
        self._was_online = None
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.clicked.connect(self._open)
        self._poll = QTimer(self)
        self._poll.setInterval(100)
        self._poll.timeout.connect(self._check)
        controller.state_changed.connect(self._on_state)
        self._on_state()

    def set_scale(self, s: float) -> None:
        self.ui_scale = s
        self.update()

    # ---- data
    @property
    def current(self) -> str:
        return self.settings.get("interface", "") or ""

    def reload(self, refresh: bool = False, open_menu: bool = False) -> None:
        """Read the saved choice and the adapter list from the backend, off the UI thread
        (scapy can take a few seconds the first time)."""
        if not (self.c.backend and self.c.online) or self._job is not None:
            return
        src = self.c.source
        self._job = _pool.submit(lambda: (src.get_settings(), src.interfaces(refresh)))
        self._menu_after = open_menu
        self._poll.start()
        self.update()

    def _check(self) -> None:
        job = self._job
        if job is None or not job.done():
            return
        self._job = None
        self._poll.stop()
        try:
            self.settings, ifaces = job.result()
            self.ifaces = list(ifaces or [])
            self.loaded = True
        except Exception as e:
            self.c.notice.emit(f"Could not list the network adapters: {e}", True)
            self.update()
            return
        self.update()
        if self._menu_after:
            self._menu_after = False
            self._show_menu()

    def _on_state(self) -> None:
        on = self.c.backend and self.c.online
        self.setVisible(self.c.backend)
        stopped = self.c.capture == "stopped" and not self.c.starting
        self.setEnabled(bool(on and stopped))
        self.setToolTip("Network adapter the live capture listens on" if stopped
                        else "Stop the capture to change the adapter")
        if on and not self._was_online:
            self.reload()
        self._was_online = on
        self.update()

    # ---- menu
    def _open(self) -> None:
        if not self.loaded:
            self.reload(open_menu=True)
        else:
            self._show_menu()

    def _show_menu(self) -> None:
        menu = QMenu(self)
        f = theme.FONT_MONO
        menu.setStyleSheet(
            f"QMenu {{ background: #03060c; color: #f1f6f8; border: 1px solid #19d3e6; padding: 4px;"
            f" font-family: '{f}'; font-size: 13px; }}"
            "QMenu::item { padding: 5px 22px 5px 24px; }"
            "QMenu::item:selected { background: #0a4a80; }"
            "QMenu::item:disabled { color: #8fa7b3; }"
            "QMenu::separator { height: 1px; background: #27495a; margin: 4px 8px; }")
        cur = self.current

        def add(text: str, name: str, tip: str = "") -> None:
            a = menu.addAction(text)
            a.setCheckable(True)
            a.setChecked(name == cur)
            a.setData(name)
            if tip:
                a.setToolTip(tip)

        add("Default adapter (Npcap's default)", "")
        names = set()
        for i in self.ifaces:
            kind = ADAPTER_KIND.get(i.get("kind", ""), "")
            add(f"{adapter_label(i)}" + (f"   [{kind}]" if kind else ""), i["name"], i.get("description", ""))
            names.add(i["name"])
        if cur and cur not in names:
            add(f"{cur}   (not found now)", cur)
        if not self.ifaces:
            menu.addAction("No adapters found: install Npcap, run as administrator").setEnabled(False)
        menu.setToolTipsVisible(True)
        menu.addSeparator()
        menu.addAction("Refresh list (after starting WSL or a VM)").setData(REFRESH)
        s = self.ui_scale
        chosen = menu.exec(self.mapToGlobal(QPoint(0, round(self.height() + 2 * s))))
        name = chosen.data() if chosen is not None else None
        if name == REFRESH:
            self.reload(refresh=True, open_menu=True)
        elif isinstance(name, str) and name != cur:
            self._choose(name)

    def _choose(self, name: str) -> None:
        try:
            r = self.c.source.put_settings({"interface": name})
        except Exception as e:
            self.c.notice.emit(f"Adapter not saved: {e}", True)
            return
        self.settings = {**self.settings, **{k: v for k, v in r.items() if k != "restart_required"}}
        label = adapter_label(next((i for i in self.ifaces if i["name"] == name), None))
        src = effective_source(self.settings)
        if src == "scapy":
            self.c.notice.emit(f"Capture adapter: {label}. Press START to capture on it.", False)
        else:
            self.c.notice.emit(f"Capture adapter saved ({label}), but the {src} source ignores it: "
                               f"pick SCAPY or AUTO + MONITOR in Settings.", True)
        self.update()

    # ---- painting
    def paintEvent(self, _e) -> None:
        s = self.ui_scale
        p = new_painter(self, s)
        w, h = self.width() / s, self.height() / s
        enabled = self.isEnabled()
        p.setOpacity(1.0 if enabled else 0.45)
        hover = self.underMouse() and enabled
        edge = QColor(theme.CYAN)
        edge.setAlpha(200 if hover else 110)
        p.setPen(QPen(edge, 1))
        p.setBrush(QColor("#071425") if hover else theme.BAR_BG)
        p.drawRect(QRectF(0.5, 0.5, w - 1, h - 1))

        p.setFont(mono(10, 1.5))
        p.setPen(theme.TEXT_DIM)
        p.drawText(QRectF(8, 0, 70, h), AL.AlignLeft | AL.AlignVCenter, "ADAPTER")

        if not self.c.online:
            value, col = "backend offline", theme.TEXT_DIM
        elif not self.loaded:
            value, col = "loading...", theme.TEXT_DIM
        else:
            iface = next((i for i in self.ifaces if i["name"] == self.current), None)
            if self.current and iface is None:
                value, col = f"{self.current} (not found)", theme.DANGER
            else:
                value, col = adapter_label(iface), theme.TEXT
            src = effective_source(self.settings)
            if src != "scapy":
                value, col = f"{value}  (unused: {src.upper()})", theme.TEXT_DIM
        p.setFont(mono(12, 0.5))
        p.setPen(col)
        text = p.fontMetrics().elidedText(value, Qt.TextElideMode.ElideRight, int(w - 92))
        p.drawText(QRectF(70, 0, w - 92, h), AL.AlignLeft | AL.AlignVCenter, text)

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(theme.CYAN)
        cx, cy = w - 12, h / 2
        p.drawPolygon(QPolygonF([QPointF(cx - 4, cy - 2), QPointF(cx + 4, cy - 2), QPointF(cx, cy + 3)]))
        p.end()
