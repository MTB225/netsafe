"""Colours, fonts and design-canvas size taken from the NetSafe UI prototype."""
import os

from PySide6.QtGui import QColor, QFontDatabase

DESIGN_W = 984
DESIGN_H = 480


def rgba(hex_or_rgb, alpha=255) -> QColor:
    c = QColor(hex_or_rgb)
    c.setAlpha(alpha)
    return c


BG_TOP = QColor("#000000")
BG_MID = QColor("#040b17")
BG_BOTTOM = QColor("#0b1d38")

CYAN = QColor("#19d3e6")
ACCENT = QColor("#12b6ff")
PANEL_LEFT = QColor(5, 9, 17, 240)
PANEL_RIGHT = QColor(4, 8, 16, 128)
TAB_FILL = QColor(0, 0, 0, 235)
BAR_BG = QColor("#03060c")

TEXT = QColor("#f1f6f8")
TEXT_DIM = QColor("#8fa7b3")
SUBTITLE = QColor("#27495a")

TEAL = QColor("#0a9a9d")
TEAL_EDGE = QColor("#35d9d9")
TEAL_TEXT = QColor("#c5f6f6")

ROW_NORMAL = QColor("#4d5055")
ROW_INFO = QColor("#3b4c10")
ROW_WARN = QColor("#4d4212")
ROW_THREAT = QColor("#4f171b")
ROW_QUARANTINE = QColor("#4a2f12")
ROW_ALLOWED = QColor("#27343a")

BTN_TOP = QColor("#3d3d3d")
BTN_BOTTOM = QColor("#222222")
BTN_EDGE = QColor("#4a4a4a")

DANGER = QColor("#ff4d5a")
OK = QColor("#5be37a")

FONT_TITLE = "Orbitron"
FONT_MONO = "Share Tech Mono"


def load_fonts(font_dir: str) -> None:
    """Register the bundled fonts (Orbitron + Share Tech Mono)."""
    global FONT_TITLE, FONT_MONO
    for file, kind in (("Orbitron_400Regular.ttf", "title"), ("ShareTechMono_400Regular.ttf", "mono")):
        fid = QFontDatabase.addApplicationFont(os.path.join(font_dir, file))
        families = QFontDatabase.applicationFontFamilies(fid) if fid >= 0 else []
        if families:
            if kind == "title":
                FONT_TITLE = families[0]
            else:
                FONT_MONO = families[0]
        else:
            fallback = "Consolas" if os.name == "nt" else "Menlo"
            if kind == "title":
                FONT_TITLE = fallback
            else:
                FONT_MONO = fallback
