"""Left-rail navigation — the premium SOC-console nav pattern (CrowdStrike,
Splunk, Wazuh, Datadog all use a collapsible left sidebar, not a horizontal
tab strip). Replaces the old top NavigationBar so the header row reads as
one continuous piece of chrome instead of two stacked bars fighting for
vertical space.
"""
import os

from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                                QPushButton, QFrame, QButtonGroup,
                                QGraphicsDropShadowEffect, QSizePolicy)
from PySide6.QtCore import Signal, Qt, QPropertyAnimation, QEasingCurve
from PySide6.QtGui import QPixmap, QColor

from frontend.components import icons
from frontend.components.widgets import PulsingDot, register_themed
from frontend.themes.palette import get_theme_manager

ASSET_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "assets"))
NAV_LOGO_PATH = os.path.join(ASSET_DIR, "nhids_header_logo.png")

EXPANDED_W = 232
COLLAPSED_W = 72

_tm = get_theme_manager()

# Live module colours — see widgets.py's identical pattern for why plain
# reassignment (not default-parameter capture) keeps every reader current.
ACTIVE_COLOR = ""
INACTIVE_COLOR = ""
BADGE_COLOR = ""


def _rgba(hex_color: str, alpha: float) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def _sidebar_palette() -> dict:
    p = _tm.pal()
    overlay = "255,255,255" if _tm.is_dark() else "0,0,0"
    return dict(
        bg=p["sidebar_bg"], border=p["border"],
        item_hover=f"rgba({overlay},0.05)",
        item_active_bg=_rgba(p["accent"], 0.10),
        text=p["text_heading"], muted=p["text_muted"],
        footer_bg=p["sidebar_footer_bg"],
    )


def _sync_module_colors():
    global ACTIVE_COLOR, INACTIVE_COLOR, BADGE_COLOR
    p = _tm.pal()
    ACTIVE_COLOR = p["accent"]
    INACTIVE_COLOR = p["text_muted"]
    BADGE_COLOR = p["accent_danger"]


_sync_module_colors()

DEFAULT_NAV = [
    ("dashboard",  "Dashboard",   "dashboard"),
    ("capture",    "Capture",     "capture"),
    ("inspector",  "Inspector",   "inspector"),
    ("flow",       "Flow",        "flow"),
    ("pcap",       "PCAP",        "pcap"),
    ("host",       "Host Monitor","host"),
    ("detections", "Detections",  "detections"),
    ("alerts",     "Alerts",      "alerts"),
    ("reports",    "Reports",     "reports"),
]


class NavRailButton(QPushButton):
    """One row: [accent bar][icon][label][badge]. Collapses to icon-only."""

    def __init__(self, page_id, label, icon_name, parent=None):
        super().__init__(parent)
        self.page_id = page_id
        self.label_text = label
        self._icon_name = icon_name
        self._collapsed = False
        self._active = False
        self._pal = _sidebar_palette()
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedHeight(44)
        self.setFlat(True)
        self.setStyleSheet("QPushButton{border:none;background:transparent;text-align:left;}")

        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 10, 0)
        outer.setSpacing(0)

        self._accent = QFrame()
        self._accent.setFixedWidth(3)
        self._accent.setStyleSheet("background:transparent;border-radius:0;")
        outer.addWidget(self._accent)

        icon_wrap = QWidget()
        icon_wrap.setFixedWidth(56)
        iw_ly = QHBoxLayout(icon_wrap)
        iw_ly.setContentsMargins(0, 0, 0, 0)
        iw_ly.setAlignment(Qt.AlignCenter)
        self._icon = QLabel()
        self._icon.setAlignment(Qt.AlignCenter)
        self._icon.setStyleSheet("background:transparent;")
        iw_ly.addWidget(self._icon)
        outer.addWidget(icon_wrap)

        self._text = QLabel(label)
        self._text.setStyleSheet("background:transparent;font-size:12px;font-weight:600;")
        outer.addWidget(self._text, 1)

        self._badge = QLabel("")
        self._badge.setAlignment(Qt.AlignCenter)
        self._badge.setFixedSize(20, 16)
        self._badge.hide()
        outer.addWidget(self._badge)

        # Collapsed rails have no room for the count pill — a plain dot on
        # the icon still tells the analyst "something needs attention"
        # instead of the badge just silently vanishing when collapsed.
        self._collapsed_dot = QLabel(self)
        self._collapsed_dot.setFixedSize(8, 8)
        self._collapsed_dot.move(38, 6)
        self._collapsed_dot.hide()

        self._pending_badge = 0
        self._restyle_badges()
        self._repaint()
        register_themed(self)

    def retheme(self):
        self._pal = _sidebar_palette()
        self._restyle_badges()
        self._repaint()

    def _restyle_badges(self):
        self._badge.setStyleSheet(
            "QLabel{background:%s;color:white;border-radius:8px;"
            "font-size:9px;font-weight:800;}" % BADGE_COLOR)
        self._collapsed_dot.setStyleSheet(
            "background:%s;border-radius:4px;border:1.5px solid %s;" % (BADGE_COLOR, self._pal["bg"]))

    def set_collapsed(self, collapsed: bool):
        self._collapsed = collapsed
        self._text.setVisible(not collapsed)
        self._badge.setVisible(not collapsed and self._pending_badge > 0)
        self._collapsed_dot.setVisible(collapsed and self._pending_badge > 0)
        self.setToolTip(self.label_text if collapsed else "")

    def set_palette(self, pal: dict):
        self._pal = pal
        self._repaint()

    def set_active(self, active: bool):
        self._active = active
        self.setChecked(active)
        self._repaint()

    def _repaint(self):
        color = ACTIVE_COLOR if self._active else INACTIVE_COLOR
        self._icon.setPixmap(icons.pixmap(self._icon_name, color, 16))
        weight = 700 if self._active else 600
        text_color = self._pal["text"] if self._active else self._pal["muted"]
        self._text.setStyleSheet(
            "background:transparent;font-size:12px;font-weight:%d;color:%s;" % (weight, text_color))
        self._accent.setStyleSheet(
            "background:%s;border-radius:0;" % (ACTIVE_COLOR if self._active else "transparent"))
        bg = self._pal["item_active_bg"] if self._active else "transparent"
        hover = self._pal["item_hover"]
        self.setStyleSheet(
            "QPushButton{border:none;background:%s;text-align:left;border-radius:8px;}"
            "QPushButton:hover{background:%s;}" % (bg, hover if not self._active else bg))

    def set_badge(self, count: int):
        self._pending_badge = count
        if count > 0:
            self._badge.setText(str(min(count, 99)))
            self._badge.setVisible(not self._collapsed)
            self._collapsed_dot.setVisible(self._collapsed)
        else:
            self._badge.hide()
            self._collapsed_dot.hide()


class Sidebar(QWidget):
    """Collapsible left-rail navigation. Public API kept compatible with the
    old NavigationBar (page_changed signal, set_page/set_status/set_badge)."""

    page_changed = Signal(str)

    def __init__(self, nav_items=None, parent=None):
        super().__init__(parent)
        self._nav_items = nav_items or DEFAULT_NAV
        self._buttons = {}
        self._current = self._nav_items[0][0]
        self._collapsed = False
        self._pal = _sidebar_palette()
        self.setObjectName("sidebar")
        self._w_anim = QPropertyAnimation(self, b"minimumWidth", self)
        self._w_anim2 = QPropertyAnimation(self, b"maximumWidth", self)
        for a in (self._w_anim, self._w_anim2):
            a.setDuration(200)
            a.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.setFixedWidth(EXPANDED_W)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Expanding)
        self._setup()
        self._apply_palette()
        register_themed(self)

    def retheme(self):
        _sync_module_colors()
        self._pal = _sidebar_palette()
        self._apply_palette()
        gc = QColor(ACTIVE_COLOR); gc.setAlpha(130)
        self._shield_glow.setColor(gc)
        self._brand_sub.setStyleSheet(
            "font-size:9px;font-weight:700;color:%s;background:transparent;" % ACTIVE_COLOR)
        self._slbl.setStyleSheet(
            "font-size:11px;font-weight:700;color:%s;background:transparent;" % self._status_color)
        self._dot.set_color(self._status_color)

    # ── build ────────────────────────────────────────────────────────────
    def _setup(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # brand lockup
        self._logo_wrap = QFrame()
        self._logo_wrap.setFixedHeight(96)
        ll = QHBoxLayout(self._logo_wrap)
        ll.setContentsMargins(16, 0, 8, 0)
        ll.setSpacing(12)
        shield = QLabel()
        shield.setFixedSize(56, 56)
        shield.setAlignment(Qt.AlignCenter)
        shield.setStyleSheet("background:transparent;")
        nav_logo = QPixmap(NAV_LOGO_PATH)
        if not nav_logo.isNull():
            shield.setPixmap(nav_logo.scaled(56, 56, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        else:
            shield.setPixmap(icons.pixmap('shield', ACTIVE_COLOR, 34))
        glow = QGraphicsDropShadowEffect(shield)
        glow.setOffset(0, 0)
        gc = QColor(ACTIVE_COLOR); gc.setAlpha(130)
        glow.setColor(gc); glow.setBlurRadius(22)
        shield.setGraphicsEffect(glow)
        self._shield = shield
        self._shield_glow = glow
        ll.addWidget(shield)

        tc = QVBoxLayout(); tc.setSpacing(2)
        self._brand_name = QLabel("NHIDS")
        self._brand_name.setStyleSheet(
            "font-size:19px;font-weight:900;letter-spacing:1.5px;background:transparent;"
            "font-family:Consolas,monospace;")
        self._brand_sub = QLabel("Network + Host Security")
        self._brand_sub.setStyleSheet("font-size:9px;font-weight:700;color:%s;background:transparent;" % ACTIVE_COLOR)
        tc.addWidget(self._brand_name); tc.addWidget(self._brand_sub)
        self._brand_col = tc
        brand_holder = QWidget(); brand_holder.setLayout(tc)
        self._brand_holder = brand_holder
        ll.addWidget(brand_holder, 1)
        root.addWidget(self._logo_wrap)

        sep1 = QFrame(); sep1.setFixedHeight(1)
        self._sep1 = sep1
        root.addWidget(sep1)

        # nav items
        nav_col = QWidget()
        nl = QVBoxLayout(nav_col)
        nl.setContentsMargins(10, 12, 10, 12)
        nl.setSpacing(3)
        grp = QButtonGroup(self)
        for page_id, label, icon_name in self._nav_items:
            btn = NavRailButton(page_id, label, icon_name)
            grp.addButton(btn)
            self._buttons[page_id] = btn
            nl.addWidget(btn)
            btn.clicked.connect(lambda checked=False, pid=page_id: self._on_click(pid))
        nl.addStretch()
        if self._current in self._buttons:
            self._buttons[self._current].set_active(True)
        root.addWidget(nav_col, 1)

        sep2 = QFrame(); sep2.setFixedHeight(1)
        self._sep2 = sep2
        root.addWidget(sep2)

        # footer: status pill + collapse toggle
        footer = QFrame()
        footer.setObjectName("sidebarFooter")
        footer.setFixedHeight(56)
        fl = QVBoxLayout(footer)
        fl.setContentsMargins(16, 8, 12, 8)
        fl.setSpacing(2)
        self._footer = footer

        status_row = QHBoxLayout(); status_row.setSpacing(8)
        self._dot = PulsingDot(ACTIVE_COLOR, 5)
        self._slbl = QLabel("Ready")
        self._slbl.setStyleSheet("font-size:11px;font-weight:700;color:%s;background:transparent;" % ACTIVE_COLOR)
        self._status_color = ACTIVE_COLOR
        status_row.addWidget(self._dot)
        status_row.addWidget(self._slbl)
        status_row.addStretch()
        self._toggle_btn = QPushButton()
        self._toggle_btn.setFixedSize(24, 24)
        self._toggle_btn.setCursor(Qt.PointingHandCursor)
        self._toggle_btn.setFlat(True)
        self._toggle_btn.clicked.connect(self.toggle_collapsed)
        status_row.addWidget(self._toggle_btn)
        fl.addLayout(status_row)
        root.addWidget(footer)

        self._status_row_wrap = status_row
        self._refresh_toggle_icon()

    # ── collapse / expand ───────────────────────────────────────────────
    def toggle_collapsed(self):
        self.set_collapsed(not self._collapsed)

    def set_collapsed(self, collapsed: bool):
        if collapsed == self._collapsed:
            return
        self._collapsed = collapsed
        target = COLLAPSED_W if collapsed else EXPANDED_W
        if collapsed:
            # hide text immediately, then shrink the rail
            self._brand_holder.setVisible(False)
            self._slbl.setVisible(False)
            for btn in self._buttons.values():
                btn.set_collapsed(True)
        for a in (self._w_anim, self._w_anim2):
            a.stop()
            a.setStartValue(self.width())
            a.setEndValue(target)
        self._w_anim.start()
        self._w_anim2.start()
        if not collapsed:
            def _reveal():
                self._brand_holder.setVisible(True)
                self._slbl.setVisible(True)
                for btn in self._buttons.values():
                    btn.set_collapsed(False)
            self._w_anim.finished.connect(_reveal)
        self._refresh_toggle_icon()

    def _refresh_toggle_icon(self):
        name = 'chevron_right' if self._collapsed else 'chevron_left'
        self._toggle_btn.setIcon(icons.icon(name, self._pal["muted"]))
        self._toggle_btn.setIconSize(self._toggle_btn.size() * 0.55)

    # ── palette ──────────────────────────────────────────────────────────
    def _apply_palette(self):
        p = self._pal
        self.setStyleSheet(
            "QWidget#sidebar{background:%s;border-right:1px solid %s;}" % (p["bg"], p["border"]))
        self._sep1.setStyleSheet("background:%s;" % p["border"])
        self._sep2.setStyleSheet("background:%s;" % p["border"])
        self._footer.setStyleSheet(
            "QFrame#sidebarFooter{background:%s;border-top:1px solid %s;}" % (p["footer_bg"], p["border"]))
        self._brand_name.setStyleSheet(
            "font-size:19px;font-weight:900;letter-spacing:1.5px;background:transparent;"
            "font-family:Consolas,monospace;color:%s;" % p["text"])
        self._toggle_btn.setStyleSheet(
            "QPushButton{border:none;background:transparent;border-radius:4px;}"
            "QPushButton:hover{background:%s;}" % p["item_hover"])
        for btn in self._buttons.values():
            btn.set_palette(p)
        self._refresh_toggle_icon()

    # ── page switching ──────────────────────────────────────────────────
    def _on_click(self, page_id):
        for pid, btn in self._buttons.items():
            btn.set_active(pid == page_id)
        self._current = page_id
        self.page_changed.emit(page_id)

    def set_page(self, page_id):
        if page_id in self._buttons:
            self._on_click(page_id)

    def set_status(self, text, color: str = None):
        color = color or ACTIVE_COLOR
        self._status_color = color
        self._slbl.setText(text)
        self._slbl.setStyleSheet(f"font-size:11px;font-weight:700;color:{color};background:transparent;")
        self._dot.set_color(color)

    def set_badge(self, page_id, count):
        if page_id in self._buttons:
            self._buttons[page_id].set_badge(count)
