"""Custom frameless-window title bar.

A native Windows title bar reads as "generic desktop app"; every commercial
security console (CrowdStrike Falcon, SentinelOne, Splunk desktop) ships its
own chrome instead. This widget replaces the OS title bar with a slim, dark
bar carrying the brand mark and window controls — drag-to-move and
double-click-to-maximize are wired through QWindow.startSystemMove(), which
keeps native Aero-snap behaviour.
"""
import math

from PySide6.QtCore import Qt, Signal, QSize, QPropertyAnimation, QEasingCurve, Property, QRectF, QPointF
from PySide6.QtWidgets import QWidget, QHBoxLayout, QLabel, QPushButton
from PySide6.QtGui import QPixmap, QPainter, QColor, QPen, QBrush

from frontend.components import icons
from frontend.themes.palette import DARK, LIGHT, get_theme_manager

BAR_HEIGHT = 36


def _lerp_color(c1: QColor, c2: QColor, t: float) -> QColor:
    return QColor(
        int(c1.red() + (c2.red() - c1.red()) * t),
        int(c1.green() + (c2.green() - c1.green()) * t),
        int(c1.blue() + (c2.blue() - c1.blue()) * t),
    )


class ThemeToggleSwitch(QWidget):
    """Pill-shaped Dark/Light switch. The knob slides, the track washes
    through each theme's own colours as it travels, and a hand-painted
    moon/sun crossfades on the knob — a real animated transition rather
    than an instant swap, per the user's ask.
    """
    W, H = 52, 26

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(self.W, self.H)
        self.setCursor(Qt.PointingHandCursor)
        self._tm = get_theme_manager()
        self._t = 0.0 if self._tm.is_dark() else 1.0

        self._anim = QPropertyAnimation(self, b"t", self)
        self._anim.setDuration(420)
        self._anim.setEasingCurve(QEasingCurve.InOutCubic)

        self._tm.changed.connect(self._on_theme_changed)
        self._update_tooltip()

    def _update_tooltip(self):
        self.setToolTip("Switch to Light Mode" if self._tm.is_dark() else "Switch to Dark Mode")

    def _get_t(self):
        return self._t

    def _set_t(self, v):
        self._t = float(v)
        self.update()

    t = Property(float, _get_t, _set_t)

    def _on_theme_changed(self):
        target = 0.0 if self._tm.is_dark() else 1.0
        self._anim.stop()
        self._anim.setStartValue(self._t)
        self._anim.setEndValue(target)
        self._anim.start()
        self._update_tooltip()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._tm.toggle()
            event.accept()
            return
        super().mousePressEvent(event)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        t = self._t
        w, h = self.width(), self.height()
        r = h / 2.0

        track_color = _lerp_color(QColor(DARK["bg_elevated"]), QColor(LIGHT["accent"]), t)
        border_color = _lerp_color(QColor(DARK["border"]), QColor(LIGHT["accent_alt"]), t)

        p.setPen(Qt.NoPen)
        p.setBrush(QBrush(track_color))
        p.drawRoundedRect(QRectF(0, 0, w, h), r, r)
        p.setPen(QPen(border_color, 1))
        p.setBrush(Qt.NoBrush)
        p.drawRoundedRect(QRectF(0.5, 0.5, w - 1, h - 1), r, r)

        # ambient stars — dark-mode-only track decoration, fade out early
        # in the transition so the sliding knob visibly "erases" them.
        star_alpha = max(0.0, 1.0 - t * 1.6)
        if star_alpha > 0.02:
            c = QColor(255, 255, 255); c.setAlphaF(0.85 * star_alpha)
            p.setPen(Qt.NoPen); p.setBrush(c)
            for sx, sy, sr in ((w - 11, 7, 1.1), (w - 7, 14, 0.9), (w - 15, 16, 0.7)):
                p.drawEllipse(QPointF(sx, sy), sr, sr)

        # knob
        knob_d = h - 4
        knob_x = 2 + (w - h) * t
        knob_center = QPointF(knob_x + knob_d / 2, 2 + knob_d / 2)

        shadow = QColor(0, 0, 0, 70)
        p.setPen(Qt.NoPen); p.setBrush(shadow)
        p.drawEllipse(QPointF(knob_center.x(), knob_center.y() + 1), knob_d / 2, knob_d / 2)

        knob_color = _lerp_color(QColor("#E8EEF5"), QColor("#FFFFFF"), t)
        p.setBrush(QBrush(knob_color))
        p.drawEllipse(knob_center, knob_d / 2, knob_d / 2)

        # moon craters + crescent shadow, fading out as the knob "becomes" the sun
        moon_alpha = max(0.0, 1.0 - t * 1.4)
        if moon_alpha > 0.02:
            crater_c = QColor(track_color); crater_c.setAlphaF(0.55 * moon_alpha)
            p.setPen(Qt.NoPen); p.setBrush(crater_c)
            p.drawEllipse(QPointF(knob_center.x() - 2.6, knob_center.y() - 1.6), 2.0, 2.0)
            p.drawEllipse(QPointF(knob_center.x() + 1.7, knob_center.y() + 2.1), 1.2, 1.2)
            crescent = QColor(track_color); crescent.setAlphaF(0.9 * moon_alpha)
            p.setBrush(crescent)
            p.drawEllipse(QPointF(knob_center.x() + knob_d * 0.30, knob_center.y() - knob_d * 0.12),
                          knob_d * 0.42, knob_d * 0.42)

        # sun rays radiating from the knob, fading in as it "becomes" the
        # sun — rays pointing off the widget edge are simply clipped, no
        # explicit bounds check needed.
        ray_alpha = max(0.0, (t - 0.35) / 0.65)
        if ray_alpha > 0.02:
            pen = QPen(QColor(int(255), int(210), int(90), int(215 * ray_alpha)), 1.4)
            p.setPen(pen)
            spin = t * 50
            for i in range(8):
                ang = math.radians(i * 45 + spin)
                x1 = knob_center.x() + (knob_d / 2 + 1) * math.cos(ang)
                y1 = knob_center.y() + (knob_d / 2 + 1) * math.sin(ang)
                x2 = knob_center.x() + (knob_d / 2 + 4) * math.cos(ang)
                y2 = knob_center.y() + (knob_d / 2 + 4) * math.sin(ang)
                p.drawLine(QPointF(x1, y1), QPointF(x2, y2))
        p.end()


class _CapButton(QPushButton):
    """A window-control button (min/max/close) — flat, icon-only, hover tint."""

    def __init__(self, icon_name: str, is_close: bool = False, parent=None):
        super().__init__(parent)
        self._icon_name = icon_name
        self._is_close = is_close
        self.setFixedSize(46, BAR_HEIGHT)
        self.setCursor(Qt.PointingHandCursor)
        self.setIconSize(QSize(11, 11))
        self.setFlat(True)
        self.retheme()

    def set_icon_name(self, name: str):
        self._icon_name = name
        self.retheme()

    def retheme(self):
        tm = get_theme_manager()
        p = tm.pal()
        self.setIcon(icons.icon(self._icon_name, p["text_muted"]))
        if self._is_close:
            hover_bg = p["accent_danger"]
            hover_fg = "#FFFFFF"
        else:
            overlay = "255,255,255" if tm.is_dark() else "0,0,0"
            hover_bg = f"rgba({overlay},0.08)"
            hover_fg = p["text_heading"]
        self.setStyleSheet(
            "QPushButton{background:transparent;border:none;border-radius:0;}"
            f"QPushButton:hover{{background:{hover_bg};}}"
        )
        self._hover_fg = hover_fg


class TitleBar(QWidget):
    minimize_clicked = Signal()
    maximize_clicked = Signal()
    close_clicked = Signal()

    def __init__(self, title: str, icon_path: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("titleBar")
        self.setFixedHeight(BAR_HEIGHT)

        ly = QHBoxLayout(self)
        ly.setContentsMargins(12, 0, 0, 0)
        ly.setSpacing(8)

        icon_lbl = QLabel()
        icon_lbl.setStyleSheet("background:transparent;")
        if icon_path:
            pm = QPixmap(icon_path)
            if not pm.isNull():
                icon_lbl.setPixmap(pm.scaled(16, 16, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        ly.addWidget(icon_lbl)

        self._title_lbl = QLabel(title)
        self._title_lbl.setStyleSheet("font-size:11px;font-weight:600;background:transparent;letter-spacing:0.4px;")
        ly.addWidget(self._title_lbl)

        ly.addStretch()

        self.theme_toggle = ThemeToggleSwitch()
        ly.addWidget(self.theme_toggle)

        self._sep = QLabel(); self._sep.setFixedSize(1, 16)
        ly.addSpacing(4)
        ly.addWidget(self._sep)

        self._min_btn = _CapButton('minimize')
        self._min_btn.clicked.connect(self.minimize_clicked.emit)
        ly.addWidget(self._min_btn)

        self._max_btn = _CapButton('maximize')
        self._max_btn.clicked.connect(self.maximize_clicked.emit)
        ly.addWidget(self._max_btn)

        self._close_btn = _CapButton('close', is_close=True)
        self._close_btn.clicked.connect(self.close_clicked.emit)
        ly.addWidget(self._close_btn)

        self._tm = get_theme_manager()
        self._apply_theme()
        self._tm.changed.connect(self._apply_theme)

    def _apply_theme(self):
        p = self._tm.pal()
        self.setStyleSheet(
            "QWidget#titleBar{background:%s;border-bottom:1px solid %s;}" % (p["sidebar_bg"], p["border"]))
        self._title_lbl.setStyleSheet(
            "color:%s;font-size:11px;font-weight:600;background:transparent;letter-spacing:0.4px;" % p["text_muted"])
        self._sep.setStyleSheet("background:%s;" % p["border"])
        for btn in (self._min_btn, self._max_btn, self._close_btn):
            btn.retheme()

    def set_maximized(self, maximized: bool):
        self._max_btn.set_icon_name('restore' if maximized else 'maximize')
        self._max_btn.setToolTip("Restore" if maximized else "Maximize")

    # ─── native move/maximize plumbing ──────────────────────────────────
    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            wh = self.window().windowHandle()
            if wh is not None:
                wh.startSystemMove()
                event.accept()
                return
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.maximize_clicked.emit()
            event.accept()
            return
        super().mouseDoubleClickEvent(event)


class ResizeGrip(QWidget):
    """A thin, invisible edge/corner strip that hands off to the native
    resize loop via QWindow.startSystemResize — avoids reimplementing
    hit-testing/cursor tracking by hand."""

    def __init__(self, edges: Qt.Edges, cursor: Qt.CursorShape, parent=None):
        super().__init__(parent)
        self._edges = edges
        self.setCursor(cursor)
        self.setStyleSheet("background:transparent;")

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            wh = self.window().windowHandle()
            if wh is not None:
                wh.startSystemResize(self._edges)
                event.accept()
                return
        super().mousePressEvent(event)
