"""Reusable UI components for the NHIDS dashboard.

Includes the shared colour palette, monospace-font helper, severity/type
badges, animated stat cards, a fixed real-time sparkline, a custom-painted
risk gauge, and a donut chart for attack distribution.
"""
from PySide6.QtWidgets import (QFrame, QLabel, QHBoxLayout, QVBoxLayout,
                                QWidget, QGraphicsDropShadowEffect, QSizePolicy,
                                QPushButton, QButtonGroup)
from PySide6.QtCore import (Qt, QPropertyAnimation, QEasingCurve, Property,
                            QVariantAnimation, QRectF, QPointF, QPoint, QMargins,
                            QObject, QEvent, Signal)
from PySide6.QtGui import (QColor, QFont, QFontDatabase, QPainter, QPen, QBrush,
                           QLinearGradient, QConicalGradient, QFontMetrics)
from PySide6.QtCharts import QChart, QChartView, QLineSeries, QAreaSeries, QValueAxis, QPieSeries

from frontend.components import icons as _icons
from frontend.themes.palette import get_theme_manager

_tm = get_theme_manager()

# ── palette ──────────────────────────────────────────────────────────────
# These module "constants" are live: _sync_module_colors() reassigns them
# whenever ThemeManager emits `changed`, so every new widget built after a
# toggle picks up the new theme automatically. SEV_COLORS/TYPE_COLORS are
# mutated *in place* (not rebound) so code that imported the dict itself
# (`from widgets import SEV_COLORS`) sees the update too, not just code that
# looks the name up fresh on the module.
SEV_COLORS = {}
TYPE_COLORS = {}
ACCENT = ACCENT_ALT = ACCENT_GOLD = ACCENT_DANGER = ""
CARD_BG = CARD_BORDER = PANEL_BG = INK_BG = ""
TXT_HEADING = TXT_DIM = TXT_MUTED = TXT_BODY = ""

# Widgets that need an explicit repaint/restyle when the theme changes
# (rather than just picking up new colours the next time they're
# constructed) register themselves here via `register_themed(widget)`.
import weakref
_themed_widgets = weakref.WeakSet()


def register_themed(widget):
    """Opt a widget into automatic `.retheme()` calls on theme change."""
    _themed_widgets.add(widget)
    return widget


def _sync_module_colors():
    global ACCENT, ACCENT_ALT, ACCENT_GOLD, ACCENT_DANGER
    global CARD_BG, CARD_BORDER, PANEL_BG, INK_BG
    global TXT_HEADING, TXT_DIM, TXT_MUTED, TXT_BODY
    p = _tm.pal()
    ACCENT, ACCENT_ALT, ACCENT_GOLD, ACCENT_DANGER = (
        p["accent"], p["accent_alt"], p["accent_gold"], p["accent_danger"])
    CARD_BG, CARD_BORDER, PANEL_BG, INK_BG = (
        p["bg_surface"], p["border"], p["bg_sunken"], p["bg_sunken"])
    TXT_HEADING, TXT_DIM, TXT_MUTED, TXT_BODY = (
        p["text_heading"], p["text_dim"], p["text_muted"], p["text_body"])

    SEV_COLORS.clear()
    SEV_COLORS.update({
        'CRITICAL': p["sev_critical"], 'HIGH': p["sev_high"],
        'MEDIUM': p["sev_medium"], 'LOW': p["sev_low"], 'NONE': p["text_muted"],
    })
    TYPE_COLORS.clear()
    TYPE_COLORS.update({'DoS': p["type_dos"], 'Rootkit': p["type_rootkit"]})


def _on_theme_changed():
    _sync_module_colors()
    dead = []
    for w in list(_themed_widgets):
        try:
            w.retheme()
        except RuntimeError:
            dead.append(w)
    for w in dead:
        _themed_widgets.discard(w)


_sync_module_colors()
_tm.changed.connect(_on_theme_changed)

# Monospace family list — QFont takes a *list* of families, not a CSS string.
_MONO_FAMILIES = ["JetBrains Mono", "Cascadia Mono", "Consolas",
                  "DejaVu Sans Mono", "Courier New", "monospace"]


def mono_font(size: int = 9, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    """A monospace QFont that degrades gracefully across platforms."""
    f = QFont()
    f.setFamilies(_MONO_FAMILIES)
    f.setStyleHint(QFont.StyleHint.Monospace)
    f.setPointSize(size)
    f.setWeight(weight)
    return f


def hex_rgba(hex_color: str, alpha: int) -> QColor:
    """Build a QColor from #RRGGBB plus an explicit 0-255 alpha.

    (Avoids the #RRGGBBAA pitfall — Qt parses 8-hex strings as #AARRGGBB.)
    """
    c = QColor(hex_color)
    c.setAlpha(alpha)
    return c


def rgba_css(hex_color: str, alpha: int) -> str:
    """Build a `rgba(r,g,b,a)` QSS colour string from #RRGGBB + 0-255 alpha —
    the QSS-string counterpart to hex_rgba() above, for building translucent
    background/border colors directly inside a setStyleSheet() call. Verified
    empirically in this environment: "#RRGGBBAA" fails to parse at all
    (renders as unpainted/transparent), "#AARRGGBB" and rgba(...) both parse
    correctly — rgba(...) is used here since it doesn't require reasoning
    about hex byte order at every call site.
    """
    c = QColor(hex_color)
    return "rgba(%d,%d,%d,%d)" % (c.red(), c.green(), c.blue(), alpha)


# ── primitives ─────────────────────────────────────────────────────────────
def card(parent=None) -> QFrame:
    f = QFrame(parent)
    f.setObjectName("card")
    def _retheme():
        f.setStyleSheet(
            "QFrame#card{background-color:%s;border:1px solid %s;border-radius:8px;}"
            % (CARD_BG, CARD_BORDER))
    f.retheme = _retheme
    _retheme()
    register_themed(f)
    return f


def _glass_qss() -> str:
    # A soft directional gradient between the theme's surface/elevated tiers
    # (was two hardcoded near-black hex stops regardless of theme).
    return """
QFrame#glassCard{
    background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
        stop:0 %s, stop:1 %s);
    border:1px solid %s;
    border-radius:16px;
}
QFrame#glassCard:hover{ border:1px solid %s; }
""" % (CARD_BG, PANEL_BG, CARD_BORDER, ACCENT)


def glass_card(parent=None, glow_color: str | None = None) -> QFrame:
    """Elevated card with a soft directional gradient + drop shadow — the
    premium "glass panel" look, usable by any view (not just Dashboard)."""
    f = QFrame(parent)
    f.setObjectName("glassCard")
    eff = QGraphicsDropShadowEffect(f)
    eff.setOffset(0, 8)

    def _retheme():
        f.setStyleSheet(_glass_qss())
        if glow_color:
            eff.setBlurRadius(36)
            c = QColor(glow_color); c.setAlphaF(0.45)
            eff.setColor(c)
        else:
            eff.setBlurRadius(30)
            eff.setColor(QColor(0, 0, 0, 150) if _tm.is_dark() else QColor(120, 140, 150, 60))

    f.retheme = _retheme
    _retheme()
    f.setGraphicsEffect(eff)
    register_themed(f)
    return f


def elevate(widget: QWidget, color: str = "#000000", blur: int = 28, alpha: int = 110):
    """Soft drop shadow used to lift cards off the background."""
    eff = QGraphicsDropShadowEffect(widget)
    eff.setBlurRadius(blur)
    eff.setOffset(0, 6)
    c = QColor(color); c.setAlpha(alpha)
    eff.setColor(c)
    widget.setGraphicsEffect(eff)
    return eff


def page_header(title: str, subtitle: str, icon_name: str, color: str | None = None) -> QWidget:
    """Standard page header: an icon chip + big title, with a subtitle
    beneath. Every view used to hand-roll its own title/subtitle QLabel pair
    with no icon at all — this is the one shared header every redesigned
    view now opens with, so the whole app reads as one consistent product
    instead of 9 separately-styled screens.

    `color=None` (the common case) tracks the *current* accent live across
    theme changes; passing an explicit colour opts out of that (it's assumed
    to be a colour the caller manages itself, e.g. a severity colour).
    """
    wrap = QWidget()
    wrap.setStyleSheet("background:transparent;")
    # Without a capped vertical policy, a sibling below that isn't strongly
    # Expanding (e.g. InspectorView's QSplitter) leaves the parent VBoxLayout
    # to split leftover space across both items — inflating this header to
    # 100+px and visually detaching the icon chip from the title/subtitle
    # text it's meant to sit beside.
    wrap.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
    outer = QHBoxLayout(wrap)
    outer.setContentsMargins(0, 0, 0, 0)
    outer.setSpacing(14)

    chip = QFrame()
    chip.setFixedSize(44, 44)
    chip_ly = QVBoxLayout(chip)
    chip_ly.setContentsMargins(0, 0, 0, 0)
    chip_ly.setAlignment(Qt.AlignCenter)
    icon_lbl = QLabel()
    icon_lbl.setAlignment(Qt.AlignCenter)
    icon_lbl.setStyleSheet("background:transparent;")
    chip_ly.addWidget(icon_lbl)
    outer.addWidget(chip)

    tv = QVBoxLayout(); tv.setSpacing(2)
    t = QLabel(title)
    s = QLabel(subtitle)
    tv.addWidget(t); tv.addWidget(s)
    outer.addLayout(tv)
    outer.addStretch()

    def _retheme():
        c = color or ACCENT
        chip.setStyleSheet(
            "QFrame{background:%s;border:1px solid %s;border-radius:12px;}"
            % (rgba_css(c, 20), rgba_css(c, 64)))
        icon_lbl.setPixmap(_icons.pixmap(icon_name, c, 20))
        t.setStyleSheet("font-size:21px;font-weight:800;color:%s;background:transparent;" % TXT_HEADING)
        s.setStyleSheet("font-size:11px;color:%s;background:transparent;" % TXT_MUTED)

    wrap.retheme = _retheme
    _retheme()
    register_themed(wrap)
    return wrap


def section_label(text: str, parent=None) -> QLabel:
    lbl = QLabel(text, parent)

    def _retheme():
        lbl.setStyleSheet("font-size:10px;font-weight:700;letter-spacing:1.5px;"
                          "text-transform:uppercase;color:%s;background:transparent;" % TXT_DIM)
    lbl.retheme = _retheme
    _retheme()
    register_themed(lbl)
    return lbl


def section_header(text: str, icon_name: str | None = None, color=None,
                    right_widget: QWidget | None = None) -> QHBoxLayout:
    """Consistent card header: [icon]  SECTION LABEL  ---stretch---  [right_widget].
    Used across every redesigned view instead of a bare section_label() so
    every card in the app opens with the same icon+title rhythm.

    `color` may be a plain hex string (frozen — fine for the default ACCENT
    look) or a zero-arg callable (e.g. `lambda: RED` against a view's own
    live module colour) so callers that want a non-default semantic accent
    still get it refreshed on every theme change instead of a frozen hex
    snapshot from whenever this was first built.
    """
    row = QHBoxLayout()
    row.setSpacing(8)
    icon_lbl = None
    if icon_name:
        icon_lbl = QLabel()
        icon_lbl.setFixedSize(12, 12)
        icon_lbl.setAlignment(Qt.AlignCenter)
        icon_lbl.setStyleSheet("background:transparent;")
        row.addWidget(icon_lbl)

        def _retheme_icon():
            c = color() if callable(color) else (color or ACCENT)
            icon_lbl.setPixmap(_icons.pixmap(icon_name, c, 12))
        icon_lbl.retheme = _retheme_icon
        _retheme_icon()
        register_themed(icon_lbl)
    row.addWidget(section_label(text))
    row.addStretch()
    if right_widget is not None:
        row.addWidget(right_widget)
    return row


class _ViewportResizeFilter(QObject):
    """Keeps an overlay widget's geometry synced to its host viewport."""

    def __init__(self, callback, parent=None):
        super().__init__(parent)
        self._cb = callback

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Resize:
            self._cb()
        return False


def attach_empty_state(table, icon_name: str, text: str, sub: str = "") -> QWidget:
    """Overlay a centered icon+text placeholder on a QTableWidget's viewport —
    a blank table on first launch reads as broken, not "no data yet"; every
    commercial console (CrowdStrike, Splunk) shows an explanatory empty state
    instead. Shows automatically while rowCount()==0 and hides once rows
    arrive, tracking both live inserts and manual setRowCount(0) resets."""
    holder = QWidget(table.viewport())
    holder.setStyleSheet("background:transparent;")
    ly = QVBoxLayout(holder)
    ly.setAlignment(Qt.AlignCenter)
    ly.setSpacing(10)
    icon_lbl = QLabel()
    icon_lbl.setFixedSize(30, 30)
    icon_lbl.setAlignment(Qt.AlignCenter)
    icon_lbl.setStyleSheet("background:transparent;")
    ly.addWidget(icon_lbl, alignment=Qt.AlignCenter)
    t = QLabel(text)
    t.setAlignment(Qt.AlignCenter)
    ly.addWidget(t)
    s = None
    if sub:
        s = QLabel(sub)
        s.setAlignment(Qt.AlignCenter)
        s.setWordWrap(True)
        ly.addWidget(s)
    holder.lower()

    def _retheme():
        icon_lbl.setPixmap(_icons.pixmap(icon_name, TXT_DIM, 30))
        t.setStyleSheet("color:%s;font-size:12px;font-weight:600;background:transparent;" % TXT_MUTED)
        if s is not None:
            s.setStyleSheet("color:%s;font-size:10px;background:transparent;" % TXT_DIM)
    holder.retheme = _retheme
    _retheme()
    register_themed(holder)

    def _reposition():
        try:
            holder.setGeometry(table.viewport().rect())
        except RuntimeError:
            pass  # underlying C++ table/viewport already torn down at app shutdown

    def _sync():
        try:
            _reposition()
            holder.setVisible(table.rowCount() == 0)
        except RuntimeError:
            pass

    holder._resize_filter = _ViewportResizeFilter(_reposition, holder)
    table.viewport().installEventFilter(holder._resize_filter)
    table.model().rowsInserted.connect(lambda *_: _sync())
    table.model().rowsRemoved.connect(lambda *_: _sync())
    table.model().modelReset.connect(_sync)
    _sync()
    return holder


def overlay_label(widget: QWidget, text: str, color: str | None = None, size: int = 11) -> QLabel:
    """Centered placeholder label overlaid on any widget (e.g. a chart with
    no data yet). The caller toggles .setVisible() based on data state —
    unlike attach_empty_state this isn't tied to a QAbstractItemModel."""
    lbl = QLabel(text, widget)
    lbl.setAlignment(Qt.AlignCenter)
    lbl.setWordWrap(True)

    def _retheme():
        c = color() if callable(color) else (color or TXT_DIM)
        lbl.setStyleSheet("color:%s;font-size:%dpx;font-weight:600;background:transparent;"
                          % (c, size))
    lbl.retheme = _retheme
    _retheme()
    register_themed(lbl)

    def _reposition():
        try:
            lbl.setGeometry(widget.rect())
        except RuntimeError:
            pass

    lbl._resize_filter = _ViewportResizeFilter(_reposition, lbl)
    widget.installEventFilter(lbl._resize_filter)
    _reposition()
    lbl.raise_()
    return lbl


class SegmentedToggle(QWidget):
    """A pill-style exclusive segmented control — e.g. [All Interfaces] |
    [Specific Interface]. Used wherever a view needs a clean binary/ternary
    mode switch instead of a radio-button row or combo box."""
    changed = Signal(str)   # emits the newly selected key

    def __init__(self, options, color: str | None = None, parent=None):
        """options: list of (key, label) tuples; first entry starts selected.
        color=None tracks the current accent live across theme changes."""
        super().__init__(parent)
        self._explicit_color = color
        self._buttons = {}
        self._current = options[0][0] if options else None

        wrap = QHBoxLayout(self)
        wrap.setContentsMargins(3, 3, 3, 3)
        wrap.setSpacing(2)
        grp = QButtonGroup(self)
        grp.setExclusive(True)
        for key, label in options:
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(28)
            grp.addButton(btn)
            self._buttons[key] = btn
            wrap.addWidget(btn, 1)
            btn.clicked.connect(lambda checked=False, k=key: self._select(k))
        if self._current is not None:
            self._buttons[self._current].setChecked(True)
        self._grp = grp
        self.retheme()
        register_themed(self)

    @property
    def _color(self):
        return self._explicit_color or ACCENT

    def set_color(self, color: str | None):
        self._explicit_color = color
        self._restyle()

    def _select(self, key):
        if key == self._current:
            return
        self._current = key
        self._restyle()
        self.changed.emit(key)

    def retheme(self):
        self.setStyleSheet(
            "QWidget{background:%s;border:1px solid %s;border-radius:9px;}" % (PANEL_BG, CARD_BORDER))
        self._restyle()

    def _restyle(self):
        for key, btn in self._buttons.items():
            active = key == self._current
            btn.setStyleSheet(
                "QPushButton{background:%s;color:%s;border:none;border-radius:6px;"
                "font-size:11px;font-weight:700;padding:0 10px;}"
                % (rgba_css(self._color, 38) if active else "transparent",
                   self._color if active else TXT_MUTED))

    def current(self) -> str:
        return self._current

    def set_current(self, key):
        if key in self._buttons and key != self._current:
            self._buttons[key].setChecked(True)
            self._current = key
            self._restyle()

    def set_enabled_toggle(self, enabled: bool):
        for btn in self._buttons.values():
            btn.setEnabled(enabled)


def protocol_chip(label: str, color: str | None = None) -> QPushButton:
    """A small checkable pill button for multi-select protocol filters
    (TCP/UDP/ICMP) — active state fills with the protocol's accent colour.
    color=None tracks the current accent live across theme changes; an
    explicit colour can still be refreshed later via the attached
    set_color(), so a view's own retheme() can push a new theme-derived hex
    into an already-built chip instead of it freezing at construction time."""
    btn = QPushButton(label)
    btn._explicit_color = color
    btn.setCheckable(True)
    btn.setChecked(True)
    btn.setCursor(Qt.PointingHandCursor)
    btn.setFixedHeight(28)

    def _restyle():
        c = btn._explicit_color or ACCENT
        active = btn.isChecked()
        btn.setStyleSheet(
            "QPushButton{background:%s;color:%s;border:1px solid %s;border-radius:8px;"
            "font-size:11px;font-weight:700;padding:0 14px;}"
            "QPushButton:hover{border-color:%s;}"
            % (rgba_css(c, 34) if active else "transparent",
               c if active else TXT_MUTED,
               rgba_css(c, 85) if active else CARD_BORDER,
               c))

    def _set_color(c: str):
        btn._explicit_color = c
        _restyle()

    btn.toggled.connect(lambda _checked: _restyle())
    btn.retheme = _restyle
    btn.set_color = _set_color
    _restyle()
    register_themed(btn)
    return btn


class HelpTip(QWidget):
    """A small "?" affordance that reveals explanatory text in a floating
    popover on hover or click, instead of that text sitting permanently in
    the layout as a static "note" label — keeps a config panel's primary
    controls uncluttered while still making the explanation one interaction
    away. Visible while hovered OR clicked-open; disappears once neither
    is true (a second click un-pins it, moving the mouse away un-hovers it)."""

    def __init__(self, text: str, color: str | None = None, parent=None):
        super().__init__(parent)
        self._text = text
        self._explicit_color = color
        self._hovered = False
        self._pinned = False
        self._popup = None
        self.setFixedSize(16, 16)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("")  # suppress the native OS tooltip; we draw our own
        register_themed(self)

    @property
    def _color(self):
        return self._explicit_color or ACCENT

    def retheme(self):
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = self.rect().adjusted(1, 1, -1, -1)
        p.setPen(QPen(QColor(self._color), 1.3))
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(r)
        f = QFont(); f.setPointSize(8); f.setWeight(QFont.Weight.Bold)
        p.setFont(f)
        p.setPen(QColor(self._color))
        p.drawText(self.rect(), Qt.AlignCenter, "?")
        p.end()

    def enterEvent(self, event):
        self._hovered = True
        self._sync()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self._hovered = False
        self._sync()
        super().leaveEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._pinned = not self._pinned
            self._sync()
            event.accept()
            return
        super().mousePressEvent(event)

    def set_text(self, text: str):
        """Update the popover body — for content only known after
        construction (e.g. a live interface list resolved asynchronously)."""
        self._text = text
        if self._popup is not None:
            self._hide_popup()
            self._show_popup()

    def set_color(self, color: str):
        """Update the "?" icon colour — e.g. to reflect a changed
        ready/warning/error state after construction."""
        self._explicit_color = color
        self.update()

    def _sync(self):
        show = self._hovered or self._pinned
        if show and self._popup is None:
            self._show_popup()
        elif not show and self._popup is not None:
            self._hide_popup()

    def _show_popup(self):
        popup = QFrame(None, Qt.ToolTip | Qt.FramelessWindowHint)
        popup.setAttribute(Qt.WA_TransparentForMouseEvents)
        popup.setStyleSheet(
            "QFrame{background:%s;border:1px solid %s;border-radius:8px;}" % (CARD_BG, CARD_BORDER))
        ly = QVBoxLayout(popup)
        ly.setContentsMargins(12, 9, 12, 9)
        lbl = QLabel(self._text)
        lbl.setWordWrap(True)
        lbl.setFixedWidth(240)
        lbl.setStyleSheet("color:%s;font-size:11px;background:transparent;" % TXT_BODY)
        ly.addWidget(lbl)
        eff = QGraphicsDropShadowEffect(popup)
        eff.setBlurRadius(24); eff.setOffset(0, 6); eff.setColor(QColor(0, 0, 0, 160))
        popup.setGraphicsEffect(eff)
        popup.adjustSize()

        anchor = self.mapToGlobal(QPoint(self.width(), 0))
        popup.move(anchor.x() + 8, anchor.y() - 4)
        popup.show()
        self._popup = popup

    def _hide_popup(self):
        if self._popup is not None:
            self._popup.deleteLater()
            self._popup = None


class PulsingDot(QWidget):
    """A glowing status dot that emits a soft expanding pulse ring — the
    "LIVE" indicator. Originally private to dashboard_view.py; moved here so
    Capture/Host Monitor/PCAP can use the same animated indicator instead of
    a flat, static colored QLabel dot."""
    def __init__(self, color=ACCENT, size=9, animate=True, parent=None):
        super().__init__(parent)
        self._color = QColor(color)
        self._d = size
        self._animate = animate
        self.setFixedSize(size * 2 + 6, size * 2 + 6)
        self._phase = 0.0
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.setDuration(1700)
        self._anim.setLoopCount(-1)
        self._anim.valueChanged.connect(self._tick)
        if animate:
            self._anim.start()

    def set_color(self, color, animate=True):
        self._color = QColor(color)
        if animate and self._anim.state() != QVariantAnimation.Running:
            self._anim.start()
        elif not animate:
            self._anim.stop()
            self._phase = 0.0
        self.update()

    def _tick(self, v):
        self._phase = float(v)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        cx, cy = self.width() / 2.0, self.height() / 2.0
        core = self._d * 0.5
        if self._animate:
            ring_r = core + (self.width() / 2.0 - core) * self._phase
            ring = QColor(self._color)
            ring.setAlphaF(max(0.0, 0.55 * (1.0 - self._phase)))
            p.setPen(Qt.NoPen)
            p.setBrush(ring)
            p.drawEllipse(QPointF(cx, cy), ring_r, ring_r)
        p.setBrush(self._color)
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), core, core)
        p.end()


def severity_badge(sev: str, parent=None) -> QLabel:
    color = SEV_COLORS.get(sev, '#475569')
    lbl = QLabel(sev, parent)
    lbl.setAlignment(Qt.AlignCenter)
    lbl.setFixedSize(74, 20)
    lbl.setStyleSheet(
        "QLabel{background-color:%s;color:%s;border:1px solid %s;border-radius:5px;"
        "font-size:9px;font-weight:800;letter-spacing:0.5px;padding:0 4px;}"
        % (rgba_css(color, 34), color, rgba_css(color, 85)))
    return lbl


def type_badge(dtype: str, parent=None) -> QLabel:
    color = TYPE_COLORS.get(dtype, '#64748B')
    lbl = QLabel(dtype, parent)
    lbl.setAlignment(Qt.AlignCenter)
    lbl.setFixedSize(62, 20)
    lbl.setStyleSheet(
        "QLabel{background-color:%s;color:%s;border:1px solid %s;border-radius:5px;"
        "font-size:9px;font-weight:700;letter-spacing:0.5px;}"
        % (rgba_css(color, 24), color, rgba_css(color, 68)))
    return lbl


# ── animated stat card ──────────────────────────────────────────────────────
class StatCard(QFrame):
    """Accent-topped metric card with an animated (tweened) numeric value and
    a subtle lift-on-hover shadow."""

    def __init__(self, label: str, value: str = "0", color: str | None = None,
                 sub: str = "", icon: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setMinimumHeight(112)
        self._color = color or ACCENT
        self._icon_name = icon
        self._cur = 0.0
        self._anim = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(4)

        top = QHBoxLayout(); top.setSpacing(6)
        self._label = QLabel(label.upper())
        top.addWidget(self._label); top.addStretch()
        self._icon_lbl = None
        if icon:
            self._icon_lbl = QLabel()
            self._icon_lbl.setFixedSize(13, 13)
            self._icon_lbl.setStyleSheet("background:transparent;")
            top.addWidget(self._icon_lbl)
        layout.addLayout(top)

        self._value = QLabel(value)
        vf = mono_font(23, QFont.Weight.Black)
        self._value.setFont(vf)
        layout.addWidget(self._value)

        self._sub = QLabel(sub)
        layout.addWidget(self._sub)

        self._shadow = elevate(self, blur=18, alpha=70)
        self.retheme()
        register_themed(self)

    def set_color(self, color: str):
        """Push an updated accent (e.g. the owning view recomputed its local
        palette on a theme change) without rebuilding the card."""
        self._color = color
        self.retheme()

    def retheme(self):
        self._label.setStyleSheet("font-size:9px;font-weight:700;letter-spacing:1.5px;"
                                  "color:%s;background:transparent;" % TXT_DIM)
        self._value.setStyleSheet("color:%s;background:transparent;" % self._color)
        self._sub.setStyleSheet("font-size:10px;color:%s;background:transparent;" % TXT_DIM)
        if self._icon_lbl is not None:
            self._icon_lbl.setPixmap(_icons.pixmap(self._icon_name, self._color, 13))
        self.setStyleSheet(
            "QFrame#card{background-color:%s;border:1px solid %s;border-top:2px solid %s;"
            "border-radius:8px;}" % (CARD_BG, CARD_BORDER, self._color))

    # animated integer counter
    def animate_to(self, target: float, suffix: str = "", as_int: bool = True):
        try:
            target = float(target)
        except (TypeError, ValueError):
            return
        if self._anim:
            self._anim.stop()
        start = self._cur
        if abs(target - start) < 0.5 and as_int:
            self._set_text(target, suffix, as_int)
            self._cur = target
            return
        anim = QVariantAnimation(self)
        anim.setStartValue(float(start))
        anim.setEndValue(float(target))
        anim.setDuration(650)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.valueChanged.connect(lambda v: self._set_text(v, suffix, as_int))
        anim.start()
        self._anim = anim
        self._cur = target

    def _set_text(self, v, suffix, as_int):
        self._value.setText((f"{int(round(v)):,}" if as_int else f"{v:,.2f}") + suffix)

    def set_value(self, v: str):
        self._value.setText(str(v))

    def set_sub(self, s: str):
        self._sub.setText(s)

    # hover lift
    def enterEvent(self, e):
        self._shadow.setBlurRadius(30); self._shadow.setOffset(0, 9)
        super().enterEvent(e)

    def leaveEvent(self, e):
        self._shadow.setBlurRadius(18); self._shadow.setOffset(0, 6)
        super().leaveEvent(e)


# ── real-time sparkline (fixed gradient + smoothing) ─────────────────────────
class MiniLineChart(QChartView):
    """Lightweight real-time area/line chart with a correct alpha gradient."""

    def __init__(self, color: str | None = None, bg: str | None = None,
                 max_points: int = 60, parent=None):
        super().__init__(parent)
        self._explicit_color = color
        self._explicit_bg = bg
        self._max = max_points
        self._data = [0.0] * max_points

        self._series = QLineSeries()
        self._area = QAreaSeries(self._series)
        self._area.setPen(QPen(Qt.NoPen))

        self._chart = QChart()
        self._chart.addSeries(self._area)
        self._chart.addSeries(self._series)
        self._chart.setPlotAreaBackgroundVisible(True)
        self._chart.setMargins(QMargins(0, 0, 0, 0))
        self._chart.setBackgroundRoundness(0)
        self._chart.legend().setVisible(False)

        self._ax = QValueAxis(); self._ax.setRange(0, max_points); self._ax.setVisible(False)
        self._ay = QValueAxis(); self._ay.setRange(0, 100); self._ay.setVisible(False)
        self._chart.addAxis(self._ax, Qt.AlignBottom)
        self._chart.addAxis(self._ay, Qt.AlignLeft)
        for s in (self._area, self._series):
            s.attachAxis(self._ax); s.attachAxis(self._ay)

        self.setChart(self._chart)
        self.setRenderHint(QPainter.Antialiasing)
        self.setMinimumHeight(80)
        self.setFrameShape(QFrame.NoFrame)
        self.setStyleSheet("background:transparent;border:none;")
        self.retheme()
        register_themed(self)

    def set_color(self, color: str | None):
        self._explicit_color = color
        self.retheme()

    def set_bg(self, bg: str | None):
        self._explicit_bg = bg
        self.retheme()

    def retheme(self):
        color = self._explicit_color or ACCENT
        bg = self._explicit_bg or INK_BG
        pen = QPen(QColor(color)); pen.setWidth(2)
        pen.setCosmetic(True); pen.setJoinStyle(Qt.RoundJoin)
        self._series.setPen(pen)

        grad = QLinearGradient(0, 0, 0, 1)
        grad.setCoordinateMode(QLinearGradient.CoordinateMode.ObjectBoundingMode)
        grad.setColorAt(0.0, hex_rgba(color, 90))
        grad.setColorAt(1.0, hex_rgba(color, 0))
        self._area.setBrush(QBrush(grad))

        self._chart.setBackgroundBrush(QBrush(QColor(bg)))
        self._chart.setPlotAreaBackgroundBrush(QBrush(QColor(bg)))
        self._refresh_series()

    def push(self, value: float):
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.0
        self._data.append(value)
        if len(self._data) > self._max:
            self._data.pop(0)
        peak = max(self._data)
        self._ay.setRange(0, peak * 1.25 if peak > 0 else 1)
        self._refresh_series()

    def _refresh_series(self):
        pts = [QPointF(i, v) for i, v in enumerate(self._data)]
        self._series.replace(pts)


# ── custom-painted risk gauge ────────────────────────────────────────────────
class RiskGauge(QWidget):
    """A 180° semicircular risk gauge (0-100) with an animated needle and a
    colour-zoned arc (green → amber → red)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._value = 0.0
        self._target = 0.0
        self.setMinimumHeight(150)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(800)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_anim)
        register_themed(self)

    def retheme(self):
        self.update()

    def set_value(self, v: float):
        v = max(0.0, min(100.0, float(v)))
        self._target = v
        self._anim.stop()
        self._anim.setStartValue(self._value)
        self._anim.setEndValue(v)
        self._anim.start()

    def _on_anim(self, v):
        self._value = float(v)
        self.update()

    @staticmethod
    def _risk_color(v: float) -> str:
        if v >= 75: return ACCENT_DANGER
        if v >= 50: return ACCENT_GOLD
        if v >= 25: return ACCENT_GOLD
        return ACCENT

    @staticmethod
    def risk_label(v: float) -> str:
        if v >= 75: return 'CRITICAL'
        if v >= 50: return 'HIGH'
        if v >= 25: return 'ELEVATED'
        if v > 0:   return 'GUARDED'
        return 'SECURE'

    def paintEvent(self, _):
        import math
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w / 2, h * 0.82
        radius = min(w / 2 - 18, h * 0.72)
        thickness = max(12, radius * 0.18)
        rect = QRectF(cx - radius, cy - radius, radius * 2, radius * 2)

        # track
        p.setPen(QPen(QColor(CARD_BORDER), thickness, Qt.SolidLine, Qt.FlatCap))
        p.drawArc(rect, 180 * 16, -180 * 16)

        # coloured value arc (colour reflects current risk zone)
        span = self._value / 100.0 * 180.0
        col = self._risk_color(self._value)
        pen = QPen(QColor(col), thickness, Qt.SolidLine, Qt.FlatCap)
        p.setPen(pen)
        p.drawArc(rect, 180 * 16, int(-span * 16))

        # needle
        ang = math.radians(180 - (self._value / 100.0 * 180.0))
        nx = cx + (radius - thickness * 0.3) * math.cos(ang)
        ny = cy - (radius - thickness * 0.3) * math.sin(ang)
        p.setPen(QPen(QColor(col), 3, Qt.SolidLine, Qt.RoundCap))
        p.drawLine(QPointF(cx, cy), QPointF(nx, ny))
        p.setBrush(QBrush(QColor(col))); p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), 6, 6)

        # value text
        p.setPen(QColor(TXT_HEADING))
        vf = mono_font(26, QFont.Weight.Black); p.setFont(vf)
        p.drawText(QRectF(0, cy - radius * 0.55, w, radius * 0.5),
                   Qt.AlignHCenter | Qt.AlignBottom, f"{int(round(self._value))}")
        p.setPen(QColor(col))
        lf = QFont(); lf.setPointSize(10); lf.setBold(True); lf.setLetterSpacing(QFont.AbsoluteSpacing, 2)
        p.setFont(lf)
        p.drawText(QRectF(0, cy - radius * 0.12, w, 22),
                   Qt.AlignHCenter | Qt.AlignTop, self.risk_label(self._value))
        p.end()


# ── donut chart (attack distribution) ────────────────────────────────────────
class DonutChart(QChartView):
    """Hole-in-the-middle pie for categorical distributions."""

    def __init__(self, bg: str = None, parent=None):
        super().__init__(parent)
        self._explicit_bg = bg
        self._series = QPieSeries()
        self._series.setHoleSize(0.62)
        self._series.setPieSize(0.92)
        self._slices = {}

        chart = QChart()
        chart.addSeries(self._series)
        chart.setMargins(QMargins(0, 0, 0, 0))
        chart.setBackgroundRoundness(0)
        chart.legend().setVisible(False)
        self.setChart(chart)
        self.setRenderHint(QPainter.Antialiasing)
        self.setFrameShape(QFrame.NoFrame)
        self.setStyleSheet("background:transparent;border:none;")
        self.setMinimumHeight(130)
        self.retheme()
        register_themed(self)

    def set_bg(self, bg: str):
        self._explicit_bg = bg
        self.retheme()

    def retheme(self):
        bg = self._explicit_bg or CARD_BG
        self.chart().setBackgroundBrush(QBrush(QColor(bg)))
        for sl in self._slices.values():
            sl.setBorderColor(QColor(CARD_BG))

    def set_segments(self, segments: dict, colors: dict):
        """segments: {name: value}; colors: {name: hexcolor}."""
        # build once, then update values in place for smoothness
        if not self._slices:
            for name, val in segments.items():
                sl = self._series.append(name, max(float(val), 0.0001))
                sl.setColor(QColor(colors.get(name, '#64748B')))
                sl.setBorderColor(QColor(CARD_BG))
                sl.setBorderWidth(3)
                sl.setLabelVisible(False)
                self._slices[name] = sl
        else:
            for name, val in segments.items():
                if name in self._slices:
                    self._slices[name].setValue(max(float(val), 0.0001))
