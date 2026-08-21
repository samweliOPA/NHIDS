"""Toast/snackbar notifications.

A QMessageBox forces a click to dismiss "Report Saved" — that's fine for a
destructive confirm, but it's friction for a routine success/failure
notice. Every commercial SaaS console (Slack, Linear, GitHub) uses a
non-blocking toast for these instead: it appears, states the outcome, and
gets out of the way on its own.
"""
from PySide6.QtCore import QTimer, QPropertyAnimation
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QGraphicsOpacityEffect
from PySide6.QtCore import Qt

from frontend.components import icons
from frontend.components.widgets import rgba_css

_KIND_STYLE = {
    "success": ("#10B981", "check"),
    "error":   ("#EF4444", "error"),
    "warning": ("#F59E0B", "info"),
    "info":    ("#00D4FF", "info"),
}

MARGIN = 20
GAP = 10


class Toast(QFrame):
    def __init__(self, host, message: str, kind: str = "success", duration: int = 3500):
        super().__init__(host)
        self._host = host
        self._dismissing = False
        color, icon_name = _KIND_STYLE.get(kind, _KIND_STYLE["info"])
        self.setObjectName("toast")
        self.setStyleSheet(
            "QFrame#toast{background:#0C1424;border:1px solid %s;"
            "border-left:3px solid %s;border-radius:8px;}" % (rgba_css(color, 85), color))

        ly = QHBoxLayout(self)
        ly.setContentsMargins(14, 12, 14, 12)
        ly.setSpacing(10)
        ly.addWidget(icons.icon_label(icon_name, color, 15))
        lbl = QLabel(message)
        lbl.setWordWrap(True)
        lbl.setStyleSheet("color:#E2E8F0;font-size:12px;font-weight:600;background:transparent;")
        ly.addWidget(lbl, 1)
        close_btn = QPushButton()
        close_btn.setIcon(icons.icon('close', '#5C7093'))
        close_btn.setFixedSize(20, 20)
        close_btn.setFlat(True)
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.setStyleSheet(
            "QPushButton{background:transparent;border:none;}"
            "QPushButton:hover{background:rgba(255,255,255,0.08);border-radius:4px;}")
        close_btn.clicked.connect(self.dismiss)
        ly.addWidget(close_btn)

        self.setFixedWidth(340)
        self.adjustSize()

        self._opacity_fx = QGraphicsOpacityEffect(self)
        self._opacity_fx.setOpacity(0.0)
        self.setGraphicsEffect(self._opacity_fx)

        if not hasattr(host, "_active_toasts"):
            host._active_toasts = []
        host._active_toasts.append(self)
        self._reflow()
        self.show()
        self.raise_()

        self._anim_in = QPropertyAnimation(self._opacity_fx, b"opacity", self)
        self._anim_in.setDuration(200)
        self._anim_in.setStartValue(0.0)
        self._anim_in.setEndValue(1.0)
        self._anim_in.start()

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.dismiss)
        self._timer.start(duration)

    def _reflow(self):
        toasts = getattr(self._host, "_active_toasts", [])
        y = self._host.height() - MARGIN
        for t in reversed(toasts):
            y -= t.height()
            t.move(self._host.width() - MARGIN - t.width(), y)
            y -= GAP

    def dismiss(self):
        if self._dismissing:
            return
        self._dismissing = True
        self._timer.stop()
        anim = QPropertyAnimation(self._opacity_fx, b"opacity", self)
        anim.setDuration(180)
        anim.setStartValue(self._opacity_fx.opacity())
        anim.setEndValue(0.0)
        anim.finished.connect(self._close)
        anim.start()
        self._anim_out = anim

    def _close(self):
        toasts = getattr(self._host, "_active_toasts", [])
        if self in toasts:
            toasts.remove(self)
        self.deleteLater()
        self._reflow()


def show_toast(host, message: str, kind: str = "success", duration: int = 3500) -> Toast:
    """host: the top-level window to anchor to — pass widget.window()."""
    return Toast(host, message, kind, duration)
