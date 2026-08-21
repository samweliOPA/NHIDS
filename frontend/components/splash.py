"""Animated startup splash — NHIDS is a live network/host monitor, so the
very first thing a user sees should read as "actively scanning" rather than
a static cover image. A dual counter-rotating radar sweep, a slowly rotating
tick-mark bezel, and colour-coded blips surround the same shield mark shown
in the sidebar's top-left brand lockup (nhids_header_logo.png), all
breathing gently at the center.
"""
import math
import os

import numpy as np
from PySide6.QtWidgets import QWidget, QApplication
from PySide6.QtCore import Qt, QRectF, QPointF, QVariantAnimation, QEasingCurve
from PySide6.QtGui import (QPainter, QColor, QPen, QBrush, QFont, QPainterPath, QImage,
                            QRadialGradient, QConicalGradient, QLinearGradient, QPixmap)

_ASSET_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "assets"))


def _shield_protect_path(rect: QRectF, shrink: float) -> QPainterPath:
    """A generic shield silhouette, scaled to `rect` and then shrunk toward
    its center by `shrink` — deliberately smaller than the real outline
    (calibrated against nhids_header_logo.png). Used only to mark "this is
    definitely interior, never remove it" for _extract_shield below; it
    doesn't need to trace the true edge, just stay safely inside it.
    """
    x, y, w, h = rect.x(), rect.y(), rect.width(), rect.height()
    cx, cy = 0.5, 0.52

    def pt(fx, fy):
        fx = cx + (fx - cx) * (1 - shrink)
        fy = cy + (fy - cy) * (1 - shrink)
        return QPointF(x + fx * w, y + fy * h)

    path = QPainterPath()
    path.moveTo(pt(0.50, 0.05))
    path.cubicTo(pt(0.36, -0.01), pt(0.11, 0.09), pt(0.12, 0.20))
    path.lineTo(pt(0.12, 0.46))
    path.cubicTo(pt(0.12, 0.70), pt(0.24, 0.88), pt(0.50, 0.99))
    path.cubicTo(pt(0.76, 0.88), pt(0.88, 0.70), pt(0.88, 0.46))
    path.lineTo(pt(0.88, 0.20))
    path.cubicTo(pt(0.89, 0.09), pt(0.64, -0.01), pt(0.50, 0.05))
    path.closeSubpath()
    return path


def _extract_shield(path: str, dist_threshold: int = 300, protect_shrink: float = 0.10) -> QPixmap:
    """Runtime background removal for nhids_header_logo.png.

    The source PNG has no real alpha channel — just a solid dark background
    (plus a decorative dot/circuit pattern) baked in behind the shield.
    Flood-fills that background into real transparency from the four
    corners inward so only the shield-and-letters graphic remains, rather
    than showing the square picture or approximating the silhouette with a
    hand-traced clip (which left visible gaps/overshoot at the shoulders).

    Two complications, both handled here:
      1. The shield's own interior fill happens to be the *same* dark
         colour as the background (by design) — colour distance alone
         can't tell them apart, so a small hand-authored "protect" region
         (verified well inside the true edge for this asset) is excluded
         from removal regardless of colour.
      2. The decorative background dots are a distinctly brighter blue than
         the base background, closer in hue to the shield's own gradient —
         but still measurably less saturated, so a wide colour-distance
         threshold (calibrated against this asset) catches them without
         reaching into the shield's real colours.
    """
    img = QImage(path).convertToFormat(QImage.Format_RGBA8888)
    w, h = img.width(), img.height()
    arr = np.frombuffer(img.constBits(), dtype=np.uint8).reshape((h, w, 4)).copy()
    rgb = arr[:, :, :3].astype(np.int16)
    corner_ref = rgb[2, 2]
    dist = np.abs(rgb - corner_ref).sum(axis=2)

    mask_img = QImage(w, h, QImage.Format_Grayscale8)
    mask_img.fill(0)
    mp = QPainter(mask_img)
    mp.setRenderHint(QPainter.Antialiasing, False)
    mp.setBrush(QColor("white")); mp.setPen(Qt.NoPen)
    mp.drawPath(_shield_protect_path(QRectF(0, 0, w, h), protect_shrink))
    mp.end()
    stride = mask_img.bytesPerLine()
    protect = np.frombuffer(mask_img.constBits(), dtype=np.uint8).reshape((h, stride))[:, :w] > 127

    bg_candidate = (dist < dist_threshold) | protect
    filled = np.zeros((h, w), dtype=bool)
    filled[0, :] = bg_candidate[0, :]
    filled[-1, :] = bg_candidate[-1, :]
    filled[:, 0] = bg_candidate[:, 0]
    filled[:, -1] = bg_candidate[:, -1]
    filled &= bg_candidate
    while True:
        grown = filled.copy()
        grown[1:, :] |= filled[:-1, :]
        grown[:-1, :] |= filled[1:, :]
        grown[:, 1:] |= filled[:, :-1]
        grown[:, :-1] |= filled[:, 1:]
        grown &= bg_candidate
        if not (grown & ~filled).any():
            filled = grown
            break
        filled = grown

    remove = filled & ~protect
    arr[:, :, 3] = np.where(remove, 0, arr[:, :, 3])
    out = QImage(arr.data, w, h, QImage.Format_RGBA8888).copy()
    return QPixmap.fromImage(out)


ACCENT = "#00D4FF"
ACCENT_ALT = "#7C3AED"

# Fixed angular "blip" positions (degrees, radius-fraction) — purely
# decorative, they brighten as a sweep passes their angle, evoking hosts
# being discovered on a network scan.
_BLIPS = [
    (20, 0.58), (70, 0.88), (125, 0.68), (170, 0.92),
    (215, 0.55), (255, 0.85), (300, 0.62), (340, 0.90),
]


class RadarSplash(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.SplashScreen)
        self.setFixedSize(680, 620)

        self._logo = _extract_shield(os.path.join(_ASSET_DIR, "nhids_header_logo.png"))
        self._sweep_angle = 0.0
        self._sweep_angle2 = 360.0
        self._glow_t = 0.0
        self._bezel_angle = 0.0
        self._status = ""

        # Primary sweep — slow, bright, cyan.
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(360.0)
        self._anim.setDuration(3000)
        self._anim.setLoopCount(-1)
        self._anim.valueChanged.connect(self._on_tick)
        self._anim.start()

        # Secondary sweep — faster, dimmer, counter-rotating, violet. Two
        # independent sweeps read as a much richer "active radar" than one,
        # and the counter-rotation makes the motion obviously alive rather
        # than a single hand sweeping a clock face.
        self._anim2 = QVariantAnimation(self)
        self._anim2.setStartValue(360.0)
        self._anim2.setEndValue(0.0)
        self._anim2.setDuration(4600)
        self._anim2.setLoopCount(-1)
        self._anim2.valueChanged.connect(self._on_tick2)
        self._anim2.start()

        # Slow breathing glow behind the brand mark so it doesn't sit static
        # while everything else on screen moves.
        self._glow_anim = QVariantAnimation(self)
        self._glow_anim.setStartValue(0.0)
        self._glow_anim.setEndValue(1.0)
        self._glow_anim.setDuration(2400)
        self._glow_anim.setLoopCount(-1)
        self._glow_anim.setEasingCurve(QEasingCurve.InOutSine)
        self._glow_anim.valueChanged.connect(self._on_glow_tick)
        self._glow_anim.start()

        # Very slow rigid rotation of the outer tick-mark bezel — an
        # instrument-panel detail independent of the two sweeps, reinforcing
        # that multiple things are happening on this "radar" at once.
        self._bezel_anim = QVariantAnimation(self)
        self._bezel_anim.setStartValue(0.0)
        self._bezel_anim.setEndValue(360.0)
        self._bezel_anim.setDuration(14000)
        self._bezel_anim.setLoopCount(-1)
        self._bezel_anim.valueChanged.connect(self._on_bezel_tick)
        self._bezel_anim.start()

        self._center_on_screen()

    def _center_on_screen(self):
        screen = QApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            x = avail.x() + (avail.width() - self.width()) // 2
            y = avail.y() + (avail.height() - self.height()) // 2
            self.move(x, y)

    def set_status(self, text: str):
        """Real loading-stage text, same role the old splash's showMessage()
        played — makes startup read as "working", which matters most on a
        cold run when model deserialization takes longest."""
        self._status = text
        self.update()

    def _on_tick(self, v):
        self._sweep_angle = float(v)
        self.update()

    def _on_tick2(self, v):
        self._sweep_angle2 = float(v)
        self.update()

    def _on_glow_tick(self, v):
        self._glow_t = float(v)
        self.update()

    def _on_bezel_tick(self, v):
        self._bezel_angle = float(v)
        self.update()

    def _draw_sweep(self, p, cx, cy, radius, angle, color, max_alpha, span):
        sweep = QConicalGradient(cx, cy, -angle)
        c_bright = QColor(color); c_bright.setAlpha(max_alpha)
        c_fade = QColor(color); c_fade.setAlpha(0)
        sweep.setColorAt(0.0, c_bright)
        sweep.setColorAt(span, c_fade)
        sweep.setColorAt(1.0, c_fade)
        p.setBrush(QBrush(sweep))
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), radius, radius)

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setRenderHint(QPainter.SmoothPixmapTransform)
        w, h = self.width(), self.height()

        bg = QLinearGradient(0, 0, w, h)
        bg.setColorAt(0.0, QColor("#000814"))
        bg.setColorAt(0.55, QColor("#0A1535"))
        bg.setColorAt(1.0, QColor("#000814"))
        p.fillRect(self.rect(), bg)

        for cx0, cy0, col in [(0, 0, ACCENT), (w, 0, ACCENT_ALT), (0, h, ACCENT_ALT), (w, h, ACCENT)]:
            g = QRadialGradient(cx0, cy0, w * 0.55)
            c0 = QColor(col); c0.setAlpha(24)
            c1 = QColor(col); c1.setAlpha(0)
            g.setColorAt(0, c0); g.setColorAt(1, c1)
            p.fillRect(self.rect(), g)

        # Geometry is derived (not just eyeballed fractions of w/h) so the
        # tick-mark bezel never clips the top of the window and the status
        # text always lands below the ring instead of overlapping it.
        radar_r = 220.0
        bezel_r = radar_r * 1.07
        top_margin = 34.0
        cx, cy = w / 2.0, top_margin + bezel_r

        p.setBrush(Qt.NoBrush)
        for frac in (0.28, 0.52, 0.76, 1.0):
            c = QColor(ACCENT); c.setAlpha(24)
            p.setPen(QPen(c, 1))
            r = radar_r * frac
            p.drawEllipse(QPointF(cx, cy), r, r)

        # rotating tick-mark bezel — a rigid instrument-panel ring, animated
        # independently of both sweeps for an extra layer of motion.
        p.save()
        p.translate(cx, cy)
        p.rotate(self._bezel_angle)
        for i in range(24):
            ang = math.radians(i * 15)
            major = i % 6 == 0
            inner = radar_r * 1.0
            outer = radar_r * (1.07 if major else 1.04)
            c = QColor(ACCENT); c.setAlpha(110 if major else 45)
            p.setPen(QPen(c, 1.6 if major else 1.0))
            p.drawLine(QPointF(inner * math.cos(ang), inner * math.sin(ang)),
                       QPointF(outer * math.cos(ang), outer * math.sin(ang)))
        p.restore()

        self._draw_sweep(p, cx, cy, radar_r, self._sweep_angle, ACCENT, 140, 0.16)
        self._draw_sweep(p, cx, cy, radar_r * 0.94, self._sweep_angle2, ACCENT_ALT, 90, 0.22)

        for ang_deg, rad_frac in _BLIPS:
            diff1 = abs(((self._sweep_angle - ang_deg) + 180) % 360 - 180)
            diff2 = abs(((self._sweep_angle2 - ang_deg) + 180) % 360 - 180)
            bright = max(0.0, 1.0 - min(diff1, diff2) / 45.0)
            if bright <= 0.02:
                continue
            rad = math.radians(ang_deg)
            bx = cx + radar_r * rad_frac * math.cos(rad)
            by = cy + radar_r * rad_frac * math.sin(rad)
            # Tint the blip toward whichever sweep is nearer — ties the
            # "hosts being discovered" blips to the sweep that found them
            # instead of a generic flat white dot.
            near_color = ACCENT if diff1 <= diff2 else ACCENT_ALT
            c = QColor(near_color); c.setAlphaF(0.35 + 0.65 * bright)
            p.setBrush(c); p.setPen(Qt.NoPen)
            size = 3 + 3 * bright
            p.drawEllipse(QPointF(bx, by), size, size)

        # breathing glow behind the brand mark
        breathe = 0.5 + 0.5 * math.sin(self._glow_t * math.pi)
        glow_r = radar_r * (0.62 + 0.06 * breathe)
        glow = QRadialGradient(cx, cy, glow_r)
        gc = QColor(ACCENT); gc.setAlpha(int(70 + 50 * breathe))
        glow.setColorAt(0.0, gc)
        gc2 = QColor(ACCENT); gc2.setAlpha(0)
        glow.setColorAt(1.0, gc2)
        p.setBrush(QBrush(glow)); p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), glow_r, glow_r)

        if not self._logo.isNull():
            # self._logo already has its square background flood-filled to
            # real transparency (see _extract_shield) — just the shield and
            # its letters, fitted inside the rings.
            logo_w = 300
            logo_h = int(logo_w * self._logo.height() / self._logo.width())
            scaled = self._logo.scaled(logo_w, logo_h, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            lx, ly = cx - scaled.width() / 2, cy - scaled.height() / 2
            p.drawPixmap(int(lx), int(ly), scaled)

        if self._status:
            p.setPen(QColor(148, 197, 255, 235))
            p.setFont(QFont("Segoe UI", 12))
            status_y = cy + bezel_r + 22
            p.drawText(QRectF(0, status_y, w, 26), Qt.AlignCenter, self._status)
        p.end()
