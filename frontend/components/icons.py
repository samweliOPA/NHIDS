"""Centralized icon system for NHIDS.

Single source of truth mapping semantic names to qtawesome vector glyphs —
replacing the emoji used throughout the original UI (navbar, stat cards,
dashboard hero tiles, report buttons) with crisp, tintable, professionally
designed icons matching real SOC/EDR tooling. Emoji render inconsistently
across platforms/fonts and read as consumer-grade; a fixed vector icon set
recolored to the theme's accent palette is what makes a dense dashboard
feel like a deliberate, industrial instrument rather than a chat app.
"""
import qtawesome as qta
from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import QLabel

# Semantic name -> qtawesome glyph. Centralizing this mapping means every
# view references icons by MEANING ("dashboard", "threat") rather than by
# raw glyph string, so the whole icon set can be restyled from one place.
_GLYPHS = {
    # navigation
    'dashboard': 'fa5s.th-large',
    'capture': 'fa5s.satellite-dish',
    'inspector': 'fa5s.search',
    'flow': 'fa5s.wave-square',
    'pcap': 'fa5s.folder-open',
    'host': 'fa5s.desktop',
    'detections': 'fa5s.bolt',
    'alerts': 'fa5s.exclamation-triangle',
    'reports': 'fa5s.chart-bar',
    'chart_bar': 'fa5s.chart-bar',
    # brand / status
    'shield': 'fa5s.shield-alt',
    'live': 'fa5s.circle',
    'lock': 'fa5s.lock',
    'check': 'fa5s.check-circle',
    'error': 'fa5s.times-circle',
    'info': 'fa5s.info-circle',
    # metrics
    'packets': 'fa5s.satellite-dish',
    'bell': 'fa5s.bell',
    'globe': 'fa5s.globe',
    'chip': 'fa5s.microchip',
    'memory': 'fa5s.memory',
    'processes': 'fa5s.list-ul',
    'scans': 'fa5s.sync',
    'server': 'fa5s.server',
    'terminal': 'fa5s.terminal',
    'wifi': 'fa5s.wifi',
    'disk': 'fa5s.hdd',
    'database': 'fa5s.database',
    'network': 'fa5s.network-wired',
    'threat': 'fa5s.radiation',
    'fingerprint': 'fa5s.fingerprint',
    'bug': 'fa5s.bug',
    'incognito': 'fa5s.user-secret',
    'chart_pie': 'fa5s.chart-pie',
    'chart_line': 'fa5s.chart-line',
    # actions
    'export': 'fa5s.file-export',
    'reset': 'fa5s.trash-alt',
    'settings': 'fa5s.cog',
    'play': 'fa5s.play',
    'stop': 'fa5s.stop',
    'filter': 'fa5s.filter',
    'download': 'fa5s.download',
    'pdf': 'fa5s.file-pdf',
    'csv': 'fa5s.file-csv',
    'json': 'fa5s.file-code',
    'eye': 'fa5s.eye',
    'refresh': 'fa5s.sync',
    'chevron_right': 'fa5s.chevron-right',
    'chevron_left': 'fa5s.chevron-left',
    'close': 'fa5s.times',
    'minimize': 'fa5s.window-minimize',
    'maximize': 'fa5s.window-maximize',
    'restore': 'fa5s.window-restore',
}


def icon(name: str, color: str = "#00D4FF", **kwargs) -> QIcon:
    """Resolve a semantic name (or a raw qtawesome glyph string) to a QIcon."""
    glyph = _GLYPHS.get(name, name)
    return qta.icon(glyph, color=color, **kwargs)


def pixmap(name: str, color: str = "#00D4FF", size: int = 16) -> QPixmap:
    return icon(name, color).pixmap(size, size)


def icon_label(name: str, color: str = "#00D4FF", size: int = 16, parent=None) -> QLabel:
    """A ready-to-place QLabel rendering the icon — drop-in replacement for
    the emoji-string QLabels used throughout the original views."""
    lbl = QLabel(parent)
    lbl.setPixmap(pixmap(name, color, size))
    lbl.setFixedSize(size, size)
    lbl.setAlignment(Qt.AlignCenter)
    lbl.setStyleSheet("background:transparent;")
    return lbl
