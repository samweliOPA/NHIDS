"""Detections + Alerts views"""
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                                QFrame, QPushButton, QTableWidget, QTableWidgetItem,
                                QHeaderView, QScrollArea, QComboBox, QLineEdit)
from PySide6.QtCore import Qt, Signal, QSize
from PySide6.QtGui import QColor, QFont

from frontend.components.widgets import (glass_card, page_header, severity_badge,
                                          type_badge, SEV_COLORS, mono_font, attach_empty_state,
                                          register_themed)
from frontend.components import icons
from frontend.components import widgets as W
from frontend.themes.palette import get_theme_manager

_tm = get_theme_manager()

CYAN = VIOLET = GREEN = AMBER = RED = TEXT = MUTED = FAINT = ""


def _sync_colors():
    global CYAN, VIOLET, GREEN, AMBER, RED, TEXT, MUTED, FAINT
    CYAN, VIOLET, GREEN, AMBER, RED = (
        W.ACCENT_ALT, W.ACCENT_GOLD, W.ACCENT, W.ACCENT_GOLD, W.ACCENT_DANGER)
    TEXT, MUTED, FAINT = W.TXT_HEADING, W.TXT_MUTED, W.TXT_DIM


_sync_colors()


def _rgba(hex_color: str, alpha: float) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def _mono(text: str, color: str = None) -> QTableWidgetItem:
    item = QTableWidgetItem(str(text))
    item.setFont(mono_font(9))
    item.setForeground(QColor(color or MUTED))
    item.setFlags(item.flags() & ~Qt.ItemIsEditable)
    return item

def _item(text: str, color: str = None) -> QTableWidgetItem:
    item = QTableWidgetItem(str(text))
    item.setForeground(QColor(color or TEXT))
    item.setFlags(item.flags() & ~Qt.ItemIsEditable)
    return item


class DetectionsView(QWidget):
    clear_signal = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._detections = []
        self._build_ui()
        self.retheme()
        register_themed(self)

    def _build_ui(self):
        self._scroll = QScrollArea(self)
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.NoFrame)
        root = QWidget()
        rl = QVBoxLayout(root)
        rl.setContentsMargins(24,20,24,20)
        rl.setSpacing(16)
        self._scroll.setWidget(root)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0,0,0,0)
        outer.addWidget(self._scroll)

        # Header
        hdr = QHBoxLayout()
        hdr.addWidget(page_header("Detection Center",
                                   "All ML model predictions · DoS (Random Forest) + Rootkit (XGBoost)",
                                   "detections"))
        hdr.addStretch()

        self._search = QLineEdit()
        self._search.setPlaceholderText("Search IP / attack…")
        self._search.setFixedWidth(180)
        self._search.textChanged.connect(self._apply_filter)
        self._type_filter = QComboBox()
        self._type_filter.addItems(["All Types", "DoS", "Rootkit"])
        self._type_filter.currentTextChanged.connect(self._apply_filter)
        self._sev_filter = QComboBox()
        self._sev_filter.addItems(["All Severity", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        self._sev_filter.currentTextChanged.connect(self._apply_filter)
        hdr.addWidget(self._search)
        hdr.addWidget(self._type_filter)
        hdr.addWidget(self._sev_filter)
        self._clr_btn = QPushButton("  Clear Logs")
        self._clr_btn.setIconSize(QSize(12, 12))
        self._clr_btn.setObjectName("btn_danger")
        self._clr_btn.setCursor(Qt.PointingHandCursor)
        self._clr_btn.clicked.connect(self.clear_signal.emit)
        hdr.addWidget(self._clr_btn)
        rl.addLayout(hdr)

        # Table
        tc = glass_card()
        tl = QVBoxLayout(tc)
        tl.setContentsMargins(0,0,0,0)
        tl.setSpacing(0)

        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels([
            "Detection ID", "Time", "Type", "Attack", "Source",
            "Destination", "Severity", "Confidence", "Model"
        ])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setMinimumHeight(400)
        attach_empty_state(self.table, 'detections', "No detections yet",
                            "ML predictions from the DoS and Rootkit engines will appear here")
        tl.addWidget(self.table)
        rl.addWidget(tc)

    def add_detection(self, det: dict):
        self._detections.insert(0, det)
        if len(self._detections) > 500:
            self._detections.pop()
        self._apply_filter()

    def clear(self):
        """Empty the detection log (in-memory list + table)."""
        self._detections.clear()
        self.table.setRowCount(0)

    def _apply_filter(self):
        tf = self._type_filter.currentText()
        sf = self._sev_filter.currentText()
        q = self._search.text().strip().lower()
        def match(d):
            if tf != "All Types" and d.get('detection_type') != tf:
                return False
            if sf != "All Severity" and d.get('severity') != sf:
                return False
            if q:
                hay = f"{d.get('source_ip','')} {d.get('dest_ip','')} {d.get('attack_type','')}".lower()
                if q not in hay:
                    return False
            return True
        self._render([d for d in self._detections if match(d)][:200])

    def _render(self, items: list):
        self.table.setRowCount(0)
        for det in items:
            row = self.table.rowCount()
            self.table.insertRow(row)
            sev = det.get('severity', '')
            sev_color = SEV_COLORS.get(sev, MUTED)
            dtype = det.get('detection_type', '')
            type_color = CYAN if dtype == 'DoS' else VIOLET
            conf = det.get('confidence', 0)

            self.table.setItem(row, 0, _mono(det.get('detection_id','')[:14]))
            self.table.setItem(row, 1, _item(det.get('timestamp',''), FAINT))
            self.table.setItem(row, 2, _item(dtype, type_color))
            attack_item = _item(det.get('attack_type',''), TEXT)
            reason = det.get('protocol', '') if dtype == 'Rootkit' else ''
            if reason:
                attack_item.setToolTip(f"Detection reason: {reason}")
            self.table.setItem(row, 3, attack_item)
            self.table.setItem(row, 4, _mono(det.get('source_ip','')))
            self.table.setItem(row, 5, _mono(det.get('dest_ip','')))
            sev_item = QTableWidgetItem(sev)
            sev_item.setForeground(QColor(sev_color))
            sev_item.setFont(QFont("Arial", 9, QFont.Weight.Bold))
            sev_item.setFlags(sev_item.flags() & ~Qt.ItemIsEditable)
            self.table.setItem(row, 6, sev_item)
            conf_item = QTableWidgetItem(f"{conf:.1f}%")
            conf_item.setForeground(QColor(sev_color))
            conf_item.setFont(mono_font(9))
            conf_item.setFlags(conf_item.flags() & ~Qt.ItemIsEditable)
            self.table.setItem(row, 7, conf_item)
            self.table.setItem(row, 8, _item(det.get('model',''), FAINT))
            self.table.setRowHeight(row, 34)

    # ─── theming ────────────────────────────────────────────────────────────
    def retheme(self):
        _sync_colors()
        self._scroll.setStyleSheet(
            "QScrollArea{border:none;background:transparent;}"
            "QScrollBar:vertical{background:transparent;width:10px;margin:0;}"
            "QScrollBar::handle:vertical{background:%s;border-radius:5px;min-height:30px;}"
            "QScrollBar::handle:vertical:hover{background:%s;}"
            "QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0;}"
            "QScrollBar::add-page:vertical,QScrollBar::sub-page:vertical{background:transparent;}"
            % (FAINT, CYAN))
        self._clr_btn.setIcon(icons.icon('reset', RED))
        self._apply_filter()


class AlertsView(QWidget):
    acknowledge_signal = Signal(str)
    acknowledge_all_signal = Signal()
    clear_signal = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._alerts = []
        self._build_ui()
        self.retheme()
        register_themed(self)

    def _build_ui(self):
        self._scroll = QScrollArea(self)
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.NoFrame)
        root = QWidget()
        rl = QVBoxLayout(root)
        rl.setContentsMargins(24,20,24,20)
        rl.setSpacing(16)
        self._scroll.setWidget(root)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0,0,0,0)
        outer.addWidget(self._scroll)

        hdr = QHBoxLayout()
        hdr.addWidget(page_header("Alert Center",
                                   "Severity-classified alerts · stored in SQLite database",
                                   "alerts"))
        hdr.addStretch()

        self._unread_badge = QLabel("0 unread")
        hdr.addWidget(self._unread_badge)

        self._ack_all = QPushButton(" Acknowledge All")
        self._ack_all.setIconSize(QSize(12, 12))
        self._ack_all.clicked.connect(self.acknowledge_all_signal.emit)
        hdr.addWidget(self._ack_all)

        self._export_btn = QPushButton(" Export CSV")
        self._export_btn.setIconSize(QSize(12, 12))
        self._export_btn.clicked.connect(self._export_csv)
        hdr.addWidget(self._export_btn)

        self._clear_btn = QPushButton(" Clear Alerts")
        self._clear_btn.setIconSize(QSize(12, 12))
        self._clear_btn.setObjectName("btn_danger")
        self._clear_btn.setCursor(Qt.PointingHandCursor)
        self._clear_btn.clicked.connect(self.clear_signal.emit)
        hdr.addWidget(self._clear_btn)
        rl.addLayout(hdr)

        tc = glass_card()
        tl = QVBoxLayout(tc)
        tl.setContentsMargins(0,0,0,0)

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels([
            "Alert ID", "Time", "Attack", "Severity",
            "Source", "Confidence", "Status", "Action"
        ])
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setMinimumHeight(400)
        attach_empty_state(self.table, 'alerts', "No alerts yet",
                            "Confirmed threats will be logged here for acknowledgement")
        tl.addWidget(self.table)
        rl.addWidget(tc)

    def add_alert(self, alert: dict):
        self._alerts.insert(0, alert)
        if len(self._alerts) > 500:
            self._alerts.pop()
        self._refresh()

    def refresh_all(self, alerts: list):
        self._alerts = alerts
        self._refresh()

    def clear(self):
        """Empty the alert list (in-memory + table + unread badge)."""
        self._alerts = []
        self._unread_badge.setText("0 unread")
        self.table.setRowCount(0)

    def _refresh(self):
        unread = sum(1 for a in self._alerts if not a.get('acknowledged'))
        self._unread_badge.setText(f"{unread} unread")
        self.table.setRowCount(0)
        for alert in self._alerts[:200]:
            row = self.table.rowCount()
            self.table.insertRow(row)
            sev = alert.get('severity', '')
            sev_color = SEV_COLORS.get(sev, MUTED)
            acked = bool(alert.get('acknowledged'))
            conf = alert.get('confidence', 0)
            alt_id = alert.get('alert_id', '')

            self.table.setItem(row, 0, _mono(alt_id[:14]))
            self.table.setItem(row, 1, _item(alert.get('timestamp',''), FAINT))
            attack_item = _item(alert.get('attack_type',''), TEXT)
            reason = alert.get('protocol', '') if alert.get('detection_type') == 'Rootkit' else ''
            if reason:
                attack_item.setToolTip(f"Detection reason: {reason}")
            self.table.setItem(row, 2, attack_item)
            sev_item = QTableWidgetItem(sev)
            sev_item.setForeground(QColor(sev_color))
            sev_item.setFont(QFont("Arial", 9, QFont.Weight.Bold))
            sev_item.setFlags(sev_item.flags() & ~Qt.ItemIsEditable)
            self.table.setItem(row, 3, sev_item)
            self.table.setItem(row, 4, _mono(alert.get('source_ip','')))
            conf_item = QTableWidgetItem(f"{conf:.1f}%")
            conf_item.setForeground(QColor(sev_color))
            conf_item.setFont(mono_font(9))
            conf_item.setFlags(conf_item.flags() & ~Qt.ItemIsEditable)
            self.table.setItem(row, 5, conf_item)

            status = "Acknowledged" if acked else "Unread"
            st_color = GREEN if acked else AMBER
            self.table.setItem(row, 6, _item(status, st_color))

            # Ack button
            btn = QPushButton("Ack")
            btn.setFixedHeight(24)
            btn.setFixedWidth(50)
            btn.setStyleSheet("font-size:9px;padding:2px 6px;")
            btn.setEnabled(not acked)
            btn.clicked.connect(lambda _, aid=alt_id: self.acknowledge_signal.emit(aid))
            self.table.setCellWidget(row, 7, btn)
            self.table.setRowHeight(row, 34)

    def _export_csv(self):
        from PySide6.QtWidgets import QFileDialog
        from backend.report_engine.report_engine import generate_csv
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "alerts.csv", "CSV Files (*.csv)")
        if path:
            generate_csv(path, self._alerts)

    # ─── theming ────────────────────────────────────────────────────────────
    def retheme(self):
        _sync_colors()
        self._scroll.setStyleSheet(
            "QScrollArea{border:none;background:transparent;}"
            "QScrollBar:vertical{background:transparent;width:10px;margin:0;}"
            "QScrollBar::handle:vertical{background:%s;border-radius:5px;min-height:30px;}"
            "QScrollBar::handle:vertical:hover{background:%s;}"
            "QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0;}"
            "QScrollBar::add-page:vertical,QScrollBar::sub-page:vertical{background:transparent;}"
            % (FAINT, CYAN))
        self._unread_badge.setStyleSheet(
            "font-size:11px;font-weight:700;color:%s;background:%s;"
            "border:1px solid %s;border-radius:4px;padding:4px 10px;"
            % (RED, _rgba(RED, 0.1), _rgba(RED, 0.3)))
        self._ack_all.setIcon(icons.icon('check', GREEN))
        self._export_btn.setIcon(icons.icon('csv', CYAN))
        self._clear_btn.setIcon(icons.icon('reset', RED))
        self._refresh()
