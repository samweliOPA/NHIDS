"""Main Window — NHIDS Network & Host Intrusion Detection System.

Wires the navigation, the nine views, and all backend engines together:
packet capture, the hybrid detector, the alert engine, and the SQLite store.
Also owns the periodic UI refresh loop and the page-transition animation.
"""
import logging
import os
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                                QStackedWidget, QLabel, QFrame, QStatusBar,
                                QMessageBox, QDialog, QFormLayout,
                                QSpinBox, QCheckBox, QDialogButtonBox,
                                QGraphicsOpacityEffect)
from PySide6.QtCore import QTimer, Qt, QPropertyAnimation, QEasingCurve, QEvent
from PySide6.QtGui import QAction, QIcon, QPixmap

from frontend.components.sidebar import Sidebar, DEFAULT_NAV as NAV_ITEMS
from frontend.components import icons
from frontend.components.titlebar import TitleBar, ResizeGrip
from frontend.components.toast import show_toast
from frontend.components.widgets import HelpTip
from frontend.components import widgets as wcolors
from frontend.views.dashboard_view import DashboardView
from frontend.views.capture_view import LiveCaptureView
from frontend.views.alerts_view import DetectionsView, AlertsView
from frontend.views.other_views import InspectorView, FlowView
from frontend.views.pcap_view import PcapView
from frontend.views.host_monitor_view import HostMonitorView
from frontend.views.reports_view import ReportsView
from frontend.themes.theme import get_theme
from frontend.themes.palette import get_theme_manager

from backend.models.model_loader import get_model_loader
from backend.alert_engine.alert_engine import get_alert_engine
from backend.packet_processing.packet_processor import get_packet_processor
from backend.core.hybrid_ids import get_hybrid_ids
from backend.database.db import get_stats, get_alerts

logger = logging.getLogger("main_window")


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self._ml = get_model_loader()
        self._ae = get_alert_engine()
        self._pp = get_packet_processor()
        self._ids = get_hybrid_ids()
        self._rk_scan_count = 0
        self._page_anim = None
        self._last_capture_error = ""
        self._status_kind = "ready"
        self._status_text = "Ready"
        self._tm = get_theme_manager()
        self._setup_ui()
        # Building all 9 views' widgets and then loading/deserializing both
        # ML models is a multi-hundred-ms-to-low-seconds synchronous chunk of
        # work with no natural yield point — while it runs, the Qt event loop
        # never turns, so the startup splash's timer-driven animations
        # visibly freeze instead of rotating fluently. Pumping the event
        # queue between phases lets the splash keep repainting throughout
        # construction instead of only after it (see main.py's splash calls).
        QApplication.processEvents()
        self._connect_signals()
        self._load_models()
        self._start_timers()
        self._tm.changed.connect(self._on_theme_changed)

    # ─── UI ────────────────────────────────────────────────────────────
    def _setup_ui(self):
        self.setWindowTitle("NHIDS — Network & Host Intrusion Detection System")
        icon_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "assets", "nhids_logo.ico"))
        png_icon_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "assets", "nhids_logo.png"))
        if os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))
        self.setMinimumSize(1024, 680)
        screen = QApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            self.resize(min(1440, avail.width() - 16), min(880, avail.height() - 16))
            self.move(avail.center() - self.rect().center())
        else:
            self.resize(1440, 880)
        self.setStyleSheet(get_theme(self._tm.name()))

        # Frameless custom chrome — see frontend/components/titlebar.py for why.
        self.setWindowFlag(Qt.FramelessWindowHint, True)

        central = QWidget(); central.setObjectName("central")
        self.setCentralWidget(central)
        main_ly = QVBoxLayout(central)
        main_ly.setContentsMargins(0, 0, 0, 0); main_ly.setSpacing(0)

        self.titlebar = TitleBar("NHIDS — Network & Host Intrusion Detection System", png_icon_path)
        self.titlebar.minimize_clicked.connect(self.showMinimized)
        self.titlebar.maximize_clicked.connect(self._toggle_maximize)
        self.titlebar.close_clicked.connect(self.close)
        main_ly.addWidget(self.titlebar)

        body = QWidget()
        body_ly = QHBoxLayout(body)
        body_ly.setContentsMargins(0, 0, 0, 0)
        body_ly.setSpacing(0)

        self.sidebar = Sidebar(NAV_ITEMS)
        body_ly.addWidget(self.sidebar)

        content_col = QWidget()
        content_ly = QVBoxLayout(content_col)
        content_ly.setContentsMargins(0, 0, 0, 0)
        content_ly.setSpacing(0)

        self._accent_frame = QFrame(); self._accent_frame.setFixedHeight(2)
        content_ly.addWidget(self._accent_frame)

        self.stack = QStackedWidget()
        content_ly.addWidget(self.stack, 1)

        self.dash_view = DashboardView()
        self.cap_view = LiveCaptureView()
        self.insp_view = InspectorView()
        self.flow_view = FlowView()
        self.pcap_view = PcapView()
        self.host_view = HostMonitorView()
        self.det_view = DetectionsView()
        self.alert_view = AlertsView()
        self.report_view = ReportsView()
        for v in [self.dash_view, self.cap_view, self.insp_view, self.flow_view,
                  self.pcap_view, self.host_view, self.det_view,
                  self.alert_view, self.report_view]:
            self.stack.addWidget(v)

        content_ly.addWidget(self._build_footer())
        body_ly.addWidget(content_col, 1)
        main_ly.addWidget(body, 1)

        self._statusbar = QStatusBar()
        self.setStatusBar(self._statusbar)
        self._status_lbl = QLabel("Initialising…")
        self._statusbar.addWidget(self._status_lbl)
        self._setup_menu()
        self._setup_resize_grips()
        self._restyle_chrome()

    def _setup_resize_grips(self):
        """Frameless windows lose the OS resize border, so we hand thin
        edge/corner strips off to QWindow.startSystemResize — see
        frontend/components/titlebar.py:ResizeGrip."""
        specs = [
            (Qt.TopEdge, Qt.SizeVerCursor),
            (Qt.BottomEdge, Qt.SizeVerCursor),
            (Qt.LeftEdge, Qt.SizeHorCursor),
            (Qt.RightEdge, Qt.SizeHorCursor),
            (Qt.TopEdge | Qt.LeftEdge, Qt.SizeFDiagCursor),
            (Qt.TopEdge | Qt.RightEdge, Qt.SizeBDiagCursor),
            (Qt.BottomEdge | Qt.LeftEdge, Qt.SizeBDiagCursor),
            (Qt.BottomEdge | Qt.RightEdge, Qt.SizeFDiagCursor),
        ]
        self._grips = [ResizeGrip(edges, cursor, self) for edges, cursor in specs]
        for g in self._grips:
            g.raise_()
        self._layout_grips()

    def _layout_grips(self):
        w, h = self.width(), self.height()
        gw = 5
        (top, bottom, left, right, tl, tr, bl, br) = self._grips
        top.setGeometry(gw, 0, max(0, w - 2 * gw), gw)
        bottom.setGeometry(gw, h - gw, max(0, w - 2 * gw), gw)
        left.setGeometry(0, gw, gw, max(0, h - 2 * gw))
        right.setGeometry(w - gw, gw, gw, max(0, h - 2 * gw))
        tl.setGeometry(0, 0, gw, gw)
        tr.setGeometry(w - gw, 0, gw, gw)
        bl.setGeometry(0, h - gw, gw, gw)
        br.setGeometry(w - gw, h - gw, gw, gw)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "_grips"):
            self._layout_grips()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.WindowStateChange and hasattr(self, "_grips"):
            maximized = self.isMaximized()
            for g in self._grips:
                g.setVisible(not maximized)
            self.titlebar.set_maximized(maximized)

    def _toggle_maximize(self):
        if self.isMaximized():
            self.showNormal()
        else:
            self.showMaximized()

    def _build_footer(self) -> QFrame:
        f = QFrame(); f.setFixedHeight(30)
        f.setObjectName("appFooter")
        ly = QHBoxLayout(f); ly.setContentsMargins(20, 0, 20, 0)
        l = QLabel("NHIDS — Network & Host Intrusion Detection System")
        l.setObjectName("footerLbl")
        r = QLabel("DoS Detection · Rootkit Detection · Real-time Monitoring")
        r.setObjectName("footerLbl")
        ly.addWidget(l); ly.addStretch(); ly.addWidget(r)
        self._footer_frame = f
        self._footer_lbls = (l, r)
        return f

    def _setup_menu(self):
        mb = self.menuBar()
        icn_color = self._tm.pal()["text_muted"]
        file_m = mb.addMenu("File")
        for lbl, fn, icn in [("Export Report", lambda: self._go("reports"), "export"),
                             ("Exit", self.close, "close")]:
            a = QAction(icons.icon(icn, icn_color), lbl, self); a.triggered.connect(fn); file_m.addAction(a)
            if lbl == "Export Report":
                file_m.addSeparator()

        view_m = mb.addMenu("View")
        for pid, name, icn in NAV_ITEMS:
            a = QAction(icons.icon(icn, icn_color), name, self)
            a.triggered.connect(lambda checked=False, p=pid: self._go(p))
            view_m.addAction(a)

        tools_m = mb.addMenu("Tools")
        clr_a = QAction(icons.icon('reset', icn_color), "Clear Alerts", self); clr_a.triggered.connect(self._on_clear_alerts)
        clrd_a = QAction(icons.icon('reset', icn_color), "Clear Detection Logs", self); clrd_a.triggered.connect(self._on_clear_detections)
        reset_a = QAction(icons.icon('refresh', icn_color), "New Session (Reset All)", self); reset_a.triggered.connect(self._on_reset)
        set_a = QAction(icons.icon('settings', icn_color), "Settings", self); set_a.triggered.connect(self._show_settings)
        for a in (clr_a, clrd_a, reset_a):
            tools_m.addAction(a)
        tools_m.addSeparator(); tools_m.addAction(set_a)

        help_m = mb.addMenu("Help")
        a = QAction(icons.icon('info', icn_color), "About NHIDS", self); a.triggered.connect(self._show_about); help_m.addAction(a)

    def _rebuild_menu(self):
        self.menuBar().clear()
        self._setup_menu()

    def _restyle_chrome(self):
        p = self._tm.pal()
        self._accent_frame.setStyleSheet(
            "QFrame{border:none;background:qlineargradient(x1:0,y1:0,x2:1,y2:0,"
            "stop:0 %s, stop:0.5 %s, stop:1 %s);}" % (p["accent"], p["accent_alt"], p["accent"]))
        self._statusbar.setStyleSheet(
            "QStatusBar{background:%s;border-top:1px solid %s;color:%s;"
            "font-size:11px;padding:0 14px;} QStatusBar::item{border:none;}"
            % (p["sidebar_bg"], p["border"], p["text_dim"]))
        self._footer_frame.setStyleSheet(
            "QFrame#appFooter{background:%s;border-top:1px solid %s;}" % (p["sidebar_bg"], p["border"]))
        for lbl in self._footer_lbls:
            lbl.setStyleSheet("color:%s;font-size:10px;background:transparent;" % p["text_dim"])

    # ─── theme reactivity ───────────────────────────────────────────────
    def _kind_color(self, kind: str) -> str:
        return {
            'ready': wcolors.ACCENT,
            'active': wcolors.ACCENT_ALT,
            'error': wcolors.ACCENT_DANGER,
            'warning': wcolors.ACCENT_GOLD,
        }[kind]

    def _set_sidebar_status(self, text: str, kind: str):
        self._status_text = text
        self._status_kind = kind
        self.sidebar.set_status(text, self._kind_color(kind))

    def _on_theme_changed(self):
        self.setStyleSheet(get_theme(self._tm.name()))
        self._restyle_chrome()
        self._rebuild_menu()
        self._set_sidebar_status(self._status_text, self._status_kind)

    # ─── SIGNALS ───────────────────────────────────────────────────────
    def _connect_signals(self):
        self.sidebar.page_changed.connect(self._on_page_changed)
        self.cap_view.start_capture.connect(self._start_capture)
        self.cap_view.stop_capture.connect(self._stop_capture)
        self._pp.packet_received.connect(self._on_packet)
        self._pp.capture_started.connect(self._on_capture_started)
        self._pp.capture_stopped.connect(self._on_capture_stopped)
        self._pp.capture_error.connect(self._on_capture_error)
        self._pp.stats_updated.connect(self._on_stats)
        self._ae.alert_created.connect(self._on_alert)
        self._ids.host_stats_ready.connect(self.host_view._on_host_stats)
        self._ids.host_stats_ready.connect(self._on_host_scan)

        # FIX: the acknowledge controls were never connected before — now live.
        self.alert_view.acknowledge_signal.connect(self._on_acknowledge)
        self.alert_view.acknowledge_all_signal.connect(self._on_acknowledge_all)

        # Clear / reset controls
        self.alert_view.clear_signal.connect(self._on_clear_alerts)
        self.det_view.clear_signal.connect(self._on_clear_detections)
        self.dash_view.request_reset.connect(self._on_reset)
        self.dash_view.request_export.connect(lambda: self._go("reports"))

    def _on_page_changed(self, page_id: str):
        pages = {
            'dashboard': self.dash_view, 'capture': self.cap_view,
            'inspector': self.insp_view, 'flow': self.flow_view,
            'pcap': self.pcap_view, 'host': self.host_view,
            'detections': self.det_view, 'alerts': self.alert_view,
            'reports': self.report_view,
        }
        if page_id in pages:
            self._fade_to(pages[page_id])
        if page_id == 'alerts':
            self.alert_view.refresh_all(get_alerts(500))
            self.sidebar.set_badge('alerts', 0)
        if page_id == 'reports':
            self.report_view.set_model_status(
                self._ml.dos_loaded, self._ml.rootkit_loaded,
                self._ml.model_meta('dos'), self._ml.model_meta('rootkit'))

    def _fade_to(self, widget):
        """Smooth opacity fade-in when switching pages."""
        self.stack.setCurrentWidget(widget)
        eff = QGraphicsOpacityEffect(widget)
        widget.setGraphicsEffect(eff)
        anim = QPropertyAnimation(eff, b"opacity")
        anim.setDuration(220); anim.setStartValue(0.0); anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.finished.connect(lambda: widget.setGraphicsEffect(None))
        anim.start()
        self._page_anim = anim  # keep a reference

    def _go(self, pid: str):
        self.sidebar.set_page(pid)

    # ─── BACKEND ───────────────────────────────────────────────────────
    def _load_models(self):
        self._status_lbl.setText("Loading detection engines…")
        results = self._ml.load_all()
        QApplication.processEvents()
        self._ids.reinitialize_extractors()
        self._ids.start()

        self.cap_view.load_interfaces(self._pp.get_interfaces())
        QApplication.processEvents()
        self.dash_view.set_engine_status(results.get('dos', False), results.get('rootkit', False))
        self.dash_view.set_model_metrics(self._ml.model_meta('dos'), self._ml.model_meta('rootkit'))

        msgs = ["DoS Engine ✓" if results.get('dos') else "DoS Engine ✗",
                "Rootkit Engine ✓" if results.get('rootkit') else "Rootkit Engine ✗"]
        self._status_lbl.setText(" · ".join(msgs))
        self._set_sidebar_status("Ready", "ready" if all(results.values()) else "warning")
        QTimer.singleShot(3000, lambda: self._status_lbl.setText("System Ready · All engines active"))

    def _on_host_scan(self, _data: dict):
        """Fires once per REAL rootkit-detection scan (backend/core/hybrid_ids.py's
        _rk_loop), not a separate cosmetic timer — the previous implementation
        ticked its own independent 3s QTimer that drifted out of sync with the
        actual scan cadence over a long session, so the displayed "Scan #N"
        count and log could silently diverge from how many scans had really
        run."""
        self._rk_scan_count += 1
        self.host_view.update_scan_count(self._rk_scan_count)
        self.host_view.add_scan_log(
            f"Scan #{self._rk_scan_count} — collecting host features — XGBoost inference running",
            wcolors.TXT_DIM)

    def _start_capture(self, iface: str, flt: str):
        self._pp.start_capture(iface, flt)

    def _stop_capture(self):
        self._pp.stop_capture()

    def _on_capture_started(self, iface: str):
        self._last_capture_error = ""
        self.cap_view.on_capture_started(iface)
        self._set_sidebar_status("Capturing", "active")
        self._status_lbl.setText(f"Capture active on {iface}")
        self.dash_view.set_capture_status(True)

    def _on_capture_stopped(self):
        self.cap_view.on_capture_stopped()
        if self._last_capture_error:
            self._set_sidebar_status("Capture error", "error")
            self._status_lbl.setText(self._last_capture_error)
        else:
            self._set_sidebar_status("Ready", "ready")
            self._status_lbl.setText("Capture stopped")
        self.dash_view.set_capture_status(False)

    def _on_capture_error(self, message: str):
        self._last_capture_error = message
        self.cap_view.on_capture_error(message)
        self._set_sidebar_status("Capture error", "error")
        self._status_lbl.setText(message)
        self.dash_view.set_capture_status(False)
        show_toast(self, message, "error")

    def _on_packet(self, info: dict):
        self.cap_view.on_packet(info)
        self.insp_view.add_packet(info)
        self.flow_view.update_from_packet(info)

    def _on_stats(self, stats: dict):
        pps = stats.get('pps', 0)
        self.dash_view.update_stats({**stats, **get_stats()}, pps)
        self.cap_view.update_stats(stats)
        self.flow_view.update_stats(stats)

    def _on_alert(self, alert: dict):
        self.dash_view.add_feed_line(alert)
        self.det_view.add_detection(alert)
        self.alert_view.add_alert(alert)
        if alert.get('detection_type') == 'Rootkit':
            self.host_view.on_rootkit_alert(alert)
        # Use in-memory recent list for badge counts — avoids SQLite on every alert.
        # The periodic 2-second refresh handles full stat sync.
        recent = self._ae.get_recent(500)
        unread = sum(1 for a in recent if not a.get('acknowledged'))
        self.sidebar.set_badge('alerts', unread)
        self.sidebar.set_badge('detections', len(recent))
        sev = alert.get('severity', '')
        if sev in ('CRITICAL', 'HIGH'):
            self._status_lbl.setText(
                f"[{sev}] {alert.get('detection_type')} — "
                f"{alert.get('attack_type')} from {alert.get('source_ip')}")

    # ─── acknowledge (previously dead) ─────────────────────────────────
    def _on_acknowledge(self, alert_id: str):
        self._ae.acknowledge(alert_id)
        self.alert_view.refresh_all(get_alerts(500))
        self.sidebar.set_badge('alerts', get_stats().get('unread', 0))

    def _on_acknowledge_all(self):
        self._ae.acknowledge_all()
        self.alert_view.refresh_all(get_alerts(500))
        self.sidebar.set_badge('alerts', 0)

    # ─── clear logs / reset to new ─────────────────────────────────────
    def _confirm(self, title: str, text: str) -> bool:
        return QMessageBox.question(
            self, title, text,
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes

    def _on_clear_alerts(self):
        if not self._confirm("Clear Alerts",
                             "Delete all alerts from the database? This cannot be undone."):
            return
        self._ae.clear_alerts()
        self.alert_view.clear()
        self.sidebar.set_badge('alerts', 0)
        self._refresh_now()
        self._status_lbl.setText("Alerts cleared")
        show_toast(self, "All alerts cleared", "warning")

    def _on_clear_detections(self):
        if not self._confirm("Clear Detection Logs",
                             "Delete all detection-log entries? This cannot be undone."):
            return
        self._ae.clear_detections()
        self.det_view.clear()
        self.sidebar.set_badge('detections', 0)
        self._refresh_now()
        self._status_lbl.setText("Detection logs cleared")
        show_toast(self, "Detection logs cleared", "warning")

    def _on_reset(self):
        if not self._confirm("New Session",
                             "Reset the system to a new state?\n\n"
                             "This clears all alerts, detection logs and report history "
                             "so the dashboard starts empty. This cannot be undone."):
            return
        if self._pp.is_capturing():
            self._pp.stop_capture()
        self._ae.reset()
        self.alert_view.clear()
        self.det_view.clear()
        self.dash_view.reset()
        self.host_view.clear_feed()
        self.report_view.refresh_history()
        self.sidebar.set_badge('alerts', 0)
        self.sidebar.set_badge('detections', 0)
        self._set_sidebar_status("Ready", "ready")
        self._rk_scan_count = 0
        self._refresh_now()
        self._status_lbl.setText("New session started — all data cleared")
        show_toast(self, "New session started — all data cleared", "success")

    def _refresh_now(self):
        cap_stats = self._pp.get_statistics()
        self.dash_view.update_stats({**cap_stats, **get_stats()}, cap_stats.get('pps', 0))

    def _start_timers(self):
        self._refresh_timer = QTimer()
        self._refresh_timer.timeout.connect(self._periodic_refresh)
        self._refresh_timer.start(2000)

    def _periodic_refresh(self):
        cap_stats = self._pp.get_statistics()
        self.dash_view.update_stats({**cap_stats, **get_stats()}, cap_stats.get('pps', 0))


    # ─── DIALOGS ───────────────────────────────────────────────────────
    def _show_settings(self):
        p = self._tm.pal()
        d = QDialog(self); d.setWindowTitle("NHIDS Settings"); d.setMinimumWidth(430)
        d.setStyleSheet(
            "QDialog{background:%s;} QLabel{color:%s;font-size:12px;}"
            "QSpinBox{background:%s;border:1px solid %s;border-radius:6px;padding:6px 10px;color:%s;}"
            "QCheckBox{color:%s;} QCheckBox::indicator{width:14px;height:14px;border:2px solid %s;border-radius:3px;}"
            "QCheckBox::indicator:checked{background:%s;border-color:%s;}" % (
                p["bg_sunken"], p["text_body"],
                p["bg_surface"], p["border"], p["text_body"],
                p["text_body"], p["border"],
                p["accent"], p["accent"]))
        ly = QVBoxLayout(d); ly.setContentsMargins(24, 24, 24, 24); ly.setSpacing(16)
        title_row = QHBoxLayout(); title_row.setSpacing(8)
        tl = QLabel("NHIDS Settings")
        tl.setStyleSheet("font-size:16px;font-weight:700;color:%s;" % p["text_heading"])
        title_row.addWidget(tl)
        title_row.addWidget(HelpTip(
            "Recommended demo values: DoS threshold 80%, rootkit threshold 85%, "
            "minimum 12 packets, 2 confirmations."))
        title_row.addStretch()
        ly.addLayout(title_row)
        fm = QFormLayout(); fm.setSpacing(12)

        buf = QSpinBox(); buf.setRange(1000, 100000); buf.setSingleStep(1000)
        buf.setValue(self._pp.buffer_size)
        fm.addRow("Packet Buffer Size:", buf)

        dos_thr = QSpinBox(); dos_thr.setRange(50, 99); dos_thr.setValue(int(self._ids.dos_alert_threshold))
        fm.addRow("DoS Alert Threshold (%):", dos_thr)

        rk_thr = QSpinBox(); rk_thr.setRange(50, 99); rk_thr.setValue(int(self._ids.rootkit_alert_threshold))
        fm.addRow("Rootkit Alert Threshold (%):", rk_thr)

        min_pkts = QSpinBox(); min_pkts.setRange(1, 200); min_pkts.setValue(int(self._ids.dos_min_packets))
        fm.addRow("Min Packets Before DoS Alert:", min_pkts)

        confirms = QSpinBox(); confirms.setRange(1, 10); confirms.setValue(int(self._ids.dos_confirmations))
        fm.addRow("DoS Confirmations:", confirms)

        hm = QCheckBox(); hm.setChecked(self._ids.rootkit_enabled)
        fm.addRow("Host Monitor Active:", hm)
        ly.addLayout(fm)

        btns = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        btns.accepted.connect(d.accept); btns.rejected.connect(d.reject)
        ly.addWidget(btns)
        if d.exec() == QDialog.Accepted:
            self._pp.set_buffer_size(buf.value())
            self._ids.configure_detection(dos_threshold=dos_thr.value(),
                                          rootkit_threshold=rk_thr.value(),
                                          dos_min_packets=min_pkts.value(),
                                          dos_confirmations=confirms.value())
            self._ids.set_rootkit_enabled(hm.isChecked())
            self.host_view.set_monitoring_active(hm.isChecked())
            self._status_lbl.setText("Settings applied — false-positive gates updated")
            show_toast(self, "Settings applied", "success")

    def _show_about(self):
        dos_meta = self._ml.model_meta('dos')
        rk_meta = self._ml.model_meta('rootkit')
        dos_line = f"DoS: {dos_meta.get('algorithm', '?')} · {dos_meta.get('dataset', '?')} · {dos_meta.get('n_features', '?')} features"
        rk_line = f"Rootkit: {rk_meta.get('algorithm', '?')} · {rk_meta.get('dataset', '?')} · {rk_meta.get('n_features', '?')} features"
        box = QMessageBox(self)
        box.setWindowTitle("About NHIDS")
        # Use the same shield logo shown top-left in the sidebar (NAV_LOGO_PATH
        # in sidebar.py) instead of QMessageBox.about()'s generic info icon —
        # a plain QMessageBox lets us set a custom icon pixmap, the static
        # .about() helper does not.
        logo_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..",
                                                  "assets", "nhids_header_logo.png"))
        if os.path.exists(logo_path):
            box.setIconPixmap(QPixmap(logo_path).scaled(
                64, 64, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        box.setText(
            f"<h3 style='color:{self._tm.pal()['accent_alt']}'>NHIDS v1.2</h3>"
            "<p><b>Network & Host Intrusion Detection System</b></p>"
            "<p>Simultaneously detects <b>Denial of Service (DoS)</b> attacks at the network level "
            "and <b>Rootkit intrusions</b> at the host level using machine learning "
            "combined with explainable deterministic checks.</p>"
            f"<p>{dos_line}<br>{rk_line}</p>"
            "<p>Live capture via <b>Scapy</b> · SQLite persistence · PDF/CSV/JSON reports</p>")
        box.exec()

    def closeEvent(self, event):
        if self._pp.is_capturing():
            self._pp.stop_capture()
        self._ids.stop()
        self.host_view.stop_monitoring()
        self.pcap_view.stop_analysis()
        event.accept()
