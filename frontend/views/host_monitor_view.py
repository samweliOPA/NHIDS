"""Host Monitor View — real-time OS-level monitoring for Rootkit detection"""
from datetime import datetime
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                                QFrame, QTableWidget, QTableWidgetItem,
                                QHeaderView, QScrollArea, QTextEdit)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont

from frontend.components.widgets import (glass_card, section_header, page_header, PulsingDot,
                                          StatCard, MiniLineChart, SEV_COLORS, mono_font,
                                          attach_empty_state, register_themed)
from frontend.components import icons
from frontend.components import widgets as W
from frontend.themes.palette import get_theme_manager

_tm = get_theme_manager()

CYAN = VIOLET = GREEN = AMBER = RED = TEXT = MUTED = FAINT = ""
BG_PAGE = BORDER = ""


def _sync_colors():
    global CYAN, VIOLET, GREEN, AMBER, RED, TEXT, MUTED, FAINT, BG_PAGE, BORDER
    CYAN, VIOLET, GREEN, AMBER, RED = (
        W.ACCENT_ALT, W.ACCENT_GOLD, W.ACCENT, W.ACCENT_GOLD, W.ACCENT_DANGER)
    TEXT, MUTED, FAINT = W.TXT_HEADING, W.TXT_MUTED, W.TXT_DIM
    p = _tm.pal()
    BG_PAGE, BORDER = p["bg_page"], p["border"]


_sync_colors()


def _rgba(hex_color: str, alpha: float) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def _item(t, c=None):
    i = QTableWidgetItem(str(t))
    i.setForeground(QColor(c or TEXT))
    i.setFlags(i.flags() & ~Qt.ItemIsEditable)
    return i

def _mono(t, c=None):
    i = QTableWidgetItem(str(t))
    i.setForeground(QColor(c or MUTED))
    i.setFont(mono_font(9))
    i.setFlags(i.flags() & ~Qt.ItemIsEditable)
    return i


class HostMonitorView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._running = False
        self._scan_count = 0
        self._threat_count = 0
        self._cpu_hist = [0.0]*60
        self._mem_hist = [0.0]*60
        self._monitoring_active = True
        self._build_ui()
        self.retheme()
        register_themed(self)
        self._start_monitoring()

    def _build_ui(self):
        self._scroll = QScrollArea(self)
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.NoFrame)
        root = QWidget()
        rl = QVBoxLayout(root)
        rl.setContentsMargins(24, 20, 24, 20)
        rl.setSpacing(18)
        self._scroll.setWidget(root)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(self._scroll)

        # Header
        hdr = QHBoxLayout()
        hdr.addWidget(page_header("Host Monitor",
                                   "Real-time OS monitoring · Rootkit detection via system behaviour analysis",
                                   "host"))
        hdr.addStretch()
        self._status_lbl = QLabel("MONITORING ACTIVE")
        self._status_dot = PulsingDot(GREEN, 5)
        hdr.addWidget(self._status_dot)
        hdr.addWidget(self._status_lbl)
        rl.addLayout(hdr)

        # Stat cards
        sr = QHBoxLayout(); sr.setSpacing(14)
        self.sc_cpu    = StatCard("CPU Usage",      "0%",  CYAN, "", "chip")
        self.sc_mem    = StatCard("Memory Usage",   "0%",  VIOLET, "", "memory")
        self.sc_procs  = StatCard("Processes",      "0",   GREEN, "Running", "processes")
        self.sc_scans  = StatCard("ML Scans Done",  "0",   AMBER, "Every 3 seconds", "scans")
        for sc in [self.sc_cpu, self.sc_mem, self.sc_procs, self.sc_scans]:
            sr.addWidget(sc)
        rl.addLayout(sr)

        # Charts row
        charts_row = QHBoxLayout(); charts_row.setSpacing(14)

        cpu_card = glass_card()
        cpu_ly = QVBoxLayout(cpu_card)
        cpu_ly.setContentsMargins(16, 14, 16, 14); cpu_ly.setSpacing(8)
        self._cpu_lbl = QLabel("0%")
        ch = section_header("CPU Usage (%)", "chip", right_widget=self._cpu_lbl)
        cpu_ly.addLayout(ch)
        self.cpu_chart = MiniLineChart(CYAN, BG_PAGE, 60)
        self.cpu_chart.setMinimumHeight(80)
        cpu_ly.addWidget(self.cpu_chart)
        charts_row.addWidget(cpu_card)

        mem_card = glass_card()
        mem_ly = QVBoxLayout(mem_card)
        mem_ly.setContentsMargins(16, 14, 16, 14); mem_ly.setSpacing(8)
        self._mem_lbl = QLabel("0%")
        mh = section_header("Memory Usage (%)", "memory", lambda: VIOLET, right_widget=self._mem_lbl)
        mem_ly.addLayout(mh)
        self.mem_chart = MiniLineChart(VIOLET, BG_PAGE, 60)
        self.mem_chart.setMinimumHeight(80)
        mem_ly.addWidget(self.mem_chart)
        charts_row.addWidget(mem_card)
        rl.addLayout(charts_row)

        # Bottom: process table + detection feed
        bot = QHBoxLayout(); bot.setSpacing(14)

        proc_card = glass_card()
        proc_ly = QVBoxLayout(proc_card)
        proc_ly.setContentsMargins(0, 14, 0, 0); proc_ly.setSpacing(0)
        ph = QHBoxLayout(); ph.setContentsMargins(16, 0, 16, 8)
        ph.addLayout(section_header("Top Processes", "processes"))
        proc_ly.addLayout(ph)
        self.proc_table = QTableWidget(0, 4)
        self.proc_table.setHorizontalHeaderLabels(["PID", "Name", "CPU %", "Mem %"])
        self.proc_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.proc_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.proc_table.verticalHeader().setVisible(False)
        self.proc_table.setShowGrid(False)
        self.proc_table.setMinimumHeight(250)
        attach_empty_state(self.proc_table, 'processes', "Collecting process list…")
        proc_ly.addWidget(self.proc_table)
        bot.addWidget(proc_card, 5)

        feed_card = glass_card()
        feed_ly = QVBoxLayout(feed_card)
        feed_ly.setContentsMargins(16, 14, 16, 14); feed_ly.setSpacing(8)
        live_row = QHBoxLayout(); live_row.setSpacing(6)
        self._live_dot = PulsingDot(VIOLET, 4)
        live_row.addWidget(self._live_dot)
        self._live_lbl = QLabel("LIVE")
        live_row.addWidget(self._live_lbl)
        fh = section_header("Rootkit Scan Feed", "fingerprint", lambda: VIOLET)
        fh.addLayout(live_row)
        feed_ly.addLayout(fh)
        self.rk_feed = QTextEdit()
        self.rk_feed.setReadOnly(True)
        self.rk_feed.setMinimumHeight(250)
        feed_ly.addWidget(self.rk_feed)
        bot.addWidget(feed_card, 5)
        rl.addLayout(bot)

    def _start_monitoring(self):
        """Metrics are pushed in via `_on_host_stats`, driven by HybridIDS's
        rootkit-detection loop (backend/core/hybrid_ids.py) which already
        does a full psutil.process_iter() pass every ~3s on its own
        background thread for ML feature extraction. This view used to run
        its own *second*, independent psutil scan (every 2s) purely for
        display — two threads both hammering per-process syscalls
        concurrently was enough GIL contention to stall the Qt main thread
        for multi-second stretches even though neither ran ON the main
        thread. Reusing hybrid_ids's single scan halves that load and
        removes a redundant thread entirely.
        """
        self._running = True
        self._add_log("Host monitor started — collecting system metrics", GREEN)
        self._add_log("XGBoost rootkit model active — scanning every 3 seconds", VIOLET)

    def set_monitoring_active(self, active: bool):
        """Reflect Settings -> Host Monitor Active in the header badge."""
        self._monitoring_active = active
        self._apply_status_badge()
        if active:
            self._add_log("Host monitoring resumed", GREEN)
        else:
            self._add_log("Host monitoring paused from Settings", AMBER)

    def _apply_status_badge(self):
        if self._monitoring_active:
            self._status_lbl.setText("MONITORING ACTIVE")
            c = GREEN
        else:
            self._status_lbl.setText("MONITORING PAUSED")
            c = AMBER
        self._status_lbl.setStyleSheet(
            "font-size:11px;font-weight:700;color:%s;background:%s;"
            "border:1px solid %s;border-radius:4px;padding:4px 10px;"
            % (c, _rgba(c, 0.1), _rgba(c, 0.3)))
        self._status_dot.set_color(c)

    def stop_monitoring(self):
        """No dedicated thread to stop anymore — kept as a no-op so
        MainWindow.closeEvent's call site doesn't need to change."""
        self._running = False

    def _on_host_stats(self, data: dict):
        """Apply metrics collected by HybridIDS's background thread — cheap
        Qt widget updates only, no psutil calls on the GUI thread."""
        cpu = data.get('cpu', 0.0)
        mem_percent = data.get('mem_percent', 0.0)
        self.sc_cpu.set_value(f"{cpu:.1f}%")
        self.sc_mem.set_value(f"{mem_percent:.1f}%")
        self.sc_procs.set_value(str(data.get('proc_count', 0)))
        self._cpu_lbl.setText(f"{cpu:.1f}%")
        self._mem_lbl.setText(f"{mem_percent:.1f}%")
        self.cpu_chart.push(cpu)
        self.mem_chart.push(mem_percent)

        self.proc_table.setRowCount(0)
        for pid, name, cpu_pct, mem_pct in data.get('top', []):
            r = self.proc_table.rowCount()
            self.proc_table.insertRow(r)
            cpu_color = RED if cpu_pct > 50 else AMBER if cpu_pct > 20 else MUTED
            self.proc_table.setItem(r, 0, _mono(str(pid), FAINT))
            self.proc_table.setItem(r, 1, _item(str(name)[:30], TEXT))
            self.proc_table.setItem(r, 2, _item(f"{cpu_pct:.1f}%", cpu_color))
            self.proc_table.setItem(r, 3, _item(f"{mem_pct:.2f}%", MUTED))
            self.proc_table.setRowHeight(r, 26)

    def update_scan_count(self, count: int):
        self._scan_count = count
        self.sc_scans.set_value(str(count))

    def on_rootkit_alert(self, alert: dict):
        sev = alert.get('severity','')
        conf = alert.get('confidence', 0)
        color = SEV_COLORS.get(sev, MUTED)
        ts = alert.get('timestamp','')
        target = alert.get('source_ip', '') or 'host-wide'
        msg = (f'<span style="color:{FAINT}">{ts}</span>  '
               f'<span style="color:{color}"><b>[{sev}]</b></span>  '
               f'<span style="color:{TEXT}">Rootkit Intrusion Detected — {target}</span>  '
               f'<span style="color:{FAINT}">{conf:.1f}%</span>')
        self._add_log_html(msg)

    def add_scan_log(self, msg: str, color: str = None):
        self._add_log(msg, color)

    def clear_feed(self):
        """Clear the rootkit scan feed (used by the New Session reset)."""
        self.rk_feed.clear()

    def _add_log(self, msg: str, color: str = None):
        ts = datetime.now().strftime("%H:%M:%S")
        self.rk_feed.append(
            f'<span style="font-family:Consolas;font-size:10px;color:{color or FAINT}">'
            f'<span style="color:{FAINT}">{ts}</span>  {msg}</span>')
        sb = self.rk_feed.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _add_log_html(self, html: str):
        self.rk_feed.append(f'<span style="font-family:Consolas;font-size:10px">{html}</span>')
        sb = self.rk_feed.verticalScrollBar()
        sb.setValue(sb.maximum())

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
            % (BORDER, CYAN))
        self._apply_status_badge()
        self._cpu_lbl.setStyleSheet("font-size:11px;font-weight:700;color:%s;" % CYAN)
        self._mem_lbl.setStyleSheet("font-size:11px;font-weight:700;color:%s;" % VIOLET)
        self._live_lbl.setStyleSheet("font-size:10px;font-weight:700;color:%s;" % VIOLET)
        self._live_dot.set_color(VIOLET)
        self.rk_feed.setStyleSheet(
            "QTextEdit { background:%s; border:1px solid %s; border-radius:6px;"
            "font-family:Consolas,monospace; font-size:10px; color:%s; padding:6px; }"
            % (BG_PAGE, BORDER, MUTED))
        self.sc_cpu.set_color(CYAN)
        self.sc_mem.set_color(VIOLET)
        self.sc_procs.set_color(GREEN)
        self.sc_scans.set_color(AMBER)
        self.cpu_chart.set_color(CYAN)
        self.cpu_chart.set_bg(BG_PAGE)
        self.mem_chart.set_color(VIOLET)
        self.mem_chart.set_bg(BG_PAGE)
