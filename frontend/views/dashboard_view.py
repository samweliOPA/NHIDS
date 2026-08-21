"""Security Operations Dashboard - the presentation centrepiece.

Panels: a security-status hero with an animated risk gauge and detection
counters; a live detection feed; an attack-distribution donut; a real-time
network-traffic sparkline; model-performance metrics and a system-overview
status board. Brand identity (logo/name) lives in the sidebar now, not here.

The visual layer follows the app-wide Dark/Light theme (see
frontend/themes/palette.py) with restrained motion: pulsing live dots and a
staggered fade-in on first show. The public update API (update_stats,
add_feed_line, set_engine_status, set_model_metrics, set_capture_status,
reset) is unchanged.
"""
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
                                QLabel, QFrame, QScrollArea, QPushButton, QTextEdit,
                                QGraphicsOpacityEffect)
from PySide6.QtCore import Qt, Signal, QTimer, QPropertyAnimation, QEasingCurve
from PySide6.QtGui import QFont

from frontend.components.widgets import (
    StatCard, MiniLineChart, RiskGauge, DonutChart, glass_card,
    section_header, PulsingDot, SEV_COLORS, mono_font, overlay_label,
    register_themed)
from frontend.components import icons
from frontend.components import widgets as W
from frontend.themes.palette import get_theme_manager

_tm = get_theme_manager()

# ── palette ──────────────────────────────────────────────────────────────────
# Live module colours, synced from the active theme (frontend/themes/palette.py)
# whenever ThemeManager emits `changed` — see DashboardView.retheme(). Plain
# reassignment (not default-parameter capture) is what keeps every reader —
# including closures built at construction time — current; see widgets.py's
# header comment for the full rationale.
CYAN = VIOLET = GREEN = AMBER = RED = TEXT = MUTED = FAINT = ""
BG_PAGE = BG_SUNKEN = SCROLL_HANDLE = ""


def _sync_colors():
    global CYAN, VIOLET, GREEN, AMBER, RED, TEXT, MUTED, FAINT
    global BG_PAGE, BG_SUNKEN, SCROLL_HANDLE
    CYAN, VIOLET, GREEN, AMBER, RED = (
        W.ACCENT_ALT, W.ACCENT_GOLD, W.ACCENT, W.ACCENT_GOLD, W.ACCENT_DANGER)
    TEXT, MUTED, FAINT = W.TXT_HEADING, W.TXT_MUTED, W.TXT_DIM
    p = _tm.pal()
    BG_PAGE, BG_SUNKEN, SCROLL_HANDLE = p["bg_page"], p["bg_sunken"], p["border"]


_sync_colors()


class DashboardView(QWidget):
    request_export = Signal()   # jump to the Report Engine
    request_reset = Signal()    # wipe everything → start as new

    def __init__(self, parent=None):
        super().__init__(parent)
        self._feed_alerts = []      # raw alert dicts — HTML is re-rendered fresh each
                                     # theme change instead of storing colour-baked HTML
        self._anims = []            # keep animation refs alive
        self._fade_targets = []     # section wrappers to fade in on first show
        self._faded = False
        self._retheme_fns = []      # small style-reapply callbacks, run on theme change
        self._row_kind = {}         # key -> (active, kind, text) for System Overview rows
        self._build_ui()
        self.retheme()
        register_themed(self)

    def _kv(self, label, value, color=None):
        """A small label:value row used inside info panels. `color` may be
        a zero-arg callable (e.g. `lambda: RED`) to track the theme, a plain
        hex string, or None for the default heading colour."""
        row = QHBoxLayout()
        l = QLabel(label)
        v = QLabel(value)
        v.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        row.addWidget(l); row.addStretch(); row.addWidget(v)

        def _apply():
            l.setStyleSheet("font-size:11px;color:%s;background:transparent;" % MUTED)
            c = color() if callable(color) else (color or TEXT)
            v.setStyleSheet("font-size:11px;font-weight:700;color:%s;background:transparent;" % c)
        self._retheme_fns.append(_apply)
        return row, v

    # ─── layout ──────────────────────────────────────────────────────────
    def _build_ui(self):
        self._scroll = QScrollArea(self)
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.NoFrame)
        self._root = QWidget()
        self._root.setObjectName("dashboardRoot")
        rl = QVBoxLayout(self._root)
        rl.setContentsMargins(24, 22, 24, 28)
        rl.setSpacing(18)
        self._scroll.setWidget(self._root)
        outer = QVBoxLayout(self); outer.setContentsMargins(0, 0, 0, 0); outer.addWidget(self._scroll)

        # each section is wrapped so it can be faded in independently
        rl.addWidget(self._wrap(self._build_header()))
        rl.addWidget(self._wrap(self._build_hero()))        # headline counters
        rl.addWidget(self._wrap(self._build_feed_row()))    # feed + distribution + threat intel
        rl.addWidget(self._wrap(self._build_bottom_row()))  # traffic + model perf + system

    def _wrap(self, content, is_widget=False):
        """Wrap a layout (or widget) in a plain container we can fade in."""
        holder = QWidget()
        holder.setStyleSheet("background:transparent;")
        box = QVBoxLayout(holder)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(0)
        if is_widget:
            box.addWidget(content)
        else:
            box.addLayout(content)
        self._fade_targets.append(holder)
        return holder

    # (elevation/glow now provided by widgets.glass_card(); see imports)

    def _build_header(self):
        hdr = QHBoxLayout()
        tv = QVBoxLayout(); tv.setSpacing(2)
        t = QLabel("Security Operations Command")
        s = QLabel("Real-time hybrid threat monitoring - DoS network layer + rootkit host layer")
        tv.addWidget(t); tv.addWidget(s)
        hdr.addLayout(tv); hdr.addStretch()
        self._title_lbl, self._subtitle_lbl = t, s

        self.btn_export = QPushButton("Export")
        self.btn_export.setFixedHeight(36); self.btn_export.setCursor(Qt.PointingHandCursor)
        self.btn_export.clicked.connect(self.request_export.emit)

        self.btn_reset = QPushButton("New Session")
        self.btn_reset.setObjectName("btn_danger")
        self.btn_reset.setFixedHeight(36); self.btn_reset.setCursor(Qt.PointingHandCursor)
        self.btn_reset.setToolTip("Clear all alerts, detection logs and history - start as new")
        self.btn_reset.clicked.connect(self.request_reset.emit)

        def _apply():
            t.setStyleSheet("font-size:18px;font-weight:800;color:%s;background:transparent;" % TEXT)
            s.setStyleSheet("font-size:11px;color:%s;background:transparent;" % FAINT)
            self.btn_export.setStyleSheet(
                "QPushButton{background:%s;color:%s;border:1px solid %s;"
                "border-radius:9px;padding:0 18px;font-size:12px;font-weight:700;}"
                "QPushButton:hover{border:1px solid %s;color:%s;}"
                % (BG_SUNKEN, MUTED, SCROLL_HANDLE, CYAN, CYAN))
            self.btn_reset.setStyleSheet(
                "QPushButton#btn_danger{background:%s;color:%s;border:1px solid %s;"
                "border-radius:9px;padding:0 18px;font-size:12px;font-weight:700;}"
                "QPushButton#btn_danger:hover{border:1px solid %s;color:%s;}"
                % (BG_SUNKEN, RED, SCROLL_HANDLE, RED, RED))
        self._retheme_fns.append(_apply)

        hdr.addWidget(self.btn_export)
        hdr.addWidget(self.btn_reset)
        return hdr

    # ── hero: security status indicator + risk gauge + animated counters ──
    def _build_hero(self):
        row = QHBoxLayout(); row.setSpacing(16)

        counters = QGridLayout(); counters.setSpacing(14)
        self.sc_packets = StatCard("Packets Captured", "0", CYAN, "0 pkt/s", "packets")
        self.sc_alerts  = StatCard("Total Alerts",     "0", RED, "this session", "bell")
        self.sc_dos     = StatCard("DoS Detections",   "0", CYAN, "Network layer", "globe")
        self.sc_rootkit = StatCard("Rootkit Detections", "0", VIOLET, "Host layer", "host")
        for col, stat in enumerate((self.sc_packets, self.sc_alerts, self.sc_dos, self.sc_rootkit)):
            counters.addWidget(stat, 0, col)
            counters.setColumnStretch(col, 1)
        cw = QWidget(); cw.setStyleSheet("background:transparent;"); cw.setLayout(counters)
        row.addWidget(cw, 1)

        def _apply():
            self.sc_packets.set_color(CYAN)
            self.sc_alerts.set_color(RED)
            self.sc_dos.set_color(CYAN)
            self.sc_rootkit.set_color(VIOLET)
        self._retheme_fns.append(_apply)
        return row

    # ── live feed + attack distribution donut + threat intelligence ──
    def _build_feed_row(self):
        row = QHBoxLayout(); row.setSpacing(16)

        CARD_H = 330

        feed_card = glass_card()
        feed_card.setMaximumHeight(CARD_H)
        fl = QVBoxLayout(feed_card); fl.setContentsMargins(16, 14, 16, 14); fl.setSpacing(10)
        fh = section_header("Live Detection Feed", "bell", lambda: RED)
        self._feed_dot = PulsingDot(RED, 7)
        fh.addWidget(self._feed_dot)
        live = QLabel("LIVE")
        fh.addWidget(live); fl.addLayout(fh)
        self.feed_text = QTextEdit(); self.feed_text.setReadOnly(True)
        self.feed_text.setPlaceholderText("Awaiting detections… start a live capture or analyse a PCAP file.")
        fl.addWidget(self.feed_text, 1)
        row.addWidget(feed_card, 6)

        def _apply_feed():
            live.setStyleSheet("font-size:10px;font-weight:800;letter-spacing:1px;color:%s;background:transparent;" % RED)
            self._feed_dot.set_color(RED)
            self.feed_text.setStyleSheet(
                "QTextEdit{background:%s;border:1px solid %s;border-radius:10px;"
                "font-family:'JetBrains Mono','Consolas',monospace;font-size:10px;color:%s;padding:10px;}"
                "QScrollBar:vertical{background:transparent;width:8px;margin:2px;}"
                "QScrollBar::handle:vertical{background:%s;border-radius:4px;min-height:26px;}"
                "QScrollBar::handle:vertical:hover{background:%s;}"
                "QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0;}"
                "QScrollBar::add-page:vertical,QScrollBar::sub-page:vertical{background:transparent;}"
                % (BG_PAGE, SCROLL_HANDLE, MUTED, SCROLL_HANDLE, CYAN))
        self._retheme_fns.append(_apply_feed)

        dist_card = glass_card()
        dist_card.setMaximumHeight(CARD_H)
        dl = QVBoxLayout(dist_card); dl.setContentsMargins(16, 14, 16, 14); dl.setSpacing(8)
        dl.addLayout(section_header("Attack Distribution", "chart_pie"))
        self.donut = DonutChart()
        dl.addWidget(self.donut, 1)
        self._donut_placeholder = overlay_label(self.donut, "No attack data yet")
        self._sev_labels = {}
        self._sev_dots = {}
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            r = QHBoxLayout()
            dot = QLabel(); dot.setFixedSize(8, 8)
            name = QLabel(sev.title())
            cnt = QLabel("0"); cnt.setFont(mono_font(11))
            self._sev_labels[sev.lower()] = cnt
            self._sev_dots[sev] = (dot, name, cnt)
            r.addWidget(dot); r.addWidget(name); r.addStretch(); r.addWidget(cnt)
            dl.addLayout(r)
        row.addWidget(dist_card, 3)

        def _apply_dist():
            for sev, (dot, name, cnt) in self._sev_dots.items():
                color = SEV_COLORS[sev]
                dot.setStyleSheet("background:%s;border-radius:4px;" % color)
                name.setStyleSheet("font-size:11px;color:%s;background:transparent;" % MUTED)
                cnt.setStyleSheet("color:%s;background:transparent;" % color)
        self._retheme_fns.append(_apply_dist)

        ti_panel = self._threat_intel_panel()
        ti_panel.setMaximumHeight(CARD_H)
        row.addWidget(ti_panel, 3)
        return row

    def _threat_intel_panel(self):
        c = glass_card()
        ly = QVBoxLayout(c); ly.setContentsMargins(16, 14, 16, 14); ly.setSpacing(8)
        ly.addLayout(section_header("Threat Intelligence", "threat", lambda: RED))
        r1, self._ti_level = self._kv("Threat Level", "LOW", lambda: GREEN); ly.addLayout(r1)
        r2, self._ti_active = self._kv("Active Threats", "0"); ly.addLayout(r2)
        r3, self._ti_critical = self._kv("Critical / High", "0 / 0", lambda: RED); ly.addLayout(r3)
        r4, self._ti_top = self._kv("Top Vector", "—", lambda: CYAN); ly.addLayout(r4)
        r5, self._ti_src = self._kv("Last Source IP", "—", lambda: MUTED); ly.addLayout(r5)
        r6, self._ti_unack = self._kv("Unacknowledged", "0", lambda: AMBER); ly.addLayout(r6)
        sep = QFrame(); sep.setFixedHeight(1)
        ly.addWidget(sep)
        adv = QLabel("ADVISORY")
        ly.addWidget(adv)
        self._ti_advice = QLabel("Posture nominal. Continue passive monitoring.")
        self._ti_advice.setWordWrap(True)
        ly.addWidget(self._ti_advice)
        ly.addStretch()

        def _apply():
            sep.setStyleSheet("background:%s;border:none;" % SCROLL_HANDLE)
            adv.setStyleSheet("font-size:8px;font-weight:700;letter-spacing:1px;color:%s;background:transparent;" % FAINT)
        self._retheme_fns.append(_apply)
        return c

    # ── traffic sparkline + model performance + system overview ──
    def _build_bottom_row(self):
        row = QHBoxLayout(); row.setSpacing(16)
        CARD_H = 230

        traf_card = glass_card()
        traf_card.setMaximumHeight(CARD_H)
        tl = QVBoxLayout(traf_card); tl.setContentsMargins(16, 14, 16, 14); tl.setSpacing(8)
        th = section_header("Network Traffic Analysis", "chart_line")
        self._traf_lbl = QLabel("0 pkt/s")
        th.addWidget(self._traf_lbl); tl.addLayout(th)
        self.traf_chart = MiniLineChart(CYAN, BG_PAGE, 60); self.traf_chart.setMinimumHeight(110)
        tl.addWidget(self.traf_chart)
        row.addWidget(traf_card, 5)

        perf_card = glass_card()
        perf_card.setMaximumHeight(CARD_H)
        pl = QVBoxLayout(perf_card); pl.setContentsMargins(16, 14, 16, 14); pl.setSpacing(6)
        pl.addLayout(section_header("Model Performance Metrics", "fingerprint"))
        self._perf_rows = {}
        self._perf_labels = {}
        self._perf_metric_lbls = []
        for key, label in [("dos", "DoS · Random Forest"), ("rk", "Rootkit · XGBoost")]:
            lab = QLabel(label)
            pl.addWidget(lab)
            self._perf_labels[key] = lab
            grid = QGridLayout(); grid.setSpacing(4)
            cells = {}
            for i, metric in enumerate(["Accuracy", "Precision", "Recall", "F1"]):
                m = QLabel(metric)
                val = QLabel("—"); val.setFont(mono_font(10, QFont.Weight.Bold))
                grid.addWidget(m, 0, i); grid.addWidget(val, 1, i)
                cells[metric] = val
                self._perf_metric_lbls.append(m)
            pl.addLayout(grid)
            self._perf_rows[key] = cells
        pl.addStretch()
        row.addWidget(perf_card, 4)

        def _apply_perf():
            self._perf_labels["dos"].setStyleSheet(
                "font-size:10px;font-weight:700;color:%s;background:transparent;" % CYAN)
            self._perf_labels["rk"].setStyleSheet(
                "font-size:10px;font-weight:700;color:%s;background:transparent;" % VIOLET)
            for m in self._perf_metric_lbls:
                m.setStyleSheet("font-size:9px;color:%s;background:transparent;" % MUTED)
            for cells in self._perf_rows.values():
                for val in cells.values():
                    val.setStyleSheet("color:%s;background:transparent;" % TEXT)
            self._traf_lbl.setStyleSheet("font-size:11px;font-weight:700;color:%s;background:transparent;" % CYAN)
            self.traf_chart.set_color(CYAN)
            self.traf_chart.set_bg(BG_PAGE)
        self._retheme_fns.append(_apply_perf)

        sys_card = glass_card()
        sys_card.setMaximumHeight(CARD_H)
        syl = QVBoxLayout(sys_card); syl.setContentsMargins(16, 14, 16, 14); syl.setSpacing(8)
        syl.addLayout(section_header("System Overview", "server"))
        self._status_rows = {}
        self._row_colors = {}
        self._sys_name_lbls = []
        for key, label, color_name in [
            ("dos_engine", "DoS Detection Engine", "cyan"),
            ("rk_engine", "Rootkit Detection Engine", "violet"),
            ("host_monitor", "Host Monitor", "green"),
            ("alert_engine", "Alert Engine", "amber"),
            ("database", "SQLite Database", "muted"),
            ("capture", "Packet Capture", "muted"),
        ]:
            r = QHBoxLayout()
            dot = QLabel(); dot.setFixedSize(8, 8)
            name = QLabel(label)
            st = QLabel("Offline")
            self._status_rows[key] = (dot, st)
            self._row_colors[key] = color_name
            r.addWidget(dot); r.addWidget(name); r.addStretch(); r.addWidget(st)
            syl.addLayout(r)
            self._sys_name_lbls.append(name)
        row.addWidget(sys_card, 4)

        def _apply_sys():
            for lab in self._sys_name_lbls:
                lab.setStyleSheet("font-size:11px;color:%s;background:transparent;" % MUTED)
            for key in self._status_rows:
                active, kind, text = self._row_kind.get(key, (False, self._row_colors[key], "Offline"))
                self._set_row(key, active, kind, text)
        self._retheme_fns.append(_apply_sys)
        return row

    def _color_for_kind(self, kind: str) -> str:
        return {'cyan': CYAN, 'violet': VIOLET, 'green': GREEN,
                'amber': AMBER, 'red': RED, 'muted': MUTED}.get(kind, MUTED)

    # ─── entrance animation ────────────────────────────────────────────────
    def showEvent(self, event):
        super().showEvent(event)
        if self._faded:
            return
        self._faded = True
        delay = 60
        for holder in self._fade_targets:
            eff = QGraphicsOpacityEffect(holder)
            eff.setOpacity(0.0)
            holder.setGraphicsEffect(eff)
            anim = QPropertyAnimation(eff, b"opacity", self)
            anim.setDuration(520)
            anim.setStartValue(0.0)
            anim.setEndValue(1.0)
            anim.setEasingCurve(QEasingCurve.OutCubic)
            anim.finished.connect(lambda h=holder: h.setGraphicsEffect(None))
            self._anims.append(anim)
            QTimer.singleShot(delay, anim.start)
            delay += 110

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
            % (SCROLL_HANDLE, CYAN))
        self._root.setStyleSheet(
            "QWidget#dashboardRoot{"
            "background:qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            "stop:0 %s,stop:0.5 %s,stop:1 %s);}" % (BG_PAGE, BG_SUNKEN, BG_PAGE))
        for fn in self._retheme_fns:
            fn()
        self._render_feed()

    # ─── public update API ────────────────────────────────────────────────
    def set_engine_status(self, dos: bool, rootkit: bool):
        self._set_row("dos_engine", dos, "cyan", "Active" if dos else "Offline")
        self._set_row("rk_engine", rootkit, "violet", "Active" if rootkit else "Offline")
        self._set_row("host_monitor", True, "green", "Running")
        self._set_row("alert_engine", True, "amber", "Active")
        self._set_row("database", True, "green", "Connected")

    def set_model_metrics(self, dos_meta: dict, rk_meta: dict):
        for key, meta in (("dos", dos_meta), ("rk", rk_meta)):
            cells = self._perf_rows.get(key, {})
            for metric, attr in [("Accuracy", "accuracy"), ("Precision", "precision"),
                                 ("Recall", "recall"), ("F1", "f1")]:
                if metric in cells and attr in meta:
                    cells[metric].setText(f"{meta[attr]:.1f}%")

    def set_capture_status(self, capturing: bool):
        self._set_row("capture", capturing, "cyan", "Capturing" if capturing else "Idle")
        if hasattr(self, "_cap_dot"):
            self._cap_dot.set_color(CYAN if capturing else FAINT, animate=capturing)
        if hasattr(self, "_cap_lbl"):
            self._cap_lbl.setText("Capture active" if capturing else "Capture idle")
            self._cap_lbl.setStyleSheet(
                "font-size:10px;color:%s;background:transparent;" % (CYAN if capturing else MUTED))

    def _set_row(self, key, active, kind, text):
        if key not in self._status_rows:
            return
        self._row_kind[key] = (active, kind, text)
        dot, lbl = self._status_rows[key]
        color = self._color_for_kind(kind)
        c = color if active else SCROLL_HANDLE
        dot.setStyleSheet("background:%s;border-radius:4px;" % c)
        lbl.setText(text)
        lbl.setStyleSheet("font-size:10px;font-weight:600;color:%s;background:transparent;"
                          % (color if active else FAINT))

    def _render_feed_line(self, alert: dict) -> str:
        sev = alert.get('severity', '')
        dtype = alert.get('detection_type', '')
        ts = alert.get('timestamp', '')
        src = alert.get('source_ip', '')
        attack = alert.get('attack_type', '')
        conf = alert.get('confidence', 0)
        color = SEV_COLORS.get(sev, MUTED)
        # Monospace bracket tags instead of emoji glyphs — reads like a real
        # SIEM/EDR event log line (consistent with the feed's terminal font)
        # rather than colorful pictograms that render inconsistently.
        tag = "NET" if dtype == "DoS" else "HOST"
        tag_color = CYAN if dtype == "DoS" else VIOLET
        return (f'<span style="color:{FAINT}">{ts}</span>  '
                f'<span style="color:{tag_color};font-weight:700">[{tag}]</span> '
                f'<span style="color:{CYAN}">{src}</span>  '
                f'<span style="color:{color}"><b>[{sev}]</b></span>  '
                f'<span style="color:{TEXT}">{attack}</span>  '
                f'<span style="color:{FAINT}">{conf:.1f}%</span>')

    def _render_feed(self):
        """Rebuilds the feed HTML from the raw alert data using the
        *current* theme colours — called after add_feed_line and again on
        every retheme() so history lines never keep a stale theme's colours
        baked in (a plain string cache would freeze them at insert time)."""
        html = "<br>".join(self._render_feed_line(a) for a in self._feed_alerts[:60])
        self.feed_text.setHtml(
            f'<div style="font-family:\'JetBrains Mono\',Consolas,monospace;font-size:10px;line-height:1.7">{html}</div>')

    def add_feed_line(self, alert: dict):
        self._feed_alerts.insert(0, alert)
        if len(self._feed_alerts) > 100:
            self._feed_alerts.pop()
        self._render_feed()
        self._ti_top.setText(alert.get('attack_type') or "—")
        self._ti_src.setText(alert.get('source_ip') or "—")

    def update_stats(self, stats: dict, pps: int):
        self.sc_packets.animate_to(stats.get('session_packets', 0))
        self.sc_packets.set_sub(f"{pps} pkt/s")
        self.sc_alerts.animate_to(stats.get('total', 0))
        self.sc_dos.animate_to(stats.get('dos', 0))
        self.sc_rootkit.animate_to(stats.get('rootkit', 0))
        self._traf_lbl.setText(f"{pps} pkt/s")
        self.traf_chart.push(float(pps))

        crit = stats.get('critical', 0); high = stats.get('high', 0)
        med = stats.get('medium', 0); low = stats.get('low', 0)
        total = stats.get('total', 0); unread = stats.get('unread', 0)
        for sev in ('critical', 'high', 'medium', 'low'):
            if sev in self._sev_labels:
                self._sev_labels[sev].setText(str(stats.get(sev, 0)))
        self.donut.set_segments(
            {'CRITICAL': crit, 'HIGH': high, 'MEDIUM': med, 'LOW': low},
            {'CRITICAL': SEV_COLORS['CRITICAL'], 'HIGH': SEV_COLORS['HIGH'],
             'MEDIUM': SEV_COLORS['MEDIUM'], 'LOW': SEV_COLORS['LOW']})
        self._donut_placeholder.setVisible((crit + high + med + low) == 0)

        risk = min(100, crit * 28 + high * 15 + med * 6 + low * 2)
        if hasattr(self, "gauge"):
            self.gauge.set_value(risk)
        self._update_status(risk, total, crit, high, unread)

    def _update_status(self, risk, total, crit, high, unread):
        label = RiskGauge.risk_label(risk)
        colmap = {'SECURE': GREEN, 'GUARDED': GREEN, 'ELEVATED': AMBER,
                  'HIGH': AMBER, 'CRITICAL': RED}
        col = colmap.get(label, GREEN)
        if hasattr(self, "_status_big"):
            self._status_big.setText(label)
            self._status_big.setStyleSheet(
                "font-size:32px;font-weight:900;color:%s;letter-spacing:1px;background:transparent;" % col)
        if hasattr(self, "_status_desc"):
            if total == 0:
                self._status_desc.setText("No active threats detected. All engines nominal.")
            elif crit:
                self._status_desc.setText(f"{crit} critical and {high} high-severity threat(s) require immediate response.")
            elif high:
                self._status_desc.setText(f"{high} high-severity threat(s) detected - investigate promptly.")
            else:
                self._status_desc.setText(f"{total} alert(s) logged. Posture elevated - review recommended.")

        self._ti_level.setText(label)
        self._ti_level.setStyleSheet("font-size:11px;font-weight:700;color:%s;background:transparent;" % col)
        self._ti_active.setText(str(total))
        self._ti_critical.setText(f"{crit} / {high}")
        self._ti_unack.setText(str(unread))
        if crit:
            self._ti_advice.setText("CRITICAL incidents open. Trigger IR playbook and preserve forensic evidence.")
            self._ti_advice.setStyleSheet("font-size:10px;color:%s;background:transparent;" % RED)
        elif high:
            self._ti_advice.setText("Elevated activity. Acknowledge alerts and verify affected hosts/flows.")
            self._ti_advice.setStyleSheet("font-size:10px;color:%s;background:transparent;" % AMBER)
        else:
            self._ti_advice.setText("Posture nominal. Continue passive monitoring.")
            self._ti_advice.setStyleSheet("font-size:10px;color:%s;background:transparent;" % MUTED)

    # ─── reset to a fresh session ──────────────────────────────────────────
    def reset(self):
        self._feed_alerts.clear()
        self.feed_text.clear()
        for sc in (self.sc_packets, self.sc_alerts, self.sc_dos, self.sc_rootkit):
            sc.animate_to(0)
        self.sc_packets.set_sub("0 pkt/s")
        self._traf_lbl.setText("0 pkt/s")
        for lbl in self._sev_labels.values():
            lbl.setText("0")
        self.donut.set_segments({'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
                                {'CRITICAL': SEV_COLORS['CRITICAL'], 'HIGH': SEV_COLORS['HIGH'],
                                 'MEDIUM': SEV_COLORS['MEDIUM'], 'LOW': SEV_COLORS['LOW']})
        self._donut_placeholder.setVisible(True)
        if hasattr(self, "gauge"):
            self.gauge.set_value(0)
        self._ti_top.setText("—"); self._ti_src.setText("—")
        self._update_status(0, 0, 0, 0, 0)
