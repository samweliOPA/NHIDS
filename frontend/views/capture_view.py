"""Live Capture View."""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QPushButton,
    QComboBox, QScrollArea, QTextEdit, QGridLayout,
)
from PySide6.QtCore import Signal, QSize

from frontend.components.widgets import (StatCard, MiniLineChart, glass_card,
                                          section_header, section_label, page_header,
                                          SegmentedToggle, protocol_chip, HelpTip,
                                          register_themed)
from frontend.components import icons
from frontend.components import widgets as W
from frontend.themes.palette import get_theme_manager
from backend.packet_processing.packet_processor import ALL_INTERFACES_SENTINEL

_tm = get_theme_manager()

# ── palette ──────────────────────────────────────────────────────────────────
# Live module colours synced from the active theme — see dashboard_view.py's
# identical pattern/rationale.
CYAN = VIOLET = GREEN = AMBER = RED = TEXT = MUTED = FAINT = ""
BG_PAGE = BG_SUNKEN = BORDER = ""


def _sync_colors():
    global CYAN, VIOLET, GREEN, AMBER, RED, TEXT, MUTED, FAINT
    global BG_PAGE, BG_SUNKEN, BORDER
    CYAN, VIOLET, GREEN, AMBER, RED = (
        W.ACCENT_ALT, W.ACCENT_GOLD, W.ACCENT, W.ACCENT_GOLD, W.ACCENT_DANGER)
    TEXT, MUTED, FAINT = W.TXT_HEADING, W.TXT_MUTED, W.TXT_DIM
    p = _tm.pal()
    BG_PAGE, BG_SUNKEN, BORDER = p["bg_page"], p["bg_sunken"], p["border"]


_sync_colors()

# The packet-stream terminal follows the app's own Dark/Light theme, same as
# every other panel — it used to be pinned to a fixed dark "console" look
# regardless of theme, which meant it stayed dark even in Light mode.


def _rgba(hex_color: str, alpha: float) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


class LiveCaptureView(QWidget):
    start_capture = Signal(str, str)   # interface, bpf_filter
    stop_capture = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._capturing = False
        self._interfaces = []
        self._live_interfaces = []
        self._pps_hist = [0.0] * 30
        self._retheme_fns = []
        self._build_ui()
        self.retheme()
        register_themed(self)

    def _build_ui(self):
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        self._scroll = scroll
        root = QWidget()
        rl = QVBoxLayout(root)
        rl.setContentsMargins(24, 20, 24, 20)
        rl.setSpacing(18)
        scroll.setWidget(root)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        hdr = QHBoxLayout()
        hdr.addWidget(page_header("Live Packet Capture",
                                   "Scapy-powered capture · requires administrator/root privileges",
                                   "capture"))
        hdr.addStretch()

        self._btn = QPushButton("  Start Capture")
        self._btn.setObjectName("btn_start")
        self._btn.setMinimumWidth(160)
        self._btn.setFixedHeight(40)
        self._btn.setEnabled(False)
        self._btn.clicked.connect(self._toggle)
        hdr.addWidget(self._btn)
        rl.addLayout(hdr)

        top = QHBoxLayout()
        top.setSpacing(14)

        cfg = glass_card()
        cfg_ly = QVBoxLayout(cfg)
        cfg_ly.setContentsMargins(16, 14, 16, 14)
        cfg_ly.setSpacing(8)
        cfg_help = HelpTip("Run as Administrator for full interface access on Windows.")
        cfg_ly.addLayout(section_header("Capture Configuration", "settings", right_widget=cfg_help))

        # ── interface source ────────────────────────────────────────────
        cfg_ly.addWidget(section_label("Interface Source"))
        self._iface_mode = SegmentedToggle(
            [("all", "All Interfaces"), ("specific", "Specific Interface")], color=CYAN)
        self._iface_mode.changed.connect(self._on_iface_mode_changed)
        cfg_ly.addWidget(self._iface_mode)

        combo_row = QHBoxLayout()
        combo_row.setSpacing(6)
        self._iface_combo = QComboBox()
        self._iface_combo.setPlaceholderText("Loading interfaces...")
        self._iface_combo.currentIndexChanged.connect(lambda _: self._update_iface_hint())
        combo_row.addWidget(self._iface_combo, 1)
        self._specific_iface_tip = HelpTip("Select the dedicated detection interface to begin")
        combo_row.addWidget(self._specific_iface_tip)
        cfg_ly.addLayout(combo_row)

        all_iface_row = QHBoxLayout()
        all_iface_row.setSpacing(6)
        self._all_iface_summary = QLabel("Detecting live interfaces…")
        all_iface_row.addWidget(self._all_iface_summary)
        self._all_iface_tip = HelpTip("Detecting live interfaces…")
        self._all_iface_tip.setVisible(False)
        all_iface_row.addWidget(self._all_iface_tip)
        all_iface_row.addStretch()
        self._all_iface_row_wrap = QWidget()
        self._all_iface_row_wrap.setLayout(all_iface_row)
        self._all_iface_row_wrap.setVisible(False)
        cfg_ly.addWidget(self._all_iface_row_wrap)

        # ── protocol filter ─────────────────────────────────────────────
        cfg_ly.addWidget(section_label("Protocol Filter"))
        self._proto_mode = SegmentedToggle(
            [("all", "All Protocols"), ("custom", "Select Protocols")], color=VIOLET)
        self._proto_mode.changed.connect(self._on_proto_mode_changed)
        cfg_ly.addWidget(self._proto_mode)

        proto_row = QHBoxLayout()
        proto_row.setSpacing(8)
        self._chip_tcp = protocol_chip("TCP", CYAN)
        self._chip_udp = protocol_chip("UDP", VIOLET)
        self._chip_icmp = protocol_chip("ICMP", GREEN)
        for chip in (self._chip_tcp, self._chip_udp, self._chip_icmp):
            proto_row.addWidget(chip)
            chip.toggled.connect(self._on_proto_chip_toggled)
        proto_row.addStretch()
        self._proto_row_wrap = QWidget()
        self._proto_row_wrap.setLayout(proto_row)
        self._proto_row_wrap.setVisible(False)
        cfg_ly.addWidget(self._proto_row_wrap)

        cfg_ly.addStretch()

        top.addWidget(cfg, 4)

        stats_card = glass_card()
        st_ly = QVBoxLayout(stats_card)
        st_ly.setContentsMargins(16, 14, 16, 14)
        st_ly.setSpacing(8)
        st_ly.addLayout(section_header("Session Statistics", "chart_bar"))
        grid = QGridLayout()
        grid.setSpacing(10)

        self.sc_pkt = StatCard("Packets", "0", CYAN, "", "packets")
        self.sc_bytes = StatCard("MB", "0.00", VIOLET, "", "disk")
        self.sc_pps = StatCard("Pkt/s", "0", GREEN, "", "chart_line")
        self.sc_dur = StatCard("Seconds", "0", AMBER, "", "chart_line")
        for i, sc in enumerate([self.sc_pkt, self.sc_bytes, self.sc_pps, self.sc_dur]):
            sc.setMinimumHeight(80)
            grid.addWidget(sc, i // 2, i % 2)
        st_ly.addLayout(grid)

        self.cap_chart = MiniLineChart(GREEN, BG_PAGE, 30)
        self.cap_chart.setMinimumHeight(70)
        st_ly.addWidget(self.cap_chart)
        top.addWidget(stats_card, 6)
        rl.addLayout(top)

        term_card = glass_card()
        term_ly = QVBoxLayout(term_card)
        term_ly.setContentsMargins(16, 14, 16, 14)
        term_ly.setSpacing(8)
        th = section_header("Packet Stream", "terminal")
        self._term_dots = []
        for _ in range(3):
            d = QLabel()
            d.setFixedSize(10, 10)
            th.addWidget(d)
            self._term_dots.append(d)
        term_ly.addLayout(th)

        self.terminal = QTextEdit()
        self.terminal.setReadOnly(True)
        self.terminal.setMinimumHeight(200)
        self.terminal.document().setMaximumBlockCount(500)
        self.terminal.setPlaceholderText("Waiting for capture to start...")
        term_ly.addWidget(self.terminal)
        rl.addWidget(term_card)

        def _apply_term():
            for d, c in zip(self._term_dots, (RED, AMBER, GREEN)):
                d.setStyleSheet(f"background:{c};border-radius:5px;")
            self.terminal.setStyleSheet("""
                QTextEdit {{
                    background: {bg};
                    border: 1px solid {border};
                    border-radius: 6px;
                    font-family: 'Consolas','JetBrains Mono','Courier New',monospace;
                    font-size: 10px;
                    color: {fg};
                    padding: 8px;
                }}
            """.format(bg=BG_SUNKEN, border=BORDER, fg=TEXT))
        self._retheme_fns.append(_apply_term)

        def _apply_summary():
            self._all_iface_summary.setStyleSheet(
                "font-size:10px;color:%s;background:transparent;padding:2px 0;" % FAINT)
        self._retheme_fns.append(_apply_summary)

        # Default mode is "All Interfaces" (first SegmentedToggle option) —
        # sync initial widget visibility/hint to match rather than leaving
        # them in their construction-order default state.
        self._iface_combo.setVisible(False)
        self._all_iface_row_wrap.setVisible(True)

    def load_interfaces(self, ifaces: list):
        self._interfaces = list(ifaces or [])
        self._live_interfaces = [i for i in self._interfaces
                                  if i.get("up") and i.get("type") != "loopback"]
        self._iface_combo.blockSignals(True)
        self._iface_combo.clear()
        self._iface_combo.addItem("Select detection interface...", "")

        configured_idx = 0
        for iface in self._interfaces:
            name = str(iface.get("name") or "")
            if not name:
                continue
            display = iface.get("display") or name
            self._iface_combo.addItem(display, name)
            if iface.get("configured") and configured_idx == 0:
                configured_idx = self._iface_combo.count() - 1

        if not self._interfaces:
            self._iface_combo.addItem("No capture interfaces found", "")

        self._iface_combo.setCurrentIndex(configured_idx)
        self._iface_combo.blockSignals(False)

        if self._live_interfaces:
            names = [i.get("friendly_name") or i.get("name") for i in self._live_interfaces]
            self._all_iface_summary.setText(f"Will capture on {len(names)} live interface(s)")
            shown = names[:15]
            more = f"\n+{len(names) - 15} more" if len(names) > 15 else ""
            self._all_iface_tip.set_text("\n".join(shown) + more)
            self._all_iface_tip.setVisible(True)
        else:
            self._all_iface_summary.setText("No live interfaces detected on this machine.")
            self._all_iface_tip.setVisible(False)
        self._update_iface_hint()

    def _set_hint(self, text: str, color: str):
        """Route the contextual guidance into a hover-reveal HelpTip instead
        of a permanently-visible coloured comment bar — the box used to sit
        under the controls at all times, which is exactly the clutter the
        app's other panels already moved away from (see HelpTip)."""
        self._specific_iface_tip.set_text(text)
        self._specific_iface_tip.set_color(color)

    def _selected_iface_name(self) -> str:
        if self._iface_mode.current() == "all":
            return ALL_INTERFACES_SENTINEL if self._live_interfaces else ""
        return str(self._iface_combo.currentData() or "").strip()

    def _selected_iface_info(self):
        selected = str(self._iface_combo.currentData() or "").strip()
        if not selected:
            return None
        for iface in self._interfaces:
            if str(iface.get("name") or "") == selected:
                return iface
        return None

    def _sync_start_enabled(self):
        self._btn.setEnabled(self._capturing or bool(self._selected_iface_name()))

    def _on_iface_mode_changed(self, mode: str):
        is_specific = mode == "specific"
        self._iface_combo.setVisible(is_specific)
        self._all_iface_row_wrap.setVisible(not is_specific)
        self._update_iface_hint()

    def _on_proto_mode_changed(self, mode: str):
        self._proto_row_wrap.setVisible(mode == "custom")

    def _on_proto_chip_toggled(self, _checked: bool):
        chips = (self._chip_tcp, self._chip_udp, self._chip_icmp)
        if not any(c.isChecked() for c in chips):
            # At least one protocol must stay selected — an empty BPF
            # composition would silently fall back to capturing everything,
            # which is surprising given the chips all visually read "off".
            sender = self.sender()
            sender.blockSignals(True)
            sender.setChecked(True)
            sender.blockSignals(False)

    def _compute_bpf_filter(self) -> str:
        if self._proto_mode.current() == "all":
            return "tcp or udp or icmp"
        selected = []
        if self._chip_tcp.isChecked():
            selected.append("tcp")
        if self._chip_udp.isChecked():
            selected.append("udp")
        if self._chip_icmp.isChecked():
            selected.append("icmp")
        return " or ".join(selected) if selected else "tcp or udp or icmp"

    def _update_iface_hint(self):
        if self._iface_mode.current() == "all":
            # The always-visible summary label + the interface-list HelpTip
            # (both kept in sync by load_interfaces()) already communicate
            # this mode's state — no separate hint needed here.
            self._sync_start_enabled()
            return

        info = self._selected_iface_info()
        if not info:
            self._set_hint(
                "Choose the dedicated SPAN/TAP or promiscuous sensor adapter. Auto-detect is disabled.",
                FAINT,
            )
            self._sync_start_enabled()
            return

        if info.get("type") == "loopback":
            self._set_hint(
                "Loopback captures only local traffic. Use it for tests, not network DoS monitoring.",
                AMBER,
            )
        elif info.get("is_default"):
            self._set_hint(
                "Default-route adapter selected. For production, use a separate IP-less SPAN/TAP interface.",
                AMBER,
            )
        elif info.get("is_monitor_candidate"):
            self._set_hint(
                "IP-less adapter selected. This is the preferred style for passive SPAN/TAP monitoring.",
                GREEN,
            )
        elif info.get("configured"):
            self._set_hint(
                "Configured detection interface selected and ready.",
                GREEN,
            )
        elif info.get("has_ip"):
            self._set_hint(
                "Interface has an IP address. Good for demos; for production, remove IP from the sensor adapter.",
                CYAN,
            )
        else:
            self._set_hint(
                "Interface selected and ready to capture.",
                FAINT,
            )
        self._sync_start_enabled()

    def _toggle(self):
        if not self._capturing:
            iface = self._selected_iface_name()
            if not iface:
                msg = ("No live interfaces available for All Interfaces mode."
                       if self._iface_mode.current() == "all" else
                       "Select a detection interface first. Auto-detect is disabled.")
                self._append_line(f'<span style="color:{RED}">[NHIDS] {msg}</span>')
                self._sync_start_enabled()
                return
            flt = self._compute_bpf_filter()
            self.start_capture.emit(iface, flt)
        else:
            self.stop_capture.emit()

    def _set_idle_button(self):
        self._btn.setText("  Start Capture")
        self._btn.setObjectName("btn_start")
        self._btn.setIcon(icons.icon('play', '#FFFFFF')); self._btn.setIconSize(QSize(12, 12))
        self._btn.setStyleSheet("""
            QPushButton {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {c1},stop:1 {c2});
                color: #FFFFFF;
                border: none;
                font-weight: 700;
                font-size: 12px;
                padding: 10px 24px;
                border-radius: 8px;
            }}
            QPushButton:disabled {{
                background: {dbg};
                color: {dfg};
                border: 1px solid {dborder};
            }}
        """.format(c1=CYAN, c2=VIOLET, dbg=BG_SUNKEN, dfg=FAINT, dborder=BORDER))
        self._sync_start_enabled()

    def _set_config_controls_enabled(self, enabled: bool):
        self._iface_mode.set_enabled_toggle(enabled)
        self._iface_combo.setEnabled(enabled)
        self._proto_mode.set_enabled_toggle(enabled)
        for chip in (self._chip_tcp, self._chip_udp, self._chip_icmp):
            chip.setEnabled(enabled)

    def _set_active_button(self):
        self._btn.setText("  Stop Capture")
        self._btn.setIcon(icons.icon('stop', RED)); self._btn.setIconSize(QSize(12, 12))
        self._btn.setObjectName("btn_danger")
        self._btn.setStyleSheet("""
            QPushButton {{
                background: {bg};
                color: {fg};
                border: 1px solid {border};
                border-radius: 8px;
                font-weight: 700;
                font-size: 12px;
                padding: 10px 24px;
            }}
            QPushButton:hover {{ background: {hover}; }}
        """.format(bg=_rgba(RED, 0.15), fg=RED, border=_rgba(RED, 0.4), hover=_rgba(RED, 0.25)))
        self._sync_start_enabled()

    def on_capture_started(self, iface: str):
        self._capturing = True
        self._set_config_controls_enabled(False)
        self._set_active_button()
        self._append_line(f'<span style="color:{CYAN}">[NHIDS]</span> Capture started on <b>{iface}</b>')
        self._append_line(f'<span style="color:{FAINT}"># Protocol filter: {self._compute_bpf_filter()}</span>')

    def on_capture_stopped(self):
        was_capturing = self._capturing
        self._capturing = False
        self._set_config_controls_enabled(True)
        self._set_idle_button()
        if was_capturing:
            self._append_line(f'<span style="color:{AMBER}">[NHIDS] Capture stopped.</span>')

    def on_capture_error(self, message: str):
        self._capturing = False
        self._set_config_controls_enabled(True)
        self._set_idle_button()
        self._append_line(f'<span style="color:{RED}">[NHIDS] {message}</span>')

    def on_packet(self, info: dict):
        proto = info.get("proto", "?")
        src = info.get("src", "?")
        dst = info.get("dst", "?")
        length = info.get("length", 0)
        ts = info.get("time", "")
        detail = info.get("info", "")
        color = {"TCP": CYAN, "UDP": VIOLET, "ICMP": GREEN}.get(proto, MUTED)
        line = (
            f'<span style="color:{FAINT}">{ts}</span>  '
            f'<span style="color:{color}">{proto}</span>  '
            f'<span style="color:{TEXT}">{src}</span>'
            f'<span style="color:{FAINT}"> -> </span>'
            f'<span style="color:{TEXT}">{dst}</span>  '
            f'<span style="color:{FAINT}">len={length}</span>  '
            f'<span style="color:{MUTED}">{detail}</span>'
        )
        self._append_line(line)

    def _append_line(self, html: str):
        self.terminal.append(f'<span style="font-family:Consolas,monospace;font-size:10px">{html}</span>')
        sb = self.terminal.verticalScrollBar()
        sb.setValue(sb.maximum())

    def update_stats(self, stats: dict):
        self.sc_pkt.set_value(f"{stats.get('session_packets', 0):,}")
        self.sc_bytes.set_value(f"{stats.get('session_bytes', 0) / 1048576:.2f}")
        pps = stats.get("pps", 0)
        self.sc_pps.set_value(str(pps))
        self.sc_dur.set_value(str(stats.get("duration", 0)))
        self.cap_chart.push(float(pps))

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
        self._iface_mode.set_color(CYAN)
        self._proto_mode.set_color(VIOLET)
        self._chip_tcp.set_color(CYAN)
        self._chip_udp.set_color(VIOLET)
        self._chip_icmp.set_color(GREEN)
        self.sc_pkt.set_color(CYAN)
        self.sc_bytes.set_color(VIOLET)
        self.sc_pps.set_color(GREEN)
        self.sc_dur.set_color(AMBER)
        self.cap_chart.set_color(GREEN)
        self.cap_chart.set_bg(BG_PAGE)
        for fn in self._retheme_fns:
            fn()
        if self._capturing:
            self._set_active_button()
        else:
            self._set_idle_button()
        self._update_iface_hint()
