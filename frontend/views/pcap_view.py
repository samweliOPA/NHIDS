"""PCAP Analyser — flow-based DoS detection using QThread"""
import os
import uuid
from datetime import datetime
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                                QFrame, QPushButton, QFileDialog, QTextEdit,
                                QTableWidget, QTableWidgetItem, QHeaderView,
                                QScrollArea, QProgressBar, QSpinBox, QComboBox)
from PySide6.QtCore import Qt, Signal, QObject, QThread, QSize, QVariantAnimation, QPointF, QRectF, QEasingCurve
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QBrush, QRadialGradient
from frontend.components.widgets import (glass_card, section_header, page_header,
                                          StatCard, SEV_COLORS, mono_font, attach_empty_state,
                                          register_themed)
from frontend.components import icons
from frontend.components import widgets as W
from frontend.components.toast import show_toast
from frontend.themes.palette import get_theme_manager, DARK as _CONSOLE
from backend.report_engine.report_engine import (build_text_report, generate_pdf,
                                                  generate_csv, generate_json)
from backend.database.db import save_report

_tm = get_theme_manager()

# ── palette ──────────────────────────────────────────────────────────────────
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

# The analysis log keeps a fixed "console" look (dark background + bright
# monospace text) regardless of the app's own Dark/Light theme — see
# capture_view.py's identical CONSOLE_* pattern/rationale.
CONSOLE_BG = _CONSOLE["bg_sunken"]
CONSOLE_BORDER = _CONSOLE["border"]
CONSOLE_GREEN = _CONSOLE["accent"]
CONSOLE_AMBER = _CONSOLE["accent_gold"]
CONSOLE_RED = _CONSOLE["accent_danger"]


def _rgba(hex_color: str, alpha: float) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def _item(t, c=None):
    i = QTableWidgetItem(str(t)); i.setForeground(QColor(c or TEXT))
    i.setFlags(i.flags() & ~Qt.ItemIsEditable); return i

def _mono(t, c=None):
    i = QTableWidgetItem(str(t)); i.setForeground(QColor(c or MUTED))
    i.setFont(mono_font(9)); i.setFlags(i.flags() & ~Qt.ItemIsEditable); return i


class _Worker(QObject):
    progress = Signal(int, str)
    log_msg  = Signal(str, str)
    done     = Signal(int, int, list, str)

    # A spoofed/scanning source puts a different source IP on every packet,
    # so each one becomes its own 1-2 packet "flow" under this analyser's
    # source-inclusive flow key (see _flow_key). A capture with such traffic
    # can produce thousands of these near-empty flows, and running the full
    # RF model on each individually (not just the cheap evidence check) was
    # the dominant cost of a scan — tens of seconds for a file of only a
    # couple thousand packets, which would be minutes-to-hours on a large
    # real-world capture and made the analyser look hung. A flow this small
    # is statistically meaningless to the model anyway (it was trained on
    # real flow aggregates), so skip the ML call below this size and rely on
    # classify_dos_evidence — which both the flow-level and target-aggregate
    # checks already run regardless of flow size.
    MIN_PACKETS_FOR_ML = 10

    def __init__(self, file_path, max_packets):
        super().__init__()
        self._path = file_path
        self._max  = max_packets
        self._cancelled = False

    def cancel(self):
        """Cooperative cancellation, checked once per flow in the classify
        loop — lets the app close cleanly instead of destroying a QThread
        that's still mid-analysis."""
        self._cancelled = True

    @staticmethod
    def _flow_key(pkt, IP, TCP, UDP, ICMP):
        if not pkt.haslayer(IP):
            return None
        ip = pkt[IP]
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags = int(tcp.flags)
            syn_only = bool(flags & 0x02) and not bool(flags & 0x10)
            if syn_only:
                return (ip.src, ip.dst, 0, int(tcp.dport), "TCP_SYN")
            return (ip.src, ip.dst, 0, int(tcp.dport), "TCP")
        if pkt.haslayer(UDP):
            return (ip.src, ip.dst, 0, 0, "UDP")
        if pkt.haslayer(ICMP):
            return (ip.src, ip.dst, 0, int(pkt[ICMP].type), "ICMP")
        return (ip.src, ip.dst, 0, 0, str(ip.proto))

    @staticmethod
    def _target_key(pkt, IP, TCP, UDP, ICMP):
        if not pkt.haslayer(IP):
            return None
        ip = pkt[IP]
        if pkt.haslayer(TCP):
            return (ip.dst, int(pkt[TCP].dport), "TCP")
        if pkt.haslayer(UDP):
            return (ip.dst, 0, "UDP")
        if pkt.haslayer(ICMP):
            return (ip.dst, int(pkt[ICMP].type), "ICMP")
        return (ip.dst, 0, str(ip.proto))

    @staticmethod
    def _pkt_len(pkt):
        return getattr(pkt, "wirelen", None) or len(pkt)

    def _summarize_packets(self, packets, IP, TCP, UDP, ICMP, aggregate=False):
        ip_pkts = [p for p in packets if p.haslayer(IP)]
        if not ip_pkts:
            return {}

        first = ip_pkts[0]
        source_ips = sorted({p[IP].src for p in ip_pkts})
        dest_ips = sorted({p[IP].dst for p in ip_pkts})
        src = f"{len(source_ips)} sources" if aggregate and len(source_ips) > 1 else source_ips[0]
        dst = dest_ips[0] if len(dest_ips) == 1 else f"{len(dest_ips)} destinations"

        proto_num = int(first[IP].proto)
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, str(proto_num))
        dst_ports = []
        if proto == "TCP":
            dst_ports = [int(p[TCP].dport) for p in ip_pkts if p.haslayer(TCP)]
        elif proto == "UDP":
            dst_ports = [int(p[UDP].dport) for p in ip_pkts if p.haslayer(UDP)]
        common_port = max(set(dst_ports), key=dst_ports.count) if dst_ports else None
        proto_display = f"{proto}/{common_port}" if common_port is not None else proto

        timestamps = sorted(float(p.time) for p in ip_pkts)
        duration = max(timestamps[-1] - timestamps[0], 1e-6)
        packet_count = len(ip_pkts)

        target_dst = dest_ips[0] if aggregate and len(dest_ips) == 1 else None
        if aggregate and target_dst:
            fwd_packets = sum(1 for p in ip_pkts if p[IP].dst == target_dst)
        else:
            first_src = first[IP].src
            fwd_packets = sum(1 for p in ip_pkts if p[IP].src == first_src)
        bwd_packets = max(0, packet_count - fwd_packets)

        syn_total = ack_total = syn_only = rst_total = fin_total = psh_total = 0
        icmp_echo = 0
        for p in ip_pkts:
            if p.haslayer(TCP):
                flags = int(p[TCP].flags)
                syn = int(bool(flags & 0x02))
                ack = int(bool(flags & 0x10))
                syn_total += syn
                ack_total += ack
                rst_total += int(bool(flags & 0x04))
                fin_total += int(bool(flags & 0x01))
                psh_total += int(bool(flags & 0x08))
                if syn and not ack:
                    syn_only += 1
            elif p.haslayer(ICMP) and int(p[ICMP].type) == 8:
                icmp_echo += 1

        return {
            "src": src,
            "dst": dst,
            "proto": proto,
            "proto_display": proto_display,
            "packets": packet_count,
            "bytes": sum(self._pkt_len(p) for p in ip_pkts),
            "duration": duration,
            "pps": packet_count / duration,
            "fwd_packets": fwd_packets,
            "bwd_packets": bwd_packets,
            "source_count": len(source_ips),
            "dest_count": len(dest_ips),
            "syn_total": syn_total,
            "ack_total": ack_total,
            "syn_only": syn_only,
            "rst_total": rst_total,
            "fin_total": fin_total,
            "psh_total": psh_total,
            "icmp_echo": icmp_echo,
        }

    def run(self):
        import time
        from collections import defaultdict
        try:
            from scapy.all import PcapReader, IP, TCP, UDP, ICMP
            from backend.models.model_loader import get_model_loader
            from backend.feature_extraction.feature_extractor import DoSFeatureExtractor
            from backend.feature_extraction.dos_heuristics import classify_dos_evidence
            from backend.alert_engine.alert_engine import _severity

            ml  = get_model_loader()
            if not ml.dos_loaded:
                ml.load_all()
            fe  = DoSFeatureExtractor(ml.dos_n_features)

            self.progress.emit(5, "Opening PCAP file...")
            self.log_msg.emit(f"[NHIDS] File : {os.path.basename(self._path)}", CONSOLE_GREEN)
            self.log_msg.emit(f"[NHIDS] Limit: {self._max:,} packets", CONSOLE_GREEN)
            if ml.dos_loaded:
                self.log_msg.emit("[NHIDS] DoS model: loaded", CONSOLE_GREEN)
            else:
                self.log_msg.emit("[WARN] DoS model unavailable - using flood evidence only", CONSOLE_AMBER)

            # ── Read packets ─────────────────────────────────────────
            # Large captures take several seconds just to parse (scapy
            # dissection cost, not our logic), so cancellation is checked
            # here too — not just in the classify loop below — otherwise
            # clicking "Analyse" again on a big file, or closing the app
            # mid-read, would block on this phase regardless.
            pkts = []
            t0 = time.time()
            with PcapReader(self._path) as reader:
                for pkt in reader:
                    if len(pkts) % 500 == 0 and self._cancelled:
                        self.log_msg.emit("[NHIDS] Analysis cancelled.", CONSOLE_AMBER)
                        self.done.emit(0, 0, [], "0s")
                        return
                    pkts.append(pkt)
                    if len(pkts) >= self._max:
                        break

            total = len(pkts)
            self.log_msg.emit(f"[NHIDS] Loaded {total:,} packets in {time.time()-t0:.1f}s", CONSOLE_GREEN)
            self.progress.emit(20, f"Building flows from {total:,} packets...")

            # ── Build flows ──────────────────────────────────────────
            # Flow key: (src_ip, dst_ip, proto)  — simplified for detection
            flows = defaultdict(list)
            targets = defaultdict(list)
            for idx, pkt in enumerate(pkts):
                if idx % 1000 == 0 and self._cancelled:
                    self.log_msg.emit("[NHIDS] Analysis cancelled.", CONSOLE_AMBER)
                    self.done.emit(total, 0, [], "0s")
                    return
                if not pkt.haslayer(IP):
                    continue
                key = self._flow_key(pkt, IP, TCP, UDP, ICMP)
                if key is not None:
                    flows[key].append(pkt)
                target_key = self._target_key(pkt, IP, TCP, UDP, ICMP)
                if target_key is not None:
                    targets[target_key].append(pkt)

            target_candidates = []
            for key, target_pkts in targets.items():
                if len(target_pkts) < 300:
                    continue
                source_count = len({p[IP].src for p in target_pkts if p.haslayer(IP)})
                if source_count >= 5:
                    stats = self._summarize_packets(target_pkts, IP, TCP, UDP, ICMP, aggregate=True)
                    target_candidates.append((key, target_pkts, stats))

            analysis_items = (
                [(key, flow_pkts, False, None) for key, flow_pkts in flows.items()]
                + [(key, flow_pkts, True, stats) for key, flow_pkts, stats in target_candidates]
            )

            self.log_msg.emit(
                f"[NHIDS] Built {len(flows):,} flows + {len(target_candidates):,} target aggregate(s)",
                CONSOLE_GREEN)
            self.progress.emit(35, f"Classifying {len(analysis_items):,} flow candidates...")

            # ── Classify each flow ───────────────────────────────────
            detections = []
            errors = 0
            first_error = None
            n_flows = len(analysis_items)
            step = max(1, n_flows // 50)
            t1 = time.time()

            for i, (key, flow_pkts, aggregate, precomputed_stats) in enumerate(analysis_items):
                if self._cancelled:
                    self.log_msg.emit("[NHIDS] Analysis cancelled.", CONSOLE_AMBER)
                    self.done.emit(total, i, detections, f"{time.time()-t1:.1f}s")
                    return
                if i % step == 0:
                    pct = 35 + int((i / max(n_flows,1)) * 60)
                    elapsed = time.time() - t1
                    rem = (elapsed / max(i,1)) * (n_flows-i) if i > 0 else 0
                    self.progress.emit(pct,
                        f"Flow {i+1:,}/{n_flows:,}  |  {len(detections)} threats  |  ~{rem:.0f}s left")

                try:
                    stats = precomputed_stats or self._summarize_packets(
                        flow_pkts, IP, TCP, UDP, ICMP, aggregate=aggregate)
                    if not stats:
                        continue

                    label, conf = None, 0.0
                    if not aggregate and ml.dos_loaded and len(flow_pkts) >= self.MIN_PACKETS_FOR_ML:
                        fv = fe.extract_flow_features(flow_pkts)
                        label, conf = ml.predict_dos(fv)

                    evidence = classify_dos_evidence(stats)
                    model_hit = bool(label and label != "BENIGN" and conf >= 80)
                    evidence_hit = evidence is not None and evidence.confidence >= 80

                    if model_hit or evidence_hit:
                        if model_hit and evidence_hit:
                            final_conf = max(conf, evidence.confidence)
                            method = "ML + evidence"
                            reason = evidence.reason
                        elif model_hit:
                            final_conf = conf
                            method = "ML"
                            reason = "model classification"
                        else:
                            final_conf = evidence.confidence
                            method = "Evidence"
                            reason = evidence.reason

                        sev = _severity(final_conf)
                        detections.append({
                            "src":   stats["src"],
                            "dst":   stats["dst"],
                            "proto": stats["proto_display"],
                            "conf":  final_conf,
                            "sev":   sev,
                            "pkts":  stats["packets"],
                            "rate":  f"{stats['pps']:,.0f}/s",
                            "method": method,
                            "evidence": reason,
                            "syn_only": stats.get("syn_only", 0),
                        })
                except Exception as e:
                    errors += 1
                    if first_error is None:
                        first_error = str(e)

            dur = time.time() - t1
            detections.sort(key=lambda d: (d.get("conf", 0), d.get("pkts", 0)), reverse=True)
            self.progress.emit(100, f"Done — {len(detections)} flows flagged as DoS in {dur:.1f}s")
            self.log_msg.emit(
                f"[NHIDS] Result: {len(detections)} DoS flows / {n_flows:,} total candidates / {dur:.1f}s",
                CONSOLE_GREEN)
            if not detections:
                self.log_msg.emit("[INFO] 0 detections — traffic may be normal or model confidence < 80%", CONSOLE_AMBER)
            if not detections:
                self.log_msg.emit(
                    "[INFO] Strong SYN/UDP/ICMP flood evidence also did not trigger.",
                    CONSOLE_AMBER)
            if errors:
                self.log_msg.emit(
                    f"[WARN] Skipped {errors:,} flow(s) after analysis errors; first error: {first_error}",
                    CONSOLE_AMBER)
            if total >= self._max:
                self.log_msg.emit(
                    f"[INFO] Scanned first {self._max:,} pkts. Increase limit for full scan.", CONSOLE_AMBER)
            self.done.emit(total, n_flows, detections, f"{dur:.1f}s")

        except Exception as e:
            import traceback
            self.log_msg.emit(f"[ERROR] {e}", CONSOLE_RED)
            self.log_msg.emit(traceback.format_exc(), CONSOLE_RED)
            self.progress.emit(0, f"Error: {e}")
            self.done.emit(0, 0, [], "0s")


class _DropZone(QFrame):
    """A real drag-and-drop target — the old version only claimed to accept
    drops in its label text but the click handler was the only thing wired
    up. Highlights on drag-over and validates the extension before
    accepting, so dropping a random file just gets ignored instead of
    silently queued for analysis."""
    file_dropped = Signal(str)
    clicked = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setCursor(Qt.PointingHandCursor)
        self._drag_active = False
        register_themed(self)

    def retheme(self):
        self._restyle()

    def _restyle(self):
        border = CYAN if self._drag_active else BORDER
        bg = _rgba(CYAN, 0.09) if self._drag_active else _rgba(CYAN, 0.03)
        self.setStyleSheet(
            "QFrame{background:%s;border:2px dashed %s;border-radius:14px;}" % (bg, border))

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

    @staticmethod
    def _valid(mime) -> bool:
        return mime.hasUrls() and any(
            u.toLocalFile().lower().endswith((".pcap", ".pcapng")) for u in mime.urls())

    def dragEnterEvent(self, event):
        if self._valid(event.mimeData()):
            self._drag_active = True
            self._restyle()
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event):
        self._drag_active = False
        self._restyle()

    def dropEvent(self, event):
        self._drag_active = False
        self._restyle()
        for url in event.mimeData().urls():
            path = url.toLocalFile()
            if path.lower().endswith((".pcap", ".pcapng")):
                self.file_dropped.emit(path)
                event.acceptProposedAction()
                return
        event.ignore()


class ScanAnimation(QWidget):
    """A radar-style pulse animation shown while a PCAP file is being
    analyzed — replaces a plain progress bar + wall of status text with one
    animated focal point. The percentage and stage still render as overlay
    text so it stays informative, not just decorative."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(160)
        self._phase = 0.0
        self._pct = 0
        self._stage = ""
        self._running = False
        self._anim = QVariantAnimation(self)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.setDuration(2200)
        self._anim.setLoopCount(-1)
        self._anim.setEasingCurve(QEasingCurve.Linear)
        self._anim.valueChanged.connect(self._tick)
        register_themed(self)

    def retheme(self):
        self.update()

    def start(self):
        self._running = True
        self._pct = 0
        self._anim.start()
        self.update()

    def stop(self):
        self._running = False
        self._anim.stop()
        self.update()

    def set_progress(self, pct: int, stage: str):
        self._pct = max(0, min(100, pct))
        self._stage = stage
        self.update()

    def _tick(self, v):
        self._phase = float(v)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w / 2.0, h / 2.0 - 10
        base_r = max(30.0, min(w * 0.09, h * 0.28))

        if self._running:
            for i in range(3):
                t = (self._phase + i / 3.0) % 1.0
                r = base_r + t * base_r * 2.8
                c = QColor(CYAN)
                c.setAlphaF(max(0.0, (1.0 - t) * 0.55))
                p.setPen(QPen(c, 2))
                p.setBrush(Qt.NoBrush)
                p.drawEllipse(QPointF(cx, cy), r, r)

        glow = QRadialGradient(cx, cy, base_r * 1.5)
        gc = QColor(CYAN); gc.setAlpha(90 if self._running else 40)
        glow.setColorAt(0.0, gc)
        gc2 = QColor(CYAN); gc2.setAlpha(0)
        glow.setColorAt(1.0, gc2)
        p.setBrush(QBrush(glow)); p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), base_r * 1.5, base_r * 1.5)

        p.setBrush(QColor(BG_SUNKEN))
        p.setPen(QPen(QColor(CYAN), 1.6))
        p.drawEllipse(QPointF(cx, cy), base_r, base_r)

        p.setPen(QColor(TEXT))
        p.setFont(mono_font(19, QFont.Weight.Black))
        p.drawText(QRectF(cx - base_r, cy - base_r, base_r * 2, base_r * 2),
                   Qt.AlignCenter, f"{self._pct}%")

        if self._stage:
            p.setPen(QColor(FAINT))
            f2 = QFont(); f2.setPointSize(9)
            p.setFont(f2)
            p.drawText(QRectF(0, cy + base_r * 1.7, w, 40),
                       Qt.AlignHCenter | Qt.AlignTop | Qt.TextWordWrap, self._stage)
        p.end()


class PcapView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._file_path = None
        self._thread = None
        self._worker = None
        self._last_dets = []
        self._last_scanned = 0
        self._last_dur = "0s"
        self._retheme_fns = []
        self._build_ui()
        self.retheme()
        register_themed(self)

    def _build_ui(self):
        self._scroll = QScrollArea(self); self._scroll.setWidgetResizable(True); self._scroll.setFrameShape(QFrame.NoFrame)
        root = QWidget()
        rl = QVBoxLayout(root); rl.setContentsMargins(24,20,24,20); rl.setSpacing(16)
        self._scroll.setWidget(root)
        outer = QVBoxLayout(self); outer.setContentsMargins(0,0,0,0); outer.addWidget(self._scroll)

        rl.addWidget(page_header("PCAP Analyser", "Flow-based DoS detection on recorded packet captures", "pcap"))

        # Drop zone — real drag-and-drop, single-line copy.
        self.drop = _DropZone()
        self.drop.setMinimumHeight(150)
        self.drop.clicked.connect(self._browse)
        self.drop.file_dropped.connect(self._load_file)
        dl = QVBoxLayout(self.drop); dl.setAlignment(Qt.AlignCenter); dl.setSpacing(10)
        self._drop_icon = QLabel()
        dl.addWidget(self._drop_icon, alignment=Qt.AlignCenter)
        drop_lbl = QLabel("Drop a PCAP file here, or click to browse")
        drop_lbl.setAlignment(Qt.AlignCenter)
        dl.addWidget(drop_lbl)
        rl.addWidget(self.drop)

        # Compact file chip — replaces the drop zone once a file is chosen.
        self.file_card = glass_card(); self.file_card.hide()
        fc = QHBoxLayout(self.file_card); fc.setContentsMargins(16,12,16,12); fc.setSpacing(12)
        self._file_icon = QLabel()
        fc.addWidget(self._file_icon)
        name_col = QVBoxLayout(); name_col.setSpacing(1)
        self.file_lbl = QLabel()
        self.size_lbl = QLabel()
        name_col.addWidget(self.file_lbl); name_col.addWidget(self.size_lbl)
        fc.addLayout(name_col)
        fc.addStretch()
        self._spin = QSpinBox(); self._spin.setRange(500,1000000); self._spin.setValue(100000)
        self._spin.setSingleStep(10000); self._spin.setSuffix(" pkts"); self._spin.setFixedWidth(110)
        self._spin.setToolTip("Packet scan limit")
        self.go_btn = QPushButton("  Analyse"); self.go_btn.setObjectName("btn_primary")
        self.go_btn.setIconSize(QSize(12, 12))
        self.go_btn.setFixedHeight(34); self.go_btn.setMinimumWidth(110)
        self.go_btn.clicked.connect(self._start)
        self._clear_btn = QPushButton(); self._clear_btn.setFlat(True)
        self._clear_btn.setFixedSize(30, 30)
        self._clear_btn.setCursor(Qt.PointingHandCursor)
        self._clear_btn.clicked.connect(self._clear)
        fc.addWidget(self._spin); fc.addWidget(self.go_btn); fc.addWidget(self._clear_btn)
        rl.addWidget(self.file_card)

        # Scan animation — the focal point while a file is being analyzed,
        # with a slim precise progress bar underneath and a log toggle
        # tucked in the corner instead of a permanently-open text wall.
        self.prog_card = glass_card(); self.prog_card.hide()
        pc = QVBoxLayout(self.prog_card); pc.setContentsMargins(16,10,16,14); pc.setSpacing(4)
        log_toggle_row = QHBoxLayout()
        log_toggle_row.addStretch()
        self._log_toggle = QPushButton(); self._log_toggle.setFlat(True); self._log_toggle.setCheckable(True)
        self._log_toggle.setFixedSize(26, 26)
        self._log_toggle.setCursor(Qt.PointingHandCursor)
        self._log_toggle.setToolTip("Show analysis log")
        self._log_toggle.toggled.connect(self._on_log_toggled)
        log_toggle_row.addWidget(self._log_toggle)
        pc.addLayout(log_toggle_row)

        self.scan_anim = ScanAnimation()
        pc.addWidget(self.scan_anim)

        self.prog_bar = QProgressBar(); self.prog_bar.setRange(0,100); self.prog_bar.setValue(0)
        self.prog_bar.setFixedHeight(6); self.prog_bar.setTextVisible(False)
        pc.addWidget(self.prog_bar)

        self.log = QTextEdit(); self.log.setReadOnly(True); self.log.setFixedHeight(140)
        self.log.hide()
        pc.addWidget(self.log)
        rl.addWidget(self.prog_card)

        # Results
        self.res_card = glass_card(); self.res_card.hide()
        rc = QVBoxLayout(self.res_card); rc.setContentsMargins(16,14,16,14); rc.setSpacing(14)
        sr = QHBoxLayout(); sr.setSpacing(12)
        self.sc_total  = StatCard("Packets Scanned","0",CYAN,"","packets")
        self.sc_dos    = StatCard("DoS Flows",      "0",RED,"","globe")
        self.sc_normal = StatCard("Flows Reviewed", "0",GREEN,"","flow")
        self.sc_time   = StatCard("Duration",       "0s",AMBER,"","chart_line")
        for sc in [self.sc_total,self.sc_dos,self.sc_normal,self.sc_time]:
            sc.setMinimumHeight(88); sr.addWidget(sc)
        rc.addLayout(sr)

        report_ctl = QWidget()
        rcl = QHBoxLayout(report_ctl); rcl.setContentsMargins(0,0,0,0); rcl.setSpacing(6)
        self._report_type = QComboBox()
        self._report_type.addItems(["Executive Summary", "Detailed Analysis",
                                    "Detection Report", "Traffic Analysis"])
        self._report_type.setCurrentText("Detection Report")
        self._report_type.setFixedWidth(150)
        self._report_fmt = QComboBox()
        self._report_fmt.addItems(["PDF", "CSV", "JSON"])
        self._report_fmt.setFixedWidth(72)
        self._report_btn = QPushButton("  Generate Report")
        self._report_btn.setObjectName("btn_primary")
        self._report_btn.setIconSize(QSize(12, 12))
        self._report_btn.setFixedHeight(30)
        self._report_btn.clicked.connect(self._generate_report)
        rcl.addWidget(self._report_type); rcl.addWidget(self._report_fmt); rcl.addWidget(self._report_btn)
        rc.addLayout(section_header("Detected DoS Flows", "threat", lambda: RED, right_widget=report_ctl))
        self.tbl = QTableWidget(0, 8)
        self.tbl.setHorizontalHeaderLabels(
            ["Source","Destination","Protocol","Packets","Rate","Severity","Confidence","Evidence"])
        self.tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.tbl.horizontalHeader().setSectionResizeMode(7, QHeaderView.Stretch)
        self.tbl.setSelectionBehavior(QTableWidget.SelectRows)
        self.tbl.verticalHeader().setVisible(False); self.tbl.setShowGrid(False)
        self.tbl.setMinimumHeight(200)
        attach_empty_state(self.tbl, 'check', "No DoS flows detected in this file")
        rc.addWidget(self.tbl)
        rl.addWidget(self.res_card)
        rl.addStretch()

        def _apply():
            self._drop_icon.setPixmap(icons.pixmap('pcap', FAINT, 40))
            drop_lbl.setStyleSheet("font-size:13px;font-weight:600;color:%s;background:transparent;" % MUTED)
            self._file_icon.setPixmap(icons.pixmap('pcap', CYAN, 18))
            self.file_lbl.setStyleSheet("font-size:12px;font-weight:600;color:%s;" % TEXT)
            self.size_lbl.setStyleSheet("font-size:10px;color:%s;" % FAINT)
            self._spin.setStyleSheet(
                "QSpinBox{background:%s;border:1px solid %s;border-radius:5px;padding:4px 8px;"
                "color:%s;font-size:11px;}" % (BG_PAGE, BORDER, TEXT))
            self.go_btn.setIcon(icons.icon('play', '#001018' if _tm.is_dark() else '#FFFFFF'))
            self._report_btn.setIcon(icons.icon('export', '#001018' if _tm.is_dark() else '#FFFFFF'))
            self._clear_btn.setIcon(icons.icon('close', FAINT))
            self._clear_btn.setStyleSheet(
                "QPushButton{border:none;background:transparent;border-radius:15px;}"
                "QPushButton:hover{background:%s;}" % _rgba(TEXT, 0.06))
            self._log_toggle.setIcon(icons.icon('terminal', FAINT))
            self._log_toggle.setStyleSheet(
                "QPushButton{border:none;background:transparent;border-radius:13px;}"
                "QPushButton:checked{background:%s;}"
                "QPushButton:hover{background:%s;}" % (_rgba(CYAN, 0.12), _rgba(TEXT, 0.06)))
            self.prog_bar.setStyleSheet(
                "QProgressBar{background:%s;border:none;border-radius:3px;}"
                "QProgressBar::chunk{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 %s,stop:1 %s);"
                "border-radius:3px;}" % (BORDER, CYAN, VIOLET))
            self.log.setStyleSheet(
                "QTextEdit{background:%s;border:1px solid %s;border-radius:6px;"
                "font-family:Consolas,monospace;font-size:10px;color:%s;padding:8px;}"
                % (CONSOLE_BG, CONSOLE_BORDER, CONSOLE_GREEN))
            self.sc_total.set_color(CYAN)
            self.sc_dos.set_color(RED)
            self.sc_normal.set_color(GREEN)
            self.sc_time.set_color(AMBER)
        self._retheme_fns.append(_apply)

    def _on_log_toggled(self, checked: bool):
        self.log.setVisible(checked)

    def _browse(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open PCAP", "", "PCAP Files (*.pcap *.pcapng);;All Files (*)")
        if path:
            self._load_file(path)

    def _load_file(self, path: str):
        self._file_path = path
        self.file_lbl.setText(os.path.basename(path))
        sz = os.path.getsize(path)
        self.size_lbl.setText(f"{sz/1048576:.1f} MB" if sz>=1048576 else f"{sz/1024:.1f} KB")
        self.drop.hide()
        self.file_card.show(); self.res_card.hide(); self.prog_card.hide()
        self.tbl.setRowCount(0); self.log.clear()

    def _clear(self):
        self._file_path = None
        self.drop.show()
        for c in [self.file_card, self.res_card, self.prog_card]:
            c.hide()

    def _append_log(self, msg, color=None):
        self.log.append(f'<span style="font-family:Consolas;font-size:10px;color:{color or CONSOLE_GREEN}">{msg}</span>')
        self.log.verticalScrollBar().setValue(self.log.verticalScrollBar().maximum())

    def _update_progress(self, val, msg):
        self.prog_bar.setValue(val)
        self.scan_anim.set_progress(val, msg)

    def stop_analysis(self):
        """Called on app shutdown. Without this, closing NHIDS mid-analysis
        would destroy a QThread while its worker is still running — Qt logs
        "QThread: Destroyed while thread is still running" and the behavior
        from there is undefined rather than a clean exit."""
        if self._thread and self._thread.isRunning():
            if self._worker:
                self._worker.cancel()
            self._thread.quit()
            self._thread.wait(3000)

    def _start(self):
        if not self._file_path:
            return
        if self._thread and self._thread.isRunning():
            # Cancel the in-flight worker BEFORE quit()/wait(): quit() only
            # stops the QThread's own event loop, it can't interrupt run()
            # already executing — without cancel() first, wait() here would
            # block the GUI thread until the previous (possibly large) file
            # finished analysing entirely, freezing the window in the
            # meantime just from clicking "Analyse" again.
            if self._worker:
                self._worker.cancel()
            self._thread.quit(); self._thread.wait()

        self.go_btn.setEnabled(False)
        self.prog_card.show()
        self.res_card.hide(); self.prog_bar.setValue(0); self.log.clear()
        self.scan_anim.start()

        self._thread = QThread()
        self._worker = _Worker(self._file_path, self._spin.value())
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self._update_progress)
        self._worker.log_msg.connect(self._append_log)
        self._worker.done.connect(self._on_done)
        self._worker.done.connect(lambda *a: self._thread.quit())
        self._worker.done.connect(lambda *a: self.go_btn.setEnabled(True))
        self._thread.start()

    def _on_done(self, total, flows_reviewed, dets, dur):
        self.scan_anim.stop()
        self._last_dets = dets
        self._last_scanned = total
        self._last_dur = dur
        # Count total flows
        self.sc_total.set_value(f"{total:,}")
        self.sc_dos.set_value(str(len(dets)))
        self.sc_normal.set_value(f"{flows_reviewed:,}")
        self.sc_time.set_value(dur)
        self.tbl.setRowCount(0)
        for d in dets[:200]:
            r = self.tbl.rowCount(); self.tbl.insertRow(r)
            c = SEV_COLORS.get(d["sev"], MUTED)
            self.tbl.setItem(r, 0, _mono(d["src"], CYAN))
            self.tbl.setItem(r, 1, _mono(d["dst"], VIOLET))
            self.tbl.setItem(r, 2, _item(d["proto"]))
            self.tbl.setItem(r, 3, _mono(str(d["pkts"]), MUTED))
            self.tbl.setItem(r, 4, _mono(d.get("rate", ""), MUTED))
            si = QTableWidgetItem(d["sev"]); si.setForeground(QColor(c))
            si.setFont(QFont("Arial", 9, QFont.Weight.Bold))
            si.setFlags(si.flags() & ~Qt.ItemIsEditable); self.tbl.setItem(r, 5, si)
            ci = QTableWidgetItem(f"{d['conf']:.1f}%"); ci.setForeground(QColor(c))
            ci.setFlags(ci.flags() & ~Qt.ItemIsEditable); self.tbl.setItem(r, 6, ci)
            self.tbl.setItem(r, 7, _item(f"{d.get('method', '')}: {d.get('evidence', '')}", MUTED))
            self.tbl.setRowHeight(r, 30)
        self.res_card.show()

    def _generate_report(self):
        """Build a report from this PCAP scan's own results (not the live
        alert database) by reusing the same report engine/templates the
        Reports tab uses — the detections found here are reshaped into the
        same stats/alert-row schema build_text_report()/generate_pdf() etc.
        already expect, so the four report types and three export formats
        work identically for a one-off file scan.
        """
        from backend.models.model_loader import get_model_loader
        ml = get_model_loader()
        dets = self._last_dets

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for d in dets:
            sev_counts[d["sev"]] = sev_counts.get(d["sev"], 0) + 1

        stats = {
            "total": len(dets), "unread": len(dets),
            "critical": sev_counts["CRITICAL"], "high": sev_counts["HIGH"],
            "medium": sev_counts["MEDIUM"], "low": sev_counts["LOW"],
            "dos": len(dets), "rootkit": 0,
            "dos_loaded": ml.dos_loaded, "rootkit_loaded": False,
            "dos_meta": ml.model_meta("dos"), "rootkit_meta": {},
        }
        src_name = os.path.basename(self._file_path) if self._file_path else "unknown.pcap"
        ts = datetime.now().strftime("%H:%M:%S")
        alerts = [{
            "alert_id": f"PCAP-{i+1:04d}",
            "timestamp": ts,
            "detection_type": "DoS",
            "attack_type": "DoS Attack",
            "severity": d["sev"],
            "confidence": d["conf"],
            "source_ip": d["src"],
            "dest_ip": d["dst"],
            "protocol": d["proto"],
            "model": d.get("method", ""),
            "acknowledged": 0,
        } for i, d in enumerate(dets)]

        rt = self._report_type.currentText()
        fmt = self._report_fmt.currentText()
        ext = fmt.lower()
        default_name = f"pcap_report_{os.path.splitext(src_name)[0]}_{rt.replace(' ','_').lower()}.{ext}"
        path, _ = QFileDialog.getSaveFileName(
            self, f"Save {fmt} Report", default_name, f"{fmt} Files (*.{ext})")
        if not path:
            return

        ok = False
        if fmt == "PDF":
            text = build_text_report(rt, stats, path)
            ok = generate_pdf(path, rt, stats, alerts, include_charts=True)
            if not ok:
                with open(path.replace(".pdf", ".txt"), "w", encoding="utf-8") as f:
                    f.write(text)
                ok = True
        elif fmt == "CSV":
            ok = generate_csv(path, alerts)
        elif fmt == "JSON":
            ok = generate_json(path, rt, stats, alerts)

        if ok:
            rid = "REP-" + uuid.uuid4().hex[:6].upper()
            save_report(rid, f"PCAP · {rt}", fmt, path)
            show_toast(self.window(), f"Report saved to {os.path.basename(path)}", "success")
        else:
            show_toast(self.window(), "Report generation failed — check logs", "error")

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
        for fn in self._retheme_fns:
            fn()
