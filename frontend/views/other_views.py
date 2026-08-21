"""Packet Inspector + Flow Analysis views"""
import time

from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                                QFrame, QTableWidget, QTableWidgetItem,
                                QHeaderView, QScrollArea, QTextEdit, QSplitter)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont
from frontend.components.widgets import (glass_card, section_header, page_header,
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


def _proto_color(proto: str) -> str:
    return {'TCP': CYAN, 'UDP': VIOLET, 'ICMP': GREEN}.get(proto, MUTED)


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


def _base_endpoint(value: str) -> str:
    value = str(value or "")
    if value.startswith("[") and "]" in value:
        return value[1:value.index("]")]
    if value.count(":") == 1:
        return value.split(":", 1)[0]
    return value


class InspectorView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._packets = []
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

        rl.addWidget(page_header("Packet Inspector",
                                  "Deep packet analysis · 82-feature extraction for DoS classification",
                                  "inspector"))

        split = QSplitter(Qt.Horizontal)

        # Packet table
        tc = glass_card()
        tl = QVBoxLayout(tc)
        tl.setContentsMargins(0,0,0,0)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["#","Time","Source","Destination","Proto","Len","Info"])
        self.table.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setMinimumHeight(350)
        self.table.itemClicked.connect(self._on_row_click)
        attach_empty_state(self.table, 'inspector', "No packets captured yet",
                            "Start a live capture or open a PCAP file to inspect traffic")
        tl.addWidget(self.table)
        split.addWidget(tc)

        # Detail panel
        dc = glass_card()
        dl = QVBoxLayout(dc)
        dl.setContentsMargins(14,14,14,14)
        dl.setSpacing(8)
        dl.addLayout(section_header("Packet Detail", "eye"))
        self.detail = QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setMinimumHeight(180)
        dl.addWidget(self.detail)
        dl.addLayout(section_header("DoS Feature Vector (82 features)", "fingerprint"))
        self.features = QTextEdit()
        self.features.setReadOnly(True)
        self.features.setPlainText("Select a packet to view feature extraction")
        dl.addWidget(self.features, 1)
        split.addWidget(dc)
        split.setSizes([550, 350])
        rl.addWidget(split)

    def add_packet(self, info: dict):
        self._packets.insert(0, info)
        if len(self._packets) > 500:
            self._packets.pop()
        # Skip the expensive insertRow(0) when this page is not visible.
        # Inserting at row 0 shifts every existing row down — at 25 pps this
        # is the dominant source of UI lag during a flood.
        if not self.isVisible():
            return
        self._insert_packet_row(info)

    def _insert_packet_row(self, info: dict):
        row = 0
        self.table.insertRow(row)
        proto = info.get('proto','?')
        pc = _proto_color(proto)
        self.table.setItem(row, 0, _mono(info.get('num',''), FAINT))
        self.table.setItem(row, 1, _mono(info.get('time',''), FAINT))
        self.table.setItem(row, 2, _mono(info.get('src',''), CYAN))
        self.table.setItem(row, 3, _mono(info.get('dst',''), VIOLET))
        self.table.setItem(row, 4, _item(proto, pc))
        self.table.setItem(row, 5, _mono(f"{info.get('length',0)}B", MUTED))
        self.table.setItem(row, 6, _item(info.get('info',''), MUTED))
        self.table.setRowHeight(row, 28)
        if self.table.rowCount() > 300:
            self.table.removeRow(self.table.rowCount()-1)

    def showEvent(self, event):
        super().showEvent(event)
        self._render_table()

    def _render_table(self):
        packets = self._packets[:300]
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(0)
        self.table.setRowCount(len(packets))
        for row, info in enumerate(packets):
            proto = info.get('proto', '?')
            pc = _proto_color(proto)
            self.table.setItem(row, 0, _mono(info.get('num', ''), FAINT))
            self.table.setItem(row, 1, _mono(info.get('time', ''), FAINT))
            self.table.setItem(row, 2, _mono(info.get('src', ''), CYAN))
            self.table.setItem(row, 3, _mono(info.get('dst', ''), VIOLET))
            self.table.setItem(row, 4, _item(proto, pc))
            self.table.setItem(row, 5, _mono(f"{info.get('length', 0)}B", MUTED))
            self.table.setItem(row, 6, _item(info.get('info', ''), MUTED))
            self.table.setRowHeight(row, 28)
        self.table.setUpdatesEnabled(True)

    def _on_row_click(self, item):
        row = item.row()
        if row < len(self._packets):
            pkt = self._packets[row]
            self._show_detail(pkt)

    def _show_detail(self, pkt: dict):
        src = pkt.get('src','N/A')
        dst = pkt.get('dst','N/A')
        proto = pkt.get('proto','?')
        length = pkt.get('length', 0)
        info = pkt.get('info', '')
        html = f"""<span style="color:{CYAN}">▼ Frame</span><br>
&nbsp;&nbsp;<span style="color:{MUTED}">Length: {length} bytes</span><br>
<span style="color:{CYAN}">▼ IPv4</span><br>
&nbsp;&nbsp;<span style="color:{MUTED}">Src: {_base_endpoint(src)}</span><br>
&nbsp;&nbsp;<span style="color:{MUTED}">Dst: {_base_endpoint(dst)}</span><br>
<span style="color:{CYAN}">▼ {proto}</span><br>
&nbsp;&nbsp;<span style="color:{MUTED}">Info: {info}</span>"""
        self.detail.setHtml(f'<div style="font-family:Consolas,monospace;font-size:10px;line-height:1.7">{html}</div>')

        import json
        fv = {
            'Protocol': 6 if proto=='TCP' else 17 if proto=='UDP' else 1,
            'Flow Duration': 0, 'Total Fwd Packet': 1,
            'Packet Length Min': length, 'Packet Length Max': length,
            'Packet Length Mean': length, 'Flow Bytes/s': length*8,
            'Flow Packets/s': 1.0,
        }
        self.features.setPlainText(json.dumps(fv, indent=2))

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
        self.detail.setStyleSheet(
            "QTextEdit { background:%s; border:1px solid %s; border-radius:6px;"
            "font-family:Consolas,monospace; font-size:10px; color:%s; padding:6px; }"
            % (BG_PAGE, BORDER, MUTED))
        self.features.setStyleSheet(
            "QTextEdit { background:%s; border:1px solid %s; border-radius:6px;"
            "font-family:Consolas,monospace; font-size:9px; color:%s; padding:6px; }"
            % (BG_PAGE, BORDER, FAINT))
        if self.isVisible():
            self._render_table()


class FlowView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._top_ips = {}
        self._last_ip_refresh = 0.0
        self._last_chart_push = 0.0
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

        rl.addWidget(page_header("Flow Analysis",
                                  "Network flow statistics and protocol distribution",
                                  "flow"))

        # Stat row
        sr = QHBoxLayout(); sr.setSpacing(14)
        self.sc_pps   = StatCard("Bytes/s",   "0", CYAN, "", "chart_line")
        self.sc_flows = StatCard("Packets",   "0", GREEN, "", "packets")
        self.sc_tcp   = StatCard("TCP Pkts",  "0", VIOLET, "", "network")
        self.sc_udp   = StatCard("UDP Pkts",  "0", AMBER, "", "wifi")
        for sc in [self.sc_pps, self.sc_flows, self.sc_tcp, self.sc_udp]:
            sc.setMinimumHeight(90)
            sr.addWidget(sc)
        rl.addLayout(sr)

        mid = QHBoxLayout(); mid.setSpacing(14)

        # Bytes chart
        bc = glass_card()
        bl = QVBoxLayout(bc)
        bl.setContentsMargins(16,14,16,14)
        bl.setSpacing(8)
        bl.addLayout(section_header("Bytes/s Over Time", "chart_line"))
        self.bytes_chart = MiniLineChart(VIOLET, BG_PAGE, 60)
        self.bytes_chart.setMinimumHeight(100)
        bl.addWidget(self.bytes_chart)
        mid.addWidget(bc, 6)

        # Top IPs
        ic = glass_card()
        il = QVBoxLayout(ic)
        il.setContentsMargins(0,14,0,0)
        il.setSpacing(0)
        hdr_row = QHBoxLayout()
        hdr_row.setContentsMargins(16,0,16,8)
        hdr_row.addLayout(section_header("Top Source IPs", "globe"))
        il.addLayout(hdr_row)
        self.ip_table = QTableWidget(0, 4)
        self.ip_table.setHorizontalHeaderLabels(["IP Address","Packets","Bytes","Type"])
        self.ip_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.ip_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.ip_table.verticalHeader().setVisible(False)
        self.ip_table.setShowGrid(False)
        self.ip_table.setMinimumHeight(200)
        attach_empty_state(self.ip_table, 'globe', "No traffic observed yet")
        il.addWidget(self.ip_table)
        mid.addWidget(ic, 4)
        rl.addLayout(mid)

    def update_from_packet(self, info: dict, stats: dict | None = None):
        src_base = _base_endpoint(info.get('src',''))
        proto = info.get('proto','')
        length = info.get('length', 0)

        if src_base and src_base != 'N/A':
            if src_base not in self._top_ips:
                # A spoofed/scanning-source flood puts a different source IP
                # on nearly every sampled packet, so this dict would otherwise
                # grow without bound for as long as capture runs. Once it's
                # comfortably past what the "Top 15" table can ever show,
                # drop the lowest-traffic entries to bound memory instead of
                # tracking every address ever seen for the rest of the session.
                if len(self._top_ips) >= 1000:
                    prune_to = sorted(self._top_ips.items(), key=lambda x: x[1]['packets'], reverse=True)[:200]
                    self._top_ips = dict(prune_to)
                self._top_ips[src_base] = {'packets':0,'bytes':0,'proto':proto}
            self._top_ips[src_base]['packets'] += 1
            self._top_ips[src_base]['bytes'] += length

        now = time.time()
        if now - self._last_ip_refresh >= 0.5:
            self._last_ip_refresh = now
            self._refresh_ips()

    def update_stats(self, stats: dict):
        sp = stats.get('session_packets',0)
        sb = stats.get('session_bytes',0)
        self.sc_pps.set_value(f"{sb//max(stats.get('duration',1),1):,}")
        self.sc_flows.set_value(f"{sp:,}")
        self.sc_tcp.set_value(f"{stats.get('tcp_packets', 0):,}")
        self.sc_udp.set_value(f"{stats.get('udp_packets', 0):,}")

        now = time.time()
        if now - self._last_chart_push >= 0.45:
            self._last_chart_push = now
            self.bytes_chart.push(float(sb // max(stats.get('duration',1),1)))

    def _refresh_ips(self):
        self.ip_table.setRowCount(0)
        sorted_ips = sorted(self._top_ips.items(), key=lambda x: x[1]['packets'], reverse=True)[:15]
        for ip, d in sorted_ips:
            r = self.ip_table.rowCount()
            self.ip_table.insertRow(r)
            self.ip_table.setItem(r, 0, _mono(ip, CYAN))
            self.ip_table.setItem(r, 1, _mono(f"{d['packets']:,}"))
            self.ip_table.setItem(r, 2, _mono(f"{d['bytes']//1024}KB"))
            pc = _proto_color(d.get('proto', ''))
            self.ip_table.setItem(r, 3, _item(d.get('proto','?'), pc))
            self.ip_table.setRowHeight(r, 28)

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
        self.sc_pps.set_color(CYAN)
        self.sc_flows.set_color(GREEN)
        self.sc_tcp.set_color(VIOLET)
        self.sc_udp.set_color(AMBER)
        self.bytes_chart.set_color(VIOLET)
        self.bytes_chart.set_bg(BG_PAGE)
        self._refresh_ips()
