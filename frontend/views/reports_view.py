"""Reports View"""
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                                QFrame, QPushButton, QComboBox, QScrollArea,
                                QTextEdit, QTableWidget, QTableWidgetItem,
                                QHeaderView, QFileDialog, QDateEdit, QCheckBox,
                                QButtonGroup)
from PySide6.QtCore import Qt, QDate, QSize
from PySide6.QtGui import QColor

from frontend.components.widgets import (glass_card, section_header, page_header, SEV_COLORS,
                                          attach_empty_state, register_themed)
from frontend.components import icons as _icons
from frontend.components import widgets as W
from frontend.components.toast import show_toast
from frontend.themes.palette import get_theme_manager
from backend.report_engine.report_engine import (build_text_report, generate_pdf,
                                                  generate_csv, generate_json)
from backend.database.db import get_alerts, get_stats, get_reports, save_report
import os
import uuid

_tm = get_theme_manager()

CYAN = VIOLET = GREEN = AMBER = RED = TEXT = MUTED = FAINT = ""
BG_PAGE = BG_SUNKEN = BORDER = ""


def _sync_colors():
    global CYAN, VIOLET, GREEN, AMBER, RED, TEXT, MUTED, FAINT, BG_PAGE, BG_SUNKEN, BORDER
    CYAN, VIOLET, GREEN, AMBER, RED = (
        W.ACCENT_ALT, W.ACCENT_GOLD, W.ACCENT, W.ACCENT_GOLD, W.ACCENT_DANGER)
    TEXT, MUTED, FAINT = W.TXT_HEADING, W.TXT_MUTED, W.TXT_DIM
    p = _tm.pal()
    BG_PAGE, BG_SUNKEN, BORDER = p["bg_page"], p["bg_sunken"], p["border"]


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


class ReportsView(QWidget):
    REPORT_TYPES = ["Executive Summary", "Detailed Analysis", "Detection Report", "Traffic Analysis"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self._selected_type = "Executive Summary"
        self._ml_loaded = {}
        self._retheme_fns = []
        self._build_ui()
        self.retheme()
        register_themed(self)

    def set_model_status(self, dos: bool, rootkit: bool, dos_meta: dict = None, rootkit_meta: dict = None):
        """dos_meta/rootkit_meta: real model metadata from engine_config.json
        (algorithm, dataset, n_features, accuracy...) — passed through so
        reports describe whichever model is actually loaded instead of
        hardcoded text that drifts out of sync when models are retrained."""
        self._ml_loaded = {
            'dos_loaded': dos, 'rootkit_loaded': rootkit,
            'dos_meta': dos_meta or {}, 'rootkit_meta': rootkit_meta or {},
        }

    def refresh_history(self):
        """Public alias so other views can refresh the report history table."""
        self._refresh_history()

    def _build_ui(self):
        self._scroll = QScrollArea(self)
        self._scroll.setWidgetResizable(True)
        self._scroll.setFrameShape(QFrame.NoFrame)
        root = QWidget()
        rl = QVBoxLayout(root)
        rl.setContentsMargins(24,20,24,20)
        rl.setSpacing(18)
        self._scroll.setWidget(root)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0,0,0,0)
        outer.addWidget(self._scroll)

        rl.addWidget(page_header("Report Engine", "Generate professional security reports · PDF · CSV · JSON", "reports"))

        # Two column layout
        cols = QHBoxLayout(); cols.setSpacing(16)

        # Left: config
        left_w = QWidget(); left_w.setMaximumWidth(380)
        left_ly = QVBoxLayout(left_w)
        left_ly.setContentsMargins(0,0,0,0)
        left_ly.setSpacing(14)

        # Report type buttons
        rt_card = glass_card()
        rt_ly = QVBoxLayout(rt_card)
        rt_ly.setContentsMargins(16,14,16,14)
        rt_ly.setSpacing(10)
        rt_ly.addLayout(section_header("Report Type", "reports"))

        self._type_btns = {}
        self._rt_icons = {"Executive Summary":"chart_pie","Detailed Analysis":"eye",
                          "Detection Report":"shield","Traffic Analysis":"chart_line"}
        rt_icons = self._rt_icons
        grp = QButtonGroup(self)
        for rt in self.REPORT_TYPES:
            btn = QPushButton()
            btn.setCheckable(True)
            btn.setFixedHeight(56)
            btn.setText(f"  {rt}")
            btn.setIconSize(QSize(14, 14))
            btn.clicked.connect(lambda checked=False, r=rt: self._select_type(r))
            grp.addButton(btn)
            self._type_btns[rt] = btn
            rt_ly.addWidget(btn)

        self._type_btns["Executive Summary"].setChecked(True)
        left_ly.addWidget(rt_card)

        # Options
        opt_card = glass_card()
        opt_ly = QVBoxLayout(opt_card)
        opt_ly.setContentsMargins(16,14,16,14)
        opt_ly.setSpacing(10)
        opt_ly.addLayout(section_header("Export Options", "settings"))

        fmt_row = QHBoxLayout()
        fmt_row.addWidget(QLabel("Format"))
        self._fmt_combo = QComboBox()
        self._fmt_combo.addItems(["PDF", "CSV", "JSON"])
        fmt_row.addWidget(self._fmt_combo, 1)
        opt_ly.addLayout(fmt_row)

        from_row = QHBoxLayout()
        from_row.addWidget(QLabel("From"))
        self._from_date = QDateEdit(QDate.currentDate().addDays(-7))
        self._from_date.setCalendarPopup(True)
        from_row.addWidget(self._from_date, 1)
        opt_ly.addLayout(from_row)

        to_row = QHBoxLayout()
        to_row.addWidget(QLabel("To"))
        self._to_date = QDateEdit(QDate.currentDate())
        self._to_date.setCalendarPopup(True)
        to_row.addWidget(self._to_date, 1)
        opt_ly.addLayout(to_row)

        cb_row = QHBoxLayout()
        self._charts_cb = QCheckBox("Include Charts")
        self._charts_cb.setChecked(True)
        self._raw_cb = QCheckBox("Include Raw Alerts")
        self._raw_cb.setChecked(True)
        cb_row.addWidget(self._charts_cb)
        cb_row.addWidget(self._raw_cb)
        opt_ly.addLayout(cb_row)

        self._gen_btn = QPushButton("  Generate & Export Report")
        self._gen_btn.setIconSize(QSize(13, 13))
        self._gen_btn.setObjectName("btn_primary")
        self._gen_btn.setFixedHeight(42)
        self._gen_btn.clicked.connect(self._generate)
        opt_ly.addWidget(self._gen_btn)
        left_ly.addWidget(opt_card)

        # History
        hist_card = glass_card()
        hist_ly = QVBoxLayout(hist_card)
        hist_ly.setContentsMargins(0,14,0,0)
        hist_ly.setSpacing(0)
        hh = QHBoxLayout(); hh.setContentsMargins(16,0,16,8)
        hh.addLayout(section_header("Report History", "database"))
        self._ref_btn = QPushButton()
        self._ref_btn.setIconSize(QSize(12, 12))
        self._ref_btn.setFixedSize(24,24)
        self._ref_btn.clicked.connect(self._refresh_history)
        hh.addStretch(); hh.addWidget(self._ref_btn)
        hist_ly.addLayout(hh)
        self.hist_table = QTableWidget(0, 4)
        self.hist_table.setHorizontalHeaderLabels(["Type","Format","Generated","Path"])
        self.hist_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.hist_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.hist_table.verticalHeader().setVisible(False)
        self.hist_table.setShowGrid(False)
        self.hist_table.setMinimumHeight(120)
        attach_empty_state(self.hist_table, 'reports', "No reports generated yet")
        hist_ly.addWidget(self.hist_table)
        left_ly.addWidget(hist_card)
        left_ly.addStretch()
        cols.addWidget(left_w, 4)

        # Right: preview
        prev_card = glass_card()
        prev_ly = QVBoxLayout(prev_card)
        prev_ly.setContentsMargins(16,14,16,14)
        prev_ly.setSpacing(10)
        prev_ly.addLayout(section_header("Report Preview", "eye"))
        self.preview = QTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setPlaceholderText("Select a report type to preview")
        prev_ly.addWidget(self.preview)
        cols.addWidget(prev_card, 6)
        rl.addLayout(cols)

        def _apply():
            for name, btn in self._type_btns.items():
                active = name == self._selected_type
                btn.setIcon(_icons.icon(self._rt_icons[name], CYAN if active else FAINT))
                btn.setStyleSheet("""
                    QPushButton {{ background:{bg}; border:1px solid {border}; border-radius:7px;
                                  text-align:left; padding:8px 12px; font-size:11px; font-weight:600; color:{muted}; }}
                    QPushButton:checked {{ background:{active_bg}; border-color:{cyan}; color:{cyan}; }}
                    QPushButton:hover {{ background:{hover}; color:{text}; }}
                """.format(bg=BG_PAGE, border=BORDER, muted=MUTED, active_bg=_rgba(CYAN, 0.08),
                           cyan=CYAN, hover=_rgba(TEXT, 0.05), text=TEXT))
            self._gen_btn.setIcon(_icons.icon('export', '#001018' if _tm.is_dark() else '#FFFFFF'))
            self._ref_btn.setIcon(_icons.icon('refresh', FAINT))
            # Follows the app's own Dark/Light theme (unlike the live capture
            # terminal / PCAP analysis log, this is a document preview, not a
            # console — it should read like the report itself, which is
            # printed/exported on a light page in both themes). Text colour
            # is TEXT (the theme's heading colour), not the GREEN accent —
            # GREEN is a soft teal in Light mode and reads poorly as this
            # much body copy against a light background.
            self.preview.setStyleSheet("""
                QTextEdit {{
                    background:{bg}; border:1px solid {border}; border-radius:6px;
                    font-family:'Consolas','JetBrains Mono','Courier New',monospace;
                    font-size:10px; color:{fg}; padding:12px; line-height:1.6;
                }}
            """.format(bg=BG_SUNKEN, border=BORDER, fg=TEXT))
        self._retheme_fns.append(_apply)

        self._select_type("Executive Summary")
        self._refresh_history()

    def _select_type(self, rt: str):
        self._selected_type = rt
        for name, btn in self._type_btns.items():
            btn.setIcon(_icons.icon(self._rt_icons[name], CYAN if name == rt else FAINT))
        self._update_preview()

    def _update_preview(self):
        stats = get_stats()
        stats.update(self._ml_loaded)
        text = build_text_report(self._selected_type, stats)
        self.preview.setPlainText(text)

    def _generate(self):
        stats = get_stats()
        stats.update(self._ml_loaded)
        alerts = get_alerts(500) if self._raw_cb.isChecked() else []
        fmt = self._fmt_combo.currentText()
        ext = fmt.lower()
        rt = self._selected_type

        path, _ = QFileDialog.getSaveFileName(
            self, f"Save {fmt} Report",
            f"netids_report_{rt.replace(' ','_').lower()}.{ext}",
            f"{fmt} Files (*.{ext})"
        )
        if not path:
            return

        ok = False
        if fmt == "PDF":
            text = build_text_report(rt, stats, path)
            ok = generate_pdf(path, rt, stats, alerts, include_charts=self._charts_cb.isChecked())
            if not ok:
                # Fallback to text file
                with open(path.replace('.pdf','.txt'), 'w', encoding='utf-8') as f:
                    f.write(text)
                ok = True
        elif fmt == "CSV":
            ok = generate_csv(path, alerts)
        elif fmt == "JSON":
            ok = generate_json(path, rt, stats, alerts)

        if ok:
            rid = "REP-" + uuid.uuid4().hex[:6].upper()
            save_report(rid, rt, fmt, path)
            self._refresh_history()
            self.preview.setPlainText(build_text_report(rt, stats, path))
            show_toast(self.window(), f"Report saved to {os.path.basename(path)}", "success")
        else:
            show_toast(self.window(), "Report generation failed — check logs", "error")

    def _refresh_history(self):
        reports = get_reports()
        self.hist_table.setRowCount(0)
        for rpt in reports[:20]:
            r = self.hist_table.rowCount()
            self.hist_table.insertRow(r)
            self.hist_table.setItem(r, 0, _item(rpt.get('report_type',''), TEXT))
            fmt = rpt.get('format','')
            fc = {'PDF': RED, 'CSV': GREEN, 'JSON': AMBER}.get(fmt, MUTED)
            self.hist_table.setItem(r, 1, _item(fmt, fc))
            self.hist_table.setItem(r, 2, _item(rpt.get('generated_at','')[:16], FAINT))
            self.hist_table.setItem(r, 3, _item(rpt.get('file_path',''), FAINT))
            self.hist_table.setRowHeight(r, 28)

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
        self._refresh_history()
