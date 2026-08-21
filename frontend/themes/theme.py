"""Theme Engine — global Qt stylesheet, generated from the active palette
(frontend/themes/palette.py) so Dark and Light are two data sets driving the
exact same set of selectors, not two hand-maintained stylesheet strings.
"""
from .palette import DARK, LIGHT


def _rgba(hex_color: str, alpha: float) -> str:
    hex_color = hex_color.lstrip("#")
    r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def build_qss(pal: dict) -> str:
    p = pal
    return f"""
QMainWindow {{ background-color: {p['bg_page']}; color: {p['text_body']}; }}
QWidget#central {{ background-color: {p['bg_page']}; color: {p['text_body']}; border: 1px solid {p['border']}; }}
QWidget {{ font-family: 'Segoe UI','Inter',sans-serif; font-size: 12px; color: {p['text_body']}; background-color: transparent; }}
QToolTip {{ background:{p['bg_surface']}; color:{p['text_body']}; border:1px solid {p['border']}; border-radius:6px; padding:6px 10px; font-size:11px; }}

QScrollArea, QScrollArea > QWidget > QWidget {{ background-color: transparent; border: none; }}
QScrollBar:vertical {{ background:{p['bg_surface']}; width:8px; border-radius:4px; margin:2px; }}
QScrollBar::handle:vertical {{ background:{p['scrollbar']}; border-radius:4px; min-height:24px; }}
QScrollBar::handle:vertical:hover {{ background:{p['scrollbar_hover']}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height:0; }}
QScrollBar:horizontal {{ height:8px; background:{p['bg_surface']}; border-radius:4px; margin:2px; }}
QScrollBar::handle:horizontal {{ background:{p['scrollbar']}; border-radius:4px; min-width:24px; }}
QScrollBar::handle:horizontal:hover {{ background:{p['scrollbar_hover']}; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width:0; }}

QTableWidget {{
    background-color:{p['bg_sunken']}; gridline-color:{p['border']}; border:1px solid {p['border']};
    border-radius:10px; color:{p['text_body']}; selection-background-color:{_rgba(p['accent'], 0.16)};
}}
QTableWidget::item {{ padding:6px 10px; border-bottom:1px solid {p['border_soft']}; }}
QTableWidget::item:selected {{ background-color:{_rgba(p['accent'], 0.16)}; color:{p['text_heading']}; }}
QHeaderView::section {{
    background-color:{p['bg_surface']}; color:{p['text_muted']}; font-size:10px; font-weight:bold;
    letter-spacing:1px; padding:8px 10px; border:none;
    border-bottom:1px solid {p['border']}; border-right:1px solid {p['border']};
}}

QPushButton {{
    background-color:{p['bg_surface']}; color:{p['text_muted']}; border:1px solid {p['border']};
    border-radius:8px; padding:7px 16px; font-weight:600; font-size:11px;
}}
QPushButton:hover {{ background-color:{p['bg_elevated']}; color:{p['text_heading']}; border-color:{p['accent']}; }}
QPushButton:pressed {{ background-color:{p['bg_sunken']}; }}
QPushButton:disabled {{ color:{p['text_dim']}; border-color:{p['border_soft']}; background:{p['bg_sunken']}; }}
QPushButton#btn_primary {{ background-color:{p['accent']}; color:{p['bg_page']}; border-color:{p['accent']}; font-weight:700; }}
QPushButton#btn_primary:hover {{ background-color:{p['accent_alt']}; border-color:{p['accent_alt']}; }}
QPushButton#btn_primary:pressed {{ background-color:{p['accent']}; }}
QPushButton#btn_danger {{ background-color:{_rgba(p['accent_danger'], 0.15)}; color:{p['accent_danger']}; border-color:{_rgba(p['accent_danger'], 0.4)}; }}
QPushButton#btn_danger:hover {{ background-color:{_rgba(p['accent_danger'], 0.28)}; }}
QPushButton#btn_start {{
    background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {p['accent']},stop:1 {p['accent_alt']});
    color:#FFFFFF; border:none; font-weight:700; font-size:12px; padding:10px 24px; border-radius:8px;
}}
QPushButton#btn_start:hover {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {p['accent_alt']},stop:1 {p['accent']}); }}

QComboBox {{
    background-color:{p['bg_surface']}; border:1px solid {p['border']}; border-radius:8px;
    padding:7px 12px; color:{p['text_body']}; min-width:120px;
}}
QComboBox:hover {{ border-color:{p['accent']}; }}
QComboBox::drop-down {{ border:none; width:22px; }}
QComboBox::down-arrow {{
    width:0; height:0; margin-right:8px;
    border-left:4px solid transparent; border-right:4px solid transparent;
    border-top:5px solid {p['text_muted']};
}}
QComboBox QAbstractItemView {{
    background-color:{p['bg_surface']}; border:1px solid {p['border']}; color:{p['text_body']};
    selection-background-color:{_rgba(p['accent'], 0.16)}; outline:none; border-radius:8px; padding:4px;
}}

QLineEdit, QTextEdit {{
    background-color:{p['bg_sunken']}; border:1px solid {p['border']}; border-radius:8px;
    padding:7px 10px; color:{p['text_body']}; selection-background-color:{p['border']};
}}
QLineEdit:focus, QTextEdit:focus {{ border-color:{p['accent']}; }}
QLineEdit::placeholder {{ color:{p['text_dim']}; }}

QDateEdit, QSpinBox {{
    background-color:{p['bg_sunken']}; border:1px solid {p['border']}; border-radius:8px;
    padding:6px 10px; color:{p['text_body']};
}}
QDateEdit:focus, QSpinBox:focus {{ border-color:{p['accent']}; }}
QSpinBox::up-button, QSpinBox::down-button {{ width:16px; background:{p['bg_surface']}; border:none; }}
QSpinBox::up-arrow {{ width:0;height:0;border-left:4px solid transparent;border-right:4px solid transparent;border-bottom:5px solid {p['text_muted']}; }}
QSpinBox::down-arrow {{ width:0;height:0;border-left:4px solid transparent;border-right:4px solid transparent;border-top:5px solid {p['text_muted']}; }}

QCheckBox {{ color:{p['text_body']}; spacing:6px; }}
QCheckBox::indicator {{ width:16px; height:16px; border:2px solid {p['border']}; border-radius:4px; background:{p['bg_sunken']}; }}
QCheckBox::indicator:hover {{ border-color:{p['accent']}; }}
QCheckBox::indicator:checked {{ background-color:{p['accent']}; border-color:{p['accent']}; }}

QProgressBar {{ background:{p['bg_elevated']}; border:none; border-radius:6px; text-align:center; color:{p['text_body']}; font-size:10px; }}
QProgressBar::chunk {{ background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {p['accent']},stop:1 {p['accent_alt']}); border-radius:6px; }}

QLabel#page_title {{ font-size:20px; font-weight:800; color:{p['text_heading']}; }}
QLabel#page_sub {{ font-size:11px; color:{p['text_muted']}; }}

QFrame#card {{ background-color:{p['bg_surface']}; border:1px solid {p['border']}; border-radius:8px; }}
QFrame#separator {{ background-color:{p['border']}; }}

QTabWidget::pane {{ border:1px solid {p['border']}; background-color:{p['bg_sunken']}; border-radius:0 8px 8px 8px; }}
QTabBar::tab {{ background-color:{p['bg_surface']}; color:{p['text_muted']}; border:1px solid {p['border']}; padding:8px 16px; font-weight:600; font-size:11px; }}
QTabBar::tab:selected {{ background-color:{p['bg_sunken']}; color:{p['accent']}; border-bottom:2px solid {p['accent']}; }}
QTabBar::tab:hover {{ color:{p['text_heading']}; background-color:{p['bg_elevated']}; }}

QMenuBar {{ background:{p['bg_sunken']}; color:{p['text_muted']}; border-bottom:1px solid {p['border']}; }}
QMenuBar::item {{ padding:6px 14px; border-radius:4px; }}
QMenuBar::item:selected {{ background:{_rgba(p['accent'], 0.14)}; color:{p['accent']}; }}
QMenu {{ background:{p['bg_surface']}; border:1px solid {p['border']}; border-radius:8px; color:{p['text_body']}; padding:4px; }}
QMenu::item {{ padding:7px 20px; border-radius:4px; }}
QMenu::item:selected {{ background:{_rgba(p['accent'], 0.14)}; color:{p['accent']}; }}
QMenu::separator {{ height:1px; background:{p['border']}; margin:4px 10px; }}

QMessageBox {{ background-color:{p['bg_surface']}; }}
QDialog {{ background-color:{p['bg_sunken']}; }}
QSplitter::handle {{ background:{p['border']}; width:1px; height:1px; }}
"""


def get_theme(name: str = "Dark") -> str:
    return build_qss(LIGHT if str(name).lower().startswith("light") else DARK)
