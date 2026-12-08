"""Stylesheets for the Amazon-style player filter sidebar and active filter chips bar."""

from session_sniffer.guis.theming import ICONS_DIR_PATH, themed_qss

_SCROLL_UP = (ICONS_DIR_PATH / 'scrollbar_arrow_up.svg').as_posix()
_SCROLL_DOWN = (ICONS_DIR_PATH / 'scrollbar_arrow_down.svg').as_posix()

FILTER_SIDEBAR_CONTAINER_STYLESHEET = themed_qss(
    f"""
QFrame#filterSidebar {{
    background-color: @surface[#14171d];
    border: 1px solid @border[rgba(255, 255, 255, 0.10)];
    border-radius: 8px;
}}
QScrollArea#filterSidebarScroll {{
    background: transparent;
    border: none;
}}
QWidget#filterSidebarScrollContent {{
    background: transparent;
}}
QScrollArea#filterSidebarScroll QScrollBar:vertical {{
    background-color: transparent;
    width: 8px;
    margin: 4px 1px;
    border: none;
}}
QScrollArea#filterSidebarScroll QScrollBar::handle:vertical {{
    background-color: @scrollbar[#2a2d36];
    min-height: 24px;
    border-radius: 4px;
}}
QScrollArea#filterSidebarScroll QScrollBar::handle:vertical:hover {{
    background-color: @scrollbar[#3d4250];
}}
QScrollArea#filterSidebarScroll QScrollBar::add-line:vertical,
QScrollArea#filterSidebarScroll QScrollBar::sub-line:vertical,
QScrollArea#filterSidebarScroll QScrollBar::add-page:vertical,
QScrollArea#filterSidebarScroll QScrollBar::sub-page:vertical {{
    background: none;
    border: none;
    height: 0px;
}}
QScrollArea#filterSidebarScroll QScrollBar::up-arrow:vertical {{
    image: url("{_SCROLL_UP}");
    width: 0px;
    height: 0px;
}}
QScrollArea#filterSidebarScroll QScrollBar::down-arrow:vertical {{
    image: url("{_SCROLL_DOWN}");
    width: 0px;
    height: 0px;
}}
""".strip(),
)

FILTER_SIDEBAR_HEADER_STYLESHEET = themed_qss(
    """
QFrame#filterSidebarHeader {
    background-color: @table_header[#181c24];
    border: none;
    border-bottom: 1px solid @border[rgba(255, 255, 255, 0.08)];
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
}
""".strip(),
)

FILTER_SIDEBAR_TITLE_STYLESHEET = themed_qss(
    'color: @text_strong[#ffffff]; background: transparent; font-size: 10pt; font-weight: 700;',
)

FILTER_SIDEBAR_COUNT_BADGE_STYLESHEET = themed_qss(
    """
color: @success[#4ade80];
background-color: @success[rgba(34, 197, 94, 0.14)];
border: 1px solid @success[rgba(34, 197, 94, 0.40)];
border-radius: 9px;
padding: 0px 6px;
font-size: 7.5pt;
font-weight: 700;
""".strip(),
)

FILTER_SIDEBAR_ICON_BUTTON_STYLESHEET = themed_qss(
    """
QToolButton, QPushButton {
    min-height: 24px;
    max-height: 24px;
    padding: 0 7px;
    color: @text_muted[#94a3b8];
    background-color: @control[rgba(255, 255, 255, 0.04)];
    border: 1px solid @border[rgba(255, 255, 255, 0.10)];
    border-radius: 5px;
    font-size: 8pt;
    font-weight: 600;
}
QToolButton:hover, QPushButton:hover {
    color: @text_strong[#ffffff];
    background-color: @control[rgba(255, 255, 255, 0.10)];
    border-color: @border[rgba(255, 255, 255, 0.24)];
}
QToolButton:disabled, QPushButton:disabled {
    color: @text_muted[#4b5563];
    background-color: @control[rgba(255, 255, 255, 0.02)];
    border-color: @border[rgba(255, 255, 255, 0.05)];
}
""".strip(),
)

FILTER_ACCORDION_SECTION_STYLESHEET = themed_qss(
    """
QFrame#filterAccordionSection {
    background-color: @surface[rgba(255, 255, 255, 0.02)];
    border: 1px solid @border[rgba(255, 255, 255, 0.07)];
    border-radius: 6px;
}
""".strip(),
)

FILTER_ACCORDION_HEADER_STYLESHEET = themed_qss(
    """
QFrame#filterAccordionHeader {
    background-color: transparent;
    border: none;
    border-radius: 5px;
}
QFrame#filterAccordionHeader:hover {
    background-color: @control[rgba(255, 255, 255, 0.05)];
}
""".strip(),
)

FILTER_ACCORDION_TITLE_STYLESHEET = themed_qss(
    'color: @text_strong[#e2e8f0]; background: transparent; font-size: 8.5pt; font-weight: 700;',
)

FILTER_ACCORDION_DOT_STYLESHEET = themed_qss(
    'color: @success[#22c55e]; background: transparent; font-size: 9pt; font-weight: 700;',
)

FILTER_FIELD_LABEL_STYLESHEET = themed_qss(
    'color: @text_muted[#94a3b8]; background: transparent; font-size: 8pt; font-weight: 500;',
)

FILTER_EMPTY_HINT_STYLESHEET = themed_qss(
    'color: @text_muted[#64748b]; background: transparent; font-size: 8pt; font-style: italic;',
)

FILTER_INPUT_STYLESHEET = themed_qss(
    """
QLineEdit {
    min-height: 24px;
    max-height: 24px;
    padding: 0 6px;
    color: @text[#f1f5f9];
    background-color: @input[rgba(0, 0, 0, 0.30)];
    border: 1px solid @border[rgba(255, 255, 255, 0.12)];
    border-radius: 5px;
    font-size: 8pt;
}
QLineEdit:hover {
    border-color: @border[rgba(255, 255, 255, 0.24)];
}
QLineEdit:focus {
    border-color: @success[#22c55e];
    background-color: @input[rgba(0, 0, 0, 0.45)];
}
""".strip(),
)

FILTER_COMBO_STYLESHEET = themed_qss(
    """
QComboBox {
    min-height: 24px;
    max-height: 24px;
    padding: 0 18px 0 7px;
    color: @text[#f1f5f9];
    background-color: @input[rgba(0, 0, 0, 0.30)];
    border: 1px solid @border[rgba(255, 255, 255, 0.12)];
    border-radius: 5px;
    font-size: 8pt;
}
QComboBox:hover {
    border-color: @border[rgba(255, 255, 255, 0.24)];
}
QComboBox:focus, QComboBox:on {
    border-color: @success[#22c55e];
}
QComboBox::drop-down {
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 16px;
    border-left: none;
}
QComboBox QAbstractItemView {
    background-color: @popup[#1a1b20];
    color: @text[#e2e8f0];
    border: 1px solid @border[#2d3039];
    border-radius: 6px;
    padding: 3px 2px;
    selection-background-color: @selection[#3e3e42];
    selection-color: @text_strong[#ffffff];
    outline: none;
}
QComboBox QAbstractItemView::item {
    min-height: 22px;
    padding: 2px 6px;
    border-radius: 4px;
}
QComboBox QAbstractItemView::item:hover,
QComboBox QAbstractItemView::item:selected {
    background-color: @selection[#3e3e42];
    color: @text_strong[#ffffff];
}
""".strip(),
)

FILTER_SEGMENT_BUTTON_STYLESHEET = themed_qss(
    """
QPushButton {
    min-height: 22px;
    max-height: 22px;
    padding: 0 6px;
    color: @text_muted[#94a3b8];
    background-color: @control[rgba(255, 255, 255, 0.03)];
    border: 1px solid @border[rgba(255, 255, 255, 0.10)];
    border-radius: 4px;
    font-size: 7.5pt;
    font-weight: 600;
}
QPushButton:hover {
    color: @text_strong[#ffffff];
    background-color: @control[rgba(255, 255, 255, 0.08)];
}
QPushButton:checked {
    color: @success[#4ade80];
    background-color: @success[rgba(34, 197, 94, 0.16)];
    border-color: @success[rgba(34, 197, 94, 0.48)];
}
""".strip(),
)

FILTER_PICK_BUTTON_STYLESHEET = themed_qss(
    """
QToolButton {
    min-height: 24px;
    max-height: 24px;
    min-width: 24px;
    max-width: 24px;
    padding: 0px;
    color: @text_muted[#94a3b8];
    background-color: @control[rgba(255, 255, 255, 0.04)];
    border: 1px solid @border[rgba(255, 255, 255, 0.12)];
    border-radius: 5px;
}
QToolButton:hover {
    color: @text_strong[#ffffff];
    background-color: @control[rgba(255, 255, 255, 0.10)];
    border-color: @border[rgba(255, 255, 255, 0.24)];
}
QToolButton:checked {
    color: @success[#4ade80];
    background-color: @success[rgba(34, 197, 94, 0.18)];
    border-color: @success[rgba(34, 197, 94, 0.55)];
}
""".strip(),
)

FILTER_SECONDARY_BUTTON_STYLESHEET = themed_qss(
    """
QPushButton {
    min-height: 24px;
    max-height: 24px;
    padding: 0 8px;
    color: @text[#cbd5e1];
    background-color: @control[rgba(255, 255, 255, 0.04)];
    border: 1px solid @border[rgba(255, 255, 255, 0.12)];
    border-radius: 5px;
    font-size: 8pt;
    font-weight: 600;
}
QPushButton:hover {
    color: @text_strong[#ffffff];
    background-color: @control[rgba(255, 255, 255, 0.10)];
    border-color: @border[rgba(255, 255, 255, 0.24)];
}
""".strip(),
)

FILTER_COUNTRY_LIST_STYLESHEET = themed_qss(
    """
QListWidget {
    background-color: @input[rgba(0, 0, 0, 0.24)];
    border: 1px solid @border[rgba(255, 255, 255, 0.09)];
    border-radius: 5px;
    padding: 2px;
    color: @text[#e2e8f0];
    font-size: 8pt;
    outline: none;
}
QListWidget::item {
    padding: 3px 4px;
    border-radius: 4px;
}
QListWidget::item:hover {
    background-color: @control[rgba(255, 255, 255, 0.06)];
}
""".strip(),
)

ACTIVE_FILTER_BAR_STYLESHEET = themed_qss(
    """
QFrame#activeFilterBar {
    background-color: @surface[rgba(255, 255, 255, 0.03)];
    border: 1px solid @border[rgba(255, 255, 255, 0.09)];
    border-radius: 7px;
}
QScrollArea#activeFilterScroll {
    background: transparent;
    border: none;
}
QWidget#activeFilterScrollContent {
    background: transparent;
}
""".strip(),
)

ACTIVE_FILTER_CHIP_STYLESHEET = themed_qss(
    """
QFrame#activeFilterChip {
    background-color: @success[rgba(34, 197, 94, 0.12)];
    border: 1px solid @success[rgba(34, 197, 94, 0.35)];
    border-radius: 10px;
}
QLabel#activeFilterChipLabel {
    color: @text_strong[#e2e8f0];
    background: transparent;
    font-size: 7.5pt;
    font-weight: 600;
}
""".strip(),
)

ACTIVE_FILTER_CHIP_CLOSE_STYLESHEET = themed_qss(
    """
QToolButton {
    background: transparent;
    border: none;
    border-radius: 6px;
    padding: 0px;
    color: @text_muted[#94a3b8];
}
QToolButton:hover {
    background-color: @danger[rgba(239, 68, 68, 0.22)];
    color: @danger[#fca5a5];
}
""".strip(),
)

ACTIVE_FILTER_CLEAR_ALL_STYLESHEET = themed_qss(
    """
QPushButton#activeFilterClearAll {
    min-height: 22px;
    max-height: 22px;
    padding: 0 8px;
    color: @danger[#fca5a5];
    background-color: @danger[rgba(239, 68, 68, 0.10)];
    border: 1px solid @danger[rgba(239, 68, 68, 0.30)];
    border-radius: 5px;
    font-size: 7.5pt;
    font-weight: 700;
}
QPushButton#activeFilterClearAll:hover {
    background-color: @danger[rgba(239, 68, 68, 0.22)];
    border-color: @danger[rgba(239, 68, 68, 0.55)];
}
""".strip(),
)
