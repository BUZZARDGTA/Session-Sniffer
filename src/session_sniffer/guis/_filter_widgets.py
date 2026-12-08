"""Reusable controls and active chips bar for the Amazon-style player filter sidebar."""

import math
from typing import TYPE_CHECKING, Final, override

from PySide6.QtCore import QSignalBlocker, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QDoubleValidator, QIntValidator, QMouseEvent
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.live_theme import register_post_theme_refresh
from session_sniffer.guis.stylesheets import (
    ACTIVE_FILTER_BAR_STYLESHEET,
    ACTIVE_FILTER_CHIP_CLOSE_STYLESHEET,
    ACTIVE_FILTER_CHIP_STYLESHEET,
    ACTIVE_FILTER_CLEAR_ALL_STYLESHEET,
    FILTER_ACCORDION_DOT_STYLESHEET,
    FILTER_ACCORDION_HEADER_STYLESHEET,
    FILTER_ACCORDION_SECTION_STYLESHEET,
    FILTER_ACCORDION_TITLE_STYLESHEET,
    FILTER_COMBO_STYLESHEET,
    FILTER_FIELD_LABEL_STYLESHEET,
    FILTER_INPUT_STYLESHEET,
    FILTER_SEGMENT_BUTTON_STYLESHEET,
)
from session_sniffer.guis.utils import render_svg_icon_from_resource, render_svg_pixmap_from_resource, scale_by_ui
from session_sniffer.i18n import tr
from session_sniffer.rendering_core.player_filter import NumericRangeFilter

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

_ACTIVE_BAR_HEIGHT_PX: Final[int] = 34
_DEBOUNCE_MS: Final[int] = 150
_MAX_INT_FILTER_VALUE: Final[int] = 2_000_000_000
_MAX_DOUBLE_FILTER_VALUE: Final[float] = 1e12
_CHEVRON_ICON_PX: Final[int] = 12
_CHIP_CLOSE_PX: Final[int] = 11


class SegmentedToggle(QWidget):
    """Row of mutually exclusive segmented buttons keyed by canonical values."""

    value_changed = Signal(str)

    def __init__(
        self,
        options: Sequence[tuple[str, str]],
        *,
        default_value: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._options = tuple(options)
        self._default_value = default_value
        self._current_value = default_value
        self._buttons: dict[str, QPushButton] = {}
        self._button_values: dict[QPushButton, str] = {}

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(scale_by_ui(3))

        for val, label_key in self._options:
            btn = QPushButton(tr(label_key))
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            btn.setStyleSheet(FILTER_SEGMENT_BUTTON_STYLESHEET)
            btn.clicked.connect(self._on_button_clicked)
            self._buttons[val] = btn
            self._button_values[btn] = val
            layout.addWidget(btn, 1)

        self._sync_checked()

    def value(self) -> str:
        """Return the currently selected option value."""
        return self._current_value

    def set_value(self, value: str, *, emit: bool = False) -> None:
        """Select *value* programmatically, optionally emitting `value_changed`."""
        target = value if value in self._buttons else self._default_value
        changed = target != self._current_value
        self._current_value = target
        self._sync_checked()
        if emit and changed:
            self.value_changed.emit(self._current_value)

    def refresh_language(self) -> None:
        """Re-translate all segment button labels."""
        for val, label_key in self._options:
            self._buttons[val].setText(tr(label_key))

    def _sync_checked(self) -> None:
        for val, btn in self._buttons.items():
            with QSignalBlocker(btn):
                btn.setChecked(val == self._current_value)

    def _on_button_clicked(self) -> None:
        sender = self.sender()
        if not isinstance(sender, QPushButton):
            return
        target_value = self._button_values.get(sender)
        if target_value is None or target_value == self._current_value:
            self._sync_checked()
            return
        self._current_value = target_value
        self._sync_checked()
        self.value_changed.emit(self._current_value)


class RangeFilterRow(QWidget):
    """Min/Max numeric threshold inputs with optional unit selector."""

    range_changed = Signal()

    def __init__(
        self,
        *,
        unit_multipliers: Mapping[str, float] | None = None,
        default_unit: str | None = None,
        allow_decimals: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._unit_multipliers = dict(unit_multipliers) if unit_multipliers is not None else None
        self._allow_decimals = allow_decimals or self._unit_multipliers is not None

        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(_DEBOUNCE_MS)
        self._debounce.timeout.connect(self.range_changed.emit)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(scale_by_ui(4))

        self._min_edit = QLineEdit()
        self._min_edit.setPlaceholderText(tr('Min'))
        self._min_edit.setStyleSheet(FILTER_INPUT_STYLESHEET)
        self._min_edit.setMinimumWidth(scale_by_ui(50))
        self._max_edit = QLineEdit()
        self._max_edit.setPlaceholderText(tr('Max'))
        self._max_edit.setStyleSheet(FILTER_INPUT_STYLESHEET)
        self._max_edit.setMinimumWidth(scale_by_ui(50))

        for edit in (self._min_edit, self._max_edit):
            if self._allow_decimals:
                validator: QDoubleValidator | QIntValidator = QDoubleValidator(0.0, _MAX_DOUBLE_FILTER_VALUE, 2, edit)
            else:
                validator = QIntValidator(0, _MAX_INT_FILTER_VALUE, edit)
            edit.setValidator(validator)
            edit.textChanged.connect(self._on_text_changed)

        dash_label = QLabel('-')
        dash_label.setStyleSheet(FILTER_FIELD_LABEL_STYLESHEET)
        dash_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        layout.addWidget(self._min_edit, 1)
        layout.addWidget(dash_label)
        layout.addWidget(self._max_edit, 1)

        self._unit_combo: QComboBox | None = None
        if self._unit_multipliers is not None:
            combo = QComboBox()
            combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            combo.setStyleSheet(FILTER_COMBO_STYLESHEET)
            for unit_key in self._unit_multipliers:
                combo.addItem(unit_key, unit_key)
            if default_unit is not None and (idx := combo.findData(default_unit)) >= 0:
                combo.setCurrentIndex(idx)
            combo.currentIndexChanged.connect(self._on_unit_changed)
            layout.addWidget(combo)
            self._unit_combo = combo

    def _on_text_changed(self, _text: str) -> None:
        self._debounce.start()

    def _on_unit_changed(self, _index: int) -> None:
        self._debounce.stop()
        if self._min_edit.text().strip() or self._max_edit.text().strip():
            self.range_changed.emit()

    @staticmethod
    def _parse_number(raw: str) -> float | None:
        cleaned = raw.strip().replace(',', '.')
        if not cleaned:
            return None
        try:
            parsed = float(cleaned)
        except ValueError:
            return None
        if not math.isfinite(parsed) or parsed < 0:
            return None
        return parsed

    def _current_multiplier(self) -> tuple[float, str]:
        if self._unit_combo is None or self._unit_multipliers is None:
            return 1.0, ''
        unit = str(self._unit_combo.currentData() or '')
        return self._unit_multipliers.get(unit, 1.0), unit

    def get_range(self) -> NumericRangeFilter:
        """Return the parsed `NumericRangeFilter` scaled into canonical base units."""
        multiplier, _unit = self._current_multiplier()
        raw_min = self._parse_number(self._min_edit.text())
        raw_max = self._parse_number(self._max_edit.text())
        return NumericRangeFilter(
            min_value=(raw_min * multiplier) if raw_min is not None else None,
            max_value=(raw_max * multiplier) if raw_max is not None else None,
        )

    def clear(self, *, emit: bool = False) -> None:
        """Clear both min and max inputs, optionally emitting `range_changed` immediately."""
        self._debounce.stop()
        had_values = bool(self._min_edit.text().strip() or self._max_edit.text().strip())
        with QSignalBlocker(self._min_edit), QSignalBlocker(self._max_edit):
            self._min_edit.clear()
            self._max_edit.clear()
        if emit and had_values:
            self.range_changed.emit()

    def format_summary(self) -> str | None:
        """Return a compact human-readable range summary (e.g. `>= 30 s`), or `None` if empty."""
        raw_min = self._parse_number(self._min_edit.text())
        raw_max = self._parse_number(self._max_edit.text())
        if raw_min is None and raw_max is None:
            return None
        _mult, unit = self._current_multiplier()
        unit_suffix = f' {unit}' if unit else ''

        def _fmt(val: float) -> str:
            return f'{int(val)}' if val.is_integer() else f'{val:g}'

        if raw_min is not None and raw_max is not None:
            return f'{_fmt(raw_min)} - {_fmt(raw_max)}{unit_suffix}'
        if raw_min is not None:
            return f'>= {_fmt(raw_min)}{unit_suffix}'
        if raw_max is not None:
            return f'<= {_fmt(raw_max)}{unit_suffix}'
        return None

    def refresh_language(self) -> None:
        """Re-translate Min/Max placeholder texts."""
        self._min_edit.setPlaceholderText(tr('Min'))
        self._max_edit.setPlaceholderText(tr('Max'))


class _AccordionHeaderFrame(QFrame):
    """Clickable header bar for a collapsible filter section."""

    clicked = Signal()

    @override
    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
            event.accept()
            return
        super().mousePressEvent(event)


class FilterAccordionSection(QFrame):
    """Collapsible category card inside the filter sidebar."""

    def __init__(
        self,
        title_key: str,
        *,
        expanded: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._title_key = title_key
        self._expanded = expanded

        self.setObjectName('filterAccordionSection')
        self.setStyleSheet(FILTER_ACCORDION_SECTION_STYLESHEET)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        header = _AccordionHeaderFrame()
        header.setObjectName('filterAccordionHeader')
        header.setStyleSheet(FILTER_ACCORDION_HEADER_STYLESHEET)
        header.setCursor(Qt.CursorShape.PointingHandCursor)
        header.clicked.connect(self._toggle_expanded)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(scale_by_ui(8), scale_by_ui(6), scale_by_ui(8), scale_by_ui(6))
        header_layout.setSpacing(scale_by_ui(6))

        self._chevron_label = QLabel()
        self._chevron_label.setFixedSize(scale_by_ui(_CHEVRON_ICON_PX), scale_by_ui(_CHEVRON_ICON_PX))
        self._chevron_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._title_label = QLabel(tr(title_key))
        self._title_label.setStyleSheet(FILTER_ACCORDION_TITLE_STYLESHEET)

        self._active_dot = QLabel('*')
        self._active_dot.setStyleSheet(FILTER_ACCORDION_DOT_STYLESHEET)
        self._active_dot.setVisible(False)

        header_layout.addWidget(self._chevron_label)
        header_layout.addWidget(self._title_label)
        header_layout.addStretch(1)
        header_layout.addWidget(self._active_dot)
        root_layout.addWidget(header)

        self._body_widget = QWidget()
        self._body_layout = QVBoxLayout(self._body_widget)
        self._body_layout.setContentsMargins(scale_by_ui(8), scale_by_ui(2), scale_by_ui(8), scale_by_ui(8))
        self._body_layout.setSpacing(scale_by_ui(6))
        self._body_widget.setVisible(expanded)
        root_layout.addWidget(self._body_widget)

        self._refresh_chevron()

    def _toggle_expanded(self) -> None:
        self.set_expanded(expanded=not self._expanded)

    def body_layout(self) -> QVBoxLayout:
        """Return the vertical layout inside the collapsible body."""
        return self._body_layout

    def set_expanded(self, *, expanded: bool) -> None:
        """Expand or collapse the section body."""
        self._expanded = expanded
        self._body_widget.setVisible(expanded)
        self._refresh_chevron()

    def set_has_active(self, *, active: bool) -> None:
        """Show or hide the active indicator marker next to the section title."""
        self._active_dot.setVisible(active)

    def refresh_language(self) -> None:
        """Re-translate the section title."""
        self._title_label.setText(tr(self._title_key))

    def refresh_theme(self) -> None:
        """Re-render the chevron icon for the active theme."""
        self._refresh_chevron()

    def _refresh_chevron(self) -> None:
        icon_name = 'chevron-down.svg' if self._expanded else 'chevron-right.svg'
        px = scale_by_ui(_CHEVRON_ICON_PX)
        self._chevron_label.setPixmap(render_svg_pixmap_from_resource(icon_name, px, px, '#94a3b8'))


class ActiveFilterChipsBar(QFrame):
    """Horizontal strip of removable chips representing active filters."""

    remove_filter_requested = Signal(str)
    clear_all_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName('activeFilterBar')
        self.setStyleSheet(ACTIVE_FILTER_BAR_STYLESHEET)
        self.setFixedHeight(scale_by_ui(_ACTIVE_BAR_HEIGHT_PX))
        self.setVisible(False)

        self._last_chips: list[tuple[str, str]] = []
        self._chip_button_keys: dict[QToolButton, str] = {}

        root_layout = QHBoxLayout(self)
        root_layout.setContentsMargins(scale_by_ui(8), scale_by_ui(3), scale_by_ui(6), scale_by_ui(3))
        root_layout.setSpacing(scale_by_ui(6))

        self._prefix_label = QLabel(tr('Active Filters:'))
        self._prefix_label.setStyleSheet(FILTER_FIELD_LABEL_STYLESHEET)
        root_layout.addWidget(self._prefix_label)

        scroll = QScrollArea()
        scroll.setObjectName('activeFilterScroll')
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        self._chips_container = QWidget()
        self._chips_container.setObjectName('activeFilterScrollContent')
        self._chips_layout = QHBoxLayout(self._chips_container)
        self._chips_layout.setContentsMargins(0, 0, 0, 0)
        self._chips_layout.setSpacing(scale_by_ui(5))
        self._chips_layout.addStretch(1)
        scroll.setWidget(self._chips_container)
        root_layout.addWidget(scroll, 1)

        self._clear_all_btn = QPushButton(tr('Clear All'))
        self._clear_all_btn.setObjectName('activeFilterClearAll')
        self._clear_all_btn.setStyleSheet(ACTIVE_FILTER_CLEAR_ALL_STYLESHEET)
        self._clear_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._clear_all_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._clear_all_btn.clicked.connect(self.clear_all_requested.emit)
        root_layout.addWidget(self._clear_all_btn)

        register_language_refresh(self, self.refresh_language)
        register_post_theme_refresh(self, self._refresh_theme)

    def set_chips(self, chips: Sequence[tuple[str, str]]) -> None:
        """Replace displayed chips from `(filter_key, label)` pairs and update visibility."""
        self._last_chips = list(chips)
        self._chip_button_keys.clear()
        while self._chips_layout.count() > 1:
            item = self._chips_layout.takeAt(0)
            widget = item.widget() if item is not None else None
            if widget is not None:
                widget.deleteLater()

        close_px = scale_by_ui(_CHIP_CLOSE_PX)
        close_icon = render_svg_icon_from_resource('x.svg', close_px, close_px, '#94a3b8')

        for filter_key, label_text in self._last_chips:
            chip = QFrame()
            chip.setObjectName('activeFilterChip')
            chip.setStyleSheet(ACTIVE_FILTER_CHIP_STYLESHEET)
            chip_layout = QHBoxLayout(chip)
            chip_layout.setContentsMargins(scale_by_ui(8), scale_by_ui(1), scale_by_ui(4), scale_by_ui(1))
            chip_layout.setSpacing(scale_by_ui(4))

            lbl = QLabel(label_text)
            lbl.setObjectName('activeFilterChipLabel')
            chip_layout.addWidget(lbl)

            close_btn = QToolButton()
            close_btn.setStyleSheet(ACTIVE_FILTER_CHIP_CLOSE_STYLESHEET)
            close_btn.setIcon(close_icon)
            close_btn.setIconSize(QSize(close_px, close_px))
            close_btn.setFixedSize(scale_by_ui(16), scale_by_ui(16))
            close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            close_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            close_btn.setToolTip(tr('Remove filter: {label}', label=label_text))
            self._chip_button_keys[close_btn] = filter_key
            close_btn.clicked.connect(self._on_chip_close_clicked)
            chip_layout.addWidget(close_btn)

            self._chips_layout.insertWidget(self._chips_layout.count() - 1, chip)

        self.setVisible(bool(self._last_chips))

    def _on_chip_close_clicked(self) -> None:
        sender = self.sender()
        if not isinstance(sender, QToolButton):
            return
        if (filter_key := self._chip_button_keys.get(sender)) is not None:
            self.remove_filter_requested.emit(filter_key)

    def refresh_language(self) -> None:
        """Re-translate static labels and tooltips."""
        self._prefix_label.setText(tr('Active Filters:'))
        self._clear_all_btn.setText(tr('Clear All'))

    def _refresh_theme(self) -> None:
        if self._last_chips:
            self.set_chips(self._last_chips)
