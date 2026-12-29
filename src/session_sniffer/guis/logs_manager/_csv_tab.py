"""CSV log tab — reusable for UserIP_Logging.csv and Detection_Logging.csv."""

import csv
import logging
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import TYPE_CHECKING, cast, override

from PySide6.QtCore import QItemSelectionModel, QModelIndex, QPoint, QSignalBlocker, Qt, Signal
from PySide6.QtGui import QAction, QIcon, QKeySequence, QResizeEvent, QShortcut, QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QMessageBox,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.constants.standalone import TITLE
from session_sniffer.constants.standard import LOCAL_TZ
from session_sniffer.constants.tables import DEFAULT_MIN_COLUMN_WIDTH
from session_sniffer.guis._crashing_qthread import AsyncCallableWorker
from session_sniffer.guis.delegates import SearchHighlightDelegate
from session_sniffer.guis.file_watch import DebouncedFileWatcher
from session_sniffer.guis.live_language import CANONICAL_HEADER_ROLE, set_i18n_colon_label
from session_sniffer.guis.loading_overlay import run_blocking_with_loading
from session_sniffer.guis.logs_manager._helpers import (
    DATE_COLUMN_NAME,
    DATE_FILTER_7_DAYS,
    DATE_FILTER_30_DAYS,
    DATE_FILTER_CHOICES,
    DATE_FILTER_TODAY,
    MAX_CSV_ROWS,
    CsvTableModel,
    DeferredLogTabMixin,
    add_purge_and_location_buttons,
    create_search_input,
    file_has_csv_rows,
    file_metadata_text,
    parse_csv_log_file,
)
from session_sniffer.guis.stylesheets import DIALOG_BUTTON_STYLESHEET, DIALOG_DANGER_BUTTON_STYLESHEET, SVG_ICON_CONTEXT_MENU_STYLESHEET
from session_sniffer.guis.table_column_resizing import (
    TableColumnLayoutController,
    add_column_sizing_actions,
    adjust_last_visible_column_to_viewport,
)
from session_sniffer.guis.tables_player_actions import (
    create_ping_menu,
    scan_ports_ip,
    show_detailed_ip_lookup,
)
from session_sniffer.guis.theming import ICONS_DIR_PATH
from session_sniffer.guis.utils import animate_button_feedback, scale_by_ui, set_clipboard_text
from session_sniffer.guis.window_layout import apply_table_hidden_columns, apply_table_sort_state, capture_table_hidden_columns, capture_table_sort_state
from session_sniffer.i18n import tr, tr_plural

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from session_sniffer.models.gui_state import TableLayoutState

logger = logging.getLogger(__name__)


_DEFAULT_HEADER_BASE_WIDTHS: dict[str, int] = {
    'Database': 120,
    'Detection': 220,
    'Usernames': 180,
    'IP': 125,
    'Date': 95,
    'Time': 85,
    'Country': 160,
}

_KNOWN_CSV_HEADERS: frozenset[str] = frozenset(_DEFAULT_HEADER_BASE_WIDTHS)


@dataclass(slots=True)
class CsvLogTabConfig:
    """Configuration bundle for `CsvLogTab`."""

    file_path: Path
    expected_headers: tuple[str, ...]
    default_sort_columns: tuple[str, ...] = field(default_factory=tuple)
    default_sort_order: Qt.SortOrder = Qt.SortOrder.AscendingOrder
    stretch_column: int | None = None
    column_min_widths: dict[int, int] = field(default_factory=dict[int, int])
    on_reset_persisted_widths: Callable[[], None] | None = None
    on_reset_persisted_order: Callable[[], None] | None = None


class CsvLogTab(DeferredLogTabMixin, QWidget):
    """Structured CSV log viewer with table, search, filter, sort, and management actions."""

    purge_state_changed = Signal()

    def __init__(
        self,
        config: CsvLogTabConfig,
        parent: QWidget | None = None,
        *,
        defer_load: bool = False,
    ) -> None:
        super().__init__(parent)
        self._file_path = config.file_path
        self._expected_headers = config.expected_headers
        self._default_sort_columns = config.default_sort_columns
        self._default_sort_order = config.default_sort_order
        self._stretch_column = config.stretch_column
        self._column_min_widths = config.column_min_widths
        self._on_reset_persisted_widths = config.on_reset_persisted_widths
        self._on_reset_persisted_order = config.on_reset_persisted_order
        self._truncated = False
        self._initial_loaded = False
        self._load_completed = False
        self._load_requested = False
        self._user_clicked_sort = False
        self._load_generation = 0
        self._load_worker: AsyncCallableWorker | None = None
        self._saved_table_state: TableLayoutState | None = None
        self._raw_csv_headers: list[str] = list(self._expected_headers)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        # --- Top bar: search + column filter + date filter + refresh + count ---
        top_bar = QHBoxLayout()

        self._search_input = create_search_input(top_bar, tr('Filter entries\u2026'), self._on_search_changed)

        column_label = QLabel()
        set_i18n_colon_label(column_label, 'Column')
        top_bar.addWidget(column_label)
        self._column_combo = QComboBox()
        self._column_combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._column_combo.addItem(tr('All Columns'), -1)
        for i, column_name in enumerate(self._expected_headers):
            self._column_combo.addItem(self._display_header(column_name), i)
        self._column_combo.currentIndexChanged.connect(self._on_column_filter_changed)
        top_bar.addWidget(self._column_combo)

        period_label = QLabel()
        set_i18n_colon_label(period_label, 'Period')
        top_bar.addWidget(period_label)
        self._date_combo = QComboBox()
        self._date_combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        for choice in DATE_FILTER_CHOICES:
            self._date_combo.addItem(tr(choice), choice)
        self._date_combo.currentIndexChanged.connect(self._on_date_filter_changed)
        top_bar.addWidget(self._date_combo)

        self._count_label = QLabel('')
        top_bar.addWidget(self._count_label)

        layout.addLayout(top_bar)

        # --- Table ---
        self._model = CsvTableModel(self)
        self._set_model_headers(self._expected_headers)

        self._table = QTableView()
        self._table.setModel(self._model)
        self._table.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self._table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self._table.setShowGrid(True)
        self._table.setGridStyle(Qt.PenStyle.SolidLine)
        self._table.setCornerButtonEnabled(False)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setAlternatingRowColors(True)

        QShortcut(QKeySequence('Ctrl+C'), self._table).activated.connect(self._copy_selected)
        QShortcut(QKeySequence('Ctrl+A'), self._table).activated.connect(self._table.selectAll)
        QShortcut(QKeySequence('Delete'), self._table, context=Qt.ShortcutContext.WidgetShortcut).activated.connect(self._delete_selected_rows)

        v_header = self._table.verticalHeader()
        if v_header:
            v_header.setVisible(False)
            v_header.setDefaultSectionSize(26)

        self._column_layout: TableColumnLayoutController = TableColumnLayoutController(
            self._table,
            on_after_move=self._adjust_stretch_column_width,
        )
        horizontal_header = self._table.horizontalHeader()
        if horizontal_header:
            with QSignalBlocker(horizontal_header):
                horizontal_header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
            horizontal_header.setHighlightSections(False)
            horizontal_header.setStretchLastSection(False)
            horizontal_header.setSectionsMovable(True)
            horizontal_header.setMinimumSectionSize(scale_by_ui(DEFAULT_MIN_COLUMN_WIDTH))
            horizontal_header.sectionResized.connect(self._column_layout.on_section_resized)
            horizontal_header.sectionMoved.connect(self._column_layout.on_section_moved)
            horizontal_header.sortIndicatorChanged.connect(self._on_sort_indicator_changed)
            horizontal_header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            horizontal_header.customContextMenuRequested.connect(self._on_header_context_menu)
        self._table.setSortingEnabled(True)
        self._apply_default_column_widths()

        layout.addWidget(self._table, stretch=1)

        self._table.setItemDelegate(
            SearchHighlightDelegate(
                self._table,
                self._search_input.text,
                self._get_active_search_column,
            ),
        )
        self._table.setWordWrap(False)

        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._on_table_context_menu)

        # --- File metadata ---
        self._metadata_label = QLabel('')
        layout.addWidget(self._metadata_label)

        # --- Bottom buttons ---
        button_row = QHBoxLayout()

        copy_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), f" {tr('Copy Selected')}")
        copy_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        copy_button.setToolTip(tr('Copy selected rows to clipboard'))
        copy_button.setEnabled(False)
        copy_button.clicked.connect(self._copy_selected)
        button_row.addWidget(copy_button)
        self._copy_button = copy_button

        export_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'upload.svg')), f" {tr('Export As...')}")
        export_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        export_button.setToolTip(tr('Export the full log to a new CSV file'))
        export_button.setEnabled(False)
        export_button.clicked.connect(self._export_as)
        button_row.addWidget(export_button)
        self._export_button = export_button

        button_row.addStretch()

        delete_rows_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'remove.svg')), f" {tr('Delete Selected Rows')}")
        delete_rows_button.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET)
        delete_rows_button.setToolTip(tr('Remove selected rows from the log file'))
        delete_rows_button.setEnabled(False)
        delete_rows_button.clicked.connect(self._delete_selected_rows)
        button_row.addWidget(delete_rows_button)
        self._delete_rows_button = delete_rows_button

        self._purge_button, self._open_file_button = add_purge_and_location_buttons(
            button_row,
            self._purge_file,
            self._file_path,
            add_stretch=False,
        )

        if selection_model := self._table.selectionModel():
            selection_model.selectionChanged.connect(self._update_selection_buttons)
        self._model.modelReset.connect(self._update_selection_buttons)

        layout.addLayout(button_row)

        # --- Auto-refresh from disk ---
        self._watcher = DebouncedFileWatcher(self, self.load_data)
        self._watching_stopped = False

        self._finish_deferred_load_init(defer_load=defer_load, on_language_refresh=self._retranslate)

    @override
    def refresh_purge_state(self) -> None:
        """Update purge/open button availability quickly from disk metadata without parsing the full CSV."""
        self._open_file_button.setEnabled(self._file_path.is_file())
        self._purge_button.setEnabled(file_has_csv_rows(self._file_path))
        self.purge_state_changed.emit()

    @staticmethod
    def _display_header(raw_header: str) -> str:
        """Return localized header label for known CSV columns, or *raw_header* verbatim."""
        return tr(raw_header) if raw_header in _KNOWN_CSV_HEADERS else raw_header

    def _set_model_headers(self, raw_headers: Sequence[str]) -> None:
        """Populate horizontal header items with localized labels and canonical `CANONICAL_HEADER_ROLE`."""
        self._raw_csv_headers = list(raw_headers)
        self._model.set_headers(self._raw_csv_headers, self._display_header)

    def _retranslate(self) -> None:
        """Refresh all UI labels, headers, and counts after a live language change."""
        self._search_input.setPlaceholderText(tr('Filter entries\u2026'))
        self._copy_button.setToolTip(tr('Copy selected rows to clipboard'))
        self._export_button.setText(f" {tr('Export As...')}")
        self._export_button.setToolTip(tr('Export the full log to a new CSV file'))
        self._delete_rows_button.setToolTip(tr('Remove selected rows from the log file'))

        prev_col = self._get_active_search_column()
        prev_canonical = self._raw_csv_headers[prev_col] if 0 <= prev_col < len(self._raw_csv_headers) else None
        self._set_model_headers(self._raw_csv_headers)
        self._rebuild_column_combo(self._raw_csv_headers, prev_canonical)

        with QSignalBlocker(self._date_combo):
            for idx in range(self._date_combo.count()):
                choice = str(self._date_combo.itemData(idx) or '')
                if choice:
                    self._date_combo.setItemText(idx, tr(choice))

        self._update_counts()
        self._metadata_label.setText(file_metadata_text(self._file_path))

    def start_watching(self) -> None:
        """Start auto-refresh watcher from disk."""
        self._watcher.watch(files=[self._file_path], directories=[self._file_path.parent])
        if self._watching_stopped:
            self._watching_stopped = False
            self.load_data()

    # ------------------------------------------------------------------
    # Data loading
    # ------------------------------------------------------------------

    @override
    def load_data(self) -> None:
        """Asynchronously read the CSV file off the GUI thread and populate the table model."""
        self._load_requested = True
        self._load_generation += 1
        generation = self._load_generation
        self._open_file_button.setEnabled(self._file_path.is_file())
        if self._load_worker is not None and self._load_worker.isRunning():
            self._load_worker.requestInterruption()
        if not self._file_path.exists():
            self._load_worker = None
            self._apply_parsed_csv(None, [], 0, truncated=False)
            return

        file_path = self._file_path
        worker = AsyncCallableWorker(lambda: parse_csv_log_file(file_path), name=f'CsvLogLoad-{file_path.stem}')

        def _on_loaded(raw_outcome: object) -> None:
            if not isValid(self) or generation != self._load_generation:
                return
            self._load_worker = None
            file_headers, valid_rows, skipped, truncated, error_text = cast('tuple[list[str] | None, list[list[str]], int, bool, str | None]', raw_outcome)
            if error_text is not None:
                logger.warning('Failed to read CSV log "%s": %s', file_path, error_text)
                self._apply_parsed_csv(None, [], 0, truncated=False)
                return
            self._apply_parsed_csv(file_headers, valid_rows, skipped, truncated=truncated)

        self._start_load_worker(generation, worker, _on_loaded)

    def _on_sort_indicator_changed(self, _logical_index: int, _order: Qt.SortOrder) -> None:
        self._user_clicked_sort = True

    def _resolve_initial_sort(
        self,
        headers: Sequence[str],
        *,
        preserve_header_sort: bool = False,
    ) -> tuple[list[tuple[int, Qt.SortOrder]], tuple[int, Qt.SortOrder] | None]:
        """Compute initial sort specs and primary header sort indicator for *headers*."""
        if preserve_header_sort and (horizontal_header := self._table.horizontalHeader()) and horizontal_header.isSortIndicatorShown():
            section = horizontal_header.sortIndicatorSection()
            if 0 <= section < len(headers) and self._canonical_header(section) == headers[section]:
                order = horizontal_header.sortIndicatorOrder()
                return [(section, order)], (section, order)
        saved = self._saved_table_state
        if saved is not None and saved.sort_column is not None and saved.sort_column in headers:
            col = headers.index(saved.sort_column)
            order = Qt.SortOrder.DescendingOrder if saved.sort_order == 1 else Qt.SortOrder.AscendingOrder
            return [(col, order)], (col, order)
        default_specs = [(headers.index(name), self._default_sort_order) for name in self._default_sort_columns if name in headers]
        indicator = default_specs[0] if default_specs else None
        return default_specs, indicator

    def _apply_parsed_csv(
        self, file_headers: list[str] | None, valid_rows: list[list[str]], skipped: int, *, truncated: bool,
    ) -> None:
        """Apply parsed CSV data to the model, sorting, and column layout on the GUI thread."""
        was_previously_loaded = self._load_completed
        self._load_completed = True
        self._open_file_button.setEnabled(self._file_path.is_file())
        self._truncated = truncated
        if file_headers is None:
            self._model.clear_rows()
            self._update_counts()
            self._metadata_label.setText(file_metadata_text(self._file_path))
            self._purge_button.setEnabled(False)
            self.purge_state_changed.emit()
            return

        was_initial_load = not self._initial_loaded
        scrollbar = self._table.verticalScrollBar()
        previous_scroll = scrollbar.value() if scrollbar else 0
        prev_col = self._get_active_search_column()
        prev_canonical = self._raw_csv_headers[prev_col] if 0 <= prev_col < len(self._raw_csv_headers) else None
        headers_changed = list(file_headers) != self._raw_csv_headers
        initial_sort_specs: list[tuple[int, Qt.SortOrder]] | None = None
        initial_indicator: tuple[int, Qt.SortOrder] | None = None
        if was_initial_load:
            initial_sort_specs, initial_indicator = self._resolve_initial_sort(file_headers, preserve_header_sort=was_previously_loaded or self._user_clicked_sort)

        self._raw_csv_headers = list(file_headers)
        self._model.set_dataset(file_headers, self._display_header, valid_rows, sort_specs=initial_sort_specs)
        if headers_changed:
            self._column_layout.reapply_column_order()
        self._rebuild_column_combo(file_headers, prev_canonical)
        if was_initial_load and (horizontal_header := self._table.horizontalHeader()):
            with QSignalBlocker(horizontal_header):
                if initial_indicator is not None:
                    horizontal_header.setSortIndicator(initial_indicator[0], initial_indicator[1])
                else:
                    horizontal_header.setSortIndicator(-1, Qt.SortOrder.AscendingOrder)

        if was_initial_load:
            self._initial_loaded = True
            if self._column_layout.custom_widths is not None:
                self._column_layout.apply_column_widths(self._column_layout.custom_widths)
                self._adjust_stretch_column_width()
            else:
                self._apply_default_column_widths()
        else:
            if scrollbar:
                scrollbar.setValue(min(previous_scroll, scrollbar.maximum()))
            if headers_changed and self._column_layout.custom_widths is not None:
                self._column_layout.apply_column_widths(self._column_layout.custom_widths)
            self._adjust_stretch_column_width()
        self._update_counts()
        self._metadata_label.setText(file_metadata_text(self._file_path))
        self._purge_button.setEnabled(self._model.total_row_count() > 0)
        self.purge_state_changed.emit()

        if skipped and was_initial_load:
            QMessageBox.warning(
                self,
                TITLE,
                tr_plural(
                    'Skipped {count} malformed row while loading {filename}.',
                    'Skipped {count} malformed rows while loading {filename}.',
                    skipped,
                    filename=self._file_path.name,
                ),
            )

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def _rebuild_column_combo(self, headers: Sequence[str], previous_canonical: str | None = None) -> None:
        """Rebuild the column filter combo box from canonical file headers."""
        with QSignalBlocker(self._column_combo):
            self._column_combo.clear()
            self._column_combo.addItem(tr('All Columns'), -1)
            for i, header in enumerate(headers):
                self._column_combo.addItem(self._display_header(header), i)
            if previous_canonical is not None and previous_canonical in headers:
                restored_index = self._column_combo.findData(headers.index(previous_canonical))
                if restored_index >= 0:
                    self._column_combo.setCurrentIndex(restored_index)
        self._model.set_filter_column(self._get_active_search_column())

    def _get_active_search_column(self) -> int:
        column_data = self._column_combo.currentData()
        return column_data if isinstance(column_data, int) else -1

    def set_search(self, text: str) -> None:
        """Programmatically set the search text and focus the search input."""
        self._search_input.setText(text)
        self._search_input.setFocus()

    def _on_search_changed(self, text: str) -> None:
        self._model.set_filter_text(text)
        self._update_counts()
        viewport = self._table.viewport()
        if viewport:
            viewport.update()

    def _on_column_filter_changed(self) -> None:
        column = self._column_combo.currentData()
        if column is None:
            column = -1
        self._model.set_filter_column(column)
        self._update_counts()
        viewport = self._table.viewport()
        if viewport:
            viewport.update()

    def _on_date_filter_changed(self, _index: int = 0) -> None:
        choice = str(self._date_combo.currentData() or '')
        date_column = self._raw_csv_headers.index(DATE_COLUMN_NAME) if DATE_COLUMN_NAME in self._raw_csv_headers else -1

        cutoff: datetime | None = None
        now = datetime.now(tz=LOCAL_TZ)
        if choice == DATE_FILTER_TODAY:
            cutoff = now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif choice == DATE_FILTER_7_DAYS:
            cutoff = (now - timedelta(days=7)).replace(hour=0, minute=0, second=0, microsecond=0)
        elif choice == DATE_FILTER_30_DAYS:
            cutoff = (now - timedelta(days=30)).replace(hour=0, minute=0, second=0, microsecond=0)

        self._model.set_date_filter(date_column, cutoff)
        self._update_counts()

    def _update_selection_buttons(self, *_args: object) -> None:
        selection_model = self._table.selectionModel()
        selected_rows = selection_model.selectedRows() if selection_model else []
        sel_count = len(selected_rows)
        has_selection = sel_count > 0
        self._copy_button.setEnabled(has_selection)
        self._copy_button.setText(f" {tr('Copy Selected ({count})', count=sel_count)}" if sel_count > 1 else f" {tr('Copy Selected')}")
        self._delete_rows_button.setEnabled(has_selection)
        self._delete_rows_button.setText(
            f" {tr('Delete Selected Rows ({count})', count=sel_count)}" if sel_count > 1 else f" {tr('Delete Selected Rows')}",
        )

    def _update_counts(self) -> None:
        total = self._model.total_row_count()
        visible = self._model.rowCount()
        parts = [tr_plural('{count} entry', '{count} entries', total)]
        if visible != total:
            parts.append(tr('{count} visible', count=visible))
        if self._truncated:
            parts.append(tr('(display limited to {max_rows:,} rows)', max_rows=MAX_CSV_ROWS))
        self._count_label.setText('  |  '.join(parts))
        self._export_button.setEnabled(total > 0 and self._file_path.is_file())
        self._update_selection_buttons()

    @override
    def showEvent(self, event: QShowEvent) -> None:
        """Adjust column widths when the log tab is shown."""
        super().showEvent(event)
        self._adjust_stretch_column_width()

    @override
    def resizeEvent(self, event: QResizeEvent) -> None:
        """Adjust column widths when the log tab is resized."""
        super().resizeEvent(event)
        self._adjust_stretch_column_width()

    def _canonical_header(self, column: int) -> str:
        """Return the canonical header name for *column*."""
        if 0 <= column < len(self._raw_csv_headers):
            return self._raw_csv_headers[column]
        raw = self._model.headerData(column, Qt.Orientation.Horizontal, CANONICAL_HEADER_ROLE)
        return raw if isinstance(raw, str) else ''

    def apply_table_layout(self, table_state: TableLayoutState | None) -> None:
        """Restore saved hidden columns, column order, widths, and sort state from persistent GUI state."""
        self._saved_table_state = table_state
        if table_state is None:
            return
        apply_table_hidden_columns(self._table, table_state.hidden_columns)
        if table_state.column_order is not None and table_state.column_order:
            self._column_layout.apply_column_order(table_state.column_order, preserve_hidden=True)
        if table_state.column_widths is not None and table_state.column_widths:
            self._column_layout.apply_column_widths(table_state.column_widths)
        apply_table_sort_state(self._table, table_state)
        self._user_clicked_sort = False
        self._adjust_stretch_column_width()

    @property
    def can_save_table_layout(self) -> bool:
        """Return whether this tab has completed at least one load and its table layout can be safely persisted."""
        return self._load_completed

    def populate_table_layout_state(self, table_state: TableLayoutState) -> None:
        """Store this tab's column widths, order, hidden columns, and sort state into *table_state*."""
        if not self._load_completed:
            return
        table_state.column_widths = self._column_layout.get_persisted_widths()
        table_state.column_order = self._column_layout.get_persisted_order()
        capture_table_hidden_columns(table_state, self._table)
        capture_table_sort_state(table_state, self._table)

    def _adjust_stretch_column_width(self) -> None:
        """Stretch the configured stretch column (or last visible column) to fill the remaining viewport width."""
        horizontal_header = self._table.horizontalHeader()
        if not horizontal_header:
            return
        total_columns = self._model.columnCount()
        if not total_columns:
            return
        with self._column_layout.programmatic_resize():
            if self._column_layout.custom_widths is not None:
                adjust_last_visible_column_to_viewport(
                    self._table,
                    custom_widths=self._column_layout.custom_widths,
                    preserve_custom_widths=True,
                )
                return

            viewport = self._table.viewport()
            available_width = viewport.width() if viewport and viewport.width() > 0 else self._table.width()

            if self._stretch_column is not None and 0 <= self._stretch_column < total_columns and not horizontal_header.isSectionHidden(self._stretch_column):
                configured_widths = sum(
                    self._table.columnWidth(column_index)
                    for column_index in range(total_columns)
                    if column_index != self._stretch_column and not horizontal_header.isSectionHidden(column_index)
                )
                stretch_width = max(150, available_width - configured_widths)
                horizontal_header.resizeSection(self._stretch_column, stretch_width)
            else:
                last_visible_column: int | None = None
                for visual_index in range(horizontal_header.count()):
                    column_index = horizontal_header.logicalIndex(visual_index)
                    if 0 <= column_index < total_columns and not horizontal_header.isSectionHidden(column_index):
                        last_visible_column = column_index
                if last_visible_column is not None:
                    other_widths = sum(
                        self._table.columnWidth(column_index)
                        for column_index in range(total_columns)
                        if column_index != last_visible_column and not horizontal_header.isSectionHidden(column_index)
                    )
                    last_width = max(100, available_width - other_widths)
                    horizontal_header.resizeSection(last_visible_column, last_width)

    def _apply_default_column_widths(self) -> None:
        """Apply default column widths without altering custom tracking or persisted state."""
        horizontal_header = self._table.horizontalHeader()
        if not horizontal_header:
            return
        total_columns = self._model.columnCount()
        if not total_columns:
            return
        with self._column_layout.programmatic_resize():
            for column_index in range(total_columns):
                horizontal_header.setSectionResizeMode(column_index, QHeaderView.ResizeMode.Interactive)
                if column_index in self._column_min_widths:
                    horizontal_header.resizeSection(column_index, self._column_min_widths[column_index])
                else:
                    header_name = self._raw_csv_headers[column_index] if column_index < len(self._raw_csv_headers) else ''
                    base_width = _DEFAULT_HEADER_BASE_WIDTHS.get(header_name, 100)
                    horizontal_header.resizeSection(column_index, base_width)
        self._adjust_stretch_column_width()

    def _reset_column_sizes(self) -> None:
        """Reset column widths back to their initial default layout and stretch flexible column."""
        self._column_layout.custom_widths = None
        self._apply_default_column_widths()
        if self._on_reset_persisted_widths is not None:
            self._on_reset_persisted_widths()

    def _reset_column_order(self) -> None:
        """Reset column visual order back to the initial default layout."""
        self._column_layout.reset_column_order()
        self._adjust_stretch_column_width()
        if self._on_reset_persisted_order is not None:
            self._on_reset_persisted_order()

    # ------------------------------------------------------------------
    # Column visibility & Context Menus
    # ------------------------------------------------------------------

    def _on_header_context_menu(self, pos: QPoint) -> None:
        h_header = self._table.horizontalHeader()
        if not h_header:
            return
        clicked_column = h_header.logicalIndexAt(pos)
        menu = QMenu(self)
        menu.setStyleSheet(SVG_ICON_CONTEXT_MENU_STYLESHEET)
        menu.setToolTipsVisible(True)
        add_column_sizing_actions(
            menu,
            self._table,
            clicked_column=clicked_column,
            callbacks=self._column_layout.menu_callbacks(on_reset=self._reset_column_sizes, on_reset_order=self._reset_column_order),
        )
        menu.addSeparator()
        for column in range(self._model.columnCount()):
            name = self._model.headerData(column, Qt.Orientation.Horizontal)
            action = QAction(str(name), menu)
            action.setCheckable(True)
            action.setChecked(not self._table.isColumnHidden(column))
            action.setData(column)
            action.toggled.connect(self._toggle_column_visibility)
            menu.addAction(action)
        menu.popup(h_header.mapToGlobal(pos))

    def _on_table_context_menu(self, pos: QPoint) -> None:
        """Show a context menu on a right-clicked table row with quick-access actions."""
        index = self._table.indexAt(pos)
        selection_model = self._table.selectionModel()
        if selection_model and index.isValid() and not selection_model.isSelected(index):
            selection_model.select(index, QItemSelectionModel.SelectionFlag.ClearAndSelect | QItemSelectionModel.SelectionFlag.Rows)

        selected_rows = selection_model.selectedRows() if selection_model else []
        has_selection = bool(selected_rows)

        menu = QMenu(self)
        menu.setStyleSheet(SVG_ICON_CONTEXT_MENU_STYLESHEET)
        menu.setToolTipsVisible(True)

        copy_label = tr('Copy Selected Rows ({count})', count=len(selected_rows)) if len(selected_rows) > 1 else tr('Copy Selected Row')
        copy_action = QAction(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), copy_label, menu)
        copy_action.setShortcut('Ctrl+C')
        copy_action.setToolTip(
            tr_plural(
                'Copy selected row to the clipboard as comma-separated values.',
                'Copy selected rows to the clipboard as comma-separated values.',
                len(selected_rows),
            ),
        )
        copy_action.setEnabled(has_selection)
        copy_action.triggered.connect(self._copy_selected)
        menu.addAction(copy_action)

        copy_all_action = QAction(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), tr('Copy All'), menu)
        copy_all_action.setToolTip(tr('Copy all visible rows to the clipboard as comma-separated values.'))
        copy_all_action.setEnabled(self._model.rowCount() > 0)
        copy_all_action.triggered.connect(self._copy_all)
        menu.addAction(copy_all_action)

        menu.addSeparator()

        select_all_action = QAction(QIcon(str(ICONS_DIR_PATH / 'square-check.svg')), tr('Select All'), menu)
        select_all_action.setShortcut('Ctrl+A')
        select_all_action.setToolTip(tr('Select all visible rows.'))
        select_all_action.setEnabled(self._model.rowCount() > 0)
        select_all_action.triggered.connect(self._table.selectAll)
        menu.addAction(select_all_action)

        clear_selection_action = QAction(QIcon(str(ICONS_DIR_PATH / 'square.svg')), tr('Clear Selection'), menu)
        clear_selection_action.setToolTip(tr('Deselect all rows.'))
        clear_selection_action.triggered.connect(self._table.clearSelection)
        menu.addAction(clear_selection_action)

        selected_ips = self._get_selected_ips(index, selection_model)

        if len(selected_ips) == 1:
            menu.addSeparator()

            lookup_action = QAction(QIcon(str(ICONS_DIR_PATH / 'info.svg')), tr('IP Lookup Details\u2026'), menu)
            lookup_action.setToolTip(tr('Show detailed IP lookup information for this IP address.'))
            lookup_action.triggered.connect(lambda _checked=False, ip_address=selected_ips[0]: show_detailed_ip_lookup(ip_address))
            menu.addAction(lookup_action)

            create_ping_menu(self, menu, selected_ips)

            scan_ports_action = QAction(QIcon(str(ICONS_DIR_PATH / 'radar.svg')), tr('Scan Ports\u2026'), menu)
            scan_ports_action.setToolTip(tr('Scan TCP and UDP ports on this host.'))
            scan_ports_action.triggered.connect(lambda _checked=False, ip_address=selected_ips[0]: scan_ports_ip(ip_address))
            menu.addAction(scan_ports_action)
        elif len(selected_ips) > 1:
            menu.addSeparator()
            _target_ips = list(selected_ips)
            create_ping_menu(self, menu, _target_ips)

            scan_ports_action = QAction(QIcon(str(ICONS_DIR_PATH / 'radar.svg')), tr('Scan Ports\u2026'), menu)
            scan_ports_action.setToolTip(tr('Scan TCP and UDP ports on the selected hosts.'))

            def _scan_all_csv() -> None:
                scan_ports_ip(_target_ips)

            scan_ports_action.triggered.connect(_scan_all_csv)
            menu.addAction(scan_ports_action)

        menu.addSeparator()

        delete_label = tr('Delete Selected Rows ({count})', count=len(selected_rows)) if len(selected_rows) > 1 else tr('Delete Selected Row')
        delete_action = QAction(QIcon(str(ICONS_DIR_PATH / 'remove.svg')), delete_label, menu)
        delete_action.setShortcut('Delete')
        delete_action.setToolTip(tr('Remove selected rows from the log file permanently.'))
        delete_action.setEnabled(has_selection)
        delete_action.triggered.connect(self._delete_selected_rows)
        menu.addAction(delete_action)

        viewport = self._table.viewport()
        if viewport:
            menu.popup(viewport.mapToGlobal(pos))

    def _get_selected_ips(self, index: QModelIndex, selection_model: QItemSelectionModel | None) -> list[str]:
        """Extract unique IPv4 addresses from current table selection or clicked row."""
        selected_ips: list[str] = []
        if selection_model:
            for selected_model_index in selection_model.selectedRows():
                self._extract_ips_from_row(selected_model_index.row(), selected_ips)

        if not selected_ips and index.isValid():
            self._extract_ips_from_row(index.row(), selected_ips)

        return selected_ips

    def _extract_ips_from_row(self, row: int, target_list: list[str]) -> None:
        """Helper to scan columns of *row* for IPv4 strings and append to *target_list*."""
        for cell in self._model.row_values(row):
            if cell:
                cell_text = cell.strip()
                try:
                    IPv4Address(cell_text)
                    if cell_text not in target_list:
                        target_list.append(cell_text)
                except ValueError:
                    pass

    def _toggle_column_visibility(self) -> None:
        action = self.sender()
        if isinstance(action, QAction):
            column = action.data()
            show_column = action.isChecked()
            if not show_column:
                visible_count = sum(1 for col in range(self._model.columnCount()) if not self._table.isColumnHidden(col))
                if visible_count <= 1:
                    with QSignalBlocker(action):
                        action.setChecked(True)
                    return
            self._table.setColumnHidden(column, not show_column)
            if show_column and self._column_layout.custom_widths is not None and (horizontal_header := self._table.horizontalHeader()):
                header_label = self._canonical_header(column)
                saved_width = self._column_layout.custom_widths.get(header_label)
                target_width = (
                    saved_width
                    if saved_width is not None and saved_width > 0
                    else self._column_min_widths.get(column, _DEFAULT_HEADER_BASE_WIDTHS.get(header_label, 100))
                )
                with self._column_layout.programmatic_resize():
                    horizontal_header.resizeSection(column, target_width)
            self._adjust_stretch_column_width()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def _copy_selected(self) -> None:
        selection_model = self._table.selectionModel()
        if not selection_model:
            return
        indexes = selection_model.selectedRows()
        if not indexes:
            return
        lines = [','.join(self._model.row_values(model_index.row())) for model_index in sorted(indexes, key=lambda index: index.row())]

        set_clipboard_text('\n'.join(lines))
        animate_button_feedback(self._copy_button, feedback_text=f" {tr('Copied!')}", feedback_tooltip=tr('Copied to clipboard!'))

    def _copy_all(self) -> None:
        lines: list[str] = [','.join(self._model.row_values(row_index)) for row_index in range(self._model.rowCount())]

        if not lines:
            return

        set_clipboard_text('\n'.join(lines))

    def _export_as(self) -> None:
        if not self._file_path.is_file():
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            tr('Export Log As'),
            str(self._file_path.with_suffix('.export.csv')),
            f"{tr('CSV Files')} (*.csv);;{tr('All Files')} (*)",
        )
        if not path:
            return
        dest = Path(path)
        try:
            if dest.exists() and self._file_path.samefile(dest):
                QMessageBox.warning(
                    self,
                    TITLE,
                    tr('Cannot export "{name}" over itself. Please choose a different destination.', name=self._file_path.name),
                )
                return
            if self.isVisible():
                run_blocking_with_loading(
                    self.window(),
                    tr('Exporting CSV Log\u2026'),
                    tr('Copying {filename}\u2026', filename=self._file_path.name),
                    lambda: shutil.copy2(self._file_path, path),
                )
            else:
                shutil.copy2(self._file_path, path)
        except OSError as e:
            logger.warning('Failed to export CSV log "%s" to "%s": %s', self._file_path, path, e)
            if isValid(self):
                QMessageBox.critical(self, tr('Export Error'), tr('Failed to export "{name}":\n{error}', name=self._file_path.name, error=e))
            return
        if not isValid(self) or self._watching_stopped:
            return
        self._show_status(tr('Exported to {path}', path=path))

    def _delete_selected_rows(self) -> None:
        if not (selection_model := self._table.selectionModel()) or not (indexes := selection_model.selectedRows()):
            return
        reload_generation = self._load_generation
        dataset_revision = self._model.dataset_revision
        source_rows = sorted({src for idx in indexes if idx.isValid() and (src := self._model.source_row_at(idx.row())) >= 0}, reverse=True)
        if not source_rows:
            return
        reply = QMessageBox.question(
            self,
            TITLE,
            tr_plural(
                'Delete {count} selected row from {filename}?\n\nThis cannot be undone.',
                'Delete {count} selected rows from {filename}?\n\nThis cannot be undone.',
                len(source_rows),
                filename=self._file_path.name,
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if (
            reply != QMessageBox.StandardButton.Yes
            or self._load_generation != reload_generation
            or self._model.dataset_revision != dataset_revision
            or self.has_pending_load
        ):
            return

        self.cancel_pending_load()
        self._model.remove_source_rows(source_rows)

        was_truncated = self._truncated
        rewrote_ok = self._rewrite_csv_from_model()
        if not isValid(self) or self._watching_stopped:
            return
        if not rewrote_ok or was_truncated:
            self.load_data()
            return
        self._update_counts()
        self._metadata_label.setText(file_metadata_text(self._file_path))
        self._purge_button.setEnabled(self._model.total_row_count() > 0)
        self.purge_state_changed.emit()

    def _purge_file(self) -> None:
        if not self._model.total_row_count() and not file_has_csv_rows(self._file_path):
            self._purge_button.setEnabled(False)
            return
        message = self._purge_file_with_paused_watcher(item_label='entries')
        if not isValid(self) or self._watching_stopped:
            return
        if message is not None:
            self._show_status(message)
            self.load_data()

    def _rewrite_csv_from_model(self) -> bool:
        """Rewrite the CSV file from the current model contents and return `True` on success."""
        headers = list(self._raw_csv_headers)
        model_rows = [list(row) for row in self._model.all_rows()]
        truncated = self._truncated
        file_path = self._file_path

        def _write_csv() -> None:
            overflow_rows: list[list[str]] = []
            if truncated and file_path.exists():
                with file_path.open(newline='', encoding='utf-8', errors='replace') as file:
                    reader = csv.reader(line.replace('\x00', '') for line in file)
                    next(reader, None)
                    overflow_rows = [row for row_num, row in enumerate(reader) if row_num >= MAX_CSV_ROWS]

            with file_path.open('w', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                writer.writerow(headers)
                writer.writerows(model_rows)
                if overflow_rows:
                    writer.writerows(overflow_rows)

        self.pause_watching_for_write()
        try:
            if self.isVisible():
                run_blocking_with_loading(
                    self.window(),
                    tr('Updating CSV Log\u2026'),
                    tr('Writing {filename}\u2026', filename=file_path.name),
                    _write_csv,
                )
            else:
                _write_csv()
        except (OSError, csv.Error) as e:
            logger.warning('Failed to update CSV log "%s": %s', file_path, e)
            if isValid(self):
                QMessageBox.critical(self, TITLE, tr('Failed to update "{filename}":\n{error}', filename=file_path.name, error=e))
            return False
        finally:
            if isValid(self):
                self.resume_watching_after_write()
        return True

    def _show_status(self, message: str) -> None:
        QMessageBox.information(self, TITLE, message)
