"""Shared constants and helper functions for the Logs Manager dialog."""

import csv
import operator
import shutil
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast, override

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, QTimer, QUrl
from PySide6.QtGui import (
    QColor,
    QDesktopServices,
    QFont,
    QIcon,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextCursor,
    QTextDocument,
)
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.constants.local import CRASH_LOG_PATH, DEBUG_LOG_PATH
from session_sniffer.constants.standalone import TITLE
from session_sniffer.constants.standard import LOCAL_TZ
from session_sniffer.guis.fonts import get_monospace_font
from session_sniffer.guis.live_language import CANONICAL_HEADER_ROLE, register_language_refresh, set_i18n_colon_label
from session_sniffer.guis.loading_overlay import run_blocking_with_loading
from session_sniffer.guis.stylesheets import DIALOG_BUTTON_STYLESHEET, DIALOG_DANGER_BUTTON_STYLESHEET
from session_sniffer.guis.theming import ICONS_DIR_PATH, themed_qcolor, themed_text_qcolor
from session_sniffer.guis.userip_manager_helpers import BYTES_PER_UNIT, human_readable_size
from session_sniffer.guis.utils import (
    animate_button_feedback,
    apply_search_icon,
    open_file_location,
    set_clipboard_text,
)
from session_sniffer.i18n import tr
from session_sniffer.logging_setup import purge_crash_log, purge_debug_log

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path
    from typing import Any

    from session_sniffer.guis._crashing_qthread import AsyncCallableWorker
    from session_sniffer.guis.file_watch import DebouncedFileWatcher

MAX_CSV_ROWS = 50_000
LARGE_TEXT_FILE_LIMIT = 5 * BYTES_PER_UNIT * BYTES_PER_UNIT  # 5 MB
_DAYS_IN_WEEK = 7
_ISO_DATE_LENGTH = 10
_MAX_HIGHLIGHT_SELECTIONS = 2_500

DATE_COLUMN_NAME = 'Date'

_DATE_FILTER_ALL = 'All'
DATE_FILTER_TODAY = 'Today'
DATE_FILTER_7_DAYS = 'Last 7 Days'
DATE_FILTER_30_DAYS = 'Last 30 Days'

DATE_FILTER_CHOICES = (
    _DATE_FILTER_ALL,
    DATE_FILTER_TODAY,
    DATE_FILTER_7_DAYS,
    DATE_FILTER_30_DAYS,
)


def human_readable_timestamp(dt: datetime) -> str:
    """Convert a datetime to a human-friendly relative string like 'Today at 9:23 PM'."""
    now = datetime.now(tz=dt.tzinfo)
    today = now.date()
    dt_date = dt.date()
    time_str = dt.strftime('%I:%M %p').lstrip('0')

    delta_days = (today - dt_date).days
    if not delta_days:
        return tr('Today at {time}', time=time_str)
    if delta_days == 1:
        return tr('Yesterday at {time}', time=time_str)
    if delta_days < _DAYS_IN_WEEK:
        return tr('{weekday} at {time}', weekday=dt.strftime('%A'), time=time_str)
    return tr('{date} at {time}', date=dt.strftime('%b %d, %Y'), time=time_str)


def file_metadata_text(file_path: Path) -> str:
    """Build a metadata summary string for a file."""
    try:
        stat = file_path.stat()
    except OSError:
        return tr('{filename}  —  File not found', filename=file_path.name)
    size = human_readable_size(stat.st_size)
    modified = datetime.fromtimestamp(stat.st_mtime, tz=UTC).astimezone()
    return tr('{filename}  |  {size}  |  Last modified: {timestamp}', filename=file_path.name, size=size, timestamp=human_readable_timestamp(modified))


def backup_file(file_path: Path) -> Path | None:
    """Create a .bak backup of a file. Returns backup path or `None` on failure."""
    if not file_path.exists():
        return None
    backup_path = file_path.with_suffix(file_path.suffix + '.bak')
    try:
        shutil.copy2(file_path, backup_path)
    except OSError:
        return None
    return backup_path


def backup_and_truncate_log_file(file_path: Path) -> Path | None:
    """Create a `.bak` backup of *file_path* and truncate or reset its contents."""
    backup_path = backup_file(file_path)
    if file_path == DEBUG_LOG_PATH:
        purge_debug_log()
    elif file_path == CRASH_LOG_PATH:
        purge_crash_log()
    else:
        file_path.write_text('', encoding='utf-8')
    return backup_path


# ---------------------------------------------------------------------------
# Log-level syntax highlighter for plain-text log viewers
# ---------------------------------------------------------------------------


class LogLevelHighlighter(QSyntaxHighlighter):
    """Highlight WARNING / ERROR / CRITICAL lines in a plain-text log."""

    def __init__(self, document: QTextDocument) -> None:
        super().__init__(document)

        self._log_level_formats: list[tuple[str, QTextCharFormat]] = []

        warning_format = QTextCharFormat()
        warning_format.setForeground(themed_text_qcolor('#e5c07b', '#1e1e1e'))
        self._log_level_formats.append(('WARNING', warning_format))

        error_format = QTextCharFormat()
        error_format.setForeground(themed_text_qcolor('#e06c75', '#1e1e1e'))
        error_format.setFontWeight(QFont.Weight.Bold)
        self._log_level_formats.append(('ERROR', error_format))

        critical_format = QTextCharFormat()
        critical_format.setForeground(themed_text_qcolor('#ff6b6b', '#501414'))
        critical_format.setFontWeight(QFont.Weight.Bold)
        critical_format.setBackground(themed_qcolor(QColor(80, 20, 20)))
        self._log_level_formats.append(('CRITICAL', critical_format))

    @override
    def highlightBlock(self, text: str | None) -> None:
        """Apply log-level coloring to a single text block."""
        if text is None:
            return

        for keyword, text_format in self._log_level_formats:
            if keyword in text:
                self.setFormat(0, len(text), text_format)
                return


# ---------------------------------------------------------------------------
# Lightweight virtual CSV table model (filtering & sorting in pure Python)
# ---------------------------------------------------------------------------


def parse_csv_log_file(file_path: Path) -> tuple[list[str] | None, list[list[str]], int, bool, str | None]:
    """Read *file_path* up to `MAX_CSV_ROWS`, returning `(headers, valid_rows, skipped, truncated, error)`."""
    try:
        with file_path.open(newline='', encoding='utf-8', errors='replace') as file:
            reader = csv.reader(line.replace('\x00', '') for line in file)
            file_headers = next(reader, None)
            if file_headers is None:
                return None, [], 0, False, None
            skipped = 0
            truncated = False
            valid_rows: list[list[str]] = []
            for row_num, row in enumerate(reader):
                if row_num >= MAX_CSV_ROWS:
                    truncated = True
                    break
                if len(row) != len(file_headers):
                    skipped += 1
                    continue
                valid_rows.append(row)
            return file_headers, valid_rows, skipped, truncated, None
    except FileNotFoundError:
        return None, [], 0, False, None
    except (OSError, csv.Error) as e:
        return None, [], 0, False, str(e)


def file_has_csv_rows(file_path: Path) -> bool:
    """Return `True` when *file_path* exists and contains at least one non-empty data line after its header."""
    if not file_path.is_file():
        return False
    try:
        with file_path.open(encoding='utf-8', errors='replace') as file:
            if not file.readline():
                return False
            return any(line.strip() for line in file)
    except OSError:
        return False


class DeferredLogTabMixin:
    """Shared deferred-loading, watcher-teardown, and purge-button state mixin for log tabs."""

    _file_path: Path
    _load_requested: bool = False
    _load_generation: int = 0
    _load_worker: AsyncCallableWorker | None = None
    _watching_stopped: bool = False
    _write_paused: bool = False
    _watcher: DebouncedFileWatcher
    _purge_button: QPushButton

    def load_data(self) -> None:
        """Load tab data from disk (implemented by concrete log tab subclasses)."""
        raise NotImplementedError

    def refresh_purge_state(self) -> None:
        """Update purge/open button state quickly from disk metadata."""
        raise NotImplementedError

    def _finish_deferred_load_init(self, *, defer_load: bool, on_language_refresh: Callable[[], None]) -> None:
        """Perform either deferred purge-state check or immediate load and register live language refresh."""
        if defer_load:
            self.refresh_purge_state()
        else:
            self.load_data()
        register_language_refresh(cast('QWidget', self), on_language_refresh)

    @property
    def is_loaded(self) -> bool:
        """Return whether this tab has initiated at least one load from disk."""
        return self._load_requested

    def ensure_loaded(self) -> None:
        """Trigger the initial asynchronous load once when a deferred tab is first activated."""
        if not self._load_requested:
            self.load_data()

    @property
    def can_purge(self) -> bool:
        """Return whether this log currently contains purgeable content."""
        return self._purge_button.isEnabled()

    @property
    def has_pending_load(self) -> bool:
        """Return whether a background log load is still pending delivery to the GUI thread."""
        return self._load_worker is not None

    def cancel_pending_load(self) -> None:
        """Invalidate and non-blockingly cancel any in-flight background log load."""
        self._load_generation += 1
        if self._load_worker is not None and self._load_worker.isRunning():
            self._load_worker.cancel(0)
        self._load_worker = None

    def start_watching(self) -> None:
        """Start auto-refresh watcher from disk unless suspended for an active destructive write."""
        if self._write_paused:
            self._watching_stopped = False
            return
        self._watcher.watch(files=[self._file_path], directories=[self._file_path.parent])
        if self._watching_stopped:
            self._watching_stopped = False
            self.load_data()

    def pause_watching_for_write(self) -> None:
        """Cancel any in-flight load and suspend the watcher during a destructive file write."""
        self._write_paused = True
        self.cancel_pending_load()
        self._watcher.stop()

    def resume_watching_after_write(self) -> None:
        """Re-arm the watcher after a destructive file write when the tab is still actively watching."""
        self._write_paused = False
        if not self._watching_stopped and self._load_requested:
            self._watcher.watch(files=[self._file_path], directories=[self._file_path.parent])

    def restart_watching_and_reload(self) -> None:
        """Clear stopped-watcher state, re-arm disk watching, and trigger a single reload."""
        self._write_paused = False
        self._watching_stopped = False
        self._watcher.watch(files=[self._file_path], directories=[self._file_path.parent])
        self.load_data()

    def _purge_file_with_paused_watcher(self, *, item_label: str) -> str | None:
        """Confirm and purge `self._file_path` while cancelling in-flight loads and suspending the watcher."""
        paused_watcher = False
        purged_message: str | None = None

        def _on_confirmed() -> None:
            nonlocal paused_watcher
            paused_watcher = True
            self.pause_watching_for_write()

        try:
            purged_message = purge_log_file(cast('QWidget', self), self._file_path, item_label=item_label, on_confirmed=_on_confirmed)
            return purged_message
        finally:
            if paused_watcher and isValid(cast('QWidget', self)):
                self.resume_watching_after_write()
                if purged_message is None and not self._watching_stopped:
                    self.load_data()

    def _begin_async_load(self) -> int | None:
        """Start a new load generation, sync purge state, and return the generation or `None` when missing."""
        self._load_requested = True
        self._load_generation += 1
        self.refresh_purge_state()
        if self._load_worker is not None and self._load_worker.isRunning():
            self._load_worker.requestInterruption()
        if not self._file_path.exists():
            self._load_worker = None
            return None
        return self._load_generation

    def _start_load_worker(self, generation: int, worker: AsyncCallableWorker, on_loaded: Callable[[object], None]) -> None:
        """Connect generation-guarded result/cleanup handlers, store *worker*, and start it."""
        def _clear_worker() -> None:
            if isValid(cast('QWidget', self)) and generation == self._load_generation:
                self._load_worker = None

        worker.result_ready.connect(on_loaded)
        worker.finished.connect(_clear_worker)
        self._load_worker = worker
        worker.start()

    def stop_watching(self) -> None:
        """Stop auto-refresh watcher and cancel any in-flight background log load."""
        self._watching_stopped = True
        self._watcher.stop()
        self.cancel_pending_load()


class CsvTableModel(QAbstractTableModel):
    """Lightweight virtual CSV table model with pure-Python filtering and sorting (zero `QSortFilterProxyModel` or `QStandardItem` overhead)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._raw_headers: list[str] = []
        self._display_headers: list[str] = []
        self._all_rows: list[list[str]] = []
        self._rows_lower: list[tuple[str, ...]] = []
        self._rows_joined_lower: list[str] = []
        self._visible_indices: list[int] = []
        self._sort_specs: list[tuple[int, Qt.SortOrder]] = []
        self._filter_column: int = -1
        self._filter_text_lower: str = ''
        self._date_column: int = -1
        self._date_cutoff: datetime | None = None
        self._date_cutoff_iso: str | None = None
        self._dataset_revision: int = 0

    @property
    def dataset_revision(self) -> int:
        """Return a monotonic counter incremented whenever backing rows change."""
        return self._dataset_revision

    def set_headers(self, raw_headers: Sequence[str], display_fn: Callable[[str], str]) -> None:
        """Update canonical and localized horizontal header labels."""
        new_raw = list(raw_headers)
        new_display = [display_fn(header) for header in new_raw]
        if len(new_raw) != len(self._raw_headers):
            self.beginResetModel()
            self._raw_headers = new_raw
            self._display_headers = new_display
            self.endResetModel()
            return
        self._raw_headers = new_raw
        self._display_headers = new_display
        if new_raw:
            self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, len(new_raw) - 1)

    def set_dataset(
        self,
        raw_headers: Sequence[str],
        display_fn: Callable[[str], str],
        rows: list[list[str]],
        *,
        sort_specs: Sequence[tuple[int, Qt.SortOrder]] | None = None,
    ) -> None:
        """Atomically replace headers, rows, and optional sort specs in a single model reset."""
        self.beginResetModel()
        self._dataset_revision += 1
        self._raw_headers = list(raw_headers)
        self._display_headers = [display_fn(header) for header in self._raw_headers]
        self._all_rows = rows
        self._rows_lower.clear()
        self._rows_joined_lower.clear()
        if sort_specs is not None:
            self._sort_specs = list(sort_specs)
        self._rebuild_visible_indices()
        self.endResetModel()

    def clear_rows(self) -> None:
        """Remove all rows from the model."""
        if not self._all_rows:
            return
        self.beginResetModel()
        self._dataset_revision += 1
        self._all_rows = []
        self._rows_lower.clear()
        self._rows_joined_lower.clear()
        self._visible_indices = []
        self.endResetModel()

    def remove_source_rows(self, sorted_descending_rows: Sequence[int]) -> None:
        """Remove source row indices (in descending order) and refresh filtered/sorted view in one reset."""
        if not sorted_descending_rows:
            return
        self.beginResetModel()
        self._dataset_revision += 1
        for row_index in sorted_descending_rows:
            if 0 <= row_index < len(self._all_rows):
                del self._all_rows[row_index]
        self._rows_lower.clear()
        self._rows_joined_lower.clear()
        self._rebuild_visible_indices()
        self.endResetModel()

    def total_row_count(self) -> int:
        """Return the total unfiltered number of CSV rows loaded."""
        return len(self._all_rows)

    def source_row_at(self, visible_row: int) -> int:
        """Map a visible table row index to its underlying CSV source row index, or `-1` if out of range."""
        if 0 <= visible_row < len(self._visible_indices):
            return self._visible_indices[visible_row]
        return -1

    def row_values(self, visible_row: int) -> Sequence[str]:
        """Return the cell strings for *visible_row*, or an empty tuple if out of range."""
        source_row = self.source_row_at(visible_row)
        if 0 <= source_row < len(self._all_rows):
            return self._all_rows[source_row]
        return ()

    def all_rows(self) -> list[list[str]]:
        """Return the backing list of all rows in original CSV file order."""
        return self._all_rows

    def _ensure_lower_cache(self) -> None:
        if len(self._rows_lower) == len(self._all_rows):
            return
        self._rows_lower = [tuple(cell.lower() for cell in row) for row in self._all_rows]
        self._rows_joined_lower = ['\x00'.join(row_lower) for row_lower in self._rows_lower]

    def _row_passes_date_filter(self, date_text: str) -> bool:
        if self._date_cutoff is None:
            return True
        if self._date_cutoff_iso is not None and len(date_text) == _ISO_DATE_LENGTH and date_text[4] == '-' and date_text[7] == '-':
            return date_text >= self._date_cutoff_iso
        try:
            row_date = datetime.strptime(date_text, '%Y-%m-%d').replace(tzinfo=LOCAL_TZ)
        except ValueError:
            return True
        return row_date >= self._date_cutoff

    def _sort_visible_indices(self) -> None:
        if not self._sort_specs or len(self._visible_indices) <= 1:
            return
        all_rows = self._all_rows
        col_count = len(self._raw_headers)
        for column, order in reversed(self._sort_specs):
            if not 0 <= column < col_count:
                continue
            keys = [row[column] if column < len(row) else '' for row in all_rows]
            self._visible_indices.sort(key=keys.__getitem__, reverse=order == Qt.SortOrder.DescendingOrder)

    def _rebuild_visible_indices(self) -> None:
        all_rows = self._all_rows
        has_date_filter = self._date_cutoff is not None and 0 <= self._date_column < len(self._raw_headers)
        query = self._filter_text_lower
        if not has_date_filter and not query:
            self._visible_indices = list(range(len(all_rows)))
            self._sort_visible_indices()
            return

        if query:
            self._ensure_lower_cache()
        filter_col = self._filter_column
        date_col = self._date_column
        rows_lower = self._rows_lower
        rows_joined = self._rows_joined_lower
        visible: list[int] = []
        for row_idx, raw_row in enumerate(all_rows):
            if has_date_filter and date_col < len(raw_row) and not self._row_passes_date_filter(raw_row[date_col]):
                continue
            if query:
                if filter_col >= 0:
                    lower_row = rows_lower[row_idx]
                    if filter_col >= len(lower_row) or query not in lower_row[filter_col]:
                        continue
                elif query not in rows_joined[row_idx]:
                    continue
            visible.append(row_idx)
        self._visible_indices = visible
        self._sort_visible_indices()

    def set_filter_text(self, pattern: str) -> None:
        """Update the case-insensitive substring filter and rebuild visible rows."""
        lowered = pattern.lower()
        if lowered == self._filter_text_lower:
            return
        self.beginResetModel()
        self._filter_text_lower = lowered
        self._rebuild_visible_indices()
        self.endResetModel()

    def set_filter_column(self, column: int) -> None:
        """Set which column to filter on (`-1` for all columns)."""
        if column == self._filter_column:
            return
        self._filter_column = column
        if not self._filter_text_lower:
            return
        self.beginResetModel()
        self._rebuild_visible_indices()
        self.endResetModel()

    def set_date_filter(self, date_column: int, cutoff: datetime | None) -> None:
        """Set an optional date-range cutoff on *date_column*."""
        cutoff_iso = cutoff.strftime('%Y-%m-%d') if cutoff is not None else None
        if date_column == self._date_column and cutoff == self._date_cutoff and cutoff_iso == self._date_cutoff_iso:
            return
        self.beginResetModel()
        self._date_column = date_column
        self._date_cutoff = cutoff
        self._date_cutoff_iso = cutoff_iso
        self._rebuild_visible_indices()
        self.endResetModel()

    @override
    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        """Sort visible rows in pure Python by *column* and *order*, preserving active row selection."""
        if not 0 <= column < len(self._raw_headers):
            return
        new_specs = [(column, order)]
        if self._sort_specs == new_specs:
            return
        if len(self._visible_indices) <= 1:
            self._sort_specs = new_specs
            return
        hint = QAbstractTableModel.LayoutChangeHint.VerticalSortHint
        sig_types = ('QList<QPersistentModelIndex>', QAbstractTableModel.LayoutChangeHint)
        operator.getitem(cast('Any', self.layoutAboutToBeChanged), sig_types).emit([], hint)
        old_persistent = self.persistentIndexList()
        old_source_rows = [
            self._visible_indices[idx.row()] if 0 <= idx.row() < len(self._visible_indices) else -1
            for idx in old_persistent
        ]
        self._sort_specs = new_specs
        self._sort_visible_indices()
        if old_persistent:
            new_row_by_source = {src: vis_row for vis_row, src in enumerate(self._visible_indices)}
            new_persistent = [
                self.createIndex(new_row, idx.column()) if (new_row := new_row_by_source.get(src)) is not None else QModelIndex()
                for idx, src in zip(old_persistent, old_source_rows, strict=True)
            ]
            self.changePersistentIndexList(old_persistent, new_persistent)
        operator.getitem(cast('Any', self.layoutChanged), sig_types).emit([], hint)

    @override
    def rowCount(self, parent: QModelIndex | QPersistentModelIndex | None = None) -> int:
        if parent is not None and parent.isValid():
            return 0
        return len(self._visible_indices)

    @override
    def columnCount(self, parent: QModelIndex | QPersistentModelIndex | None = None) -> int:
        if parent is not None and parent.isValid():
            return 0
        return len(self._raw_headers)

    @override
    def data(self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> object:
        if not index.isValid() or role != Qt.ItemDataRole.DisplayRole:
            return None
        row = index.row()
        column = index.column()
        if 0 <= row < len(self._visible_indices):
            row_cells = self._all_rows[self._visible_indices[row]]
            if 0 <= column < len(row_cells):
                return row_cells[column]
        return ''

    @override
    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> object:
        if orientation != Qt.Orientation.Horizontal or section < 0 or section >= len(self._raw_headers):
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display_headers[section]
        if role == CANONICAL_HEADER_ROLE:
            return self._raw_headers[section]
        return None


# ---------------------------------------------------------------------------
# Reusable widget / action helpers shared across log-tab types
# ---------------------------------------------------------------------------


def create_log_viewer() -> QPlainTextEdit:
    """Return a read-only, monospace QPlainTextEdit configured for log display."""
    viewer = QPlainTextEdit()
    viewer.setReadOnly(True)
    mono_font = get_monospace_font(9)
    mono_font.setFixedPitch(True)
    viewer.setFont(mono_font)
    viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
    return viewer


def create_search_input(
    top_bar: QHBoxLayout,
    placeholder: str,
    on_changed: Callable[[str], None],
    *,
    debounce_ms: int = 0,
) -> QLineEdit:
    """Add a labelled search QLineEdit to *top_bar* and return it."""
    search_label = QLabel()
    set_i18n_colon_label(search_label, 'Search')
    top_bar.addWidget(search_label)
    search_input = QLineEdit()
    search_input.setPlaceholderText(placeholder)
    if debounce_ms > 0:
        debounce_timer = QTimer(search_input)
        debounce_timer.setSingleShot(True)
        debounce_timer.setInterval(debounce_ms)
        debounce_timer.timeout.connect(lambda: on_changed(search_input.text()))

        def _handle_text_changed(text: str) -> None:
            if not text:
                debounce_timer.stop()
                on_changed('')
            else:
                debounce_timer.start()

        search_input.textChanged.connect(_handle_text_changed)
    else:
        search_input.textChanged.connect(on_changed)
    apply_search_icon(search_input)
    top_bar.addWidget(search_input, stretch=1)
    return search_input


def add_purge_and_location_buttons(
    layout: QHBoxLayout,
    purge_fn: Callable[[], None],
    file_path: Path,
    *,
    add_stretch: bool = True,
) -> tuple[QPushButton, QPushButton]:
    """Append Purge File → Open File Location → Open File buttons to *layout*."""
    if add_stretch:
        layout.addStretch()

    purge_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'remove.svg')), '')
    purge_button.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET)
    purge_button.setEnabled(file_path.is_file() and file_path.stat().st_size > 0)
    purge_button.clicked.connect(purge_fn)
    layout.addWidget(purge_button)

    open_location_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'folder.svg')), '')
    open_location_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
    open_location_button.clicked.connect(lambda: open_file_location(file_path))
    layout.addWidget(open_location_button)

    open_file_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'file-text.svg')), '')
    open_file_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
    open_file_button.setEnabled(file_path.is_file())
    open_file_button.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(file_path))))
    layout.addWidget(open_file_button)

    def _apply_button_texts() -> None:
        purge_button.setText(f" {tr('Purge File')}")
        purge_button.setToolTip(tr('Clear all contents from this log file (creates a backup first)'))
        open_location_button.setText(f" {tr('Open Folder Location')}" if file_path.is_dir() else f" {tr('Open File Location')}")
        open_location_button.setToolTip(tr('Open the containing folder in your file manager'))
        open_file_button.setText(f" {tr('Open File')}")
        open_file_button.setToolTip(tr('Open the log file in the default text editor'))

    _apply_button_texts()
    register_language_refresh(open_location_button, _apply_button_texts)

    return purge_button, open_file_button


def purge_log_file(
    parent: QWidget,
    file_path: Path,
    *,
    item_label: str = 'contents',
    on_confirmed: Callable[[], None] | None = None,
) -> str | None:
    """Confirm and purge *file_path*; return a status message or None if cancelled/missing."""
    if not file_path.exists():
        QMessageBox.information(parent, TITLE, tr('{filename} does not exist.', filename=file_path.name))
        return None
    if file_path.is_file() and not file_path.stat().st_size:
        return None
    confirm_text = (
        tr('Purge ALL entries from {filename}?\n\nA backup (.bak) will be created first.\nThis cannot be undone.', filename=file_path.name)
        if item_label == 'entries'
        else tr('Purge ALL contents from {filename}?\n\nA backup (.bak) will be created first.\nThis cannot be undone.', filename=file_path.name)
    )
    reply = QMessageBox.warning(
        parent,
        TITLE,
        confirm_text,
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
    )
    if reply != QMessageBox.StandardButton.Yes or not isValid(parent):
        return None
    if on_confirmed is not None:
        on_confirmed()
    try:
        bak = (
            run_blocking_with_loading(
                parent.window(),
                tr('Purging Log\u2026'),
                tr('Creating backup and clearing {filename}\u2026', filename=file_path.name),
                lambda: backup_and_truncate_log_file(file_path),
            )
            if parent.isVisible()
            else backup_and_truncate_log_file(file_path)
        )
    except OSError as e:
        if isValid(parent):
            QMessageBox.warning(parent, TITLE, tr('Failed to purge {filename}:\n{error}', filename=file_path.name, error=e))
        return None
    if bak:
        return tr('Purged {filename}.\nBackup saved to {backup}', filename=file_path.name, backup=bak.name)
    return tr('Purged {filename}.', filename=file_path.name)


def copy_viewer_text_to_clipboard(viewer: QPlainTextEdit) -> bool:
    """Copy the plain text from *viewer* to the clipboard and return whether text was copied."""
    text = viewer.toPlainText()
    if not text:
        return False
    set_clipboard_text(text)
    return True


def setup_metadata_label(layout: QVBoxLayout) -> QLabel:
    """Add an empty metadata QLabel to *layout* and return it."""
    label = QLabel('')
    layout.addWidget(label)
    return label


def setup_copy_save_button_row(
    layout: QVBoxLayout,
    copy_fn: Callable[[], bool],
    save_fn: Callable[[], None],
    *,
    copy_tooltip: str | None = None,
    save_tooltip: str | None = None,
) -> tuple[QHBoxLayout, QPushButton, QPushButton]:
    """Create a button row with Copy All and Save As buttons, add it to *layout*, and return it with the buttons."""
    button_row = QHBoxLayout()
    resolved_copy_tip = tr('Copy all displayed text to clipboard') if copy_tooltip is None else copy_tooltip
    resolved_save_tip = tr('Save the displayed content to a new file') if save_tooltip is None else save_tooltip

    copy_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), f" {tr('Copy All')}")
    copy_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
    copy_button.setToolTip(resolved_copy_tip)
    copy_button.setEnabled(False)

    def _on_copy_clicked() -> None:
        if copy_fn():
            animate_button_feedback(copy_button, feedback_text=f" {tr('Copied!')}", feedback_tooltip=tr('Copied to clipboard!'))

    copy_button.clicked.connect(_on_copy_clicked)
    button_row.addWidget(copy_button)

    save_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'save.svg')), f" {tr('Save As...')}")
    save_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
    save_button.setToolTip(resolved_save_tip)
    save_button.setEnabled(False)
    save_button.clicked.connect(save_fn)
    button_row.addWidget(save_button)

    layout.addLayout(button_row)
    return button_row, copy_button, save_button


def prepare_search(text: str, match_label: QLabel, viewer: QPlainTextEdit) -> QTextDocument | None:
    """Clear highlights if *text* is empty and return the viewer document (or None to abort).

    Returns the document when *text* is non-empty and the document is available;
    returns None in all other cases (caller should return early).
    """
    if not text:
        match_label.setText('')
        viewer.setExtraSelections([])
        return None
    document = viewer.document()
    return document or None


def find_and_highlight_matches(document: QTextDocument, text: str, viewer: QPlainTextEdit) -> list[QTextCursor]:
    """Find all occurrences of *text* in *document*, apply yellow highlight selections to *viewer*, and return the match cursors."""
    matched_cursors: list[QTextCursor] = []
    cursor = document.find(text)
    while not cursor.isNull():
        matched_cursors.append(QTextCursor(cursor))
        cursor = document.find(text, cursor)

    highlight_format = QTextCharFormat()
    highlight_format.setBackground(themed_qcolor('#e3b341'))
    highlight_format.setForeground(themed_text_qcolor('#000000', '#e3b341'))

    selections: list[Any] = []
    for match_cursor in matched_cursors[:_MAX_HIGHLIGHT_SELECTIONS]:
        selection = cast('Any', QTextEdit.ExtraSelection())
        selection.cursor = match_cursor
        selection.format = highlight_format
        selections.append(selection)
    viewer.setExtraSelections(selections)
    return matched_cursors
