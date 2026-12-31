"""Database settings panel, stats, and column-sizing mixin for the UserIP Databases Manager dialog."""

import html
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast, override

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.constants.local import USERIP_DATABASES_DIR_PATH
from session_sniffer.constants.standalone import MAX_SUSPEND_DURATION_SECONDS
from session_sniffer.guis._combo_rule_editor import (
    populate_suspend_mode_combo,
    populate_voice_combo,
    read_duration_widgets_helper,
    read_voice_combo_helper,
    retranslate_suspend_mode_combo,
    retranslate_voice_combo,
    set_duration_widgets_helper,
    set_voice_combo_helper,
)
from session_sniffer.guis._crashing_qthread import CrashingQThread
from session_sniffer.guis.color_picker_dialog import ColorPickerButton
from session_sniffer.guis.live_language import set_i18n_colon_label
from session_sniffer.guis.logs_manager._helpers import human_readable_timestamp
from session_sniffer.guis.stylesheets import (
    SETTINGS_SEPARATOR_STYLESHEET,
    USERIP_SETTINGS_CONTAINER_STYLESHEET,
    userip_settings_body_stylesheet,
    userip_settings_toggle_stylesheet,
)
from session_sniffer.guis.table_column_resizing import (
    TableColumnLayoutController,
    adjust_last_visible_column_to_viewport,
)
from session_sniffer.guis.theming import get_themed_icon, themed_qss
from session_sniffer.guis.userip_conflict_resolver import apply_resolve_conflicts_button_state, count_userip_resolver_issues
from session_sniffer.guis.userip_manager_helpers import (
    DATABASE_COLUMN,
    ENTRY_TABLE_HEADERS,
    NEW_DATABASE_SETTINGS,
    human_readable_size,
)
from session_sniffer.guis.utils import scale_by_ui
from session_sniffer.guis.window_layout import clear_table_layout
from session_sniffer.i18n import tr
from session_sniffer.models.userip_settings_model import DEFAULT_USERIP_FILES_SETTINGS, UserIPSettingsModel
from session_sniffer.player.userip_loader import get_cached_userip_database_settings, get_userip_database_snapshot
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings import Settings
from session_sniffer.text_utils import DEFAULT_MANUAL_SUSPEND_DURATION_SECONDS

if TYPE_CHECKING:
    from pathlib import Path
    from typing import Any, ClassVar

    from PySide6.QtGui import QStandardItemModel
    from PySide6.QtWidgets import QTreeView

    from session_sniffer.guis.userip_manager_helpers import EntriesSortProxy

_DEFAULT_ENTRY_COLUMN_WIDTHS: dict[str, int] = {
    '#': 50,
    'Username': 180,
    'IP': 120,
    'Range': 180,
    'Database': 160,
    'Notes': 180,
    'Source': 85,
    'Detections': 85,
    'Added': 145,
    'Updated': 145,
    'First Seen': 145,
    'Last Seen': 145,
}


def load_userip_database_settings(path: Path) -> UserIPSettingsModel:
    """Return only the validated `UserIPSettingsModel` for *path* without parsing its entries list."""
    default_settings = DEFAULT_USERIP_FILES_SETTINGS.get(path.name) if path.parent == USERIP_DATABASES_DIR_PATH else None
    fallback_settings = (default_settings or NEW_DATABASE_SETTINGS).model_copy()
    if not path.is_file():
        return fallback_settings
    if (cached_settings := get_cached_userip_database_settings(path)) is not None:
        return cached_settings
    try:
        raw_data: object = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return fallback_settings
    if not isinstance(raw_data, dict):
        return fallback_settings
    raw_settings_obj: object = cast('dict[str, Any]', raw_data).get('settings')
    return UserIPSettingsModel.validate_settings(cast('dict[str, Any]', raw_settings_obj))[0] if isinstance(raw_settings_obj, dict) else fallback_settings


class _UserIPStatsWorker(CrashingQThread):
    """Background worker that scans UserIP databases and resolver issue counts off the GUI thread."""

    stats_ready: Signal = Signal(object)

    def __init__(self) -> None:
        super().__init__(name='UserIPStatsRefresh')

    @override
    def _run(self) -> None:
        USERIP_DATABASES_DIR_PATH.mkdir(parents=True, exist_ok=True)
        snapshot = get_userip_database_snapshot(allow_refresh=True)
        if self.isInterruptionRequested():
            return
        total_files, total_entries = 0, 0
        unique_ips, unique_usernames = set[str](), set[str]()
        for _json_path, entries in snapshot.iter_databases():
            if self.isInterruptionRequested():
                return
            total_files += 1
            for entry in entries:
                total_entries += 1
                unique_ips.add(entry.ip)
                unique_usernames.add(entry.username.casefold())
        if self.isInterruptionRequested():
            return
        conflicts_n, split_n = count_userip_resolver_issues(snapshot=snapshot)
        if not self.isInterruptionRequested():
            self.stats_ready.emit((total_files, total_entries, len(unique_usernames), len(unique_ips), conflicts_n, split_n))


class SettingsPanelMixin(QDialog):
    """Mixin that builds and manages the database settings panel, status/stats labels, and table column widths."""

    # -- Attribute stubs for type checkers --
    _settings_loading: bool
    _settings_container: QFrame
    _settings_toggle: QPushButton
    _settings_content: QWidget
    _settings_body: QWidget
    _setting_enabled: QCheckBox
    _setting_color: ColorPickerButton
    _setting_log: QCheckBox
    _setting_notifications: QCheckBox
    _setting_voice: QComboBox
    _setting_suspend_mode: QComboBox
    _setting_suspend_custom: QSpinBox
    _status_label: QLabel
    _file_info_label: QLabel
    _stats_label: QLabel
    _resolve_conflicts_button: QPushButton
    _model: QStandardItemModel
    _proxy: EntriesSortProxy
    _entries_table: QTreeView
    _global_search_active: bool
    _column_layout: TableColumnLayoutController
    _stats_refresh_generation: int = 0
    _stats_worker: _UserIPStatsWorker | None = None
    _cached_stats: tuple[int, int, int, int, int, int] | None = None
    _closed: bool = False

    if TYPE_CHECKING:
        _cached_column_widths: ClassVar[dict[str, int] | None]
        _cached_column_order: ClassVar[list[str] | None]
        _cached_settings_panel_expanded: ClassVar[bool]

        def _mark_settings_dirty(self) -> None: ...

    @staticmethod
    def _is_protection_supported() -> bool:
        """Return whether UserIP protection actions are currently supported."""
        return Settings.is_gta5_feature_set() and CaptureState.is_local_capture()

    def _refresh_protection_visibility(self) -> None:
        """Refresh protection section visibility for current runtime capture mode."""
        self._protection_section.setVisible(self._is_protection_supported())

    def build_settings_panel(self, parent_layout: QVBoxLayout) -> None:
        """Construct the collapsible database settings panel and add it to the layout."""
        self._settings_container = QFrame()
        self._settings_container.setObjectName('SettingsContainer')
        self._settings_container.setStyleSheet(USERIP_SETTINGS_CONTAINER_STYLESHEET)
        self._settings_container.setVisible(False)

        group_outer = QVBoxLayout(self._settings_container)
        group_outer.setContentsMargins(scale_by_ui(8), scale_by_ui(4), scale_by_ui(8), scale_by_ui(8))
        group_outer.setSpacing(0)

        self._settings_toggle = QPushButton(get_themed_icon('chevron-right.svg'), f" {tr('Database Settings')}")
        self._settings_toggle.setAutoDefault(False)
        self._settings_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self._settings_toggle.setStyleSheet(userip_settings_toggle_stylesheet(scale_by_ui))
        self._settings_toggle.clicked.connect(self._on_settings_toggle_clicked)
        group_outer.addWidget(self._settings_toggle)

        self._settings_content = QWidget()
        self._settings_content.setStyleSheet(userip_settings_body_stylesheet(scale_by_ui))
        self._settings_content.setVisible(False)
        content = QVBoxLayout(self._settings_content)
        content.setContentsMargins(scale_by_ui(4), scale_by_ui(8), scale_by_ui(4), 0)
        content.setSpacing(scale_by_ui(8))

        # ── Row 1: Enabled only ──
        row1 = QHBoxLayout()
        row1.setSpacing(scale_by_ui(14))
        row1.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        self._setting_enabled = QCheckBox(tr('Enabled'))
        self._setting_enabled.setToolTip(tr('Whether this database is active for detection'))
        self._setting_enabled.toggled.connect(self._on_enabled_changed)
        row1.addWidget(self._setting_enabled)

        row1.addStretch()
        content.addLayout(row1)

        # ── Body: hidden when Enabled is unchecked ──
        self._settings_body = QWidget()
        body_layout = QVBoxLayout(self._settings_body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(scale_by_ui(8))

        # ── Color · Log · Notifications ──
        row_cln = QHBoxLayout()
        row_cln.setSpacing(scale_by_ui(12))
        row_cln.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        color_lbl = QLabel()
        set_i18n_colon_label(color_lbl, 'Color')
        row_cln.addWidget(color_lbl)

        self._setting_color = ColorPickerButton(self)
        self._setting_color.setObjectName('DatabaseColorButton')
        self._setting_color.setToolTip(tr('Click to choose a display color for entries from this database'))
        self._setting_color.color_changed.connect(self._on_setting_changed)
        row_cln.addWidget(self._setting_color)

        self._setting_log = QCheckBox(tr('Log'))
        self._setting_log.setToolTip(tr('Log connections from IPs in this database'))
        self._setting_log.toggled.connect(self._on_setting_changed)
        row_cln.addWidget(self._setting_log)

        self._setting_notifications = QCheckBox(tr('Notifications'))
        self._setting_notifications.setToolTip(tr('Show popup notifications when IPs from this database connect'))
        self._setting_notifications.toggled.connect(self._on_setting_changed)
        row_cln.addWidget(self._setting_notifications)

        voice_lbl = QLabel()
        set_i18n_colon_label(voice_lbl, 'Voice')
        row_cln.addWidget(voice_lbl)

        self._setting_voice = QComboBox()
        self._setting_voice.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        populate_voice_combo(self._setting_voice)
        self._setting_voice.setToolTip(tr('Text-to-speech voice for notifications'))
        self._setting_voice.setMinimumWidth(scale_by_ui(110))
        self._setting_voice.currentIndexChanged.connect(self._on_setting_changed)
        row_cln.addWidget(self._setting_voice)

        row_cln.addStretch()
        body_layout.addLayout(row_cln)

        # ── Protection section (hidden for neighbour interface / console scanning) ──
        self._protection_section = QWidget()
        protection_section_layout = QVBoxLayout(self._protection_section)
        protection_section_layout.setContentsMargins(0, 0, 0, 0)
        protection_section_layout.setSpacing(scale_by_ui(8))

        # ── Separator ──
        separator = QFrame()
        separator.setFrameShape(QFrame.Shape.HLine)
        separator.setFixedHeight(1)
        separator.setStyleSheet(SETTINGS_SEPARATOR_STYLESHEET)
        protection_section_layout.addWidget(separator)

        suspend_row = QHBoxLayout()
        suspend_row.setSpacing(scale_by_ui(8))
        suspend_row.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        suspend_lbl = QLabel()
        set_i18n_colon_label(suspend_lbl, 'Suspend Mode')
        suspend_row.addWidget(suspend_lbl)
        self._setting_suspend_mode = QComboBox()
        self._setting_suspend_mode.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        populate_suspend_mode_combo(self._setting_suspend_mode)
        self._setting_suspend_mode.currentIndexChanged.connect(self._on_suspend_mode_changed)
        suspend_row.addWidget(self._setting_suspend_mode)
        self._setting_suspend_custom = QSpinBox()
        self._setting_suspend_custom.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._setting_suspend_custom.setRange(1, MAX_SUSPEND_DURATION_SECONDS)
        self._setting_suspend_custom.setValue(DEFAULT_MANUAL_SUSPEND_DURATION_SECONDS)
        self._setting_suspend_custom.setSuffix(f" {tr('seconds')}")
        self._setting_suspend_custom.setToolTip(tr('Fixed suspend duration in seconds'))
        self._setting_suspend_custom.setVisible(False)
        self._setting_suspend_custom.valueChanged.connect(self._on_setting_changed)
        suspend_row.addWidget(self._setting_suspend_custom)
        suspend_row.addStretch()
        protection_section_layout.addLayout(suspend_row)

        body_layout.addWidget(self._protection_section)
        content.addWidget(self._settings_body)

        group_outer.addWidget(self._settings_content)
        parent_layout.addWidget(self._settings_container)

        self._settings_loading = False

    def retranslate_settings_panel(self) -> None:
        """Update all localized strings in the database settings panel."""
        self._settings_toggle.setText(f" {tr('Database Settings')}")
        self._setting_enabled.setText(tr('Enabled'))
        self._setting_enabled.setToolTip(tr('Whether this database is active for detection'))
        self._setting_color.setToolTip(tr('Click to choose a display color for entries from this database'))
        self._setting_log.setText(tr('Log'))
        self._setting_log.setToolTip(tr('Log connections from IPs in this database'))
        self._setting_notifications.setText(tr('Notifications'))
        self._setting_notifications.setToolTip(tr('Show popup notifications when IPs from this database connect'))
        retranslate_voice_combo(self._setting_voice)
        self._setting_voice.setToolTip(tr('Text-to-speech voice for notifications'))
        retranslate_suspend_mode_combo(self._setting_suspend_mode)
        self._setting_suspend_custom.setSuffix(f" {tr('seconds')}")
        self._setting_suspend_custom.setToolTip(tr('Fixed suspend duration in seconds'))

    # ------------------------------------------------------------------
    # Populate / read
    # ------------------------------------------------------------------

    def populate_settings_widgets(self, settings: UserIPSettingsModel) -> None:
        """Populate settings widgets from a `UserIPSettingsModel`, suppressing dirty signals."""
        self._settings_loading = True

        self._setting_enabled.setChecked(settings.ENABLED)
        self._setting_color.set_color(settings.COLOR)
        self._setting_log.setChecked(settings.LOG)
        self._setting_notifications.setChecked(settings.NOTIFICATIONS)

        set_voice_combo_helper(self._setting_voice, value=settings.VOICE_NOTIFICATIONS)
        set_duration_widgets_helper(
            self._setting_suspend_mode,
            self._setting_suspend_custom,
            settings.PROTECTION_SUSPEND_PROCESS_MODE if settings.PROTECTION else 'Disabled',
        )

        self._update_enabled_body_visible()

        self._refresh_protection_visibility()

        self._settings_loading = False

    def read_settings_from_widgets(self) -> UserIPSettingsModel:
        """Read current widget values and return a `UserIPSettingsModel` for serialization."""
        voice_notifications = read_voice_combo_helper(self._setting_voice)
        protection_enabled = self._setting_suspend_mode.currentData() not in ('Disabled', None)
        suspend_mode = read_duration_widgets_helper(self._setting_suspend_mode, self._setting_suspend_custom) if protection_enabled else 'Auto'

        return UserIPSettingsModel(
            ENABLED=self._setting_enabled.isChecked(),
            COLOR=self._setting_color.color(),
            LOG=self._setting_log.isChecked(),
            NOTIFICATIONS=self._setting_notifications.isChecked(),
            VOICE_NOTIFICATIONS=voice_notifications,
            PROTECTION=protection_enabled,
            PROTECTION_SUSPEND_PROCESS_MODE=suspend_mode,
        )

    # ------------------------------------------------------------------
    # Signals
    # ------------------------------------------------------------------

    def _on_setting_changed(self) -> None:
        """Mark database as dirty when any setting widget changes."""
        if not self._settings_loading:
            self._mark_settings_dirty()

    def _on_enabled_changed(self) -> None:
        """Show/hide all settings below Enabled based on the checkbox state."""
        self._update_enabled_body_visible()
        self._on_setting_changed()

    def _on_suspend_mode_changed(self, _index: int | None = None) -> None:
        """Show/hide the custom duration spin box based on suspend mode selection."""
        is_manual = self._setting_suspend_mode.currentData() == 'Manual'
        if is_manual and self._setting_suspend_custom.value() <= 0:
            self._setting_suspend_custom.setValue(DEFAULT_MANUAL_SUSPEND_DURATION_SECONDS)
        self._setting_suspend_custom.setVisible(is_manual)
        self._on_setting_changed()

    def _update_enabled_body_visible(self) -> None:
        """Show/hide all settings below Enabled based on the checkbox state."""
        self._settings_body.setVisible(self._setting_enabled.isChecked())

    def is_settings_panel_expanded(self) -> bool:
        """Return whether the collapsible Database Settings drawer is currently expanded."""
        return not self._settings_content.isHidden()

    def set_settings_panel_expanded(self, *, expanded: bool) -> None:
        """Set the collapsible Database Settings drawer visibility and chevron indicator."""
        self._settings_content.setVisible(expanded)
        self._settings_toggle.setIcon(get_themed_icon('chevron-down.svg' if expanded else 'chevron-right.svg'))

    @classmethod
    def _set_cached_settings_panel_expanded(cls, *, expanded: bool) -> None:
        """Update the session-cached Database Settings drawer state on the concrete manager class."""
        cls._cached_settings_panel_expanded = expanded

    def _on_settings_toggle_clicked(self) -> None:
        """Toggle the settings content visibility and update the arrow indicator."""
        expanded = not self.is_settings_panel_expanded()
        self.set_settings_panel_expanded(expanded=expanded)
        self._set_cached_settings_panel_expanded(expanded=expanded)

    # ------------------------------------------------------------------
    # Status, file info, stats & column sizing
    # ------------------------------------------------------------------

    def _set_status(self, text: str) -> None:
        """Update the status label at the bottom of the right panel."""
        self._status_label.setText(themed_qss(f'<i style="color:#50c878;">{html.escape(text)}</i>'))

    def _update_entry_counts(self) -> None:
        """Update the status label with visible/total entry counts."""
        total = self._model.rowCount()
        visible = self._proxy.rowCount()

        # In global search without filters, the total table rows match the global stats block exactly
        if self._global_search_active and visible == total:
            self._status_label.setText(themed_qss(f'<span style="color:#a0b0c0;"><i>{html.escape(tr("Showing all databases"))}</i></span>'))
            return

        text = f'<span style="color:#8a9bad;">{html.escape(tr("Table Entries:"))}</span> <b style="color:#e0e0e0;">{total}</b>'
        if visible != total:
            text += f'<br><span style="color:#8a9bad;">{html.escape(tr("Visible (Filtered):"))}</span> <b style="color:#6db3f2;">{visible}</b>'

        self._status_label.setText(themed_qss(text))

    def _update_file_info(self, path: Path | None) -> None:
        """Update the file metadata label for the given database file."""
        if path is None or not path.is_file():
            self._file_info_label.setText(themed_qss(f'<span style="color:#607080;"><i>{html.escape(tr("No database selected"))}</i></span>'))
            return
        stat = path.stat()
        size = human_readable_size(stat.st_size)
        modified = datetime.fromtimestamp(stat.st_mtime, tz=UTC).astimezone()

        self._file_info_label.setText(
            themed_qss(
                f'<span style="color:#8a9bad;">{html.escape(tr("File:"))}</span> <b style="color:#6db3f2;">{html.escape(path.name)}</b><br>'
                f'<span style="color:#8a9bad;">{html.escape(tr("Size:"))}</span> <b style="color:#e0e0e0;">{html.escape(size)}</b><br>'
                f'<span style="color:#8a9bad;">{html.escape(tr("Modified:"))}</span> <span style="color:#a0b0c0;">{html.escape(human_readable_timestamp(modified))}</span>',
            ),
        )

    def _render_stats_labels(self, stats: tuple[int, int, int, int, int, int] | None) -> None:
        """Render the database statistics summary and Resolve Conflicts button from *stats* (or placeholders)."""
        if stats is None:
            placeholder = '\u2014'
            parts = (
                f'<span style="color:#8a9bad;">{html.escape(tr("Databases:"))}</span> <b style="color:#e0e0e0;">{placeholder}</b>',
                f'<span style="color:#8a9bad;">{html.escape(tr("Entries:"))}</span> <b style="color:#e0e0e0;">{placeholder}</b>',
                f'<span style="color:#8a9bad;">{html.escape(tr("Unique Users:"))}</span> <b style="color:#e0e0e0;">{placeholder}</b>',
                f'<span style="color:#8a9bad;">{html.escape(tr("Unique IPs:"))}</span> <b style="color:#e0e0e0;">{placeholder}</b>',
            )
            self._stats_label.setText(themed_qss('<br>'.join(parts)))
            apply_resolve_conflicts_button_state(self._resolve_conflicts_button, 0, 0)
            return

        total_files, total_entries, unique_users_count, unique_ips_count, conflicts_n, split_n = stats
        parts = (
            f'<span style="color:#8a9bad;">{html.escape(tr("Databases:"))}</span> <b style="color:#e0e0e0;">{total_files}</b>',
            f'<span style="color:#8a9bad;">{html.escape(tr("Entries:"))}</span> <b style="color:#e0e0e0;">{total_entries}</b>',
            f'<span style="color:#8a9bad;">{html.escape(tr("Unique Users:"))}</span> <b style="color:#e0e0e0;">{unique_users_count}</b>',
            f'<span style="color:#8a9bad;">{html.escape(tr("Unique IPs:"))}</span> <b style="color:#e0e0e0;">{unique_ips_count}</b>',
        )
        self._stats_label.setText(themed_qss('<br>'.join(parts)))
        apply_resolve_conflicts_button_state(self._resolve_conflicts_button, conflicts_n, split_n)

    def _retranslate_stats(self) -> None:
        """Re-render cached statistics labels in the active language without re-scanning databases."""
        self._render_stats_labels(self._cached_stats)

    def _cancel_stats_worker(self) -> None:
        """Cancel any in-flight background statistics worker without blocking dialog close."""
        self._stats_refresh_generation += 1
        if self._stats_worker is not None and self._stats_worker.isRunning():
            self._stats_worker.cancel(0)
        self._stats_worker = None

    def _refresh_stats(self) -> None:
        """Asynchronously scan all UserIP databases off the GUI thread and update the stats summary label."""
        if self._closed or not isValid(self):
            return
        if self._cached_stats is None:
            self._render_stats_labels(None)
        self._stats_refresh_generation += 1
        generation = self._stats_refresh_generation
        if self._stats_worker is not None and self._stats_worker.isRunning():
            self._stats_worker.requestInterruption()

        worker = _UserIPStatsWorker()

        def _on_stats_ready(raw_stats: object) -> None:
            if self._closed or not isValid(self) or generation != self._stats_refresh_generation:
                return
            self._stats_worker = None
            stats = cast('tuple[int, int, int, int, int, int]', raw_stats)
            self._cached_stats = stats
            self._render_stats_labels(stats)

        worker.stats_ready.connect(_on_stats_ready)
        self._stats_worker = worker
        worker.start()

    @staticmethod
    def _default_entry_column_widths() -> dict[str, int]:
        """Return default unscaled widths for entries table columns."""
        return _DEFAULT_ENTRY_COLUMN_WIDTHS

    def _adjust_username_column_width(self) -> None:
        """Adjust the last visible column width so the entries table fits the viewport without trailing blank space."""
        with self._column_layout.programmatic_resize():
            adjust_last_visible_column_to_viewport(
                self._entries_table,
                min_column_widths=_DEFAULT_ENTRY_COLUMN_WIDTHS,
                custom_widths=self._column_layout.custom_widths,
                preserve_custom_widths=self._column_layout.custom_widths is not None,
            )

    def _on_database_column_visibility_changed(self, *, visible: bool) -> None:
        """Adjust widths when toggling the Database column without discarding custom widths."""
        if self._column_layout.custom_widths is None:
            self._apply_default_column_widths()
            return
        if visible:
            with self._column_layout.programmatic_resize():
                saved_width = self._column_layout.custom_widths.get('Database')
                target_width = saved_width if saved_width is not None and saved_width > 0 else scale_by_ui(_DEFAULT_ENTRY_COLUMN_WIDTHS['Database'])
                self._entries_table.setColumnWidth(DATABASE_COLUMN, target_width)
        self._adjust_username_column_width()

    @classmethod
    def _clear_cached_column_widths(cls) -> None:
        """Clear the session-cached column widths on the concrete manager class."""
        cls._cached_column_widths = None

    @classmethod
    def _clear_cached_column_order(cls) -> None:
        """Clear the session-cached column order on the concrete manager class."""
        cls._cached_column_order = None

    def _apply_default_column_widths(self) -> None:
        """Apply default scaled column widths without altering caches or persisted GUI state."""
        with self._column_layout.programmatic_resize():
            header = self._entries_table.header()
            if not header:
                return
            header.setStretchLastSection(False)
            for column, header_label in enumerate(ENTRY_TABLE_HEADERS):
                header.setSectionResizeMode(column, QHeaderView.ResizeMode.Interactive)
                self._entries_table.setColumnWidth(column, scale_by_ui(_DEFAULT_ENTRY_COLUMN_WIDTHS[header_label]))
            self._adjust_username_column_width()

    def _reset_column_sizes(self) -> None:
        """Reset column widths back to their initial default layout."""
        self._column_layout.custom_widths = None
        self._clear_cached_column_widths()
        self._apply_default_column_widths()
        clear_table_layout('userip_manager', reset_widths=True)

    def _reset_column_order(self) -> None:
        """Reset column visual order back to the initial default layout."""
        self._column_layout.reset_column_order()
        self._clear_cached_column_order()
        self._adjust_username_column_width()
        clear_table_layout('userip_manager', reset_order=True)
