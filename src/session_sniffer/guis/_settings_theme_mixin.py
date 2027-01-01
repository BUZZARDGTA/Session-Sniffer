"""Themes tab, preview gallery cards, and Theme Manager integration mixin for `SettingsDialog`."""

from pathlib import Path
from typing import TYPE_CHECKING, Final, cast, override

from PySide6.QtCore import QSignalBlocker, Qt, Signal
from PySide6.QtGui import QAction, QCloseEvent, QColor, QIcon, QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.background.events import gui_closed__event
from session_sniffer.capture.arp_spoofing import ArpSpoofingController
from session_sniffer.constants.standalone import TITLE
from session_sniffer.error_messages import format_invalid_datetime_columns_settings_message
from session_sniffer.guis._christmas_snowfall import apply_runtime_christmas_snowfall
from session_sniffer.guis._crashing_qthread import CrashingQThread
from session_sniffer.guis._dialog_mixins import UnsavedChangesMixin, equalize_button_sizes
from session_sniffer.guis._settings_widget_builders import combo_canonical_value, format_setting_tooltip, set_combo_by_canonical
from session_sniffer.guis._theme_manager_io import sync_persisted_theme_after_delete, sync_persisted_theme_after_rename
from session_sniffer.guis._theme_preview_card import ThemePreviewCard
from session_sniffer.guis.live_language import apply_runtime_language, set_i18n_colon_label, set_live_follow_system_language_provider
from session_sniffer.guis.live_theme import (
    PreparedTheme,
    apply_prepared_runtime_theme,
    apply_runtime_theme,
    prepare_theme_assets,
    prime_current_theme_icon_tags,
    register_post_theme_refresh,
    resolve_effective_theme,
    resolve_theme_by_name,
    set_live_follow_system_provider,
)
from session_sniffer.guis.loading_overlay import LoadingOverlay, loading_overlay_scope, pump_active_loading_overlays
from session_sniffer.guis.secret_line_edit import SecretLineEdit
from session_sniffer.guis.stylesheets import COMPACT_BUTTON_STYLESHEET, DIALOG_PRIMARY_BUTTON_STYLESHEET, INTERFACE_INFO_CARD_STYLESHEET, INTERFACE_INFO_VALUE_LABEL_STYLESHEET
from session_sniffer.guis.theming import (
    BUILTIN_THEMES,
    DEFAULT_THEME_NAME,
    ICONS_DIR_PATH,
    Theme,
    detect_system_theme_name,
    get_active_theme,
    load_themes_file,
    stage_theme_transform_and_icons,
    themed_qss,
    themed_text_qcolor,
)
from session_sniffer.guis.utils import animate_button_feedback, get_ui_scale, render_svg_icon_from_resource, scale_by_ui
from session_sniffer.guis.window_layout import apply_maximize_on_show, reset_all_saved_layouts, save_window_layout, should_save_window_layout
from session_sniffer.i18n import SUPPORTED_LANGUAGES, detect_system_language, get_active_language, normalize_language_code, resolve_effective_language, tr
from session_sniffer.models import GUIState
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings import SETTING_METADATA, SettingType
from session_sniffer.settings.settings import Settings
from session_sniffer.text_utils import format_triple_quoted_text
from session_sniffer.utils_exceptions import InvalidFileError
lazy from session_sniffer.guis.theme_manager_dialog import ThemeManagerDialog

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from PySide6.QtWidgets import QTabWidget

    from session_sniffer.guis._settings_runtime import SettingValue
    from session_sniffer.guis._settings_webserver_widgets import WebServerSettingsSection
    from session_sniffer.models.themes import ThemesFile

_PREVIEW_GRID_COLUMNS: Final = 3


def _clear_grid_layout(grid: QGridLayout) -> None:
    while (item := grid.takeAt(0)) is not None:
        if (widget := item.widget()) is not None:
            widget.hide()
            widget.setParent(None)
            widget.deleteLater()


class _ThemePrepWorker(CrashingQThread):
    """Background worker preparing SVG icons, `ThemeTransform`, and global QSS for a target theme."""

    prepared_ready: Signal = Signal(object, int)

    def __init__(self, theme: Theme, ui_scale: float, generation: int) -> None:
        super().__init__(name='LiveThemePrep')
        self._theme = theme
        self._ui_scale = ui_scale
        self._generation = generation

    @override
    def _run(self) -> None:
        prepared = prepare_theme_assets(self._theme, self._ui_scale)
        if not self.isInterruptionRequested():
            self.prepared_ready.emit(prepared, self._generation)


class SettingsDialogThemeMixin(UnsavedChangesMixin, QDialog):
    """Themes tab, interface card, language toggle, and import/export helpers for `SettingsDialog`.

    Expects these attributes on the concrete class (set in `__init__`):
        `_widgets`, `_labels`, `_old_values`, `_initial_values`, `_loading_settings`, `_saved`,
        `_restart_notice_banner`, `_restart_notice_label`, `_interface_name_label`,
        `_arp_spoofing_label`, `_ip_address_label`, `_mac_address_label`,
        `_manual_gui_language`, `_on_change_interface`
    """

    _widgets: dict[str, QWidget]
    _labels: dict[str, QLabel]
    _tabs: QTabWidget
    _game_tab_index: int
    _button_row: QHBoxLayout
    _webserver_section: WebServerSettingsSection
    _shortcut_group_boxes: list[QGroupBox]
    _old_values: dict[str, SettingValue]
    _initial_values: dict[str, SettingValue]
    _pending_values: dict[str, SettingValue]

    if TYPE_CHECKING:
        def _current_feature_set(self) -> str: ...
        def _update_high_rate_monitor_mode_state(self) -> None: ...
        def _refresh_looky_language(self) -> None: ...
    _loading_settings: bool
    _saved: bool
    _restart_notice_banner: QFrame
    _restart_notice_label: QLabel
    _interface_name_label: QLabel | None
    _arp_spoofing_label: QLabel | None
    _ip_address_label: QLabel | None
    _mac_address_label: QLabel | None
    _manual_gui_language: str
    _on_change_interface: Callable[[], None]

    def __init__(self, parent: QWidget | None = None) -> None:
        """Initialize theme state, async switch state, and preview gallery containers."""
        super().__init__(parent)
        self._cached_themes_file: ThemesFile | None = None
        self._theme_preview_cards: list[ThemePreviewCard] = []
        self._builtin_preview_grid: QGridLayout | None = None
        self._custom_themes_group: QGroupBox | None = None
        self._custom_preview_grid: QGridLayout | None = None
        self._theme_prep_worker: _ThemePrepWorker | None = None
        self._theme_prep_generation = 0
        self._staged_theme_icons_dirty = False
        self._theme_loading_overlay: LoadingOverlay | None = None
        self._pending_live_theme: Theme | None = None
        self._layout_saved = False
        self._saving_settings = False
        self._saving_during_shutdown = False
        self._reset_layout_button: QPushButton | None = None
        set_live_follow_system_provider(self, self._is_follow_system_checked)
        set_live_follow_system_language_provider(self, self._is_follow_system_language_checked)

    def _set_enum(self, widget: QWidget, value: SettingValue) -> None:
        raise NotImplementedError

    def _has_unsaved_restart_changes(self) -> bool:
        raise NotImplementedError

    def _populate_widgets(self, getter: Callable[[str], SettingValue]) -> None:
        raise NotImplementedError

    def refresh_process_list(self) -> None:
        """Refresh the Target Process selector list asynchronously off the GUI thread."""
        raise NotImplementedError

    def _close_theme_overlay(self) -> None:
        if self._theme_loading_overlay is not None:
            self._theme_loading_overlay.close_overlay()
            self._theme_loading_overlay = None

    def _restore_staged_theme_icons_if_dirty(self, *, restore: bool = True) -> None:
        if self._staged_theme_icons_dirty:
            self._staged_theme_icons_dirty = False
            if restore and not gui_closed__event.is_set():
                stage_theme_transform_and_icons(get_active_theme())

    def cancel_pending_live_theme_switch(self, *, restore_active_icons: bool = True) -> None:
        """Cancel any in-flight background theme preparation and dismiss its loading overlay."""
        self._theme_prep_generation += 1
        self._pending_live_theme = None
        if self._theme_prep_worker is not None:
            self._theme_prep_worker.cancel(2000)
            self._theme_prep_worker = None
        self._close_theme_overlay()
        self._restore_staged_theme_icons_if_dirty(restore=restore_active_icons)

    def _revert_live_language_to_persisted(self) -> None:
        """Restore the active runtime language to the persisted effective language when changes are discarded."""
        persisted_language = resolve_effective_language(language=Settings.gui_language, follow_system=Settings.gui_language_follow_system)
        if persisted_language != get_active_language():
            apply_runtime_language(persisted_language, wake_renderer=True)

    def _revert_live_theme_to_persisted(self) -> None:
        """Restore the active runtime theme to the persisted effective theme when changes are discarded."""
        persisted_theme = resolve_effective_theme()
        active_theme = get_active_theme()
        already_active = persisted_theme == active_theme
        self.cancel_pending_live_theme_switch(restore_active_icons=persisted_theme.colors == active_theme.colors)
        if already_active:
            return
        if isValid(self) and self.isVisible():
            with loading_overlay_scope(self, tr('Restoring Theme…'), tr('Reverting to "{name}"…', name=persisted_theme.name)):
                apply_runtime_theme(persisted_theme)
        else:
            apply_runtime_theme(persisted_theme)

    def _revert_live_previews_to_persisted(self) -> None:
        self._revert_live_language_to_persisted()
        self._revert_live_theme_to_persisted()
        self._revert_live_christmas_snowfall_to_persisted()

    def _cancel_background_workers(self) -> None:
        """Hook overridden by `SettingsDialog` to cancel in-flight tab background workers on close."""

    def _apply_selected_christmas_snowfall_live(self, *_args: object) -> None:
        """Preview the selected Christmas snowfall mode live on the main window top bar."""
        if self._loading_settings:
            return
        combo = self._widgets.get('gui_christmas_snowfall')
        if isinstance(combo, QComboBox):
            apply_runtime_christmas_snowfall(combo_canonical_value(combo))
            return
        pending_mode = self._pending_values.get('gui_christmas_snowfall')
        if isinstance(pending_mode, str) and pending_mode:
            apply_runtime_christmas_snowfall(pending_mode)

    def _apply_live_appearance_previews(self) -> None:
        """Apply live theme, seasonal snowfall, and language previews after bulk widget repopulation."""
        self._apply_selected_theme_live()
        self._apply_selected_christmas_snowfall_live()
        self._apply_selected_language_live()

    def _revert_live_christmas_snowfall_to_persisted(self) -> None:
        """Restore the runtime Christmas snowfall mode to the persisted setting when changes are discarded."""
        apply_runtime_christmas_snowfall(None)

    def _save_dialog_layout_once(self) -> None:
        if not self._layout_saved:
            self._layout_saved = True
            if isValid(self) and should_save_window_layout(self):
                gui_state = GUIState.load()
                if (win_state := save_window_layout(self, 'settings_dialog', gui_state=gui_state)) is not None:
                    if self._tabs.currentIndex() >= 0 and isinstance(category := self._tabs.currentWidget().property('category'), str) and category:
                        win_state.active_tab_key = category
                    gui_state.save()

    @override
    def showEvent(self, event: QShowEvent) -> None:
        """Apply deferred maximization when the settings dialog is shown."""
        super().showEvent(event)
        apply_maximize_on_show(self)

    @override
    def done(self, result: int) -> None:
        """Revert any unsaved live-previewed language and theme when rejected, and persist window geometry."""
        self._cancel_background_workers()
        self._save_dialog_layout_once()
        if result == QDialog.DialogCode.Rejected and not gui_closed__event.is_set():
            self._revert_live_previews_to_persisted()
        else:
            self.cancel_pending_live_theme_switch()
        super().done(result)

    def _begin_saving(self) -> bool:
        """Mark a save in progress and return whether app shutdown was already underway."""
        self._saving_settings = True
        self._saving_during_shutdown = gui_closed__event.is_set()
        return self._saving_during_shutdown

    def _end_saving(self) -> None:
        """Clear in-progress save tracking flags."""
        self._saving_settings = False
        self._saving_during_shutdown = False

    def _can_continue_saving(self) -> bool:
        """Return `True` when this dialog is still valid and not interrupted by an external shutdown."""
        return isValid(self) and (self._saving_during_shutdown or not gui_closed__event.is_set())

    def _can_accept_after_save(self) -> bool:
        """Return `True` when this dialog is still valid and the application is not shutting down."""
        return isValid(self) and not gui_closed__event.is_set()

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        """Revert any unsaved live-previewed language and theme on discard and persist window geometry."""
        if self._saving_settings:
            if self._saving_during_shutdown or not gui_closed__event.is_set():
                event.ignore()
                return
            event.accept()
        else:
            super().closeEvent(event)
        if event.isAccepted():
            self._cancel_background_workers()
            self._save_dialog_layout_once()
            if not self._saved and not gui_closed__event.is_set():
                self._revert_live_previews_to_persisted()
            elif gui_closed__event.is_set():
                self.cancel_pending_live_theme_switch()

    def _update_restart_notice(self, *_args: object) -> None:
        """Update visibility of the packet capture restart notice banner."""
        if self._loading_settings:
            return
        needs_capture_restart = self._has_unsaved_restart_changes()
        if needs_capture_restart:
            self._restart_notice_label.setText(tr('Saving changes will restart packet capture.'))
            self._restart_notice_banner.setToolTip(tr('One or more modified settings require a capture restart upon saving.'))
        self._restart_notice_banner.setVisible(needs_capture_restart)

    def _is_follow_system_checked(self) -> bool:
        follow_cb = self._widgets.get('gui_theme_follow_system')
        if isinstance(follow_cb, QCheckBox):
            return follow_cb.isChecked()
        pending_follow = self._pending_values.get('gui_theme_follow_system')
        return bool(pending_follow) if pending_follow is not None else Settings.gui_theme_follow_system

    def _is_follow_system_language_checked(self) -> bool:
        follow_cb = self._widgets.get('gui_language_follow_system')
        if isinstance(follow_cb, QCheckBox):
            return follow_cb.isChecked()
        pending_follow = self._pending_values.get('gui_language_follow_system')
        return bool(pending_follow) if pending_follow is not None else Settings.gui_language_follow_system

    def _effective_dialog_theme_name(self) -> str:
        if self._is_follow_system_checked():
            return detect_system_theme_name()
        combo = self._widgets.get('gui_theme')
        if isinstance(combo, QComboBox):
            canonical = combo_canonical_value(combo)
            if canonical:
                return canonical
        pending_theme = self._pending_values.get('gui_theme')
        if isinstance(pending_theme, str) and pending_theme:
            return pending_theme
        return Settings.gui_theme

    def _sync_follow_system_ui_state(self) -> None:
        follow_system = self._is_follow_system_checked()
        combo = self._widgets.get('gui_theme')
        label = self._labels.get('gui_theme')
        base_tooltip = format_setting_tooltip(SETTING_METADATA['gui_theme']) or ''
        if follow_system:
            system_name = detect_system_theme_name()
            note = tr(
                'Disabled while Follow System Theme is enabled (currently following system {theme} theme).',
                theme=system_name,
            )
            tooltip = f'{base_tooltip}\n\n{note}' if base_tooltip else note
        else:
            tooltip = base_tooltip
        if label is not None:
            label.setEnabled(not follow_system)
            label.setToolTip(tooltip)
        if isinstance(combo, QComboBox):
            combo.setEnabled(not follow_system)
            combo.setToolTip(tooltip)

    def _build_theme_setting_row(self, form: QFormLayout, label: QLabel, widget: QWidget) -> None:
        """Append the `Theme` selector paired with the `Theme Manager…` button to *form*."""
        follow_cb = self._widgets.get('gui_theme_follow_system')
        if isinstance(follow_cb, QCheckBox):
            follow_cb.toggled.connect(self._apply_selected_theme_live)
        register_post_theme_refresh(self, self._sync_selected_theme_card)
        if isinstance(widget, QComboBox):
            widget.currentTextChanged.connect(self._apply_selected_theme_live)

        theme_row = QWidget()
        theme_row_layout = QHBoxLayout(theme_row)
        theme_row_layout.setContentsMargins(0, 0, 0, 0)
        theme_row_layout.setSpacing(6)
        theme_row_layout.addWidget(widget, 1)

        manager_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'palette.svg')), f" {tr('Theme Manager…')}")
        manager_button.setToolTip(tr('Create, edit, duplicate, import, or export custom color themes'))
        manager_button.setStyleSheet(COMPACT_BUTTON_STYLESHEET)
        manager_button.setCursor(Qt.CursorShape.PointingHandCursor)
        manager_button.setAutoDefault(False)
        manager_button.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        manager_button.clicked.connect(self._open_theme_manager)
        theme_row_layout.addWidget(manager_button)

        form.addRow(label, theme_row)

    def _build_window_layout_row(self, form: QFormLayout, label: QLabel, widget: QWidget) -> None:
        """Append the `Remember Window & Tables Layout` checkbox paired with a `Reset Saved Layout…` button."""
        layout_row = QWidget()
        row_layout = QHBoxLayout(layout_row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(12)
        row_layout.addWidget(widget)
        row_layout.addStretch()

        reset_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'rotate-ccw.svg')), f" {tr('Reset Saved Layout…')}")
        reset_button.setToolTip(tr('Delete all saved window positions, sizes, splitters, and table column layouts (restores default layout).'))
        reset_button.setStyleSheet(COMPACT_BUTTON_STYLESHEET)
        reset_button.setCursor(Qt.CursorShape.PointingHandCursor)
        reset_button.setAutoDefault(False)
        reset_button.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        reset_button.clicked.connect(self._reset_saved_layout)
        self._reset_layout_button = reset_button
        row_layout.addWidget(reset_button)

        form.addRow(label, layout_row)

    def _refresh_reset_layout_button_language(self) -> None:
        """Refresh the `Reset Saved Layout…` button label and tooltip on live language changes."""
        if self._reset_layout_button is not None:
            self._reset_layout_button.setText(f" {tr('Reset Saved Layout…')}")
            self._reset_layout_button.setToolTip(
                tr('Delete all saved window positions, sizes, splitters, and table column layouts (restores default layout).'),
            )

    def _reset_saved_layout(self) -> None:
        """Confirm and clear all persisted window, splitter, and table layout state."""
        reply = QMessageBox.question(
            self,
            TITLE,
            tr(
                'Reset all saved window positions, sizes, splitters, column layouts, and view states back to defaults?\n\n'
                'Already open windows will use the default layout the next time they are opened.',
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if not reset_all_saved_layouts():
            QMessageBox.warning(self, TITLE, tr('Failed to delete the saved layout file.'))
            return
        if self._reset_layout_button is not None:
            animate_button_feedback(
                self._reset_layout_button,
                feedback_text=f" {tr('Layout Reset!')}",
                feedback_tooltip=tr('Saved window and table layouts have been cleared.'),
            )

    def _populate_themes_tab(self, outer_layout: QVBoxLayout) -> None:
        """Append built-in and custom theme preview galleries to the `Themes` settings tab."""
        builtin_group = QGroupBox(tr('Built-in Themes'))
        builtin_vbox = QVBoxLayout(builtin_group)
        builtin_vbox.setSpacing(8)

        hint_label = QLabel(
            tr(
                'Click any preview card below to apply a theme live (click Save to keep it, or Cancel to revert). '
                'Use Theme Manager… above to create or customize your own themes.',
            ),
        )
        hint_label.setStyleSheet(themed_qss('color: #9ca3af; font-size: 8.5pt; background: transparent;'))
        hint_label.setWordWrap(True)
        builtin_vbox.addWidget(hint_label)

        self._builtin_preview_grid = QGridLayout()
        self._custom_themes_group = QGroupBox(tr('Custom Themes'))
        self._custom_preview_grid = QGridLayout(self._custom_themes_group)
        for grid in (self._builtin_preview_grid, self._custom_preview_grid):
            grid.setHorizontalSpacing(12)
            grid.setVerticalSpacing(12)
            for col in range(_PREVIEW_GRID_COLUMNS):
                grid.setColumnStretch(col, 1)

        builtin_vbox.addLayout(self._builtin_preview_grid)
        outer_layout.addWidget(builtin_group)
        outer_layout.addWidget(self._custom_themes_group)
        self._rebuild_theme_preview_cards()
        snowfall_widget = self._widgets.get('gui_christmas_snowfall')
        if isinstance(snowfall_widget, QComboBox):
            snowfall_widget.currentIndexChanged.connect(self._apply_selected_christmas_snowfall_live)

    def _fill_preview_grid(self, grid: QGridLayout, themes: Sequence[Theme], selected_cf: str) -> None:
        _clear_grid_layout(grid)
        for index, theme in enumerate(themes):
            card = ThemePreviewCard(theme, selected=theme.name.casefold() == selected_cf)
            card.clicked.connect(self._on_preview_card_clicked)
            grid.addWidget(card, index // _PREVIEW_GRID_COLUMNS, index % _PREVIEW_GRID_COLUMNS)
            self._theme_preview_cards.append(card)

    def _get_themes_file(self) -> ThemesFile:
        """Return the cached `ThemesFile`, loading `themes.json` lazily on first access."""
        if self._cached_themes_file is None:
            self._cached_themes_file = load_themes_file()[0]
        return self._cached_themes_file

    def _rebuild_theme_preview_cards(self) -> None:
        """Rebuild built-in and custom theme preview cards to match `self._cached_themes_file`."""
        self._theme_preview_cards.clear()
        self._sync_follow_system_ui_state()
        if self._builtin_preview_grid is None or self._custom_preview_grid is None or self._custom_themes_group is None:
            return
        selected_cf = self._effective_dialog_theme_name().casefold()

        self._fill_preview_grid(self._builtin_preview_grid, BUILTIN_THEMES, selected_cf)
        custom_themes = [model.to_theme() for model in self._get_themes_file().custom_themes]
        self._fill_preview_grid(self._custom_preview_grid, custom_themes, selected_cf)
        self._custom_themes_group.setVisible(bool(custom_themes))

    def _sync_selected_theme_card(self, *_args: object) -> None:
        """Synchronize Follow System Theme control state and highlight the effective preview card."""
        self._sync_follow_system_ui_state()
        selected_cf = self._effective_dialog_theme_name().casefold()
        for card in self._theme_preview_cards:
            card.set_selected(selected=card.theme_name.casefold() == selected_cf)

    def _launch_pending_theme_worker(self) -> None:
        target_theme = self._pending_live_theme
        if target_theme is None or self._theme_prep_worker is not None:
            return
        prime_current_theme_icon_tags()
        self._theme_prep_generation += 1
        generation = self._theme_prep_generation
        self._staged_theme_icons_dirty = True
        worker = _ThemePrepWorker(target_theme, get_ui_scale(), generation)
        worker.prepared_ready.connect(self._on_theme_worker_ready)
        self._theme_prep_worker = worker
        worker.start()

    def _on_theme_worker_ready(self, raw_prepared: object, generation: int) -> None:
        if generation != self._theme_prep_generation:
            return
        self._theme_prep_worker = None
        if not isValid(self) or gui_closed__event.is_set() or self._pending_live_theme is None or not isinstance(raw_prepared, PreparedTheme):
            self._restore_staged_theme_icons_if_dirty()
            self._close_theme_overlay()
            return

        prepared = raw_prepared
        if self._pending_live_theme != prepared.theme:
            self._launch_pending_theme_worker()
            return

        self._pending_live_theme = None
        try:
            if self._theme_loading_overlay is not None:
                self._theme_loading_overlay.set_status(tr('Updating interface for "{name}"…', name=prepared.theme.name))
                pump_active_loading_overlays(force=True)
            apply_prepared_runtime_theme(prepared)
            self._staged_theme_icons_dirty = False
        finally:
            self._close_theme_overlay()

    def _request_live_theme_switch(self, target_theme: Theme) -> None:
        if not self.isVisible():
            apply_runtime_theme(target_theme)
            return
        if self._theme_prep_worker is None and target_theme == get_active_theme():
            self._pending_live_theme = None
            self._close_theme_overlay()
            return

        self._pending_live_theme = target_theme
        status_text = tr('Switching to "{name}"…', name=target_theme.name)
        if self._theme_loading_overlay is None:
            self._theme_loading_overlay = LoadingOverlay(self, tr('Applying Theme…'), status_text)
            self._theme_loading_overlay.present_immediately()
        else:
            self._theme_loading_overlay.set_status(status_text)
            self._theme_loading_overlay.tick_frame()

        self._launch_pending_theme_worker()

    def _apply_selected_theme_live(self, *_args: object) -> None:
        """Apply the effective dialog theme live across the application and update preview cards."""
        self._sync_selected_theme_card()
        if self._loading_settings:
            return
        self._request_live_theme_switch(resolve_theme_by_name(self._effective_dialog_theme_name()))

    def _on_preview_card_clicked(self, theme_name: str) -> None:
        """Uncheck Follow System Theme if active, select *theme_name*, and apply it live immediately."""
        follow_cb = self._widgets.get('gui_theme_follow_system')
        follow_was_checked = False
        if isinstance(follow_cb, QCheckBox) and follow_cb.isChecked():
            follow_was_checked = True
            with QSignalBlocker(follow_cb):
                follow_cb.setChecked(False)
        combo = self._widgets.get('gui_theme')
        if isinstance(combo, QComboBox) and combo_canonical_value(combo) != theme_name:
            self._set_enum(combo, theme_name)
        else:
            self._apply_selected_theme_live()
        if follow_was_checked:
            self._update_restart_notice()

    def _refresh_theme_combo_options(self, selected_name: str | None = None) -> None:
        """Reload built-in and custom theme names into the `gui_theme` combo box and preview gallery."""
        self._cached_themes_file = load_themes_file()[0]
        combo = self._widgets.get('gui_theme')
        if not isinstance(combo, QComboBox):
            return
        target_name = selected_name if selected_name is not None else combo_canonical_value(combo)
        with QSignalBlocker(combo):
            combo.clear()
            for theme in self._cached_themes_file.all_themes():
                combo.addItem(theme.name, theme.name)
            self._set_enum(combo, target_name)
        self._rebuild_theme_preview_cards()

    def _open_theme_manager(self) -> None:
        """Open the modal Theme Manager dialog and synchronize custom theme and system-theme updates."""
        self.cancel_pending_live_theme_switch()
        combo = self._widgets.get('gui_theme')
        manual_name = Settings.gui_theme
        if isinstance(combo, QComboBox):
            canonical_name = combo_canonical_value(combo)
            if canonical_name:
                manual_name = canonical_name
        follow_checked = self._is_follow_system_checked()
        initial_selection = detect_system_theme_name() if follow_checked else manual_name
        dialog = ThemeManagerDialog(
            self,
            initial_theme_name=initial_selection,
            follow_system=follow_checked,
            manual_theme_name=manual_name,
        )
        dialog.follow_system_toggled.connect(self._on_theme_manager_follow_system_toggled)
        dialog.theme_applied.connect(self._on_theme_manager_theme_applied)
        dialog.theme_renamed.connect(self._on_custom_theme_renamed)
        dialog.themes_deleted.connect(self._on_custom_themes_deleted)
        dialog.themes_changed.connect(self._on_themes_changed)
        dialog.exec()

    def _on_theme_manager_theme_applied(self, theme_name: str) -> None:
        """Synchronize `gui_theme` and `gui_theme_follow_system` in `SettingsDialog` when applied inside `ThemeManagerDialog`."""
        follow_cb = self._widgets.get('gui_theme_follow_system')
        if isinstance(follow_cb, QCheckBox) and follow_cb.isChecked():
            with QSignalBlocker(follow_cb):
                follow_cb.setChecked(False)
        combo = self._widgets.get('gui_theme')
        if isinstance(combo, QComboBox):
            with QSignalBlocker(combo):
                self._set_enum(combo, theme_name)
            if combo_canonical_value(combo).casefold() != theme_name.casefold():
                self._refresh_theme_combo_options(selected_name=theme_name)
        self._sync_selected_theme_card()
        self._update_restart_notice()

    def _on_theme_manager_follow_system_toggled(self, raw_checked: object) -> None:
        """Synchronize `gui_theme_follow_system` in `SettingsDialog` when toggled inside `ThemeManagerDialog`."""
        checked = bool(raw_checked)
        follow_cb = self._widgets.get('gui_theme_follow_system')
        if isinstance(follow_cb, QCheckBox) and follow_cb.isChecked() != checked:
            with QSignalBlocker(follow_cb):
                follow_cb.setChecked(checked)
        self._sync_selected_theme_card()
        self._update_restart_notice()

    def _on_custom_theme_renamed(self, old_name: str, new_name: str) -> None:
        """Keep `Settings.gui_theme` and the active runtime theme aligned when a custom theme is renamed."""
        sync_persisted_theme_after_rename(old_name, new_name)
        for mapping in (self._old_values, self._initial_values, self._pending_values):
            existing = mapping.get('gui_theme')
            if isinstance(existing, str) and existing.casefold() == old_name.casefold():
                mapping['gui_theme'] = new_name

        combo = self._widgets.get('gui_theme')
        target = new_name if isinstance(combo, QComboBox) and combo_canonical_value(combo).casefold() == old_name.casefold() else None
        self._refresh_theme_combo_options(selected_name=target)

    def _on_custom_themes_deleted(self, raw_deleted_names: object) -> None:
        """Fall back to `DEFAULT_THEME_NAME` live if any deleted custom theme was persisted or selected."""
        deleted_cf = sync_persisted_theme_after_delete(raw_deleted_names)
        if not deleted_cf:
            return
        for mapping in (self._old_values, self._initial_values, self._pending_values):
            existing = mapping.get('gui_theme')
            if isinstance(existing, str) and existing.casefold() in deleted_cf:
                mapping['gui_theme'] = DEFAULT_THEME_NAME

        combo = self._widgets.get('gui_theme')
        target = DEFAULT_THEME_NAME if isinstance(combo, QComboBox) and combo_canonical_value(combo).casefold() in deleted_cf else None
        self._refresh_theme_combo_options(selected_name=target)

    def _on_themes_changed(self) -> None:
        """Refresh the theme dropdown and preview cards after custom theme changes."""
        self._refresh_theme_combo_options()

    def _build_interface_info_group(self) -> QGroupBox:
        """Build a styled read-only interface summary panel with a primary action button."""
        group_box = QGroupBox(tr('Interface'))
        group_box.setStyleSheet(INTERFACE_INFO_CARD_STYLESHEET)
        layout = QVBoxLayout(group_box)
        layout.setSpacing(8)
        layout.setContentsMargins(10, 6, 10, 10)

        def _make_label(text: str) -> QLabel:
            label = QLabel()
            set_i18n_colon_label(label, text)
            label.setStyleSheet(themed_qss('color: #a5b4c4; font-weight: 600; background: transparent;'))
            label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return label

        def _make_value(value: str | None) -> QLabel:
            label = QLabel(value if value is not None else '\u2014')
            label.setStyleSheet(INTERFACE_INFO_VALUE_LABEL_STYLESHEET)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            return label

        arp_state = (tr('Running') if ArpSpoofingController.is_running() else tr('Stopped')) if Settings.capture_arp_spoofing else tr('Disabled')

        self._interface_name_label = _make_value(Settings.capture_interface_name)
        self._arp_spoofing_label = _make_value(arp_state)
        self._ip_address_label = _make_value(Settings.capture_ip_address)
        self._mac_address_label = _make_value(Settings.capture_mac_address)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        grid.setColumnMinimumWidth(2, 20)  # Gap between the two pairs.
        grid.addWidget(_make_label('Interface Name'), 0, 0)
        grid.addWidget(self._interface_name_label, 0, 1)
        grid.addWidget(_make_label('ARP Spoofing'), 0, 2)
        grid.addWidget(self._arp_spoofing_label, 0, 3)
        grid.addWidget(_make_label('IP Address'), 1, 0)
        grid.addWidget(self._ip_address_label, 1, 1)
        grid.addWidget(_make_label('MAC Address'), 1, 2)
        grid.addWidget(self._mac_address_label, 1, 3)
        layout.addLayout(grid)

        separator = QFrame()
        separator.setFrameShape(QFrame.Shape.HLine)
        separator.setFrameShadow(QFrame.Shadow.Sunken)
        separator.setStyleSheet(themed_qss('background: rgba(61, 142, 201, 0.25); border: none; max-height: 1px;'))
        layout.addWidget(separator)

        change_fg = themed_text_qcolor('#ffffff', '#3d8ec9').name(QColor.NameFormat.HexArgb)
        change_icon = render_svg_icon_from_resource('refresh-cw.svg', scale_by_ui(16), scale_by_ui(16), change_fg)
        change_button = QPushButton(change_icon, f" {tr('Change Interface…')}")
        change_button.setToolTip(tr('Close settings and open the network interface selection screen'))
        change_button.setStyleSheet(DIALOG_PRIMARY_BUTTON_STYLESHEET)
        change_button.clicked.connect(self._open_interface_selection)
        layout.addWidget(change_button)

        return group_box

    def _open_interface_selection(self) -> None:
        """Discard any unsaved settings changes, close this dialog, and trigger interface selection."""
        self._saved = True  # Suppress the unsaved-changes prompt on close.
        self.reject()
        self._on_change_interface()

    def _refresh_interface_info_labels(self) -> None:
        """Update the read-only Interface summary card labels with the latest capture state."""
        arp_state = (tr('Running') if ArpSpoofingController.is_running() else tr('Stopped')) if Settings.capture_arp_spoofing else tr('Disabled')
        for label, val in (
            (self._interface_name_label, Settings.capture_interface_name),
            (self._arp_spoofing_label, arp_state),
            (self._ip_address_label, Settings.capture_ip_address),
            (self._mac_address_label, Settings.capture_mac_address),
        ):
            if label is not None:
                label.setText(val if val is not None else '\u2014')

    def _effective_dialog_language(self) -> str:
        """Return the active language code implied by the current dialog widget state."""
        if self._is_follow_system_language_checked():
            return detect_system_language()
        lang_combo = self._widgets.get('gui_language')
        if isinstance(lang_combo, QComboBox):
            canonical = combo_canonical_value(lang_combo)
            if canonical:
                return normalize_language_code(canonical) or 'en'
        return normalize_language_code(self._manual_gui_language) or 'en'

    def _sync_follow_system_language_ui_state(self) -> None:
        """Update `gui_language` enabled state, active display, and tooltip based on Follow System Language."""
        follow_cb = self._widgets.get('gui_language_follow_system')
        checked = isinstance(follow_cb, QCheckBox) and follow_cb.isChecked()
        lang_combo = self._widgets.get('gui_language')
        lang_label = self._labels.get('gui_language')
        base_tooltip = format_setting_tooltip(SETTING_METADATA['gui_language']) or ''

        if checked:
            system_lang = detect_system_language()
            lang_name = SUPPORTED_LANGUAGES.get(system_lang, system_lang)
            note = tr(
                'Following system language ({language}). Uncheck "Follow System Language" to choose manually.',
                language=lang_name,
            )
            tooltip = f'{base_tooltip}\n\n{note}' if base_tooltip else note
            if lang_label is not None:
                lang_label.setEnabled(False)
                lang_label.setToolTip(tooltip)
            if isinstance(lang_combo, QComboBox):
                lang_combo.setEnabled(False)
                with QSignalBlocker(lang_combo):
                    set_combo_by_canonical(lang_combo, system_lang)
                lang_combo.setToolTip(tooltip)
            return

        if lang_label is not None:
            lang_label.setEnabled(True)
            lang_label.setToolTip(base_tooltip)
        if isinstance(lang_combo, QComboBox):
            lang_combo.setEnabled(True)
            with QSignalBlocker(lang_combo):
                set_combo_by_canonical(lang_combo, self._manual_gui_language)
            lang_combo.setToolTip(base_tooltip)

    def _apply_selected_language_live(self, *_args: object) -> None:
        """Apply the effective dialog language live across the application and update language control states."""
        self._sync_follow_system_language_ui_state()
        if self._loading_settings:
            return
        apply_runtime_language(self._effective_dialog_language(), wake_renderer=True)

    def _on_gui_language_changed(self) -> None:
        """Record the manually selected language and apply it live when Follow System Language is disabled."""
        follow_cb = self._widgets.get('gui_language_follow_system')
        lang_combo = self._widgets.get('gui_language')
        if self._loading_settings or not isinstance(lang_combo, QComboBox):
            return
        if not isinstance(follow_cb, QCheckBox) or not follow_cb.isChecked():
            self._manual_gui_language = combo_canonical_value(lang_combo) or 'en'
            self._apply_selected_language_live()

    def _on_follow_system_language_toggled(self) -> None:
        """Synchronize language controls and preview the effective language live when toggled."""
        self._apply_selected_language_live()

    def _export_settings(self) -> None:
        """Export current in-memory settings to a user-chosen settings.json file."""
        file_path, _ = QFileDialog.getSaveFileName(self, tr('Export Settings'), 'settings.json', tr('JSON Files (*.json);;All Files (*.*)'))
        if not file_path:
            return
        try:
            Path(file_path).write_text(Settings.serialize_to_json(), encoding='utf-8')
        except OSError as e:
            QMessageBox.critical(self, TITLE, tr('Failed to export settings:\n\n{error}', error=e))
            return
        QMessageBox.information(self, TITLE, tr('Settings exported successfully.'))

    def _import_settings(self) -> None:
        """Import settings from a user-chosen settings.json file and populate widgets without saving."""
        file_path, _ = QFileDialog.getOpenFileName(self, tr('Import Settings'), '', tr('JSON Files (*.json);;All Files (*.*)'))
        if not file_path:
            return
        try:
            validated, flags = Settings.validate_settings_file(Path(file_path))
        except (OSError, ValueError, TypeError, RecursionError, InvalidFileError) as e:
            QMessageBox.critical(self, TITLE, tr('Failed to import settings:\n\n{error}', error=e))
            return
        self._populate_widgets(lambda key: cast('SettingValue', getattr(validated, key.upper())))
        self.refresh_process_list()
        self._apply_live_appearance_previews()
        if 'invalid_datetime_columns_corrected' in flags:
            QMessageBox.warning(self, TITLE, format_triple_quoted_text(format_invalid_datetime_columns_settings_message()))
        self._update_restart_notice()
        QMessageBox.information(self, TITLE, tr('Settings imported successfully.'))

    def _on_disconnected_players_enabled_toggled(self) -> None:
        """Update dependent controls and labels based on the Disconnected Players toggle."""
        disconnected_enabled_widget = self._widgets.get('gui_disconnected_players_enabled')
        checked = (
            disconnected_enabled_widget.isChecked()
            if isinstance(disconnected_enabled_widget, QCheckBox)
            else bool(self._pending_values.get('gui_disconnected_players_enabled', Settings.gui_disconnected_players_enabled))
        )

        connected_rpp_label = self._labels.get('gui_connected_table_rows_per_page')
        connected_rpp_widget = self._widgets.get('gui_connected_table_rows_per_page')
        if connected_rpp_label is not None:
            set_i18n_colon_label(connected_rpp_label, 'Connected Rows Per Page' if checked else 'Rows Per Page')
            rpp_tooltip = (
                tr('Maximum rows per page in the connected-players table. 0 = show all.')
                if checked
                else tr('Maximum rows per page in the players table. 0 = show all.')
            )
            connected_rpp_label.setToolTip(rpp_tooltip)
            if connected_rpp_widget is not None:
                connected_rpp_widget.setToolTip(rpp_tooltip)

        if (connected_sort_col_label := self._labels.get('gui_connected_table_sort_column')) is not None:
            set_i18n_colon_label(connected_sort_col_label, 'Connected Sort Column' if checked else 'Sort Column')
        if (connected_sort_order_label := self._labels.get('gui_connected_table_sort_order')) is not None:
            set_i18n_colon_label(connected_sort_order_label, 'Connected Sort Order' if checked else 'Sort Order')
        for dep_key in (
            'gui_disconnected_table_rows_per_page',
            'gui_disconnected_players_timer',
            'gui_disconnected_players_limit',
            'gui_disconnected_table_sort_column',
            'gui_disconnected_table_sort_order',
        ):
            if (label := self._labels.get(dep_key)) is not None:
                label.setEnabled(checked)
            if (dep_widget := self._widgets.get(dep_key)) is not None:
                dep_widget.setEnabled(checked)

    def _on_shortcuts_enabled_toggled(self) -> None:
        """Enable or disable all shortcut group boxes based on the master Enable Shortcuts toggle."""
        shortcuts_enabled_widget = self._widgets.get('shortcuts_enabled')
        enabled = not isinstance(shortcuts_enabled_widget, QCheckBox) or shortcuts_enabled_widget.isChecked()
        for group_box in self._shortcut_group_boxes:
            group_box.setEnabled(enabled)

    def _update_sort_column_options(self, *_args: object, prefer_pending: bool = False) -> None:
        """Update table sort column combo boxes (or pending values when unbuilt) based on currently enabled columns."""
        specs = (
            ('gui_columns_connected_shown', 'gui_connected_table_sort_column', Settings.GUI_ALL_CONNECTED_COLUMNS, 'Last Rejoin'),
            ('gui_columns_disconnected_shown', 'gui_disconnected_table_sort_column', Settings.GUI_ALL_DISCONNECTED_COLUMNS, 'Last Seen'),
        )
        for shown_key, sort_key, all_columns, fallback_col in specs:
            shown_widget = self._widgets.get(shown_key)
            if shown_widget is not None:
                checked: set[str] = {cb.objectName() for cb in shown_widget.findChildren(QCheckBox) if cb.isChecked()}
            else:
                raw_shown = self._pending_values.get(shown_key)
                checked = set(raw_shown) if isinstance(raw_shown, tuple) else set()
            available = [col for col in all_columns if col in checked or col in Settings.GUI_FORCED_COLUMNS]

            sort_widget = self._widgets.get(sort_key)
            if isinstance(sort_widget, QComboBox):
                raw_pending = self._pending_values.get(sort_key)
                current_selected = raw_pending if prefer_pending and isinstance(raw_pending, str) else combo_canonical_value(sort_widget)
                target_selected = current_selected if current_selected in available else fallback_col
                with QSignalBlocker(sort_widget):
                    sort_widget.clear()
                    for col in available:
                        sort_widget.addItem(tr(col), col)
                    set_combo_by_canonical(sort_widget, target_selected, fallback=fallback_col)
            else:
                raw_sort = self._pending_values.get(sort_key)
                current_selected = raw_sort if isinstance(raw_sort, str) else ''
                if current_selected not in available:
                    self._pending_values[sort_key] = fallback_col

    def _on_language_refreshed(self) -> None:
        """Refresh window title, dynamic tabs, compound tooltips, and dependent UI states after a language switch."""
        self.setWindowTitle(f"{tr('Settings')} - {TITLE}")
        for i in range(self._tabs.count()):
            page = self._tabs.widget(i)
            if page is None:
                continue
            category = page.property('category')
            if isinstance(category, str) and category:
                self._tabs.setTabText(i, tr(category))

        if self._game_tab_index != -1 and self._tabs.isTabVisible(self._game_tab_index):
            self._tabs.setTabText(self._game_tab_index, tr(self._current_feature_set()))

        for key, meta in SETTING_METADATA.items():
            tooltip = format_setting_tooltip(meta) or ''
            if (label := self._labels.get(key)) is not None:
                label.setToolTip(tooltip)
            if (widget := self._widgets.get(key)) is not None and meta.setting_type not in (
                SettingType.COLUMN_TUPLE,
                SettingType.IP_RANGE_TUPLE,
                SettingType.STRING_TUPLE,
                SettingType.THIRD_PARTY_SERVERS_TUPLE,
            ):
                widget.setToolTip(tooltip)

        if not CaptureState.is_local_capture():
            disabled_tooltip = tr('Process PID filtering is disabled when capturing traffic from an external device.')
            if (pid_label := self._labels.get('capture_filter_process_pid')) is not None:
                pid_label.setToolTip(disabled_tooltip)
            if (pid_widget := self._widgets.get('capture_filter_process_pid')) is not None:
                pid_widget.setToolTip(disabled_tooltip)

        self._on_disconnected_players_enabled_toggled()
        self._update_high_rate_monitor_mode_state()
        self._sync_follow_system_language_ui_state()
        self._sync_follow_system_ui_state()
        self._update_restart_notice()
        self._refresh_interface_info_labels()
        self._update_sort_column_options()
        self._refresh_looky_language()
        self._refresh_reset_layout_button_language()
        self._webserver_section.refresh_language()
        equalize_button_sizes(self._button_row)

    def _hide_secret_fields(self) -> None:
        """Reset any revealed password / secret QLineEdits back to hidden."""
        for widget in self._widgets.values():
            if isinstance(widget, QLineEdit):
                act = widget.property('secret_action')
                if isinstance(act, QAction) and act.isChecked():
                    act.setChecked(False)
                elif isinstance(widget, SecretLineEdit) and widget.is_revealed:
                    widget.set_revealed(revealed=False)
