"""User-friendly process selector widget for SettingsDialog."""

import time
from typing import TYPE_CHECKING, cast, override

from PySide6.QtCore import QEvent, QObject, QSignalBlocker, Qt, Signal
from PySide6.QtGui import QIcon, QKeyEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.capture.process import (
    get_process_image_path,
    get_running_applications,
    is_process_running,
    matches_process_name,
)
from session_sniffer.guis._crashing_qthread import AsyncCallableWorker
from session_sniffer.guis._settings_widget_builders import format_setting_tooltip
from session_sniffer.guis.live_language import register_language_refresh, set_i18n_colon_label
from session_sniffer.guis.loading_overlay import run_async_with_loading, run_blocking_with_loading
from session_sniffer.guis.theming import ICONS_DIR_PATH, themed_qss
from session_sniffer.guis.utils import animate_button_feedback, get_process_icon, render_svg_icon_from_resource, scale_by_ui
from session_sniffer.i18n import tr
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings import SettingMeta, Settings
lazy from session_sniffer.guis.target_process_dialog import TargetProcessDialog

if TYPE_CHECKING:
    from collections.abc import Callable

_PROCESS_NAME_ROLE = Qt.ItemDataRole.UserRole + 1
_NON_RUNNING_ITEM_ROLE = Qt.ItemDataRole.UserRole + 2
_PROCESS_EXE_PATH_ROLE = Qt.ItemDataRole.UserRole + 3
_WAITING_TO_LAUNCH_ROLE = Qt.ItemDataRole.UserRole + 4
_POPUP_REFRESH_TTL_SECONDS = 3.0


class _ProcessComboBoxViewFilter(QObject):
    """Scroll a searched process to the top of the process list."""

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if event.type() == QEvent.Type.KeyPress and isinstance(event, QKeyEvent):
            text = event.text()
            if text and text.isprintable() and isinstance(watched, QAbstractItemView):
                watched.keyPressEvent(event)
                current_index = watched.currentIndex()
                if current_index.isValid() and current_index.row() > 0:
                    watched.scrollTo(current_index, QAbstractItemView.ScrollHint.PositionAtTop)
                return True
        return super().eventFilter(watched, event)


class _ProcessComboBox(QComboBox):
    """Process dropdown with a visible, per-pixel scroll bar."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        on_before_popup: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self._on_before_popup = on_before_popup
        self._view_filter = _ProcessComboBoxViewFilter(self.view())
        self.view().installEventFilter(self._view_filter)
        self.view().setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.view().setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)

    @override
    def showPopup(self) -> None:
        if self._on_before_popup is not None:
            self._on_before_popup()
        super().showPopup()
        current_index = self.view().currentIndex()
        if current_index.isValid() and current_index.row() > 0:
            self.view().scrollTo(current_index, QAbstractItemView.ScrollHint.PositionAtTop)


class ProcessSelectorWidget(QWidget):
    """Capture-scope control with a built-in process list and compact advanced picker."""

    process_selection_applied = Signal()
    process_target_changed = Signal()
    background_scan_completed = Signal()

    def __init__(self, parent: QWidget | None = None, meta: SettingMeta | None = None) -> None:
        """Initialize the process selector widget."""
        super().__init__(parent)
        self._meta: SettingMeta | None = meta
        self._setting_tooltip: str | None = format_setting_tooltip(meta) if meta is not None else None
        self._selected_pid = Settings.capture_filter_process_pid
        self._selected_name: str | None = Settings.capture_filter_process_name
        self._track_by_name = Settings.capture_filter_process_track_by_name
        self._specific_process_requested = self._selected_pid > 0 or (self._track_by_name and bool(self._selected_name))
        self._stashed_untracked_target: tuple[int, str | None] | None = None
        self._refresh_generation: int = 0
        self._scan_worker: AsyncCallableWorker | None = None
        self._cancel_overlay_scan: Callable[[], None] | None = None
        self._last_scan_monotonic: float = 0.0
        self._last_scan_tracked_name: str | None = None
        self._user_interacted: bool = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(5)

        scope_layout = QHBoxLayout()
        scope_layout.setContentsMargins(0, 0, 0, 0)
        scope_layout.setSpacing(6)
        self._scope_button_group = QButtonGroup(self)
        self._scope_button_group.setExclusive(True)
        scope_button_style = themed_qss(
            'QPushButton#captureScopeButton { padding: 5px 14px; }'
            'QPushButton#captureScopeButton:checked { background-color: #347fa8; color: #ffffff; border: 1px solid #61b2df; }'
            'QPushButton#captureScopeButton:checked:hover { background-color: #3c91bd; }',
        )

        self._all_traffic_button = QPushButton(tr('All Traffic'), self)
        self._all_traffic_button.setCheckable(True)
        self._all_traffic_button.setObjectName('captureScopeButton')
        self._all_traffic_button.setMinimumWidth(120)
        self._all_traffic_button.setStyleSheet(scope_button_style)
        self._scope_button_group.addButton(self._all_traffic_button, 0)
        scope_layout.addWidget(self._all_traffic_button)

        self._specific_process_button = QPushButton(tr('Specific Process'), self)
        self._specific_process_button.setCheckable(True)
        self._specific_process_button.setObjectName('captureScopeButton')
        self._specific_process_button.setMinimumWidth(140)
        self._specific_process_button.setStyleSheet(scope_button_style)
        self._scope_button_group.addButton(self._specific_process_button, 1)
        scope_layout.addWidget(self._specific_process_button)
        scope_layout.addStretch()
        layout.addLayout(scope_layout)

        process_layout = QHBoxLayout()
        process_layout.setContentsMargins(0, 0, 0, 0)
        process_layout.setSpacing(6)
        self._process_row = QWidget(self)
        self._process_row.setLayout(process_layout)

        self._process_label = QLabel()
        set_i18n_colon_label(self._process_label, 'Target Process')
        self._process_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._process_label.setMinimumWidth(120)
        process_layout.addWidget(self._process_label)

        self._combo = _ProcessComboBox(self, on_before_popup=self._on_before_combo_popup)
        self._combo.setMinimumWidth(240)
        self._combo.currentIndexChanged.connect(self._on_combo_index_changed)
        process_layout.addWidget(self._combo, 1)

        browse_icon = QIcon(str(ICONS_DIR_PATH / 'target.svg'))
        self._browse_button = QPushButton(browse_icon, '', self)
        self._browse_button.setFlat(True)
        self._browse_button.setFixedSize(34, 34)
        self._browse_button.clicked.connect(self._on_browse_clicked)
        process_layout.addWidget(self._browse_button)

        refresh_icon = QIcon(str(ICONS_DIR_PATH / 'refresh-cw.svg'))
        self._refresh_button = QPushButton(refresh_icon, '', self)
        self._refresh_button.setFixedSize(34, 34)
        self._refresh_button.clicked.connect(self._on_refresh_clicked)
        process_layout.addWidget(self._refresh_button)
        process_layout.addStretch()
        layout.addWidget(self._process_row)

        self._all_traffic_button.clicked.connect(self._on_sniff_all_traffic_clicked)
        self._specific_process_button.clicked.connect(self._on_specific_process_clicked)

        self._apply_localized_texts()
        if not CaptureState.is_local_capture():
            self.setEnabled(False)
        register_language_refresh(self, self._on_language_refreshed)

    def _apply_localized_texts(self) -> None:
        self._setting_tooltip = format_setting_tooltip(self._meta) if self._meta is not None else None
        self._all_traffic_button.setText(tr('All Traffic'))
        self._all_traffic_button.setToolTip(tr('Capture all network traffic without filtering by process.'))
        self._specific_process_button.setText(tr('Specific Process'))
        self._specific_process_button.setToolTip(tr('Choose a running process and capture its network traffic.'))
        set_i18n_colon_label(self._process_label, 'Target Process')
        self._browse_button.setAccessibleName(tr('Open advanced process selector'))

        if not CaptureState.is_local_capture():
            self._combo.setPlaceholderText(tr('Disabled (External Device Capture)'))
            disabled_tooltip = tr('Process PID sniffing is disabled when capturing an external device (ARP spoofing / neighbour capture).')
            self.setToolTip(disabled_tooltip)
            self._combo.setToolTip(disabled_tooltip)
            self._browse_button.setToolTip(disabled_tooltip)
            self._refresh_button.setToolTip(disabled_tooltip)
            return

        self._combo.setPlaceholderText(tr('Select a process…'))
        self._browse_button.setToolTip(tr('Open the advanced process selector.'))
        self._refresh_button.setToolTip(tr('Refresh running processes list.'))
        if self._setting_tooltip is not None:
            self.setToolTip(self._setting_tooltip)

    def _on_language_refreshed(self) -> None:
        self._apply_localized_texts()
        with QSignalBlocker(self._combo):
            for index in range(self._combo.count()):
                pid_data = self._combo.itemData(index, Qt.ItemDataRole.UserRole)
                name_data = self._combo.itemData(index, _PROCESS_NAME_ROLE)
                is_non_running = bool(self._combo.itemData(index, _NON_RUNNING_ITEM_ROLE))
                is_waiting = bool(self._combo.itemData(index, _WAITING_TO_LAUNCH_ROLE))
                exe_path_data = self._combo.itemData(index, _PROCESS_EXE_PATH_ROLE)
                pid = pid_data if isinstance(pid_data, int) else 0
                name = name_data if isinstance(name_data, str) else None
                exe_path = exe_path_data if isinstance(exe_path_data, str) else ''

                if is_waiting and name is not None:
                    self._combo.setItemText(index, tr('{name} (Not Running)', name=name))
                    self._combo.setItemData(index, tr('{name} (Waiting to launch)', name=name), Qt.ItemDataRole.ToolTipRole)
                elif is_non_running:
                    display_text = tr('{name} (PID: {pid} - Not Running)', name=name, pid=pid) if name is not None else tr('Process PID {pid} (Not Running)', pid=pid)
                    self._combo.setItemText(index, display_text)
                    self._combo.setItemData(index, display_text, Qt.ItemDataRole.ToolTipRole)
                elif pid > 0:
                    display_text = tr('{name} (PID: {pid})', name=name, pid=pid) if name is not None else tr('Process PID {pid}', pid=pid)
                    self._combo.setItemText(index, display_text)
                    item_tooltip = f'{display_text}\n{exe_path}' if exe_path else display_text
                    self._combo.setItemData(index, item_tooltip, Qt.ItemDataRole.ToolTipRole)
        self._update_combo_tooltip()

    def _on_combo_index_changed(self) -> None:
        """Update the selected process and capture scope after a dropdown selection."""
        self._user_interacted = True
        self._stashed_untracked_target = None
        self._selected_pid = self.value()
        self._selected_name = self.process_name()
        if self._selected_pid > 0 or (self._track_by_name and self._selected_name is not None):
            self._specific_process_requested = True
        self.sync_scope_state()
        self.process_target_changed.emit()

    @property
    def user_interacted(self) -> bool:
        """Return whether the user has manually modified the process target since initial load."""
        return self._user_interacted

    def mark_user_interacted(self) -> None:
        """Record that the user has modified process targeting controls."""
        self._user_interacted = True

    def reset_user_interacted(self) -> None:
        """Reset manual interaction tracking after reloading values from external settings."""
        self._user_interacted = False

    def cancel_pending_scan(self) -> None:
        """Cancel any in-flight background process enumeration without blocking dialog close."""
        self._refresh_generation += 1
        if self._scan_worker is not None and self._scan_worker.isRunning():
            self._scan_worker.cancel(0)
        self._scan_worker = None
        if self._cancel_overlay_scan is not None:
            cancel_overlay = self._cancel_overlay_scan
            self._cancel_overlay_scan = None
            cancel_overlay()

    def _update_combo_tooltip(self) -> None:
        """Combine selected process details with the setting explanation."""
        current_index = self._combo.currentIndex()
        item_tooltip = self._combo.itemData(current_index, Qt.ItemDataRole.ToolTipRole) if current_index >= 0 else None
        tooltip_parts: list[str] = []
        if isinstance(item_tooltip, str) and item_tooltip:
            tooltip_parts.append(item_tooltip)
        if self._setting_tooltip is not None and self._setting_tooltip:
            tooltip_parts.append(self._setting_tooltip)
        self._combo.setToolTip('\n\n'.join(tooltip_parts))

    def _populate_combo_from_apps(
        self,
        apps: list[tuple[int, str, str]],
        *,
        bg_apps: list[tuple[int, str, str]] | None = None,
    ) -> None:
        current_pid = self._selected_pid
        current_name = self._selected_name
        scope_was_requested = self._specific_process_requested
        stashed_target = self._stashed_untracked_target
        with QSignalBlocker(self._combo):
            self._combo.clear()
            for pid, name, exe_path in apps:
                display_text = tr('{name} (PID: {pid})', name=name, pid=pid)
                self._combo.addItem(get_process_icon(exe_path), display_text, pid)
                index = self._combo.count() - 1
                item_tooltip = f'{display_text}\n{exe_path}' if exe_path else display_text
                self._combo.setItemData(index, item_tooltip, Qt.ItemDataRole.ToolTipRole)
                self._combo.setItemData(index, name, _PROCESS_NAME_ROLE)
                if exe_path:
                    self._combo.setItemData(index, exe_path, _PROCESS_EXE_PATH_ROLE)

            self.set_value(current_pid, current_name, allow_sync_scan=False, _prefetched_bg_apps=bg_apps)
            if self.value() <= 0:
                self._stashed_untracked_target = stashed_target
            if current_pid <= 0 and current_name is None and scope_was_requested:
                self._specific_process_requested = True
                self.sync_scope_state()
        self._update_combo_tooltip()

    @staticmethod
    def _scan_running_processes(
        tracked_name: str | None,
    ) -> tuple[list[tuple[int, str, str]], list[tuple[int, str, str]] | None]:
        """Enumerate user applications and, when a tracked name is absent, all background processes."""
        user_apps = get_running_applications(user_apps_only=True)
        if tracked_name is not None and tracked_name and not any(matches_process_name(name, tracked_name) for _pid, name, _exe in user_apps):
            return user_apps, get_running_applications(user_apps_only=False)
        return user_apps, None

    def refresh_process_list(
        self,
        *,
        async_scan: bool = True,
        show_overlay: bool = True,
        on_complete: Callable[[], None] | None = None,
    ) -> None:
        """Refresh running processes while preserving the current selection."""
        if not CaptureState.is_local_capture():
            with QSignalBlocker(self._combo):
                self._combo.clear()
                self._combo.setPlaceholderText(tr('Disabled (External Device Capture)'))
                self._combo.setCurrentIndex(-1)
            self.setEnabled(False)
            self.sync_scope_state()
            return

        self._refresh_generation += 1
        generation = self._refresh_generation
        tracked_name = self._selected_name if self._track_by_name else None

        def _finish_scan(outcome: tuple[list[tuple[int, str, str]], list[tuple[int, str, str]] | None]) -> None:
            if not isValid(self) or generation != self._refresh_generation:
                return
            self._cancel_overlay_scan = None
            self._last_scan_monotonic = time.monotonic()
            self._last_scan_tracked_name = tracked_name
            self._populate_combo_from_apps(outcome[0], bg_apps=outcome[1])
            self.background_scan_completed.emit()
            if on_complete is not None:
                on_complete()

        if self._scan_worker is not None and self._scan_worker.isRunning():
            self._scan_worker.requestInterruption()
        self._scan_worker = None
        if self._cancel_overlay_scan is not None:
            cancel_overlay = self._cancel_overlay_scan
            self._cancel_overlay_scan = None
            cancel_overlay()

        if not async_scan:
            _finish_scan(self._scan_running_processes(tracked_name))
            return

        if not show_overlay or not self.isVisible():
            worker = AsyncCallableWorker(lambda: self._scan_running_processes(tracked_name), name='ProcessSelectorScan')

            def _on_worker_ready(raw_outcome: object) -> None:
                if generation == self._refresh_generation:
                    self._scan_worker = None
                _finish_scan(cast('tuple[list[tuple[int, str, str]], list[tuple[int, str, str]] | None]', raw_outcome))

            worker.result_ready.connect(_on_worker_ready)
            self._scan_worker = worker
            worker.start()
            return

        self._cancel_overlay_scan = run_async_with_loading(
            self.window(),
            tr('Refreshing Processes…'),
            tr('Scanning running applications…'),
            lambda: self._scan_running_processes(tracked_name),
            _finish_scan,
        )

    def _on_before_combo_popup(self) -> None:
        """Ensure the dropdown is populated before displaying the popup without blocking when freshly scanned."""
        current_tracked_name = self._selected_name if self._track_by_name else None
        same_tracked_target = current_tracked_name == self._last_scan_tracked_name or (
            current_tracked_name is not None
            and self._last_scan_tracked_name is not None
            and matches_process_name(current_tracked_name, self._last_scan_tracked_name)
        )
        if (
            self._scan_worker is None
            and self._last_scan_monotonic > 0.0
            and same_tracked_target
            and (time.monotonic() - self._last_scan_monotonic) < _POPUP_REFRESH_TTL_SECONDS
        ):
            self.cancel_pending_scan()
            return
        self.refresh_process_list(async_scan=False)

    def _show_refresh_feedback(self) -> None:
        """Flash confirmation feedback on the refresh button after a manual refresh completes."""
        if isValid(self._refresh_button):
            animate_button_feedback(
                self._refresh_button,
                feedback_text='',
                feedback_tooltip=tr('Refresh running processes list.'),
            )

    def _on_refresh_clicked(self) -> None:
        """Refresh the process list and show confirmation feedback when done."""
        self.refresh_process_list(on_complete=self._show_refresh_feedback)

    def _find_combo_index_by_name(
        self,
        target_name: str,
        *,
        bg_apps: list[tuple[int, str, str]] | None = None,
        allow_sync_scan: bool = True,
    ) -> int:
        """Return the combo index of a running process matching *target_name*."""
        for index in range(self._combo.count()):
            item_pid = self._combo.itemData(index)
            if not (isinstance(item_pid, int) and item_pid > 0):
                continue
            item_name = self._combo.itemData(index, _PROCESS_NAME_ROLE)
            if isinstance(item_name, str) and matches_process_name(item_name, target_name):
                return index
        resolved_bg_apps = bg_apps
        if resolved_bg_apps is None:
            if not allow_sync_scan:
                return -1
            if self.isVisible():
                resolved_bg_apps = run_blocking_with_loading(
                    self.window(),
                    tr('Refreshing Processes…'),
                    tr('Scanning background processes…'),
                    lambda: get_running_applications(user_apps_only=False),
                )
            else:
                resolved_bg_apps = get_running_applications(user_apps_only=False)
        for bg_pid, bg_name, bg_exe_path in resolved_bg_apps:
            if matches_process_name(bg_name, target_name):
                display_text = tr('{name} (PID: {pid})', name=bg_name, pid=bg_pid)
                self._combo.addItem(get_process_icon(bg_exe_path), display_text, bg_pid)
                matched_index = self._combo.count() - 1
                item_tooltip = f'{display_text}\n{bg_exe_path}' if bg_exe_path else display_text
                self._combo.setItemData(matched_index, item_tooltip, Qt.ItemDataRole.ToolTipRole)
                self._combo.setItemData(matched_index, bg_name, _PROCESS_NAME_ROLE)
                if bg_exe_path:
                    self._combo.setItemData(matched_index, bg_exe_path, _PROCESS_EXE_PATH_ROLE)
                return matched_index
        return -1

    @property
    def track_by_name(self) -> bool:
        """Return whether executable-name tracking is enabled."""
        return self._track_by_name

    def value(self) -> int:
        """Return the currently selected PID (0 when sniffing all traffic)."""
        combo_data = self._combo.currentData()
        return combo_data if isinstance(combo_data, int) else 0

    def process_name(self) -> str | None:
        """Return the selected process name, if name tracking is configured."""
        current_index = self._combo.currentIndex()
        if current_index < 0:
            return None
        data = self._combo.itemData(current_index, _PROCESS_NAME_ROLE)
        return str(data) if data is not None else None

    def set_value(
        self,
        pid: int,
        process_name: str | None = None,
        *,
        track_by_name: bool | None = None,
        allow_sync_scan: bool = True,
        _prefetched_bg_apps: list[tuple[int, str, str]] | None = None,
    ) -> None:
        """Set the selected process in the built-in dropdown."""
        self._stashed_untracked_target = None
        if track_by_name is not None:
            self._track_by_name = track_by_name
        if not CaptureState.is_local_capture():
            with QSignalBlocker(self._combo):
                self._combo.clear()
                self._combo.setPlaceholderText(tr('Disabled (External Device Capture)'))
                self._combo.setCurrentIndex(-1)
            self._selected_pid = 0
            self._selected_name = None
            self._specific_process_requested = False
            self.setEnabled(False)
            self.sync_scope_state()
            self._update_combo_tooltip()
            return

        target_name = process_name
        self._selected_pid = max(0, pid)
        self._selected_name = target_name
        self._specific_process_requested = self._selected_pid > 0 or (self._track_by_name and bool(target_name))
        with QSignalBlocker(self._combo):
            for index in range(self._combo.count() - 1, -1, -1):
                if bool(self._combo.itemData(index, _NON_RUNNING_ITEM_ROLE)):
                    self._combo.removeItem(index)

            if pid > 0:
                matched_index = -1
                for index in range(self._combo.count()):
                    if self._combo.itemData(index) == pid:
                        item_name = self._combo.itemData(index, _PROCESS_NAME_ROLE)
                        if (
                            target_name is not None
                            and isinstance(item_name, str)
                            and not matches_process_name(item_name, target_name)
                        ):
                            continue
                        matched_index = index
                        break
                if matched_index < 0 and is_process_running(pid):
                    image_path = get_process_image_path(pid)
                    exe_path = str(image_path) if image_path is not None else ''
                    actual_name = image_path.name if image_path is not None else None
                    if (
                        target_name is None
                        or (actual_name is not None and matches_process_name(actual_name, target_name))
                    ):
                        resolved_name = actual_name or target_name
                        display_text = tr('{name} (PID: {pid})', name=resolved_name, pid=pid) if resolved_name is not None else tr('Process PID {pid}', pid=pid)
                        self._combo.addItem(get_process_icon(exe_path), display_text, pid)
                        matched_index = self._combo.count() - 1
                        item_tooltip = f'{display_text}\n{exe_path}' if exe_path else display_text
                        self._combo.setItemData(matched_index, item_tooltip, Qt.ItemDataRole.ToolTipRole)
                        if resolved_name is not None:
                            self._combo.setItemData(matched_index, resolved_name, _PROCESS_NAME_ROLE)
                        if exe_path:
                            self._combo.setItemData(matched_index, exe_path, _PROCESS_EXE_PATH_ROLE)
                if matched_index < 0:
                    if self._track_by_name and target_name is not None:
                        pid = 0
                    else:
                        warning_icon = render_svg_icon_from_resource('triangle-alert.svg', scale_by_ui(16), scale_by_ui(16), '#f59e0b')
                        display_text = (
                            tr('{name} (PID: {pid} - Not Running)', name=target_name, pid=pid)
                            if target_name is not None
                            else tr('Process PID {pid} (Not Running)', pid=pid)
                        )
                        self._combo.addItem(warning_icon, display_text, pid)
                        matched_index = self._combo.count() - 1
                        self._combo.setItemData(matched_index, display_text, Qt.ItemDataRole.ToolTipRole)
                        self._combo.setItemData(matched_index, 1, _NON_RUNNING_ITEM_ROLE)
                        if target_name is not None:
                            self._combo.setItemData(matched_index, target_name, _PROCESS_NAME_ROLE)
                if pid > 0:
                    self._combo.setCurrentIndex(matched_index)
                    self._selected_pid = self.value()
                    self._selected_name = self.process_name()
                    self._specific_process_requested = True

            if pid <= 0:
                if target_name is not None and self._track_by_name:
                    matched_index = self._find_combo_index_by_name(
                        target_name,
                        bg_apps=_prefetched_bg_apps,
                        allow_sync_scan=allow_sync_scan,
                    )
                    if matched_index < 0:
                        warning_icon = render_svg_icon_from_resource('triangle-alert.svg', scale_by_ui(16), scale_by_ui(16), '#f59e0b')
                        self._combo.addItem(warning_icon, tr('{name} (Not Running)', name=target_name), 0)
                        matched_index = self._combo.count() - 1
                        self._combo.setItemData(matched_index, tr('{name} (Waiting to launch)', name=target_name), Qt.ItemDataRole.ToolTipRole)
                        self._combo.setItemData(matched_index, target_name, _PROCESS_NAME_ROLE)
                        self._combo.setItemData(matched_index, 1, _NON_RUNNING_ITEM_ROLE)
                        self._combo.setItemData(matched_index, 1, _WAITING_TO_LAUNCH_ROLE)
                    self._combo.setCurrentIndex(matched_index)
                    self._selected_pid = self.value()
                    self._selected_name = self.process_name()
                    self._specific_process_requested = True
                else:
                    self._combo.setCurrentIndex(-1)
                    self._selected_pid = 0
                    self._selected_name = None
        self.sync_scope_state()
        self._update_combo_tooltip()
        self.process_target_changed.emit()

    def sync_scope_state(self, *, track_by_name: bool | None = None) -> None:
        """Keep the scope selection and process controls in sync with the current target."""
        if track_by_name is not None:
            self._track_by_name = track_by_name
            current_index = self._combo.currentIndex()
            if track_by_name:
                if (
                    current_index >= 0
                    and bool(self._combo.itemData(current_index, _NON_RUNNING_ITEM_ROLE))
                    and self.value() > 0
                    and self._selected_name is not None
                ):
                    stashed_target = (self._selected_pid, self._selected_name)
                    self.cancel_pending_scan()
                    self.set_value(self._selected_pid, self._selected_name)
                    if self.value() <= 0:
                        self._stashed_untracked_target = stashed_target
                    return
                if (
                    self.value() <= 0
                    and current_index < 0
                    and self._stashed_untracked_target is not None
                ):
                    stashed_pid, stashed_name = self._stashed_untracked_target
                    self._stashed_untracked_target = None
                    self.cancel_pending_scan()
                    self.set_value(stashed_pid, stashed_name)
                    return
            else:
                cleared_zero_pid_selection = self.value() <= 0 and (
                    current_index >= 0 or self._selected_name is not None
                )
                if cleared_zero_pid_selection:
                    if (
                        self._stashed_untracked_target is not None
                        and self._stashed_untracked_target[0] > 0
                        and self._stashed_untracked_target[1] == self._selected_name
                    ):
                        stashed_pid, stashed_name = self._stashed_untracked_target
                        self._stashed_untracked_target = None
                        self.cancel_pending_scan()
                        self.set_value(stashed_pid, stashed_name)
                        return
                    if self._selected_name is not None:
                        self._stashed_untracked_target = (0, self._selected_name)
                    self._specific_process_requested = False
                    self._selected_name = None
                with QSignalBlocker(self._combo):
                    if cleared_zero_pid_selection:
                        self._combo.setCurrentIndex(-1)
                    for index in range(self._combo.count() - 1, -1, -1):
                        if not self._combo.itemData(index):
                            self._combo.removeItem(index)
                if cleared_zero_pid_selection:
                    self._update_combo_tooltip()
                    self.process_target_changed.emit()
        process_selected = self._specific_process_requested or self.value() > 0 or (
            self._track_by_name and self.process_name() is not None
        )
        with QSignalBlocker(self._scope_button_group):
            self._specific_process_button.setChecked(process_selected)
            self._all_traffic_button.setChecked(not process_selected)
        self._process_row.setVisible(process_selected)
        local_capture = CaptureState.is_local_capture()
        self._browse_button.setEnabled(local_capture)
        self._refresh_button.setEnabled(local_capture)

    def _on_sniff_all_traffic_clicked(self) -> None:
        """Clear process selection so capture includes traffic from every process."""
        if self._specific_process_requested or self._selected_pid > 0 or self._selected_name is not None:
            self._user_interacted = True
        self._stashed_untracked_target = None
        self._specific_process_requested = False
        self._selected_name = None
        self.set_value(0)
        self.sync_scope_state()

    def _on_specific_process_clicked(self) -> None:
        """Enable process-specific capture controls without opening the advanced picker."""
        if not self._specific_process_requested:
            self._user_interacted = True
        self._specific_process_requested = True
        self.sync_scope_state()
        if self._last_scan_monotonic <= 0.0 or (time.monotonic() - self._last_scan_monotonic) >= _POPUP_REFRESH_TTL_SECONDS:
            self.refresh_process_list(show_overlay=False)

    def _on_browse_clicked(self) -> None:
        """Open the target process selection dialog and update combo if changed."""
        if not CaptureState.is_local_capture():
            return
        dialog = TargetProcessDialog(
            self,
            initial_pid=self.value(),
            initial_process_name=self.process_name(),
            initial_track_by_name=self._track_by_name,
        )
        if not dialog.exec():
            return
        self._user_interacted = True
        self._stashed_untracked_target = None
        self.set_value(
            dialog.selected_pid,
            dialog.selected_process_name,
            track_by_name=dialog.selected_track_by_name,
            allow_sync_scan=False,
        )
        self.process_selection_applied.emit()
        self.refresh_process_list(on_complete=self.sync_scope_state)
