"""Settings dialog for viewing, editing, saving, and resetting all application settings."""

from functools import partial
from typing import TYPE_CHECKING, cast, override

from PySide6.QtCore import QSignalBlocker, QTimer
from PySide6.QtGui import QColor, QIcon
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSlider,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from session_sniffer.capture.process import matches_process_name
from session_sniffer.constants.standalone import TITLE
from session_sniffer.guis._dialog_mixins import UnsavedChangesMixin, equalize_button_sizes, setup_tab_dialog_buttons
from session_sniffer.guis._settings_discord_mixin import SettingsDialogDiscordMixin, build_discord_info_group
from session_sniffer.guis._settings_hrm_mixin import SettingsDialogHighRateMonitorMixin
from session_sniffer.guis._settings_looky_mixin import SettingsDialogLookyMixin
from session_sniffer.guis._settings_runtime import (
    SettingValue,
    apply_runtime_settings_changes,
    normalize_setting_value,
    validate_settings_values,
)
from session_sniffer.guis._settings_shortcuts_widgets import (
    HotkeyEditWidget,
    create_hotkey_widget,
    create_shortcuts_master_toggle,
    populate_shortcut_group_cards,
)
from session_sniffer.guis._settings_theme_mixin import SettingsDialogThemeMixin
from session_sniffer.guis._settings_webserver_widgets import WebServerAccessWidget, WebServerSettingsSection
from session_sniffer.guis._settings_widget_builders import (
    SETTINGS_CATEGORY_ICONS,
    build_shortcuts_help_group,
    combo_canonical_value,
    create_boolean_widget,
    create_color_widget,
    create_column_tuple_widget,
    create_enum_widget,
    create_float_widget,
    create_integer_or_all_widget,
    create_integer_widget,
    create_ip_range_tuple_widget,
    create_language_widget,
    create_setting_label,
    create_standard_form_layout,
    create_standard_vbox_layout,
    create_string_tuple_widget,
    create_text_widget,
    create_third_party_servers_split_widget,
    set_combo_by_canonical,
)
from session_sniffer.guis.color_picker_dialog import ColorPickerButton
from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.process_selector_widget import ProcessSelectorWidget
from session_sniffer.guis.stylesheets import (
    DIALOG_BUTTON_STYLESHEET,
    DIALOG_DANGER_BUTTON_STYLESHEET,
    SETTINGS_RESTART_BANNER_STYLESHEET,
)
from session_sniffer.guis.theming import DEFAULT_THEME_NAME, ICONS_DIR_PATH, load_themes_file, themed_qss, themed_text_qcolor
from session_sniffer.guis.utils import (
    render_svg_icon_from_resource,
    render_svg_pixmap_from_resource,
    resize_window_for_screen,
    scale_by_ui,
    set_dialog_window_flags,
)
from session_sniffer.guis.window_layout import restore_window_layout
from session_sniffer.i18n import normalize_language_code, tr
from session_sniffer.networking.looky_system import LookyState
from session_sniffer.networking.utils import is_ipv4_address
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings import SETTING_CATEGORIES_ORDER, SETTING_DEFAULTS, SETTING_METADATA, SettingMeta, SettingType
from session_sniffer.settings.settings import Settings

if TYPE_CHECKING:
    from collections.abc import Callable

    from session_sniffer.capture.packet_capture import PacketCapture

_NONE_PLACEHOLDER = 'None'


class SettingsDialog(
    SettingsDialogThemeMixin,
    SettingsDialogLookyMixin,
    SettingsDialogDiscordMixin,
    SettingsDialogHighRateMonitorMixin,
    UnsavedChangesMixin,
    QDialog,
):
    """Non-modal dialog exposing every settings.json option for viewing, editing, saving, and resetting."""

    def __init__(self, parent: QWidget | None, capture: PacketCapture, on_change_interface: Callable[[], None]) -> None:
        """Build the tabbed settings dialog from setting metadata.

        Args:
            parent: Parent widget, or None for a top-level dialog.
            capture: The active packet capture instance.
            on_change_interface: Callback invoked to close this dialog and open the interface selection screen.
        """
        super().__init__(parent)
        self.setWindowTitle(f"{tr('Settings')} - {TITLE}")
        set_dialog_window_flags(self)
        self.setMinimumSize(scale_by_ui(950), scale_by_ui(750))
        win_state = restore_window_layout(self, 'settings_dialog', fallback_resize=lambda: resize_window_for_screen(self))

        self._capture = capture
        self._on_change_interface = on_change_interface
        self._interface_name_label: QLabel | None = None
        self._arp_spoofing_label: QLabel | None = None
        self._ip_address_label: QLabel | None = None
        self._mac_address_label: QLabel | None = None
        self._widgets: dict[str, QWidget] = {}
        self._labels: dict[str, QLabel] = {}
        self._old_values: dict[str, SettingValue] = {key: getattr(Settings, key) for key in SETTING_METADATA}
        self._initial_values: dict[str, SettingValue] = dict(self._old_values)
        self._pending_values: dict[str, SettingValue] = dict(self._old_values)
        self._built_categories: set[str] = set()
        self._tab_pages: dict[str, QWidget] = {}
        self._changed_settings: set[str] = set()
        self._saved = self._loading_settings = self._pending_webhook_message_ids_reset = False
        self._cancel_discord_test: Callable[[], None] | None = None
        self._process_values_overridden = self._awaiting_initial_process_baseline = False
        self._manual_gui_language: str = normalize_language_code(Settings.gui_language) or 'en'
        initial_looky_key = (Settings.looky_api_key or '').strip()
        live_looky_data = LookyState.get_verified_user_data(initial_looky_key)
        self._last_verified_key: str = initial_looky_key if live_looky_data is not None else ''
        self._looky_verified_data = live_looky_data
        self._verify_worker = None
        self._verify_debounce: QTimer = QTimer(self)
        self._verify_debounce.setSingleShot(True)
        self._verify_debounce.timeout.connect(self._trigger_looky_verify)

        root_layout = QVBoxLayout(self)

        self._tabs = QTabWidget()
        self._game_tab_index: int = -1
        self._session_relays_group_box: QGroupBox | None = None
        self._spike_sound_preview_button: QPushButton | None = None
        self._spike_sound_volume_slider: QSlider | None = None
        self._shortcut_group_boxes: list[QGroupBox] = []
        self._webserver_section = WebServerSettingsSection(
            self._widgets,
            self._labels,
            lambda: ip if isinstance(ip := self._old_values.get('capture_ip_address'), str) and is_ipv4_address(ip) else None,
        )
        with QSignalBlocker(self._tabs):
            for i, category in enumerate(SETTING_CATEGORIES_ORDER):
                placeholder_page = QWidget()
                placeholder_page.setProperty('category', category)
                self._tab_pages[category] = placeholder_page
                icon_name = SETTINGS_CATEGORY_ICONS.get(category)
                if icon_name is not None:
                    self._tabs.addTab(placeholder_page, QIcon(str(ICONS_DIR_PATH / icon_name)), tr(category))
                else:
                    self._tabs.addTab(placeholder_page, tr(category))
                if category == 'GTA V':
                    self._game_tab_index = i

            self._sync_game_tab_visibility(self._current_feature_set())
            if win_state is not None and win_state.active_tab_key is not None:
                self.select_category(win_state.active_tab_key)

        self._tabs.currentChanged.connect(self._on_tab_changed)
        root_layout.addWidget(self._tabs)

        self._restart_notice_banner = QFrame()
        self._restart_notice_banner.setObjectName('restartNoticeBanner')
        self._restart_notice_banner.setStyleSheet(SETTINGS_RESTART_BANNER_STYLESHEET)
        self._restart_notice_banner.setToolTip(tr('One or more modified settings require a capture restart upon saving.'))
        banner_layout = QHBoxLayout(self._restart_notice_banner)
        banner_layout.setContentsMargins(10, 6, 10, 6)
        banner_layout.setSpacing(8)

        banner_icon_label = QLabel()
        banner_icon_label.setPixmap(render_svg_pixmap_from_resource('triangle-alert.svg', scale_by_ui(16), scale_by_ui(16), '#f59e0b'))
        banner_layout.addWidget(banner_icon_label)

        self._restart_notice_label = QLabel(tr('Saving changes will restart packet capture.'))
        self._restart_notice_label.setStyleSheet(themed_qss('color: #f59e0b; font-size: 9pt; font-weight: 600;'))
        banner_layout.addWidget(self._restart_notice_label)
        banner_layout.addStretch()

        self._restart_notice_banner.setVisible(False)
        root_layout.addWidget(self._restart_notice_banner)

        button_row = QHBoxLayout()
        import_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'import.svg')), f" {tr('Import')}")
        import_button.setToolTip(tr('Import settings from a settings.json file (review before saving)'))
        import_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        import_button.clicked.connect(self._import_settings)
        button_row.addWidget(import_button)

        export_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'upload.svg')), f" {tr('Export')}")
        export_button.setToolTip(tr('Export current settings to a settings.json file'))
        export_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        export_button.clicked.connect(self._export_settings)
        button_row.addWidget(export_button)

        reset_fg = themed_text_qcolor('#ffffff', '#c0392b').name(QColor.NameFormat.HexArgb)
        reset_icon = render_svg_icon_from_resource('rotate-ccw.svg', scale_by_ui(16), scale_by_ui(16), reset_fg)
        reset_button = QPushButton(reset_icon, f" {tr('Reset all…')}")
        reset_button.setToolTip(tr('Reset all settings across all tabs to their default values (review before saving)'))
        reset_button.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET)
        save_button = setup_tab_dialog_buttons(button_row, reset_button, self._reset_to_defaults, self._reset_current_tab)
        save_button.setToolTip(tr('Validate and save all settings to settings.json'))
        save_button.clicked.connect(self._save_settings)
        button_row.addWidget(save_button)

        cancel_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'x.svg')), f" {tr('Cancel')}")
        cancel_button.setToolTip(tr('Discard changes and close'))
        cancel_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        cancel_button.clicked.connect(self.reject)
        button_row.addWidget(cancel_button)
        equalize_button_sizes(button_row)
        self._button_row = button_row
        root_layout.addLayout(button_row)

        initial_category = self._tabs.currentWidget().property('category')
        if isinstance(initial_category, str) and initial_category:
            self._ensure_tab_built(initial_category)
        self._update_restart_notice()

        register_language_refresh(self, self._on_language_refreshed)

    # ------------------------------------------------------------------
    # Tab / widget construction
    # ------------------------------------------------------------------

    @override
    def _cancel_background_workers(self) -> None:
        """Cancel any in-flight tab background workers (Web Server probes, Process Selector scan, Looky verify, and Discord test)."""
        self._webserver_section.cancel_pending_probes()
        process_selector = self._widgets.get('capture_filter_process_pid')
        if isinstance(process_selector, ProcessSelectorWidget):
            process_selector.cancel_pending_scan()
        self._cancel_looky_verify_worker()
        self._cancel_discord_test_worker()

    def _ensure_tab_built(self, category: str) -> bool:
        """Lazily construct, wire, and populate *category* on first visit; return `True` if newly built."""
        if category in self._built_categories:
            return False
        page = self._tab_pages.get(category)
        if page is None:
            return False
        self._built_categories.add(category)
        if category == 'Themes':
            self._cached_themes_file = load_themes_file()[0]
        self._populate_tab_page(page, category)
        category_keys = [key for key, meta in SETTING_METADATA.items() if meta.category == category and not meta.hidden and key in self._widgets]
        self._connect_widget_change_signals_for_keys(category_keys)

        prev_loading = self._loading_settings
        self._loading_settings = True
        try:
            for key in category_keys:
                self._set_widget_value(key, self._widgets[key], self._pending_values.get(key), source_getter=self._pending_values.get, allow_sync_process_scan=False)
            self._wire_category_post_build(category)
        finally:
            self._loading_settings = prev_loading
        return True

    def _wire_category_post_build(self, category: str) -> None:
        """Connect category-specific cross-widget cascades and launch deferred background probes after building *category*."""
        if category == 'General':
            lang_widget = self._widgets.get('gui_language')
            if isinstance(lang_widget, QComboBox):
                lang_widget.currentIndexChanged.connect(self._on_gui_language_changed)
            follow_lang_widget = self._widgets.get('gui_language_follow_system')
            if isinstance(follow_lang_widget, QCheckBox):
                follow_lang_widget.toggled.connect(self._on_follow_system_language_toggled)
                self._sync_follow_system_language_ui_state()
        elif category == 'Themes':
            self._sync_selected_theme_card()
        elif category == 'Shortcuts':
            shortcuts_enabled_widget = self._widgets.get('shortcuts_enabled')
            if isinstance(shortcuts_enabled_widget, QCheckBox):
                shortcuts_enabled_widget.toggled.connect(self._on_shortcuts_enabled_toggled)
                self._on_shortcuts_enabled_toggled()
        elif category == 'Capture':
            preset_widget = self._widgets.get('capture_feature_set')
            if isinstance(preset_widget, QComboBox):
                preset_widget.currentIndexChanged.connect(
                    lambda _index=0, pw=preset_widget: None if self._loading_settings else self._on_feature_set_changed(combo_canonical_value(pw)),
                )
                self._on_feature_set_changed(combo_canonical_value(preset_widget))
            process_selector = self._widgets.get('capture_filter_process_pid')
            if isinstance(process_selector, ProcessSelectorWidget):
                if not self._process_values_overridden:
                    self._sync_loaded_process_baseline()
                    self._awaiting_initial_process_baseline = True
                process_selector.background_scan_completed.connect(self._on_process_background_scan_completed)
                process_selector.refresh_process_list(show_overlay=False)
        elif category == 'Session':
            disconnected_enabled_widget = self._widgets.get('gui_disconnected_players_enabled')
            if isinstance(disconnected_enabled_widget, QCheckBox):
                disconnected_enabled_widget.toggled.connect(self._on_disconnected_players_enabled_toggled)
                self._on_disconnected_players_enabled_toggled()
        elif category == 'Columns':
            self._update_sort_column_options(prefer_pending=True)
            self._on_disconnected_players_enabled_toggled()
        elif category == 'Discord':
            webhook_enabled_widget = self._widgets.get('discord_webhook_enabled')
            if isinstance(webhook_enabled_widget, QCheckBox):
                webhook_enabled_widget.toggled.emit(webhook_enabled_widget.isChecked())
        elif category == 'Web Server':
            self._webserver_section.connect_signals()
        elif category == 'GTA V':
            api_key_widget = self._widgets.get('looky_api_key')
            if isinstance(api_key_widget, QLineEdit):
                api_key_widget.textChanged.connect(self._on_looky_api_key_changed)
                api_key_widget.installEventFilter(self)
                self._on_looky_api_key_changed(api_key_widget.text())
            hrm_mode_widget = self._widgets.get('high_rate_monitor_mode')
            if isinstance(hrm_mode_widget, QComboBox):
                hrm_mode_widget.currentIndexChanged.connect(lambda _index=0, hw=hrm_mode_widget: self._on_high_rate_monitor_mode_changed(combo_canonical_value(hw)))
            spike_mode_widget = self._widgets.get('high_rate_monitor_spike_sound_mode')
            if isinstance(spike_mode_widget, QComboBox):
                spike_mode_widget.currentIndexChanged.connect(lambda _index=0: self._update_spike_alerts_state())
            spike_volume_widget = self._widgets.get('high_rate_monitor_spike_sound_volume')
            if isinstance(spike_volume_widget, QSpinBox):
                spike_volume_widget.valueChanged.connect(lambda _value=0: self._update_spike_alerts_state())
            for spike_toggle_key in ('high_rate_monitor_spike_sound_enabled', 'high_rate_monitor_spike_visual_alert'):
                spike_toggle = self._widgets.get(spike_toggle_key)
                if isinstance(spike_toggle, QCheckBox):
                    spike_toggle.toggled.connect(lambda _checked=False: self._update_spike_alerts_state())
            self._on_feature_set_changed(self._current_feature_set())
            self._update_high_rate_monitor_mode_state()

    def _populate_tab_page(self, page: QWidget, category: str) -> None:
        """Populate placeholder *page* with all settings widgets belonging to *category*."""
        page_layout = QVBoxLayout(page)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)

        container = QWidget()
        outer_layout = QVBoxLayout(container)

        # Collect settings for this category, preserving insertion order.
        ungrouped: list[tuple[str, SettingMeta]] = []
        grouped: dict[str, list[tuple[str, SettingMeta]]] = {}
        for key, meta in SETTING_METADATA.items():
            if meta.category != category or meta.hidden:
                continue
            if meta.group is not None and meta.group:
                grouped.setdefault(meta.group, []).append((key, meta))
            else:
                ungrouped.append((key, meta))

        if category == 'Web Server':
            outer_layout.addWidget(self._webserver_section.build_access_card())
        elif category == 'Shortcuts':
            outer_layout.addWidget(build_shortcuts_help_group())
        elif category == 'Discord':
            outer_layout.addWidget(build_discord_info_group())
        elif category == 'Capture':
            outer_layout.addWidget(self._build_interface_info_group())

        # Render ungrouped settings first in a plain form layout.
        if ungrouped:
            form = create_standard_form_layout()
            for key, meta in ungrouped:
                self._add_setting_row(form, key, meta)
            outer_layout.addLayout(form)

        # Render each group as a titled QGroupBox.
        for group_name, items in grouped.items():
            # The Discord Webhook group has a custom layout (masked URL, enable
            # cascade, reset-messages, automod warning).
            if category == 'Discord' and group_name == 'Webhook':
                outer_layout.addWidget(self._build_discord_webhook_group(items, self._add_setting_row))
                continue
            if category == 'GTA V' and group_name == 'Looky System':
                outer_layout.addWidget(self._build_looky_group(items, self._add_setting_row))
                continue
            if category == 'Web Server' and group_name == 'Authentication':
                outer_layout.addWidget(self._webserver_section.build_authentication_group(items, self._add_setting_row))
                continue

            group_box = QGroupBox(tr(group_name).replace('&', '&&'))
            if category == 'GTA V' and group_name == 'Session Relays':
                self._session_relays_group_box = group_box
            elif category == 'Shortcuts' and group_name != 'General':
                self._shortcut_group_boxes.append(group_box)
                populate_shortcut_group_cards(group_box, items, self._widgets, self._labels)
                outer_layout.addWidget(group_box)
                continue
            direct_items = [(setting_key, setting_meta) for setting_key, setting_meta in items if setting_meta.subgroup is None or not setting_meta.subgroup]
            subgrouped: dict[str, list[tuple[str, SettingMeta]]] = {}
            for setting_key, setting_meta in items:
                if setting_meta.subgroup is not None and setting_meta.subgroup:
                    subgrouped.setdefault(setting_meta.subgroup, []).append((setting_key, setting_meta))

            if subgrouped:
                group_vbox = create_standard_vbox_layout(group_box)
                if direct_items:
                    direct_form = create_standard_form_layout()
                    for key, meta in direct_items:
                        self._add_setting_row(direct_form, key, meta)
                    group_vbox.addLayout(direct_form)
                for sub_name, sub_items in subgrouped.items():
                    sub_box = QGroupBox(tr(sub_name).replace('&', '&&'))
                    sub_form = create_standard_form_layout(sub_box)
                    for key, meta in sub_items:
                        self._add_setting_row(sub_form, key, meta)
                    group_vbox.addWidget(sub_box)
            else:
                group_form = create_standard_form_layout(group_box)
                for key, meta in items:
                    self._add_setting_row(group_form, key, meta)
            outer_layout.addWidget(group_box)

        if category == 'Themes':
            self._populate_themes_tab(outer_layout)
        elif category == 'Web Server':
            outer_layout.addWidget(self._webserver_section.build_help_group())

        outer_layout.addStretch()
        scroll.setWidget(container)
        page_layout.addWidget(scroll)

    def _add_setting_row(self, form: QFormLayout, key: str, meta: SettingMeta) -> None:
        """Create a widget for *key* and append a labeled row to *form*."""
        widget = self._create_widget(key, meta)
        if meta.min_width is not None:
            widget.setMinimumWidth(meta.min_width)
        if meta.max_width is not None:
            widget.setMaximumWidth(meta.max_width)
        self._widgets[key] = widget

        # COLUMN_TUPLE, IP_RANGE_TUPLE, STRING_TUPLE and THIRD_PARTY_SERVERS_TUPLE widgets carry their label as the QGroupBox title — add
        # as a full-width spanning row so the widget gets all available horizontal space.
        if meta.setting_type in (SettingType.COLUMN_TUPLE, SettingType.IP_RANGE_TUPLE, SettingType.STRING_TUPLE, SettingType.THIRD_PARTY_SERVERS_TUPLE):
            form.addRow(widget)
            return

        label = create_setting_label(meta)
        self._labels[key] = label
        if tooltip := label.toolTip():
            widget.setToolTip(tooltip)

        if key == 'gui_theme':
            self._build_theme_setting_row(form, label, widget)
            return

        if key == 'gui_remember_window_layout':
            self._build_window_layout_row(form, label, widget)
            return

        if key == 'high_rate_monitor_spike_sound_preset':
            form.addRow(label, self._build_spike_sound_preset_row(widget))
            return

        if key == 'high_rate_monitor_spike_sound_volume':
            form.addRow(label, self._build_spike_sound_volume_row(widget))
            return

        if key == 'webserver_port':
            form.addRow(label, self._webserver_section.build_port_row(widget))
            return

        if key == 'capture_filter_process_pid' and not CaptureState.is_local_capture():
            label.setEnabled(False)
            widget.setEnabled(False)
            disabled_tooltip = tr('Process PID filtering is disabled when capturing traffic from an external device.')
            label.setToolTip(disabled_tooltip)
            widget.setToolTip(disabled_tooltip)

        form.addRow(label, widget)

    def _sync_game_tab_visibility(self, feature_set: str) -> None:
        """Show or hide the game tab and update its title for *feature_set*."""
        is_supported_game = feature_set in ('GTA V', 'RDR2')
        if self._game_tab_index != -1:
            self._tabs.setTabVisible(self._game_tab_index, is_supported_game)
            if is_supported_game:
                self._tabs.setTabText(self._game_tab_index, tr(feature_set))

    def _on_feature_set_changed(self, feature_set: str) -> None:
        """Show or hide feature-set-dependent tabs and update dynamic game tab title."""
        is_gta5 = feature_set == 'GTA V'
        self._sync_game_tab_visibility(feature_set)

        if self._looky_group_box is not None:
            self._looky_group_box.setVisible(is_gta5)
        if self._session_relays_group_box is not None:
            self._session_relays_group_box.setVisible(is_gta5)
        if is_gta5:
            if isinstance(api_key_widget := self._widgets.get('looky_api_key'), QLineEdit):
                self._on_looky_api_key_changed(api_key_widget.text())
        else:
            self._cancel_looky_verify_worker()

    def _create_widget(self, key: str, meta: SettingMeta) -> QWidget:
        """Return the appropriate input widget for a single setting."""
        if key == 'capture_filter_process_pid':
            return ProcessSelectorWidget(self, meta=meta)
        if key == 'webserver_host':
            return WebServerAccessWidget(self)
        if key == 'shortcuts_enabled':
            return create_shortcuts_master_toggle(meta)
        if key == 'gui_language':
            return create_language_widget(meta)
        if key == 'gui_theme':
            combo = create_enum_widget(meta)
            combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            combo.clear()
            for theme in self._get_themes_file().all_themes():
                combo.addItem(theme.name, theme.name)
            return combo

        dispatch: dict[SettingType, Callable[[], QWidget]] = {
            SettingType.BOOLEAN: partial(create_boolean_widget, meta),
            SettingType.STRING: partial(create_text_widget, meta),
            SettingType.IPV4: partial(create_text_widget, meta),
            SettingType.MAC_ADDRESS: partial(create_text_widget, meta),
            SettingType.FLOAT: partial(create_float_widget, meta),
            SettingType.INTEGER: partial(create_integer_widget, meta),
            SettingType.INTEGER_OR_ALL: partial(create_integer_or_all_widget, meta),
            SettingType.ENUM: partial(create_enum_widget, meta),
            SettingType.COLUMN_TUPLE: partial(create_column_tuple_widget, key, meta),
            SettingType.COLOR: partial(create_color_widget, meta),
            SettingType.HOTKEY: partial(create_hotkey_widget, key, meta),
            SettingType.THIRD_PARTY_SERVERS_TUPLE: partial(create_third_party_servers_split_widget, key, meta),
            SettingType.IP_RANGE_TUPLE: partial(create_ip_range_tuple_widget, meta, self),
            SettingType.STRING_TUPLE: partial(create_string_tuple_widget, meta, self),
        }
        factory = dispatch.get(meta.setting_type)
        return factory() if factory is not None else QLineEdit()

    # ------------------------------------------------------------------
    # Load / save / reset
    # ------------------------------------------------------------------

    @override
    def _populate_widgets(self, getter: Callable[[str], SettingValue]) -> None:
        """Populate every built widget and pending value snapshot using *getter* without intermediate notices."""
        prev_loading = self._loading_settings
        self._loading_settings = True
        if isinstance(process_selector := self._widgets.get('capture_filter_process_pid'), ProcessSelectorWidget):
            process_selector.cancel_pending_scan()
        try:
            for key in SETTING_METADATA:
                self._pending_values[key] = getter(key)
            process_keys = ('capture_filter_process_pid', 'capture_filter_process_name', 'capture_filter_process_track_by_name')
            if any(self._pending_values.get(k) != self._old_values.get(k) for k in process_keys):
                self._process_values_overridden, self._awaiting_initial_process_baseline = True, False
            elif 'Capture' not in self._built_categories:
                self._process_values_overridden = False
            self._manual_gui_language = normalize_language_code(self._pending_values.get('gui_language')) or 'en'
            if 'Themes' in self._built_categories:
                self._refresh_theme_combo_options()
            if 'GTA V' not in self._built_categories:
                self._reset_looky_verification_cache()
            for key, widget in list(self._widgets.items()):
                self._set_widget_value(key, widget, self._pending_values.get(key), source_getter=self._pending_values.get, allow_sync_process_scan=False)
            self._on_feature_set_changed(self._current_feature_set())
            self._sync_follow_system_language_ui_state()
            self._on_shortcuts_enabled_toggled()
            self._on_disconnected_players_enabled_toggled()
            self._update_sort_column_options(prefer_pending=True)
            self._update_high_rate_monitor_mode_state()
            self._webserver_section.update_state()
            self._sync_selected_theme_card()
        finally:
            self._loading_settings = prev_loading

    def _load_current_values(self) -> None:
        """Populate every built widget and pending snapshot from the current in-memory Settings values."""
        self._populate_widgets(lambda key: cast('SettingValue', getattr(Settings, key)))

    def _set_widget_value(
        self, key: str, widget: QWidget, value: SettingValue, *, source_getter: Callable[[str], SettingValue] | None = None, allow_sync_process_scan: bool = True,
    ) -> None:
        """Push *value* into the appropriate *widget*."""
        meta = SETTING_METADATA[key]
        if key == 'gui_language':
            self._manual_gui_language = normalize_language_code(value) or 'en'

        match meta.setting_type:
            case SettingType.BOOLEAN:
                cast('QCheckBox', widget).setChecked(bool(value))
            case SettingType.STRING | SettingType.IPV4 | SettingType.MAC_ADDRESS:
                if key == 'webserver_host':
                    cast('WebServerAccessWidget', widget).set_value(value if isinstance(value, str) else None)
                else:
                    cast('QLineEdit', widget).setText('' if value is None else str(value))
            case SettingType.COLOR:
                cast('ColorPickerButton', widget).set_color(str(value) if value is not None else '')
            case SettingType.HOTKEY:
                cast('HotkeyEditWidget', widget).set_value(value if isinstance(value, str) else None)
            case SettingType.FLOAT:
                cast('QDoubleSpinBox', widget).setValue(float(value) if isinstance(value, (int, float)) else 0.0)
            case SettingType.INTEGER | SettingType.INTEGER_OR_ALL:
                if key == 'capture_filter_process_pid':
                    raw_pid = int(value) if isinstance(value, (int, float)) else 0
                    max_pid = int(meta.max_value) if meta.max_value is not None else 2_147_483_647
                    pid_value = raw_pid if 0 <= raw_pid <= max_pid else 0
                    process_name = cast('str | None', source_getter('capture_filter_process_name')) if source_getter is not None else None
                    default_track_by_name = SETTING_DEFAULTS['capture_filter_process_track_by_name']
                    track_by_name = bool(source_getter('capture_filter_process_track_by_name')) if source_getter is not None else default_track_by_name
                    cast('ProcessSelectorWidget', widget).set_value(pid_value, process_name, track_by_name=track_by_name, allow_sync_scan=allow_sync_process_scan)
                else:
                    spin = cast('QSpinBox', widget)
                    raw_int = int(value) if isinstance(value, (int, float)) else 0
                    spin.setValue(max(spin.minimum(), min(spin.maximum(), raw_int)))
            case SettingType.ENUM:
                self._set_enum(widget, value)
            case SettingType.COLUMN_TUPLE | SettingType.THIRD_PARTY_SERVERS_TUPLE:
                shown_set = set(value if isinstance(value, tuple) else ())
                for checkbox in widget.findChildren(QCheckBox):
                    checkbox.setChecked(checkbox.objectName() in shown_set)
            case SettingType.IP_RANGE_TUPLE | SettingType.STRING_TUPLE:
                entries: tuple[str, ...] = value if isinstance(value, tuple) else ()
                list_widget = next(iter(widget.findChildren(QListWidget)), None)
                if list_widget is not None:
                    list_widget.clear()
                    list_widget.addItems(list(entries))

    @override
    def _set_enum(self, widget: QWidget, value: SettingValue) -> None:
        """Set value for an enum combo box."""
        combo = cast('QComboBox', widget)
        set_combo_by_canonical(combo, _NONE_PLACEHOLDER if value is None else str(value), fallback=DEFAULT_THEME_NAME)

    def _read_widget_value(self, key: str, widget: QWidget) -> SettingValue:
        """Extract the current value from *widget* for setting *key*."""
        meta = SETTING_METADATA[key]
        value: SettingValue = None

        match meta.setting_type:
            case SettingType.BOOLEAN:
                value = cast('QCheckBox', widget).isChecked()
            case SettingType.STRING | SettingType.IPV4 | SettingType.MAC_ADDRESS:
                if key == 'webserver_host':
                    value = cast('WebServerAccessWidget', widget).value()
                elif key == 'discord_presence_title':
                    value = cast('QLineEdit', widget).text().strip()
                else:
                    text = cast('QLineEdit', widget).text().strip()
                    value = text or None
            case SettingType.COLOR:
                value = cast('ColorPickerButton', widget).color()
            case SettingType.HOTKEY:
                value = cast('HotkeyEditWidget', widget).value()
            case SettingType.FLOAT:
                value = cast('QDoubleSpinBox', widget).value()
            case SettingType.INTEGER | SettingType.INTEGER_OR_ALL:
                value = cast('ProcessSelectorWidget', widget).value() if key == 'capture_filter_process_pid' else cast('QSpinBox', widget).value()
            case SettingType.ENUM:
                if key == 'gui_language' and isinstance(follow_cb := self._widgets.get('gui_language_follow_system'), QCheckBox) and follow_cb.isChecked():
                    value = self._manual_gui_language
                else:
                    text = combo_canonical_value(cast('QComboBox', widget))
                    value = None if text == _NONE_PLACEHOLDER else text
            case SettingType.COLUMN_TUPLE | SettingType.THIRD_PARTY_SERVERS_TUPLE:
                value = self._read_column_tuple(meta, widget)
            case SettingType.IP_RANGE_TUPLE | SettingType.STRING_TUPLE:
                list_widget = next(iter(widget.findChildren(QListWidget)), None)
                value = () if not list_widget else tuple(item.text() for i in range(list_widget.count()) if (item := list_widget.item(i)))

        return value

    def _read_column_tuple(self, meta: SettingMeta, widget: QWidget) -> tuple[str, ...]:
        """Read checked column names from the column-tuple group box."""
        allowed_attr = meta.allowed_columns_attr or ''
        allowed_columns = cast('tuple[str, ...]', getattr(Settings, allowed_attr, ()))
        checkboxes = {checkbox.objectName(): checkbox for checkbox in widget.findChildren(QCheckBox)}
        return tuple(column_name for column_name in allowed_columns if (checkbox := checkboxes.get(column_name)) is not None and checkbox.isChecked())

    def _current_setting_value(self, key: str) -> SettingValue:
        """Return the current dialog value for *key*, reading the widget if built or `_pending_values` otherwise."""
        if (widget := self._widgets.get(key)) is not None:
            return self._read_widget_value(key, widget)
        return self._pending_values.get(key)

    def _validate(self) -> tuple[list[str], dict[str, SettingValue]]:
        """Read every visible setting once and return validation errors alongside the collected values."""
        values: dict[str, SettingValue] = {key: self._current_setting_value(key) for key, meta in SETTING_METADATA.items() if not meta.hidden}
        return validate_settings_values(values), values

    def _save_settings(self) -> None:
        """Validate, apply widget values to Settings, persist, and close."""
        if self._saving_settings:
            return
        errors, new_values = self._validate()
        if errors:
            QMessageBox.critical(self, TITLE, '\n\n'.join(errors))
            return

        saving_during_shutdown = self._begin_saving()
        try:
            if (looky_error := self._verify_looky_api_key_for_save(new_values)) is not None:
                if self._can_continue_saving():
                    self.select_category('GTA V')
                    self._show_looky_verify_error(looky_error[1])
                    QMessageBox.critical(self, TITLE, looky_error[0])
                return
            if not self._can_continue_saving():
                return

            live_process_pid, live_process_name = Settings.capture_filter_process_pid, Settings.capture_filter_process_name
            runtime_old_values = {**self._old_values, 'capture_filter_process_pid': live_process_pid, 'capture_filter_process_name': live_process_name}
            process_selector = cast('ProcessSelectorWidget', self._widgets['capture_filter_process_pid']) if 'capture_filter_process_pid' in self._widgets else None
            process_pid_modified = self._is_setting_modified('capture_filter_process_pid')

            # Apply True datetime flags before False ones so rendering_core never sees all three False simultaneously.
            for key in sorted(new_values, key=lambda name: name.startswith('gui_columns_datetime_show_') and not bool(new_values[name])):
                new_values[key] = normalized_value = normalize_setting_value(key, new_values[key])
                setattr(Settings, key, normalized_value)

            raw_pid = new_values.get('capture_filter_process_pid')
            selected_process_pid = process_selector.value() if process_selector is not None else (raw_pid if isinstance(raw_pid, int) else 0)
            track_by_name_new = bool(new_values.get('capture_filter_process_track_by_name'))
            selected_process_name = (
                process_selector.process_name() if process_selector is not None else self._resolve_pending_process_name(selected_process_pid, track_by_name=track_by_name_new)
            )
            if not process_pid_modified and track_by_name_new and bool(runtime_old_values.get('capture_filter_process_track_by_name')):
                new_values['capture_filter_process_pid'] = Settings.capture_filter_process_pid = live_process_pid
                new_values['capture_filter_process_name'] = Settings.capture_filter_process_name = live_process_name
            else:
                new_values['capture_filter_process_name'] = Settings.capture_filter_process_name = selected_process_name
                if selected_process_pid > 0 and selected_process_name is None and track_by_name_new:
                    new_values['capture_filter_process_track_by_name'] = Settings.capture_filter_process_track_by_name = False

            if self._capture.is_running():
                iface = self._capture.config.interface
                Settings.capture_interface_name, Settings.capture_ip_address, Settings.capture_mac_address = iface.name, iface.ip_address, iface.mac_address

            if self._pending_webhook_message_ids_reset:
                Settings.discord_webhook_message_ids = self._old_values['discord_webhook_message_ids'] = None
                self._pending_webhook_message_ids_reset = False
            self.cancel_pending_live_theme_switch()
            self._cancel_background_workers()
            Settings.rewrite_settings_file()
            if not saving_during_shutdown:
                saved_looky_key = new_values.get('looky_api_key')
                if not isinstance(saved_looky_key, str) or not saved_looky_key or not bool(new_values.get('looky_enabled')) or new_values.get('capture_feature_set') != 'GTA V':
                    LookyState.reset()
                elif saved_looky_key.strip() == self._last_verified_key and self._looky_verified_data is not None:
                    LookyState.set(self._looky_verified_data, api_key=saved_looky_key)
                apply_runtime_settings_changes(self._capture, runtime_old_values, new_values, dialog_parent=self)
            self._changed_settings = {key for key, value in new_values.items() if value != self._initial_values.get(key)}
            self._saved = True
        finally:
            self._end_saving()
        if self._can_accept_after_save():
            self.accept()

    def _resolve_pending_process_name(self, pid: int, *, track_by_name: bool) -> str | None:
        raw_name = self._pending_values.get('capture_filter_process_name')
        return raw_name if isinstance(raw_name, str) and (pid > 0 or track_by_name) else None

    def _sync_loaded_process_baseline(self) -> None:
        """Align baseline process target values with the resolved ProcessSelectorWidget state."""
        if isinstance(process_selector := self._widgets.get('capture_filter_process_pid'), ProcessSelectorWidget):
            resolved_pid, resolved_name = process_selector.value(), process_selector.process_name()
            self._old_values['capture_filter_process_pid'] = self._initial_values['capture_filter_process_pid'] = resolved_pid
            self._old_values['capture_filter_process_name'] = self._initial_values['capture_filter_process_name'] = resolved_name

    def _on_process_background_scan_completed(self) -> None:
        """Re-align the unmodified process baseline once after the initial background process scan completes."""
        if not self._awaiting_initial_process_baseline or self._process_values_overridden:
            return
        self._awaiting_initial_process_baseline = False
        process_selector = self._widgets.get('capture_filter_process_pid')
        if isinstance(process_selector, ProcessSelectorWidget) and not process_selector.user_interacted:
            self._sync_loaded_process_baseline()
            self._update_restart_notice()

    def update_capture(self, capture: PacketCapture) -> None:
        """Bind a replaced `PacketCapture` instance and refresh the Interface info summary labels."""
        self._capture = capture
        self._refresh_interface_info_labels()

    @override
    def refresh_process_list(self) -> None:
        """Refresh the Target Process selector list asynchronously off the GUI thread."""
        process_selector = self._widgets.get('capture_filter_process_pid')
        if isinstance(process_selector, ProcessSelectorWidget):
            process_selector.refresh_process_list(show_overlay=False)

    def refresh_from_external_settings(self) -> None:
        """Reload widget values from `Settings`."""
        self._refresh_interface_info_labels()
        if not self.isVisible() or self._saving_settings or self._has_unsaved_changes_for_close():
            return
        self._cached_themes_file = load_themes_file()[0] if 'Themes' in self._built_categories else None
        self._old_values = {key: getattr(Settings, key) for key in SETTING_METADATA}
        self._initial_values = dict(self._old_values)
        self._load_current_values()
        self._process_values_overridden = False
        if isinstance(process_selector := self._widgets.get('capture_filter_process_pid'), ProcessSelectorWidget):
            process_selector.reset_user_interacted()
        self._sync_loaded_process_baseline()
        self._awaiting_initial_process_baseline = True
        self.refresh_process_list()
        self._update_restart_notice()

    @property
    def changed_settings(self) -> set[str]:
        """Return the set of setting keys that were changed during this dialog session."""
        return self._changed_settings

    def _reset_tab_to_defaults(self, category: str) -> None:
        """Populate widgets belonging to *category* with default values without saving."""
        self._ensure_tab_built(category)
        if category == 'Capture':
            self._process_values_overridden = True
            self._awaiting_initial_process_baseline = False
            if isinstance(process_selector := self._widgets.get('capture_filter_process_pid'), ProcessSelectorWidget):
                process_selector.cancel_pending_scan()
        defaults_dict = cast('dict[str, SettingValue]', SETTING_DEFAULTS)
        is_rdr2 = self._current_feature_set() == 'RDR2'
        for key, meta in SETTING_METADATA.items():
            if key in defaults_dict and meta.category == category:
                if is_rdr2 and category == 'GTA V' and meta.group in ('Looky System', 'Session Relays'):
                    continue
                self._pending_values[key] = defaults_dict[key]
                if (widget := self._widgets.get(key)) is not None:
                    self._set_widget_value(key, widget, defaults_dict[key], source_getter=defaults_dict.get, allow_sync_process_scan=False)
        self._apply_selected_language_live()
        self._on_shortcuts_enabled_toggled()
        self._update_sort_column_options()
        self._update_high_rate_monitor_mode_state()
        self._webserver_section.update_state()
        self._update_restart_notice()

    def _reset_current_tab(self) -> None:
        """Reset the current tab's settings to their default values."""
        current_widget = self._tabs.currentWidget()
        category_property = current_widget.property('category')
        self._reset_tab_to_defaults(str(category_property) if category_property else self._tabs.tabText(self._tabs.currentIndex()))

    def _reset_to_defaults(self) -> None:
        """Populate all widgets with default values without saving."""
        defaults_dict = cast('dict[str, SettingValue]', SETTING_DEFAULTS)
        self._populate_widgets(defaults_dict.get)
        self._apply_live_appearance_previews()
        self._update_restart_notice()

    def _connect_widget_change_signals_for_keys(self, keys: list[str]) -> None:
        """Connect change signals for the newly built setting widgets in *keys*."""
        for key in keys:
            widget = self._widgets[key]
            meta = SETTING_METADATA[key]
            match widget:
                case QCheckBox():
                    if key == 'capture_filter_process_track_by_name':
                        process_selector = self._widgets.get('capture_filter_process_pid')
                        if isinstance(process_selector, ProcessSelectorWidget):

                            def _make_process_scope_sync_handler(
                                selector: ProcessSelectorWidget,
                                track_by_name_checkbox: QCheckBox,
                            ) -> Callable[[], None]:
                                def _sync_process_scope() -> None:
                                    if not self._loading_settings:
                                        selector.mark_user_interacted()
                                    selector.sync_scope_state(track_by_name=track_by_name_checkbox.isChecked())

                                return _sync_process_scope

                            widget.toggled.connect(_make_process_scope_sync_handler(process_selector, widget))
                    widget.toggled.connect(self._update_restart_notice)
                case ColorPickerButton():
                    widget.color_changed.connect(self._update_restart_notice)
                case HotkeyEditWidget():
                    widget.hotkey_changed.connect(self._update_restart_notice)
                case QSpinBox() | QDoubleSpinBox():
                    widget.valueChanged.connect(self._update_restart_notice)
                case QComboBox():
                    widget.currentIndexChanged.connect(self._update_restart_notice)
                case ProcessSelectorWidget():
                    widget.process_target_changed.connect(self._update_restart_notice)
                    widget.process_selection_applied.connect(self._on_process_selection_applied)
                case WebServerAccessWidget():
                    widget.host_changed.connect(self._update_restart_notice)
                case QLineEdit():
                    widget.textChanged.connect(self._update_restart_notice)
                case _:
                    if meta.setting_type in (SettingType.COLUMN_TUPLE, SettingType.THIRD_PARTY_SERVERS_TUPLE):
                        for checkbox in widget.findChildren(QCheckBox):
                            checkbox.toggled.connect(self._update_restart_notice)
                            if key in ('gui_columns_connected_shown', 'gui_columns_disconnected_shown'):
                                checkbox.toggled.connect(self._update_sort_column_options)
                    elif meta.setting_type in (SettingType.IP_RANGE_TUPLE, SettingType.STRING_TUPLE):
                        list_widget = next(iter(widget.findChildren(QListWidget)), None)
                        if list_widget is not None:
                            list_widget.model().rowsInserted.connect(self._on_list_rows_changed)
                            list_widget.model().rowsRemoved.connect(self._on_list_rows_changed)

    def _on_list_rows_changed(self, *_args: object) -> None:
        """Handle rows added or removed in IP range list widgets."""
        self._update_restart_notice()

    def _on_process_selection_applied(self) -> None:
        """Synchronize dialog widgets after TargetProcessDialog updates the process selector."""
        process_selector = self._widgets.get('capture_filter_process_pid')
        if not isinstance(process_selector, ProcessSelectorWidget):
            return
        track_by_name_widget = self._widgets.get('capture_filter_process_track_by_name')
        if isinstance(track_by_name_widget, QCheckBox):
            with QSignalBlocker(track_by_name_widget):
                track_by_name_widget.setChecked(process_selector.track_by_name)
        process_selector.sync_scope_state(track_by_name=process_selector.track_by_name)
        self._update_restart_notice()

    def _is_setting_modified(self, key: str) -> bool:
        """Return `True` if *key*'s current value differs from its initial baseline value."""
        widget = self._widgets.get(key)
        current_value = self._read_widget_value(key, widget) if widget is not None else self._pending_values.get(key)
        original_value = self._old_values.get(key)
        if key == 'capture_filter_process_pid':
            if isinstance(widget, ProcessSelectorWidget):
                current_name, track_by_name = widget.process_name(), widget.track_by_name
                original_name = self._old_values.get('capture_filter_process_name')
            else:
                track_by_name = bool(self._pending_values.get('capture_filter_process_track_by_name'))
                current_name = self._resolve_pending_process_name(current_value if isinstance(current_value, int) else 0, track_by_name=track_by_name)
                old_pid = original_value if isinstance(original_value, int) else 0
                old_track_by_name = bool(self._old_values.get('capture_filter_process_track_by_name'))
                raw_original_name = self._old_values.get('capture_filter_process_name')
                original_name = raw_original_name if isinstance(raw_original_name, str) and (old_pid > 0 or old_track_by_name) else None
            same_tracked_name = isinstance(current_name, str) and isinstance(original_name, str) and matches_process_name(current_name, original_name)
            if (
                bool(self._old_values.get('capture_filter_process_track_by_name'))
                and track_by_name
                and same_tracked_name
                and current_value in (original_value, Settings.capture_filter_process_pid)
            ):
                return False
            return current_value != original_value or current_name != original_name
        if SETTING_METADATA[key].setting_type in (SettingType.IP_RANGE_TUPLE, SettingType.STRING_TUPLE):
            return sorted(current_value if isinstance(current_value, tuple) else ()) != sorted(original_value if isinstance(original_value, tuple) else ())
        return current_value != original_value

    @override
    def _has_unsaved_restart_changes(self) -> bool:
        """Return `True` if any modified setting requires a packet capture restart."""
        return any(meta.requires_capture_restart and self._is_setting_modified(key) for key, meta in SETTING_METADATA.items() if not meta.hidden)

    @override
    def _has_unsaved_changes_for_close(self) -> bool:
        """Return `True` if there are unsaved changes that should be saved before closing."""
        return self._pending_webhook_message_ids_reset or any(self._is_setting_modified(key) for key, meta in SETTING_METADATA.items() if not meta.hidden)

    @override
    def _save_on_close(self) -> bool:
        """Save settings; return `True` if save succeeded."""
        self._saved = False
        self._save_settings()
        return self._saved

    def _on_tab_changed(self, index: int) -> None:
        """Handle tab switching; lazily build newly visited tabs, re-blur secrets, and trigger async refreshes."""
        self._hide_looky_account_sensitive_values()
        self._hide_secret_fields()
        page = self._tabs.widget(index)
        category = page.property('category') if page is not None else None
        if isinstance(category, str) and category and not self._ensure_tab_built(category) and not self._loading_settings:
            if category == 'Web Server':
                self._webserver_section.refresh_network_addresses()
            elif category == 'Capture' and self.isVisible():
                self.refresh_process_list()

    def select_category(self, category: str) -> None:
        """Switch the active settings tab to *category* when it exists and is visible."""
        for idx in range(self._tabs.count()):
            tab = self._tabs.widget(idx)
            if tab is not None and tab.property('category') == category and self._tabs.isTabVisible(idx):
                self._tabs.setCurrentIndex(idx)
                return
