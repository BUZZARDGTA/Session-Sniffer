"""Widget factory helpers shared by `SettingsDialog`."""

import re
from functools import cache
from typing import TYPE_CHECKING, cast, override

from PySide6.QtCore import QPoint, QRect, QRectF, QRegularExpression, QSignalBlocker, QSize, Qt
from PySide6.QtGui import (
    QAction,
    QColor,
    QIcon,
    QKeySequence,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRegularExpressionValidator,
    QShortcut,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMenu,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from session_sniffer.guis.color_picker_dialog import ColorPickerButton
from session_sniffer.guis.delegates import ElidedTextTooltipDelegate
from session_sniffer.guis.live_language import add_i18n_menu_actions, register_language_refresh, set_i18n_colon_label
from session_sniffer.guis.secret_line_edit import SecretLineEdit
from session_sniffer.guis.stylesheets import (
    COMPACT_BUTTON_STYLESHEET,
    COMPACT_DANGER_BUTTON_STYLESHEET,
    SVG_ICON_CONTEXT_MENU_STYLESHEET,
    WEBSERVER_HELP_LABEL_STYLESHEET,
)
from session_sniffer.guis.theming import ICONS_DIR_PATH
from session_sniffer.guis.userip_manager_helpers import IPRangeBuilderDialog
from session_sniffer.guis.utils import scale_by_ui
from session_sniffer.i18n import LANGUAGE_COUNTRY_FLAGS, tr
from session_sniffer.rendering_core.country_flags import get_country_flag
from session_sniffer.settings import SETTING_DEFAULTS, SettingMeta, SettingType
from session_sniffer.settings.settings import Settings

if TYPE_CHECKING:
    from collections.abc import Callable

    from PySide6.QtCore import QObject
    from PySide6.QtWidgets import QMenuBar


def format_setting_tooltip(meta: SettingMeta) -> str | None:
    """Return the localized tooltip text for *meta*, consistently including the capture restart note if required."""
    if not meta.tooltip:
        return tr('Requires capture restart') if meta.requires_capture_restart else None
    translated_tooltip = tr(meta.tooltip)
    if meta.requires_capture_restart and '(requires capture restart)' not in meta.tooltip:
        return tr('{tooltip} (requires capture restart)', tooltip=translated_tooltip)
    return translated_tooltip


def create_standard_form_layout(parent: QWidget | None = None) -> QFormLayout:
    """Create and configure a standard `QFormLayout` for settings pages and groups."""
    layout = QFormLayout(parent) if parent else QFormLayout()
    layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
    layout.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
    return layout


def create_standard_vbox_layout(parent: QWidget | None = None) -> QVBoxLayout:
    """Create and configure a standard `QVBoxLayout` with uniform group spacing."""
    layout = QVBoxLayout(parent) if parent else QVBoxLayout()
    layout.setSpacing(16)
    return layout


def create_setting_label(meta: SettingMeta) -> QLabel:
    """Create a standard form label for a setting with an optional tooltip."""
    label = QLabel()
    set_i18n_colon_label(label, meta.display_label)
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        label.setToolTip(tooltip)
    return label


def create_boolean_widget(meta: SettingMeta) -> QCheckBox:
    """Create a checkbox widget for a boolean setting."""
    checkbox = QCheckBox()
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        checkbox.setToolTip(tooltip)
    return checkbox


def create_color_widget(meta: SettingMeta) -> ColorPickerButton:
    """Create a color picker button widget for a color setting."""
    button = ColorPickerButton()
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        button.setToolTip(tooltip)
    return button


def create_text_widget(meta: SettingMeta) -> QLineEdit:
    """Create a line-edit widget for a string/IPv4/MAC setting.

    For secret fields (`meta.secret=True`) a reveal toggle action is embedded
    as a trailing icon inside the `QLineEdit` itself.
    """
    le = SecretLineEdit() if meta.secret else QLineEdit()
    if meta.setting_type == SettingType.IPV4:
        le.setPlaceholderText(tr('e.g. 192.168.1.100'))
        le.setMaxLength(15)
        le.setValidator(QRegularExpressionValidator(QRegularExpression(r'[0-9.]{0,15}')))
    elif meta.setting_type == SettingType.MAC_ADDRESS:
        le.setPlaceholderText(tr('e.g. AA:BB:CC:DD:EE:FF'))
        le.setMaxLength(17)
        le.setValidator(QRegularExpressionValidator(QRegularExpression(r'[0-9A-Fa-f:]{0,17}')))

        def _auto_format_mac(text: str, widget: QLineEdit = le) -> None:
            cursor = widget.cursorPosition()
            hex_before = sum(1 for char in text[:cursor] if char in '0123456789ABCDEFabcdef')
            hex_only = ''.join(char for char in text.upper() if char in '0123456789ABCDEF')[:12]
            formatted = ':'.join(hex_only[i : i + 2] for i in range(0, len(hex_only), 2))
            if formatted == text:
                return
            with QSignalBlocker(widget):
                widget.setText(formatted)
            new_pos = len(formatted)
            hex_count = 0
            for i, char in enumerate(formatted):
                if hex_count == hex_before:
                    new_pos = i
                    break
                if char != ':':
                    hex_count += 1
            widget.setCursorPosition(new_pos)

        le.textEdited.connect(_auto_format_mac)
    if meta.max_length is not None:
        le.setMaxLength(meta.max_length)
    if meta.validator_pattern is not None:
        _char_rx = re.compile(meta.validator_pattern)

        def _filter_chars(text: str, _le: QLineEdit = le, _rx: re.Pattern[str] = _char_rx) -> None:
            filtered = ''.join(_rx.findall(text))
            if filtered == text:
                return
            with QSignalBlocker(_le):
                _le.setText(filtered)

        le.textEdited.connect(_filter_chars)
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        le.setToolTip(tooltip)
    if meta.min_width is not None:
        le.setMinimumWidth(meta.min_width)
    if meta.max_width is not None:
        le.setMaximumWidth(meta.max_width)
    if isinstance(le, SecretLineEdit):
        reveal_action = le.addAction(QIcon(str(ICONS_DIR_PATH / 'eye-off.svg')), QLineEdit.ActionPosition.TrailingPosition)
        if not reveal_action:
            message = 'QLineEdit.addAction returned None'
            raise RuntimeError(message)
        for button in le.findChildren(QToolButton):
            button.setCursor(Qt.CursorShape.PointingHandCursor)
        _act: QAction = reveal_action
        _act.setCheckable(True)
        _act.setToolTip(tr('Show'))

        def _toggle_echo() -> None:
            checked = _act.isChecked()
            le.set_revealed(revealed=checked)
            _act.setIcon(QIcon(str(ICONS_DIR_PATH / ('eye.svg' if checked else 'eye-off.svg'))))
            _act.setToolTip(tr('Hide') if checked else tr('Show'))

        _act.toggled.connect(_toggle_echo)
        le.setProperty('secret_action', _act)
    return le


def _apply_spinbox_suffix(spin: QSpinBox | QDoubleSpinBox, suffix: str) -> None:
    spin.setSuffix(f' {tr(suffix[1:])}' if suffix.startswith(' ') else tr(suffix))


def combo_canonical_value(combo: QComboBox) -> str:
    """Return the canonical enum key stored in `UserRole` for *combo*'s active item, falling back to its text."""
    user_data = combo.currentData(Qt.ItemDataRole.UserRole)
    if isinstance(user_data, str) and user_data:
        return user_data
    return combo.currentText()


def set_combo_by_canonical(combo: QComboBox, canonical: str, *, fallback: str | None = None) -> bool:
    """Select the item matching *canonical* in `UserRole` (or text / case-insensitive text / *fallback*)."""
    index = combo.findData(canonical, Qt.ItemDataRole.UserRole)
    if index < 0:
        for i in range(combo.count()):
            item_data = combo.itemData(i, Qt.ItemDataRole.UserRole)
            if isinstance(item_data, str) and item_data.casefold() == canonical.casefold():
                index = i
                break
    if index < 0:
        index = combo.findText(canonical, Qt.MatchFlag.MatchFixedString)
    if index < 0 and fallback is not None:
        index = combo.findData(fallback, Qt.ItemDataRole.UserRole)
        if index < 0:
            index = combo.findText(fallback, Qt.MatchFlag.MatchFixedString)
    if index >= 0:
        combo.setCurrentIndex(index)
        return True
    return False


def create_float_widget(meta: SettingMeta) -> QDoubleSpinBox:
    """Create a double spin-box widget for a float setting."""
    spin = QDoubleSpinBox()
    spin.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    spin.setDecimals(1)
    spin.setSingleStep(meta.step if meta.step is not None else 0.5)
    spin.setMinimum(meta.min_value if meta.min_value is not None else 0.0)
    spin.setMaximum(meta.max_value if meta.max_value is not None else 99999.0)
    if meta.suffix is not None:
        _apply_spinbox_suffix(spin, meta.suffix)
    spin.lineEdit().setTextMargins(scale_by_ui(5), 0, 0, 0)
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        spin.setToolTip(tooltip)
    return spin


def create_integer_widget(meta: SettingMeta) -> QSpinBox:
    """Create a spin-box widget for an integer setting."""
    spin = QSpinBox()
    spin.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    spin.setSingleStep(int(meta.step) if meta.step is not None else 1)
    spin.setMinimum(int(meta.min_value) if meta.min_value is not None else 0)
    spin.setMaximum(int(meta.max_value) if meta.max_value is not None else 99999)
    if meta.suffix is not None:
        _apply_spinbox_suffix(spin, meta.suffix)
    spin.lineEdit().setTextMargins(scale_by_ui(5), 0, 0, 0)
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        spin.setToolTip(tooltip)
    return spin


def create_integer_or_all_widget(meta: SettingMeta) -> QSpinBox:
    """Create a spin-box widget for an integer-or-all setting (0 displays as special text)."""
    spin = create_integer_widget(meta)
    spin.setMinimum(0)
    spin.setSpecialValueText(tr(meta.special_value_text))
    return spin


def create_enum_widget(meta: SettingMeta) -> QComboBox:
    """Create a combo-box widget for an enum setting storing canonical values in `UserRole`."""
    combo = QComboBox()
    combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    if meta.allowed_values:
        for val in meta.allowed_values:
            # Explicit `display_labels` (e.g. native language names in `SUPPORTED_LANGUAGES`) stay verbatim.
            display_text = meta.display_labels.get(val, val) if meta.display_labels is not None else tr(val)
            combo.addItem(display_text, val)
    elif meta.allowed_columns_attr is not None and meta.allowed_columns_attr:
        if meta.allowed_columns_attr == 'GUI_ALL_CONNECTED_COLUMNS':
            columns = [col for col in Settings.GUI_ALL_CONNECTED_COLUMNS if col in set(Settings.gui_columns_connected_shown) or col in Settings.GUI_FORCED_COLUMNS]
        elif meta.allowed_columns_attr == 'GUI_ALL_DISCONNECTED_COLUMNS':
            columns = [col for col in Settings.GUI_ALL_DISCONNECTED_COLUMNS if col in set(Settings.gui_columns_disconnected_shown) or col in Settings.GUI_FORCED_COLUMNS]
        else:
            columns = list(cast('tuple[str, ...]', getattr(Settings, meta.allowed_columns_attr, ())))
        for col in columns:
            combo.addItem(tr(col), col)
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        combo.setToolTip(tooltip)
    return combo


@cache
def _build_language_flag_icon(country_code: str, width: int, height: int) -> QIcon | None:
    """Return a uniform, rounded, subtly bordered HiDPI country flag icon for language selectors."""
    flag = get_country_flag(country_code)
    if flag is None:
        return None
    dpr = 2
    phys_w = width * dpr
    phys_h = height * dpr
    scaled = flag.pixmap.scaled(
        phys_w,
        phys_h,
        Qt.AspectRatioMode.KeepAspectRatioByExpanding,
        Qt.TransformationMode.SmoothTransformation,
    )
    crop_x = max(0, (scaled.width() - phys_w) // 2)
    crop_y = max(0, (scaled.height() - phys_h) // 2)
    cropped = scaled.copy(crop_x, crop_y, phys_w, phys_h)

    canvas = QPixmap(phys_w, phys_h)
    canvas.setDevicePixelRatio(dpr)
    canvas.fill(Qt.GlobalColor.transparent)
    painter = QPainter(canvas)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    clip_path = QPainterPath()
    clip_path.addRoundedRect(0.0, 0.0, float(width), float(height), 2.0, 2.0)
    painter.setClipPath(clip_path)
    painter.drawPixmap(QRect(0, 0, width, height), cropped)
    painter.setClipping(False)
    painter.setPen(QPen(QColor(128, 128, 128, 95), 1.0))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawRoundedRect(QRectF(0.5, 0.5, width - 1.0, height - 1.0), 2.0, 2.0)
    painter.end()
    return QIcon(canvas)


def create_language_widget(meta: SettingMeta) -> QComboBox:
    """Create the language selector combo-box with country flag icons for every supported language."""
    combo = create_enum_widget(meta)
    flag_w = scale_by_ui(20)
    flag_h = scale_by_ui(14)
    combo.setIconSize(QSize(flag_w, flag_h))
    for idx in range(combo.count()):
        lang_code = combo.itemData(idx, Qt.ItemDataRole.UserRole)
        if isinstance(lang_code, str):
            country_code = LANGUAGE_COUNTRY_FLAGS.get(lang_code)
            flag_icon = _build_language_flag_icon(country_code, flag_w, flag_h) if country_code is not None else None
            if flag_icon is not None:
                combo.setItemIcon(idx, flag_icon)
    return combo


def _create_checklist_button_row(
    *,
    reset_tooltip: str,
    on_select_all: Callable[[], None] | None = None,
    on_deselect_all: Callable[[], None] | None = None,
    on_reset: Callable[[], None] | None = None,
) -> tuple[QHBoxLayout, QPushButton, QPushButton, QPushButton]:
    """Create a compact 'Select All' / 'Unselect All' / 'Reset to Default' button row."""
    button_select_all = QPushButton(QIcon(str(ICONS_DIR_PATH / 'square-check.svg')), f" {tr('Select All')}")
    button_deselect_all = QPushButton(QIcon(str(ICONS_DIR_PATH / 'square.svg')), f" {tr('Unselect All')}")
    button_reset = QPushButton(QIcon(str(ICONS_DIR_PATH / 'rotate-ccw.svg')), f" {tr('Reset to Default')}")
    button_reset.setToolTip(reset_tooltip)
    for button in (button_select_all, button_deselect_all):
        button.setStyleSheet(COMPACT_BUTTON_STYLESHEET)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
    button_reset.setStyleSheet(COMPACT_DANGER_BUTTON_STYLESHEET)
    button_reset.setCursor(Qt.CursorShape.PointingHandCursor)
    button_reset.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
    if on_select_all is not None:
        button_select_all.clicked.connect(on_select_all)
    if on_deselect_all is not None:
        button_deselect_all.clicked.connect(on_deselect_all)
    if on_reset is not None:
        button_reset.clicked.connect(on_reset)

    button_row = QHBoxLayout()
    button_row.setContentsMargins(0, 0, 0, 0)
    button_row.setSpacing(6)
    button_row.addWidget(button_select_all)
    button_row.addWidget(button_deselect_all)
    button_row.addStretch()
    button_row.addWidget(button_reset)
    return button_row, button_select_all, button_deselect_all, button_reset


def create_column_tuple_widget(key: str, meta: SettingMeta) -> QGroupBox:
    """Create a multi-column grid of checkboxes for column visibility."""
    allowed_attr = meta.allowed_columns_attr or ''
    allowed_columns = cast('tuple[str, ...]', getattr(Settings, allowed_attr, ()))
    default_columns = cast('tuple[str, ...]', SETTING_DEFAULTS.get(key, ()))

    group = QGroupBox(tr(meta.display_label).replace('&', '&&'))
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        group.setToolTip(tooltip)

    inner = QWidget()
    grid = QGridLayout(inner)
    grid.setContentsMargins(4, 4, 4, 4)
    grid.setSpacing(2)

    column_count = 3
    for i, column_name in enumerate(allowed_columns):
        display_text = meta.display_labels.get(column_name, column_name) if meta.display_labels is not None and meta.display_labels else tr(column_name)
        checkbox = QCheckBox(display_text)
        checkbox.setObjectName(column_name)
        grid.addWidget(checkbox, i // column_count, i % column_count)
    grid.setRowStretch(grid.rowCount(), 1)

    button_row, _, _, _ = _create_checklist_button_row(
        reset_tooltip=tr('Reset to default selected columns'),
        on_select_all=lambda: set_all_checkboxes(inner, checked=True),
        on_deselect_all=lambda: set_all_checkboxes(inner, checked=False),
        on_reset=lambda: set_checkboxes_to(inner, default_columns),
    )

    outer = QVBoxLayout(group)
    outer.setSpacing(4)
    outer.addLayout(button_row)
    outer.addWidget(inner)
    return group


def create_third_party_servers_split_widget(key: str, meta: SettingMeta) -> QWidget:
    """Create a widget with checkable presets and a single list of server checkboxes."""
    allowed_attr = meta.allowed_columns_attr or ''
    allowed_columns = cast('tuple[str, ...]', getattr(Settings, allowed_attr, ()))
    default_columns = cast('tuple[str, ...]', SETTING_DEFAULTS.get(key, ()))
    display_labels = meta.display_labels or {}

    container = QWidget()
    layout = QVBoxLayout(container)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(10)

    # Presets group box
    presets_group = QGroupBox(tr('App & Game Presets').replace('&', '&&'))
    presets_group.setToolTip(tr('Select presets to automatically block their required IP ranges. You can check multiple presets.'))
    presets_grid_container = QWidget()
    presets_grid = QGridLayout(presets_grid_container)
    presets_grid.setContentsMargins(4, 4, 4, 4)
    presets_grid.setSpacing(2)

    preset_names = [
        'Azar',
        'Borderlands 2',
        'Borderlands 3',
        'Borderlands 4',
        'Borderlands: The Pre-Sequel',
        'Call of Duty®: Advanced Warfare',
        'Call of Duty®: Black Ops',
        'Call of Duty®: Black Ops Cold War',
        'Call of Duty®: Black Ops II',
        'Call of Duty®: Black Ops III',
        'Call of Duty®: Ghosts',
        'Call of Duty®: Infinite Warfare',
        'Call of Duty®: Modern Warfare® 2 (2009)',
        'Call of Duty®: Modern Warfare® 3 (2011)',
        'Call of Duty®: Vanguard',
        'Call of Duty®: WWII',
        'Chatspin',
        'Deep Rock Galactic',
        'Discord',
        'Dying Light',
        'Dying Light 2',
        'Grand Theft Auto Online',
        "John Carpenter's Toxic Commando",
        'Minecraft Bedrock Edition',
        'Monopoly Madness',
        'Mortal Kombat 11',
        'Mortal Kombat X',
        'Need for Speed™ Most Wanted',
        'NEW MONOPOLY®',
        'OmeTV',
        'Payday 2',
        'PlayStation Party Chat',
        'Ready or Not',
        'Red Dead Online',
        'Risk of Rain 2',
        'RustDesk',
        'Sniper Elite 3',
        'Steam',
        'The Division 2',
        'theHunter Call of the Wild™',
        'theHunter Classic',
        "Tom Clancy's Ghost Recon® Breakpoint",
        'UNO',
        'Warframe',
        'Watch Dogs® 2',
        'Windows',
        'Xbox',
    ]

    preset_checkboxes: dict[str, QCheckBox] = {}
    presets_num_columns = 3
    for i, preset_name in enumerate(preset_names):
        checkbox = QCheckBox(preset_name)
        checkbox.setObjectName(preset_name)
        preset_checkboxes[preset_name] = checkbox
        presets_grid.addWidget(checkbox, i // presets_num_columns, i % presets_num_columns)
    presets_grid.setRowStretch(presets_grid.rowCount(), 1)

    preset_button_row, preset_button_select_all, preset_button_deselect_all, preset_button_reset = _create_checklist_button_row(
        reset_tooltip=tr('Reset to default presets'),
    )

    presets_layout = QVBoxLayout(presets_group)
    presets_layout.setSpacing(4)
    presets_layout.addLayout(preset_button_row)
    presets_layout.addWidget(presets_grid_container)

    # Checklist container
    checklist_group = QGroupBox(tr(meta.display_label).replace('&', '&&'))
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        checklist_group.setToolTip(tooltip)

    grid_container = QWidget()
    grid = QGridLayout(grid_container)
    grid.setContentsMargins(4, 4, 4, 4)
    grid.setSpacing(2)

    checkboxes: dict[str, QCheckBox] = {}
    column_count = 3
    for i, column_name in enumerate(allowed_columns):
        display_text = display_labels.get(column_name, column_name)
        checkbox = QCheckBox(display_text)
        checkbox.setObjectName(column_name)
        checkboxes[column_name] = checkbox
        grid.addWidget(checkbox, i // column_count, i % column_count)
    grid.setRowStretch(grid.rowCount(), 1)

    button_row, _, _, _ = _create_checklist_button_row(
        reset_tooltip=tr('Reset to default selected options'),
        on_select_all=lambda: set_all_checkboxes(grid_container, checked=True),
        on_deselect_all=lambda: set_all_checkboxes(grid_container, checked=False),
        on_reset=lambda: set_checkboxes_to(grid_container, default_columns),
    )

    group_layout = QVBoxLayout(checklist_group)
    group_layout.setSpacing(4)
    group_layout.addLayout(button_row)
    group_layout.addWidget(grid_container)

    layout.addWidget(presets_group)
    layout.addWidget(checklist_group)

    # Preset mappings
    presets_map: dict[str, set[str]] = {
        'Azar': {'CLOUDFLARE', 'GOOGLE_LLC', 'MICROSOFT'},
        'Borderlands 2': {'AMAZON', 'GOOGLE_LLC'},
        'Borderlands 3': {'MICROSOFT', 'UNITY_TECHNOLOGIES_APS'},
        'Borderlands 4': {'AMAZON', 'MICROSOFT', 'UNITY_TECHNOLOGIES_APS'},
        'Borderlands: The Pre-Sequel': {'GOOGLE_LLC'},
        'Call of Duty®: Advanced Warfare': {'COMVIVE_SERVIDORES', 'DEMONWARE', 'DIMENSION_DATA', 'LATITUDE_SH', 'LEVEL_3_PARENT', 'THE_CONSTANT_COMPANY'},
        'Call of Duty®: Black Ops': {'DEMONWARE', 'MICROSOFT', 'THE_CONSTANT_COMPANY', 'UK_MINISTRY_OF_DEFENCE', 'US_DEPARTMENT_OF_DEFENSE'},
        'Call of Duty®: Black Ops Cold War': {'DEMONWARE', 'THE_CONSTANT_COMPANY'},
        'Call of Duty®: Black Ops II': {'DEMONWARE'},
        'Call of Duty®: Black Ops III': {'DEMONWARE', 'DIMENSION_DATA', 'LATITUDE_SH', 'THE_CONSTANT_COMPANY', 'SEFLOW'},
        'Call of Duty®: Ghosts': {'COMVIVE_SERVIDORES', 'DEMONWARE', 'DIMENSION_DATA', 'LATITUDE_SH', 'LEVEL_3_PARENT', 'THE_CONSTANT_COMPANY', 'SEFLOW'},
        'Call of Duty®: Infinite Warfare': {'DEMONWARE', 'THE_CONSTANT_COMPANY', 'SEFLOW'},
        'Call of Duty®: Modern Warfare® 2 (2009)': {'DEMONWARE'},
        'Call of Duty®: Modern Warfare® 3 (2011)': {'DEMONWARE'},
        'Call of Duty®: Vanguard': {'DEMONWARE', 'THE_CONSTANT_COMPANY'},
        'Call of Duty®: WWII': {'DEMONWARE', 'FRIEND_IT', 'LATITUDE_SH', 'MICROSOFT', 'TENCENT', 'THE_CONSTANT_COMPANY', 'SEFLOW', 'US_DEPARTMENT_OF_DEFENSE'},
        'Chatspin': {'GOOGLE_LLC'},
        'Deep Rock Galactic': {'US_DEPARTMENT_OF_DEFENSE'},
        'Discord': {'CLOUDFLARE', 'DISCORD'},
        'Dying Light': {'AMAZON', 'GOOGLE_LLC', 'US_DEPARTMENT_OF_DEFENSE'},
        'Dying Light 2': {'AMAZON'},
        'Grand Theft Auto Online': {'BATTLEYE', 'MICROSOFT', 'TAKETWO_INTERACTIVE', 'TELLAS_GREECE', 'UK_MINISTRY_OF_DEFENCE', 'US_DEPARTMENT_OF_DEFENSE'},
        "John Carpenter's Toxic Commando": {'COMNET_INTERNATIONAL_BV', 'G_CORE_LABS', 'GOOGLE_LLC', 'MICROSOFT', 'SERVERS_COM', 'US_DEPARTMENT_OF_DEFENSE', 'ZENLAYER'},
        'Minecraft Bedrock Edition': {'MICROSOFT'},
        'Monopoly Madness': {'AMAZON'},
        'Mortal Kombat 11': {'US_DEPARTMENT_OF_DEFENSE'},
        'Mortal Kombat X': {'MICROSOFT', 'US_DEPARTMENT_OF_DEFENSE'},
        'Need for Speed™ Most Wanted': {'EA', 'I3D_NET', 'MICROSOFT'},
        'NEW MONOPOLY®': {'AMAZON'},
        'OmeTV': {'GOOGLE_LLC', 'OVH'},
        'Payday 2': {'AMAZON', 'US_DEPARTMENT_OF_DEFENSE'},
        'PlayStation Party Chat': {'PLAYSTATION_SONY'},
        'Ready or Not': {'AMAZON'},
        'Red Dead Online': {'MICROSOFT', 'TAKETWO_INTERACTIVE', 'UK_MINISTRY_OF_DEFENCE', 'US_DEPARTMENT_OF_DEFENSE'},
        'Risk of Rain 2': {'AMAZON', 'US_DEPARTMENT_OF_DEFENSE'},
        'RustDesk': {'RUSTDESK'},
        'Sniper Elite 3': {'LIMESTONE_NETWORKS'},
        'Steam': {'VALVE'},
        'The Division 2': {'CLOUDFLARE', 'MICROSOFT'},
        'theHunter Call of the Wild™': {'AMAZON', 'MICROSOFT', 'US_DEPARTMENT_OF_DEFENSE'},
        'theHunter Classic': {'AMAZON', 'GOOGLE_LLC'},
        "Tom Clancy's Ghost Recon® Breakpoint": {'AMAZON', 'I3D_NET'},
        'UNO': {'AMAZON', 'I3D_NET', 'MICROSOFT', 'US_DEPARTMENT_OF_DEFENSE'},
        'Warframe': {'AKAMAI_CONNECTED_CLOUD'},
        'Watch Dogs® 2': {'I3D_NET', 'UK_MINISTRY_OF_DEFENCE', 'US_DEPARTMENT_OF_DEFENSE'},
        'Windows': {'MICROSOFT'},
        'Xbox': {'MICROSOFT'},
    }

    is_updating = False

    def update_presets_from_ranges() -> None:
        nonlocal is_updating
        if is_updating:
            return
        is_updating = True
        try:
            checked_ranges = {range_name for range_name, checkbox in checkboxes.items() if checkbox.isChecked()}
            for preset_name, preset_set in presets_map.items():
                is_active = preset_set.issubset(checked_ranges)
                with QSignalBlocker(preset_checkboxes[preset_name]):
                    preset_checkboxes[preset_name].setChecked(is_active)
        finally:
            is_updating = False

    def on_preset_clicked(pname: str, *, checked: bool) -> None:
        nonlocal is_updating
        if is_updating:
            return
        is_updating = True
        try:
            preset_set = presets_map[pname]
            for rname in preset_set:
                if rname in checkboxes:
                    checkboxes[rname].setChecked(checked)

            checked_ranges = {range_name for range_name, checkbox in checkboxes.items() if checkbox.isChecked()}
            for other_name, other_set in presets_map.items():
                is_active = other_set.issubset(checked_ranges)
                with QSignalBlocker(preset_checkboxes[other_name]):
                    preset_checkboxes[other_name].setChecked(is_active)
        finally:
            is_updating = False

    def make_handler(name: str) -> Callable[[], None]:
        def handler() -> None:
            on_preset_clicked(name, checked=preset_checkboxes[name].isChecked())

        return handler

    def select_all_presets() -> None:
        nonlocal is_updating
        is_updating = True
        try:
            for checkbox in preset_checkboxes.values():
                with QSignalBlocker(checkbox):
                    checkbox.setChecked(True)
            for preset_set in presets_map.values():
                for rname in preset_set:
                    if rname in checkboxes:
                        checkboxes[rname].setChecked(True)
        finally:
            is_updating = False
        update_presets_from_ranges()

    def deselect_all_presets() -> None:
        nonlocal is_updating
        is_updating = True
        try:
            for checkbox in preset_checkboxes.values():
                with QSignalBlocker(checkbox):
                    checkbox.setChecked(False)
            for preset_set in presets_map.values():
                for rname in preset_set:
                    if rname in checkboxes:
                        checkboxes[rname].setChecked(False)
        finally:
            is_updating = False
        update_presets_from_ranges()

    def reset_presets() -> None:
        set_checkboxes_to(grid_container, default_columns)

    preset_button_select_all.clicked.connect(select_all_presets)
    preset_button_deselect_all.clicked.connect(deselect_all_presets)
    preset_button_reset.clicked.connect(reset_presets)

    for preset_name, preset_checkbox in preset_checkboxes.items():
        preset_checkbox.clicked.connect(make_handler(preset_name))

    for checkbox in checkboxes.values():
        checkbox.toggled.connect(update_presets_from_ranges)

    update_presets_from_ranges()

    return container


class _AutoFitListWidget(QListWidget):
    """List widget that pads its size hint to avoid spurious scrollbars."""

    @override
    def sizeHint(self) -> QSize:
        """Return a slightly padded size hint to prevent spurious scrollbars."""
        hint = super().sizeHint()
        if not self.count():
            return QSize(hint.width(), 44)
        return QSize(hint.width(), hint.height() + 10)


def _create_editable_list_group(meta: SettingMeta, *, add_tooltip: str, prompt_entry: Callable[[], str | None]) -> QGroupBox:
    """Create an add/remove `_AutoFitListWidget` group box for a string-tuple setting."""
    group = QGroupBox(tr(meta.display_label).replace('&', '&&'))
    tooltip = format_setting_tooltip(meta)
    if tooltip is not None and tooltip:
        group.setToolTip(tooltip)

    list_widget = _AutoFitListWidget()
    list_widget.setSizeAdjustPolicy(QListWidget.SizeAdjustPolicy.AdjustToContents)
    list_widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
    list_widget.setMaximumHeight(250)
    list_widget.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    list_widget.setItemDelegate(ElidedTextTooltipDelegate(list_widget))
    list_widget.setWordWrap(False)
    list_widget.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
    list_widget.setSortingEnabled(True)
    list_widget.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

    def _make_btn(icon_name: str, text: str, tip: str, style: str) -> QPushButton:
        btn = QPushButton(QIcon(str(ICONS_DIR_PATH / icon_name)), text)
        btn.setToolTip(tip)
        btn.setStyleSheet(style)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        return btn

    add_button = _make_btn('plus.svg', f" {tr('Add')}", add_tooltip, COMPACT_BUTTON_STYLESHEET)
    remove_button = _make_btn('remove.svg', f" {tr('Remove')}", tr('Remove the selected entries (Delete)'), COMPACT_DANGER_BUTTON_STYLESHEET)
    remove_button.setEnabled(False)

    def _sync_remove_button() -> None:
        sel_count = len(list_widget.selectedItems())
        remove_button.setEnabled(sel_count > 0)
        remove_button.setText(f" {tr('Remove ({count})', count=sel_count)}" if sel_count > 1 else f" {tr('Remove')}")

    register_language_refresh(group, _sync_remove_button)

    def _add_entry() -> None:
        entry = prompt_entry()
        if entry is None or not entry:
            return
        if entry not in {item.text() for i in range(list_widget.count()) if (item := list_widget.item(i))}:
            list_widget.addItem(entry)

    def _remove_entries() -> None:
        for row in sorted({list_widget.row(item) for item in list_widget.selectedItems()}, reverse=True):
            list_widget.takeItem(row)
        _sync_remove_button()

    def _on_context_menu(pos: QPoint) -> None:
        if (clicked := list_widget.itemAt(pos)) is not None and not clicked.isSelected():
            list_widget.clearSelection()
            list_widget.setCurrentItem(clicked)
            clicked.setSelected(True)
        sel_count = len(list_widget.selectedItems())
        menu = QMenu(group)
        menu.setStyleSheet(SVG_ICON_CONTEXT_MENU_STYLESHEET)
        menu.addAction(QIcon(str(ICONS_DIR_PATH / 'plus.svg')), tr('Add\u2026')).triggered.connect(_add_entry)
        rm_act = menu.addAction(
            QIcon(str(ICONS_DIR_PATH / 'remove.svg')),
            tr('Remove ({count})', count=sel_count) if sel_count > 1 else tr('Remove'),
        )
        rm_act.setShortcut('Delete')
        rm_act.setEnabled(sel_count > 0)
        rm_act.triggered.connect(_remove_entries)
        menu.addSeparator()
        sel_all_act = menu.addAction(QIcon(str(ICONS_DIR_PATH / 'square-check.svg')), tr('Select All'))
        sel_all_act.setShortcut('Ctrl+A')
        sel_all_act.setEnabled(list_widget.count() > 0)
        sel_all_act.triggered.connect(list_widget.selectAll)
        if viewport := list_widget.viewport():
            menu.exec(viewport.mapToGlobal(pos))

    list_widget.itemSelectionChanged.connect(_sync_remove_button)
    list_widget.customContextMenuRequested.connect(_on_context_menu)
    QShortcut(QKeySequence('Delete'), list_widget, context=Qt.ShortcutContext.WidgetShortcut).activated.connect(_remove_entries)
    add_button.clicked.connect(_add_entry)
    remove_button.clicked.connect(_remove_entries)

    button_row = QHBoxLayout()
    button_row.setContentsMargins(0, 0, 0, 0)
    button_row.setSpacing(6)
    button_row.addWidget(add_button)
    button_row.addWidget(remove_button)
    button_row.addStretch()

    outer_layout = QVBoxLayout(group)
    outer_layout.setSpacing(4)
    outer_layout.addLayout(button_row)
    outer_layout.addWidget(list_widget, 1)
    return group


def create_ip_range_tuple_widget(meta: SettingMeta, parent: QWidget) -> QGroupBox:
    """Create an add/remove list widget for managing a tuple of IP addresses and ranges."""

    def _prompt_ip_range() -> str | None:
        dialog = IPRangeBuilderDialog(parent)
        return (dialog.result_entry() or None) if dialog.exec() == QDialog.DialogCode.Accepted else None

    return _create_editable_list_group(meta, add_tooltip=tr('Add a new blocked IP address, range, or subnet'), prompt_entry=_prompt_ip_range)


def create_string_tuple_widget(meta: SettingMeta, parent: QWidget) -> QGroupBox:
    """Create an add/remove list widget for managing a tuple of strings."""

    def _prompt_string() -> str | None:
        text, success = QInputDialog.getText(parent, tr('Add Filtered ISP / ASN'), tr('Enter ISP or ASN name (e.g. Take-Two, Amazon, Hetzner, AS15169):'))
        return entry if success and (entry := text.strip()) else None

    return _create_editable_list_group(meta, add_tooltip=tr('Add a new entry to the list'), prompt_entry=_prompt_string)


def set_all_checkboxes(container: QWidget, *, checked: bool) -> None:
    """Set all QCheckBox children of `container` to `checked`."""
    for checkbox in container.findChildren(QCheckBox):
        checkbox.setChecked(checked)


def set_checkboxes_to(container: QWidget, selected: tuple[str, ...]) -> None:
    """Check exactly the QCheckBox children whose objectName is in `selected`."""
    wanted = set(selected)
    for checkbox in container.findChildren(QCheckBox):
        checkbox.setChecked(checkbox.objectName() in wanted)


def create_help_banner_group() -> tuple[QGroupBox, QLabel]:
    """Create a titled `QGroupBox` containing a styled selectable rich-text `QLabel`."""
    group_box = QGroupBox()
    layout = QVBoxLayout(group_box)
    help_label = QLabel()
    help_label.setWordWrap(True)
    help_label.setTextFormat(Qt.TextFormat.RichText)
    help_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    help_label.setStyleSheet(WEBSERVER_HELP_LABEL_STYLESHEET)
    layout.addWidget(help_label)
    return group_box, help_label


def build_shortcuts_help_group() -> QGroupBox:
    """Build an explanatory header for global hotkeys and main window shortcuts."""
    group_box, help_label = create_help_banner_group()

    def _refresh_text() -> None:
        group_box.setTitle(tr('Keyboard Shortcuts Guide').replace('&', '&&'))
        help_label.setText(
            tr(
                '<b>Global Hotkeys</b> (<i>Capture &amp; Notifications</i>, <i>Game Process &amp; Session</i>, <i>Looky System</i>): '
                'Registered system-wide so they work at any time, including while playing fullscreen in-game.<br>'
                '<b>Window Shortcuts</b> (<i>Main Window</i>): Active while the main Session Sniffer window is focused.<br><br>'
                'Use <b>Enable Shortcuts</b> to mute or enable all shortcuts at once, or toggle the switch next to any action to enable or disable it '
                'while keeping its assigned keybind. Click any shortcut slot and press a key combination to assign it '
                '(press <b>Esc</b> to cancel), or click <b>\u00d7</b> to unbind it.',
            ),
        )

    _refresh_text()
    register_language_refresh(group_box, _refresh_text)
    return group_box


_SETTINGS_TAB_MENU_SPECS: tuple[tuple[str, str, str], ...] = (
    ('sliders-horizontal.svg', 'General', 'Configure language, startup, window behavior, and general preferences'),
    ('palette.svg', 'Themes', 'Choose a built-in theme, follow your OS color scheme, or manage custom color themes'),
    ('keyboard.svg', 'Shortcuts', 'Configure global hotkeys and main window keyboard shortcuts'),
    ('network.svg', 'Capture', 'Configure packet capture engine, filters, ISP/server blocking, and network lookups'),
    ('activity.svg', 'Session', 'Configure session tracking, disconnect timeouts, notifications, and player lists'),
    ('columns-3.svg', 'Columns', 'Show, hide, and customize columns in the Connected and Disconnected session tables'),
    ('discord.svg', 'Discord', 'Configure Discord Rich Presence and session webhook integration'),
    ('monitor-smartphone.svg', 'Web Server', 'Configure the embedded LAN Web Dashboard, port, and mobile QR access'),
)

SETTINGS_CATEGORY_ICONS: dict[str, str] = {
    **{category: icon_name for icon_name, category, _tooltip in _SETTINGS_TAB_MENU_SPECS},
    'GTA V': 'gamepad-2.svg',
}


def sync_settings_game_tab_action(action: QAction) -> None:
    """Update the dynamic `GTA V` / `RDR2` tab action visibility, label, and tooltip from `Settings`."""
    has_feature_set = Settings.is_rockstar_feature_set()
    action.setVisible(has_feature_set)
    if not has_feature_set:
        return
    if Settings.is_gta5_feature_set():
        action.setText(tr('GTA V'))
        action.setToolTip(tr('Configure GTA V session host detection, relays, and Looky System settings'))
    else:
        action.setText(tr('RDR2'))
        action.setToolTip(tr('Configure RDR2 session host detection and gameplay settings'))


def build_settings_menu(
    parent: QObject,
    menu_bar: QMenuBar,
    menu_records: list[tuple[QMenu, str]],
    action_records: list[tuple[QAction, str, str]],
    on_open_settings: Callable[[str | None], None],
) -> tuple[QAction, QAction]:
    """Create and populate the `Settings` menu with `Open Settings` plus every Settings tab."""
    settings_menu = menu_bar.addMenu(tr('Settings'))
    if not settings_menu:
        message = 'Failed to create Settings menu'
        raise RuntimeError(message)
    settings_menu.setToolTipsVisible(True)
    menu_records.append((settings_menu, 'Settings'))

    def _make_open_callback(category: str | None) -> Callable[[], None]:
        return lambda: on_open_settings(category)

    specs: list[tuple[str, str, str, Callable[[], object]] | None] = [
        ('settings.svg', 'Open Settings', 'View and edit all application settings', _make_open_callback(None)),
        None,
        *((icon_name, category, tooltip, _make_open_callback(category)) for icon_name, category, tooltip in _SETTINGS_TAB_MENU_SPECS),
    ]
    actions = add_i18n_menu_actions(parent, settings_menu, ICONS_DIR_PATH, specs, action_records)

    game_tab_action = QAction(QIcon(str(ICONS_DIR_PATH / 'gamepad-2.svg')), '', parent)
    game_tab_action.triggered.connect(_make_open_callback('GTA V'))
    settings_menu.addAction(game_tab_action)
    sync_settings_game_tab_action(game_tab_action)
    return actions[0], game_tab_action
