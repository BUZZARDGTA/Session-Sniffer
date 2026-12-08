"""Main application dashboard header widget with global search and live metrics."""

from typing import TYPE_CHECKING, override

from PySide6.QtCore import QEvent, QObject, QSignalBlocker, QSize, Qt, Signal
from PySide6.QtGui import QIcon, QKeyEvent, QMouseEvent
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from session_sniffer.constants.local import VERSION
from session_sniffer.constants.standalone import TITLE
from session_sniffer.constants.tables import SEARCHABLE_COLUMN_EXCLUSIONS
from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.stylesheets import (
    HEADER_FILTER_BUTTON_ACTIVE_STYLESHEET,
    HEADER_FILTER_BUTTON_STYLESHEET,
    HEADER_NOTIFICATION_BUTTON_ENABLED_STYLESHEET,
    HEADER_NOTIFICATION_BUTTON_MUTED_STYLESHEET,
    HEADER_SEARCH_BAR_STYLESHEET,
    HEADER_SEARCH_COMBO_STYLESHEET,
    HEADER_STAT_CARD_STYLESHEET,
    HEADER_STATS_DIVIDER_STYLESHEET,
    HEADER_STOPPED_BADGE_STYLESHEET,
    HEADER_SUBTITLE_STYLESHEET,
    HEADER_TITLE_STYLESHEET,
    HEADER_VERSION_BADGE_STYLESHEET,
    MAIN_HEADER_CONTAINER_STYLESHEET,
    STAT_CARD_TITLE_STYLESHEET,
    STAT_CARD_VALUE_STYLESHEET,
)
from session_sniffer.guis.theming import themed_qss
from session_sniffer.guis.utils import render_svg_icon_from_resource, render_svg_pixmap_from_resource, scale_by_ui
from session_sniffer.i18n import tr
from session_sniffer.notifications_state import notifications_state
from session_sniffer.rendering_core.types import TableMergeState
from session_sniffer.settings import Settings

if TYPE_CHECKING:
    from collections.abc import Sequence


class _SearchInputFilter(QObject):
    """Handle Escape key on the header search bar to clear text or drop focus."""

    def __init__(self, search_bar: QLineEdit) -> None:
        super().__init__(search_bar)
        self._search_bar = search_bar

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if watched == self._search_bar and event.type() == QEvent.Type.KeyPress and isinstance(event, QKeyEvent) and event.key() == Qt.Key.Key_Escape:
            if self._search_bar.text():
                self._search_bar.clear()
            else:
                self._search_bar.clearFocus()
            return True
        return super().eventFilter(watched, event)


class _HeaderSearchBar(QLineEdit):
    """Global search bar with responsive sizing."""

    @override
    def sizeHint(self) -> QSize:
        default_hint = super().sizeHint()
        return QSize(scale_by_ui(310), default_hint.height())

    @override
    def minimumSizeHint(self) -> QSize:
        default_hint = super().minimumSizeHint()
        return QSize(scale_by_ui(120), default_hint.height())


class _NotificationToggleButton(QPushButton):
    """Compact header icon button supporting left-click single toggle and right-click toggle-all."""

    right_clicked = Signal()

    @override
    def mouseReleaseEvent(self, e: QMouseEvent) -> None:
        if e.button() == Qt.MouseButton.RightButton and self.rect().contains(e.position().toPoint()):
            self.right_clicked.emit()
            e.accept()
            return
        super().mouseReleaseEvent(e)


class SessionHeader(QFrame):
    """Application dashboard header with branding, unified global search, and live metrics."""

    search_changed = Signal(str, str)
    filter_panel_toggled = Signal(bool)
    visual_notifications_toggle_requested = Signal()
    voice_notifications_toggle_requested = Signal()
    all_notifications_toggle_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName('mainHeader')
        self.setStyleSheet(MAIN_HEADER_CONTAINER_STYLESHEET)
        self.setFixedHeight(scale_by_ui(54))

        main_layout = QGridLayout(self)
        main_layout.setContentsMargins(scale_by_ui(6), scale_by_ui(2), scale_by_ui(6), scale_by_ui(2))
        main_layout.setSpacing(scale_by_ui(8))

        # ---------------------------------------------------------------------
        # Left Section: Branding & Status
        # ---------------------------------------------------------------------
        brand_container = QWidget()
        brand_layout = QVBoxLayout(brand_container)
        brand_layout.setSpacing(scale_by_ui(3))
        brand_layout.setContentsMargins(0, 0, 0, 0)

        title_row = QHBoxLayout()
        title_row.setSpacing(scale_by_ui(8))
        title_row.setContentsMargins(0, 0, 0, 0)

        title_label = QLabel(TITLE)
        title_label.setObjectName('headerTitle')
        title_label.setStyleSheet(HEADER_TITLE_STYLESHEET)
        title_row.addWidget(title_label)

        version_badge = QLabel(VERSION)
        version_badge.setObjectName('headerVersionBadge')
        version_badge.setStyleSheet(HEADER_VERSION_BADGE_STYLESHEET)
        title_row.addWidget(version_badge)

        self._stopped_badge = QLabel(tr('CAPTURE STOPPED'))
        self._stopped_badge.setObjectName('headerStoppedBadge')
        self._stopped_badge.setStyleSheet(HEADER_STOPPED_BADGE_STYLESHEET)
        self._stopped_badge.setVisible(False)
        title_row.addWidget(self._stopped_badge)
        title_row.addStretch(1)

        brand_layout.addLayout(title_row)

        self._subtitle_label = QLabel()
        self._subtitle_label.setObjectName('headerSubtitle')
        self._subtitle_label.setStyleSheet(HEADER_SUBTITLE_STYLESHEET)
        self._refresh_subtitle_text()
        brand_layout.addWidget(self._subtitle_label)

        main_layout.addWidget(brand_container, 0, 0, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        # ---------------------------------------------------------------------
        # Center Section: Global Search & Column Selector
        # ---------------------------------------------------------------------
        search_layout = QHBoxLayout()
        search_layout.setSpacing(scale_by_ui(6))
        search_layout.setContentsMargins(0, 0, 0, 0)

        self.search_bar = _HeaderSearchBar()
        self.search_bar.setObjectName('headerSearchBar')
        self.search_bar.setStyleSheet(HEADER_SEARCH_BAR_STYLESHEET)
        self.search_bar.setMinimumWidth(scale_by_ui(120))
        self.search_bar.setMaximumWidth(scale_by_ui(420))
        self.search_bar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        search_pixmap = render_svg_pixmap_from_resource('search.svg', scale_by_ui(14), scale_by_ui(14), '#64748b')
        self.search_bar.addAction(QIcon(search_pixmap), QLineEdit.ActionPosition.LeadingPosition)
        self.search_bar.setClearButtonEnabled(True)
        self._search_filter_guard = _SearchInputFilter(self.search_bar)
        self.search_bar.installEventFilter(self._search_filter_guard)
        self.search_bar.textChanged.connect(self._on_search_query_changed)

        self.search_combo = QComboBox()
        self.search_combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.search_combo.setObjectName('headerSearchCombo')
        self.search_combo.setStyleSheet(HEADER_SEARCH_COMBO_STYLESHEET)
        self.search_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self.search_combo.setMinimumWidth(scale_by_ui(116))
        self._populate_searchable_columns()
        self.search_combo.currentIndexChanged.connect(self._on_search_column_changed)

        self.filter_button = QPushButton(tr('Filters'))
        self.filter_button.setObjectName('headerFilterButton')
        self.filter_button.setCheckable(True)
        self.filter_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.filter_button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.filter_button.setIconSize(QSize(scale_by_ui(14), scale_by_ui(14)))
        self.filter_button.setToolTip(tr('Show or hide the player filters sidebar'))
        self.filter_button.toggled.connect(self.filter_panel_toggled.emit)

        self.set_search_placeholder_merged(is_merged=TableMergeState.is_merged())

        search_layout.addWidget(self.search_bar)
        search_layout.addWidget(self.search_combo)
        search_layout.addWidget(self.filter_button)
        main_layout.addLayout(search_layout, 0, 1, Qt.AlignmentFlag.AlignCenter)

        # ---------------------------------------------------------------------
        # Right Section: Notification Toggles + Live Metrics Container
        # ---------------------------------------------------------------------
        right_layout = QHBoxLayout()
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(scale_by_ui(8))

        notifications_card = QFrame()
        notifications_card.setObjectName('headerNotificationsContainer')
        notifications_card.setStyleSheet(HEADER_STAT_CARD_STYLESHEET)
        notifications_layout = QHBoxLayout(notifications_card)
        notifications_layout.setContentsMargins(scale_by_ui(4), scale_by_ui(4), scale_by_ui(4), scale_by_ui(4))
        notifications_layout.setSpacing(scale_by_ui(4))

        btn_size = QSize(scale_by_ui(30), scale_by_ui(28))
        icon_size = QSize(scale_by_ui(16), scale_by_ui(16))

        self._visual_btn = _NotificationToggleButton()
        self._visual_btn.setFixedSize(btn_size)
        self._visual_btn.setIconSize(icon_size)
        self._visual_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._visual_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._visual_btn.clicked.connect(self.visual_notifications_toggle_requested.emit)
        self._visual_btn.right_clicked.connect(self.all_notifications_toggle_requested.emit)
        notifications_layout.addWidget(self._visual_btn)

        self._voice_btn = _NotificationToggleButton()
        self._voice_btn.setFixedSize(btn_size)
        self._voice_btn.setIconSize(icon_size)
        self._voice_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._voice_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._voice_btn.clicked.connect(self.voice_notifications_toggle_requested.emit)
        self._voice_btn.right_clicked.connect(self.all_notifications_toggle_requested.emit)
        notifications_layout.addWidget(self._voice_btn)

        right_layout.addWidget(notifications_card)

        stats_card = QFrame()
        stats_card.setObjectName('headerStatsContainer')
        stats_card.setStyleSheet(HEADER_STAT_CARD_STYLESHEET)
        stats_card_layout = QHBoxLayout(stats_card)
        stats_card_layout.setContentsMargins(scale_by_ui(8), scale_by_ui(4), scale_by_ui(10), scale_by_ui(4))
        stats_card_layout.setSpacing(scale_by_ui(8))

        pulse_icon = QLabel()
        pulse_icon.setFixedSize(scale_by_ui(18), scale_by_ui(18))
        pulse_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pulse_icon.setPixmap(render_svg_pixmap_from_resource('activity.svg', scale_by_ui(16), scale_by_ui(16), '#22c55e'))
        stats_card_layout.addWidget(pulse_icon)

        uptime_layout = QVBoxLayout()
        uptime_layout.setSpacing(0)
        uptime_layout.setContentsMargins(0, 0, 0, 0)

        self._uptime_title = QLabel(tr('Uptime'))
        self._uptime_title.setStyleSheet(STAT_CARD_TITLE_STYLESHEET)
        uptime_layout.addWidget(self._uptime_title)

        self._uptime_value = QLabel('00:00:00')
        self._uptime_value.setStyleSheet(STAT_CARD_VALUE_STYLESHEET)
        uptime_layout.addWidget(self._uptime_value)
        stats_card_layout.addLayout(uptime_layout)

        divider = QFrame()
        divider.setFrameShape(QFrame.Shape.VLine)
        divider.setStyleSheet(HEADER_STATS_DIVIDER_STYLESHEET)
        stats_card_layout.addWidget(divider)

        packets_layout = QVBoxLayout()
        packets_layout.setSpacing(0)
        packets_layout.setContentsMargins(0, 0, 0, 0)

        self._packets_title = QLabel(tr('Captured Packets'))
        self._packets_title.setStyleSheet(STAT_CARD_TITLE_STYLESHEET)
        packets_layout.addWidget(self._packets_title)

        self._packets_value = QLabel('0')
        self._packets_value.setStyleSheet(STAT_CARD_VALUE_STYLESHEET)
        packets_layout.addWidget(self._packets_value)
        stats_card_layout.addLayout(packets_layout)

        right_layout.addWidget(stats_card)

        main_layout.addLayout(right_layout, 0, 2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        main_layout.setColumnStretch(0, 1)
        main_layout.setColumnStretch(1, 0)
        main_layout.setColumnStretch(2, 1)

        self._is_merged = TableMergeState.is_merged()
        self._visual_enabled = notifications_state.visual_enabled
        self._voice_enabled = notifications_state.voice_enabled
        self._filter_panel_open = False
        self._filter_active_count = 0

        self.set_filter_button_state(panel_open=False, active_count=0)
        self.sync_notification_buttons(
            visual_enabled=notifications_state.visual_enabled,
            voice_enabled=notifications_state.voice_enabled,
        )
        register_language_refresh(self, self._refresh_language)

    def _refresh_subtitle_text(self) -> None:
        self._subtitle_label.setText(
            themed_qss(
                tr(
                    'The best <span style="color: #22c55e; font-weight: 600;">FREE</span> and '
                    '<span style="color: #22c55e; font-weight: 600;">Open-Source</span> packet sniffer',
                ),
            ),
        )

    def _refresh_language(self) -> None:
        """Re-translate header labels, search controls, and notification tooltips on language change."""
        self._stopped_badge.setText(tr('CAPTURE STOPPED'))
        self._refresh_subtitle_text()
        self._uptime_title.setText(tr('Uptime'))
        self._packets_title.setText(tr('Captured Packets'))
        for i in range(self.search_combo.count()):
            canonical_column = self.search_combo.itemData(i, Qt.ItemDataRole.UserRole)
            if isinstance(canonical_column, str) and canonical_column:
                self.search_combo.setItemText(i, tr(canonical_column))
        self.set_search_placeholder_merged(is_merged=self._is_merged)
        self.filter_button.setToolTip(tr('Show or hide the player filters sidebar'))
        self.set_filter_button_state(panel_open=self._filter_panel_open, active_count=self._filter_active_count)
        self.sync_notification_buttons(visual_enabled=self._visual_enabled, voice_enabled=self._voice_enabled)

    def set_filter_button_state(self, *, panel_open: bool, active_count: int) -> None:
        """Synchronize the header Filters toggle button label, icon, style, and checked state."""
        self._filter_panel_open = panel_open
        self._filter_active_count = max(0, active_count)
        with QSignalBlocker(self.filter_button):
            self.filter_button.setChecked(panel_open)
        self.filter_button.setText(
            tr('Filters ({count})', count=self._filter_active_count) if self._filter_active_count > 0 else tr('Filters'),
        )
        is_highlighted = panel_open or self._filter_active_count > 0
        icon_px = scale_by_ui(14)
        self.filter_button.setIcon(
            render_svg_icon_from_resource('sliders-horizontal.svg', icon_px, icon_px, '#22c55e' if is_highlighted else '#94a3b8'),
        )
        self.filter_button.setStyleSheet(
            HEADER_FILTER_BUTTON_ACTIVE_STYLESHEET if self._filter_active_count > 0 else HEADER_FILTER_BUTTON_STYLESHEET,
        )

    def sync_notification_buttons(self, *, visual_enabled: bool, voice_enabled: bool) -> None:
        """Update visual and voice quick-toggle button icons, styles, and tooltips."""
        self._visual_enabled = visual_enabled
        self._voice_enabled = voice_enabled
        icon_px = scale_by_ui(16)
        all_hint = tr('Right-click: Mute all notifications') if (visual_enabled or voice_enabled) else tr('Right-click: Enable all notifications')

        self._visual_btn.setIcon(
            render_svg_icon_from_resource('bell.svg' if visual_enabled else 'bell-off.svg', icon_px, icon_px, '#22c55e' if visual_enabled else '#f87171'),
        )
        self._visual_btn.setStyleSheet(HEADER_NOTIFICATION_BUTTON_ENABLED_STYLESHEET if visual_enabled else HEADER_NOTIFICATION_BUTTON_MUTED_STYLESHEET)
        visual_header = tr('Visual Notifications: Enabled (this session only)') if visual_enabled else tr('Visual Notifications: Muted (this session only)')
        visual_left = tr('Left-click: Mute visual popup notifications') if visual_enabled else tr('Left-click: Enable visual popup notifications')
        visual_tooltip_lines = [visual_header, visual_left, all_hint]
        all_hotkey = Settings.get_active_shortcut('toggle_all_notifications_hotkey')
        if (visual_hotkey := Settings.get_active_shortcut('toggle_visual_notifications_hotkey')) is not None:
            visual_tooltip_lines.append(tr('Global Hotkey: {hotkey}', hotkey=visual_hotkey))
        if all_hotkey is not None:
            visual_tooltip_lines.append(tr('Global Hotkey (All): {hotkey}', hotkey=all_hotkey))
        self._visual_btn.setToolTip('\n'.join(visual_tooltip_lines))

        self._voice_btn.setIcon(
            render_svg_icon_from_resource('volume-2.svg' if voice_enabled else 'volume-x.svg', icon_px, icon_px, '#22c55e' if voice_enabled else '#f87171'),
        )
        self._voice_btn.setStyleSheet(HEADER_NOTIFICATION_BUTTON_ENABLED_STYLESHEET if voice_enabled else HEADER_NOTIFICATION_BUTTON_MUTED_STYLESHEET)
        voice_header = tr('Voice Notifications: Enabled (this session only)') if voice_enabled else tr('Voice Notifications: Muted (this session only)')
        voice_left = tr('Left-click: Mute voice notifications') if voice_enabled else tr('Left-click: Enable voice notifications')
        voice_tooltip_lines = [voice_header, voice_left, all_hint]
        if (voice_hotkey := Settings.get_active_shortcut('toggle_voice_notifications_hotkey')) is not None:
            voice_tooltip_lines.append(tr('Global Hotkey: {hotkey}', hotkey=voice_hotkey))
        if all_hotkey is not None:
            voice_tooltip_lines.append(tr('Global Hotkey (All): {hotkey}', hotkey=all_hotkey))
        self._voice_btn.setToolTip('\n'.join(voice_tooltip_lines))

    def _populate_searchable_columns(self) -> None:
        """Populate the column chooser with All Columns and common searchable columns."""
        self.search_combo.clear()
        self.search_combo.addItem(tr('All Columns'), 'All Columns')

        seen_columns: set[str] = set()
        candidate_columns: Sequence[str] = (*Settings.GUI_ALL_CONNECTED_COLUMNS, *Settings.GUI_ALL_DISCONNECTED_COLUMNS)
        for column_name in candidate_columns:
            if column_name not in SEARCHABLE_COLUMN_EXCLUSIONS and column_name not in seen_columns:
                seen_columns.add(column_name)
                self.search_combo.addItem(tr(column_name), column_name)

    def _selected_search_column(self) -> str:
        canonical = self.search_combo.currentData(Qt.ItemDataRole.UserRole)
        if isinstance(canonical, str) and canonical:
            return canonical
        return 'All Columns'

    def focus_search(self) -> None:
        """Focus the global search input and select all current query text."""
        self.search_bar.setFocus()
        self.search_bar.selectAll()

    def set_search_placeholder_merged(self, *, is_merged: bool) -> None:
        """Update search placeholder and tooltip based on whether tables are merged."""
        self._is_merged = is_merged
        if is_merged:
            self.search_bar.setPlaceholderText(tr('Search players...'))
            self.search_combo.setToolTip(tr('Filter search to a specific column'))
        else:
            self.search_bar.setPlaceholderText(tr('Search connected + disconnected players...'))
            self.search_combo.setToolTip(tr('Filter search to a specific column across both tables'))
        focus_shortcut = Settings.get_active_shortcut('shortcut_focus_search')
        self.search_bar.setToolTip(tr('Shortcut: {shortcut}', shortcut=focus_shortcut) if focus_shortcut is not None else '')

    def set_capture_running(self, *, is_running: bool) -> None:
        """Toggle the visibility of the capture stopped badge."""
        self._stopped_badge.setVisible(not is_running)

    def update_stats(self, *, uptime_seconds: int, total_packets: int) -> None:
        """Update the live uptime and captured packet count card labels."""
        hours = uptime_seconds // 3600
        minutes = (uptime_seconds % 3600) // 60
        seconds = uptime_seconds % 60
        self._uptime_value.setText(f'{hours:02d}:{minutes:02d}:{seconds:02d}')
        self._packets_value.setText(f'{total_packets:,}')

    def _on_search_query_changed(self, text: str) -> None:
        selected_column = self._selected_search_column()
        self.search_changed.emit(text.strip(), selected_column)

    def _on_search_column_changed(self, _index: int) -> None:
        text = self.search_bar.text().strip()
        selected_column = self._selected_search_column()
        self.search_changed.emit(text, selected_column)
