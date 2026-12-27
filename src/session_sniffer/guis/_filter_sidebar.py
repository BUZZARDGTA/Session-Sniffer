"""Amazon-style collapsible player filter sidebar for Session Sniffer."""

from typing import TYPE_CHECKING, Final, override

from PySide6.QtCore import QSignalBlocker, QSize, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from session_sniffer.guis._filter_widgets import FilterAccordionSection, RangeFilterRow, SegmentedToggle
from session_sniffer.guis._session_info_format import format_session_label
from session_sniffer.guis.country_data import (
    CONTINENT_NAMES,
    COUNTRY_NAMES,
    get_continent_code,
    get_country_flag_code,
)
from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.live_theme import register_post_theme_refresh
from session_sniffer.guis.stylesheets import (
    FILTER_COMBO_STYLESHEET,
    FILTER_COUNTRY_LIST_STYLESHEET,
    FILTER_EMPTY_HINT_STYLESHEET,
    FILTER_FIELD_LABEL_STYLESHEET,
    FILTER_INPUT_STYLESHEET,
    FILTER_PICK_BUTTON_STYLESHEET,
    FILTER_SECONDARY_BUTTON_STYLESHEET,
    FILTER_SIDEBAR_CONTAINER_STYLESHEET,
    FILTER_SIDEBAR_COUNT_BADGE_STYLESHEET,
    FILTER_SIDEBAR_HEADER_STYLESHEET,
    FILTER_SIDEBAR_ICON_BUTTON_STYLESHEET,
    FILTER_SIDEBAR_TITLE_STYLESHEET,
)
from session_sniffer.guis.utils import load_country_flag_icon, render_svg_icon_from_resource, render_svg_pixmap_from_resource, scale_by_ui
from session_sniffer.i18n import tr
from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.rendering_core.player_filter import (
    BANDWIDTH_UNIT_BYTES,
    DURATION_UNIT_SECONDS,
    RATE_UNIT_BYTES,
    PlayerFilterCriteria,
    parse_geo_mode,
    parse_ports_filter_text,
    parse_table_scope,
    parse_tristate,
)
from session_sniffer.rendering_core.types import SessionFilterState
from session_sniffer.settings import Settings
lazy from session_sniffer.guis._combo_rule_editor import ContinentSelectionDialog, CountrySelectionDialog

if TYPE_CHECKING:
    from PySide6.QtGui import QKeyEvent

_SIDEBAR_WIDTH_PX: Final[int] = 276
_COUNTRY_LIST_MAX_HEIGHT_PX: Final[int] = 148
_DEBOUNCE_MS: Final[int] = 150
_HEADER_ICON_PX: Final[int] = 15
_SMALL_ICON_PX: Final[int] = 13
_MAX_VISIBLE_CONTINENT_NAMES: Final[int] = 2


class PlayerFilterSidebar(QFrame):
    """Amazon-style collapsible filter sidebar for narrowing connected and disconnected players."""

    criteria_changed = Signal(object)
    session_filter_requested = Signal(int)
    session_pick_mode_changed = Signal()
    close_requested = Signal()

    _TRISTATE_SPECS: Final[tuple[tuple[str, str], ...]] = (
        ('vpn', 'VPN'),
        ('mobile', 'Mobile'),
        ('hosting', 'Hosting'),
        ('pinging', 'Pinging'),
        ('has_username', 'Has Username'),
        ('is_userip', 'UserIP'),
        ('is_third_party_server', 'Third-Party Server'),
        ('is_gta5_relay', 'GTA5 Relay'),
    )

    _TIME_RANGE_SPECS: Final[tuple[tuple[str, str], ...]] = (
        ('session_time', 'Session Time'),
        ('total_session_time', 'T. Session Time'),
        ('last_seen_ago', 'Last Seen (ago)'),
        ('first_seen_ago', 'First Seen (ago)'),
    )

    _TRAFFIC_COUNT_SPECS: Final[tuple[tuple[str, str], ...]] = (
        ('rejoins', 'Rejoins'),
        ('packets', 'Packets'),
        ('total_packets', 'T. Packets'),
        ('pps', 'PPS'),
    )

    _BANDWIDTH_SPECS: Final[tuple[tuple[str, str], ...]] = (
        ('bandwidth', 'Bandwidth'),
        ('total_bandwidth', 'T. Bandwidth'),
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName('filterSidebar')
        self.setStyleSheet(FILTER_SIDEBAR_CONTAINER_STYLESHEET)
        self.setFixedWidth(scale_by_ui(_SIDEBAR_WIDTH_PX))
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)
        self.setVisible(False)

        self._sections: dict[str, FilterAccordionSection] = {}
        self._field_labels: list[tuple[QLabel, str]] = []
        self._tristate_toggles: dict[str, SegmentedToggle] = {}
        self._range_rows: dict[str, RangeFilterRow] = {}
        self._selected_countries: frozenset[str] = frozenset()
        self._selected_continents: frozenset[str] = frozenset()
        self._last_country_signature: tuple[object, ...] = ()
        self._last_session_signature: tuple[object, ...] = ()

        self._text_debounce = QTimer(self)
        self._text_debounce.setSingleShot(True)
        self._text_debounce.setInterval(_DEBOUNCE_MS)
        self._text_debounce.timeout.connect(self._emit_criteria_changed)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self._build_sidebar_header(root_layout)

        scroll = QScrollArea()
        scroll.setObjectName('filterSidebarScroll')
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        scroll_content = QWidget()
        scroll_content.setObjectName('filterSidebarScrollContent')
        self._sections_layout = QVBoxLayout(scroll_content)
        self._sections_layout.setContentsMargins(scale_by_ui(8), scale_by_ui(8), scale_by_ui(8), scale_by_ui(8))
        self._sections_layout.setSpacing(scale_by_ui(6))

        self._build_scope_section()
        self._build_status_section()
        self._build_time_section()
        self._build_location_section()
        self._build_traffic_section()
        self._build_network_section()
        self._sections_layout.addStretch(1)

        scroll.setWidget(scroll_content)
        root_layout.addWidget(scroll, 1)

        self.sync_feature_set_visibility()
        self.refresh_dynamic_facets(force=True)
        register_language_refresh(self, self._refresh_language)
        register_post_theme_refresh(self, self._refresh_theme)

    def _build_sidebar_header(self, root_layout: QVBoxLayout) -> None:
        header = QFrame()
        header.setObjectName('filterSidebarHeader')
        header.setStyleSheet(FILTER_SIDEBAR_HEADER_STYLESHEET)
        header.setFixedHeight(scale_by_ui(38))
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(scale_by_ui(10), scale_by_ui(4), scale_by_ui(8), scale_by_ui(4))
        header_layout.setSpacing(scale_by_ui(6))

        self._header_icon_label = QLabel()
        self._header_icon_label.setFixedSize(scale_by_ui(_HEADER_ICON_PX), scale_by_ui(_HEADER_ICON_PX))
        self._header_icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._title_label = QLabel(tr('Filters'))
        self._title_label.setStyleSheet(FILTER_SIDEBAR_TITLE_STYLESHEET)

        self._count_badge = QLabel('0')
        self._count_badge.setStyleSheet(FILTER_SIDEBAR_COUNT_BADGE_STYLESHEET)
        self._count_badge.setVisible(False)

        self._reset_btn = QPushButton(tr('Reset'))
        self._reset_btn.setStyleSheet(FILTER_SIDEBAR_ICON_BUTTON_STYLESHEET)
        self._reset_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._reset_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._reset_btn.setIconSize(QSize(scale_by_ui(12), scale_by_ui(12)))
        self._reset_btn.setToolTip(tr('Reset all active filters'))
        self._reset_btn.setEnabled(False)
        self._reset_btn.clicked.connect(lambda: self.reset_all_filters(reset_session=True))

        self._close_btn = QToolButton()
        self._close_btn.setStyleSheet(FILTER_SIDEBAR_ICON_BUTTON_STYLESHEET)
        self._close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._close_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._close_btn.setFixedSize(scale_by_ui(24), scale_by_ui(24))
        self._close_btn.setIconSize(QSize(scale_by_ui(_SMALL_ICON_PX), scale_by_ui(_SMALL_ICON_PX)))
        self._close_btn.setToolTip(tr('Close filters sidebar'))
        self._close_btn.clicked.connect(self.close_requested.emit)

        header_layout.addWidget(self._header_icon_label)
        header_layout.addWidget(self._title_label)
        header_layout.addWidget(self._count_badge)
        header_layout.addStretch(1)
        header_layout.addWidget(self._reset_btn)
        header_layout.addWidget(self._close_btn)
        root_layout.addWidget(header)
        self._refresh_header_icons()

    def _add_field_label(self, parent_layout: QVBoxLayout, text_key: str) -> QLabel:
        lbl = QLabel(tr(text_key))
        lbl.setStyleSheet(FILTER_FIELD_LABEL_STYLESHEET)
        parent_layout.addWidget(lbl)
        self._field_labels.append((lbl, text_key))
        return lbl

    def _build_scope_section(self) -> None:
        section = FilterAccordionSection('Scope', expanded=True)
        self._sections['scope'] = section
        body = section.body_layout()

        self._add_field_label(body, 'Table')
        self._table_scope_toggle = SegmentedToggle(
            (('all', 'All Tables'), ('connected', 'Connected'), ('disconnected', 'Disconnected')),
            default_value='all',
        )
        self._table_scope_toggle.value_changed.connect(self._on_toggle_changed)
        body.addWidget(self._table_scope_toggle)

        self._add_field_label(body, 'Session')
        session_row = QHBoxLayout()
        session_row.setContentsMargins(0, 0, 0, 0)
        session_row.setSpacing(scale_by_ui(4))

        self._session_combo = QComboBox()
        self._session_combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._session_combo.setStyleSheet(FILTER_COMBO_STYLESHEET)
        self._session_combo.currentIndexChanged.connect(self._on_session_combo_changed)
        session_row.addWidget(self._session_combo, 1)

        self._pick_session_btn = QToolButton()
        self._pick_session_btn.setCheckable(True)
        self._pick_session_btn.setStyleSheet(FILTER_PICK_BUTTON_STYLESHEET)
        self._pick_session_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._pick_session_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._pick_session_btn.setFixedSize(scale_by_ui(24), scale_by_ui(24))
        self._pick_session_btn.setIconSize(QSize(scale_by_ui(_SMALL_ICON_PX), scale_by_ui(_SMALL_ICON_PX)))
        self._pick_session_btn.clicked.connect(self._on_pick_session_button_clicked)
        session_row.addWidget(self._pick_session_btn)
        self._sync_pick_session_button_visuals()

        body.addLayout(session_row)

        self._sections_layout.addWidget(section)

    def _build_status_section(self) -> None:
        section = FilterAccordionSection('Status & Flags', expanded=True)
        self._sections['status'] = section
        body = section.body_layout()

        self._gta5_relay_row: QWidget | None = None
        for key, label_key in self._TRISTATE_SPECS:
            row_widget = QWidget()
            row_layout = QVBoxLayout(row_widget)
            row_layout.setContentsMargins(0, 0, 0, 0)
            row_layout.setSpacing(scale_by_ui(2))

            self._add_field_label(row_layout, label_key)
            toggle = SegmentedToggle(
                (('any', 'Any'), ('yes', 'Yes'), ('no', 'No')),
                default_value='any',
            )
            toggle.value_changed.connect(self._on_toggle_changed)
            self._tristate_toggles[key] = toggle
            row_layout.addWidget(toggle)
            body.addWidget(row_widget)
            if key == 'is_gta5_relay':
                self._gta5_relay_row = row_widget

        self._sections_layout.addWidget(section)

    def _build_time_section(self) -> None:
        section = FilterAccordionSection('Time & Duration', expanded=True)
        self._sections['time'] = section
        body = section.body_layout()

        for key, label_key in self._TIME_RANGE_SPECS:
            self._add_field_label(body, label_key)
            row = RangeFilterRow(unit_multipliers=DURATION_UNIT_SECONDS, default_unit='s', allow_decimals=True)
            row.range_changed.connect(self._emit_criteria_changed)
            self._range_rows[key] = row
            body.addWidget(row)

        self._sections_layout.addWidget(section)

    def _build_location_section(self) -> None:
        section = FilterAccordionSection('Location', expanded=True)
        self._sections['location'] = section
        body = section.body_layout()

        countries_hdr = QHBoxLayout()
        countries_hdr.setContentsMargins(0, 0, 0, 0)
        countries_hdr.setSpacing(scale_by_ui(6))
        countries_lbl = QLabel(tr('Countries'))
        countries_lbl.setStyleSheet(FILTER_FIELD_LABEL_STYLESHEET)
        self._field_labels.append((countries_lbl, 'Countries'))
        countries_hdr.addWidget(countries_lbl)
        countries_hdr.addStretch(1)
        body.addLayout(countries_hdr)

        self._countries_mode_toggle = SegmentedToggle(
            (('include', 'Include'), ('exclude', 'Exclude')),
            default_value='include',
        )
        self._countries_mode_toggle.value_changed.connect(self._on_countries_mode_changed)
        body.addWidget(self._countries_mode_toggle)

        self._country_search_edit = QLineEdit()
        self._country_search_edit.setStyleSheet(FILTER_INPUT_STYLESHEET)
        self._country_search_edit.setPlaceholderText(tr('Search countries\u2026'))
        self._country_search_edit.setClearButtonEnabled(True)
        self._country_search_edit.textChanged.connect(self._filter_country_list)
        body.addWidget(self._country_search_edit)

        self._country_list = QListWidget()
        self._country_list.setStyleSheet(FILTER_COUNTRY_LIST_STYLESHEET)
        self._country_list.setSelectionMode(QListWidget.SelectionMode.NoSelection)
        self._country_list.setMaximumHeight(scale_by_ui(_COUNTRY_LIST_MAX_HEIGHT_PX))
        self._country_list.setIconSize(QSize(scale_by_ui(18), scale_by_ui(12)))
        self._country_list.itemChanged.connect(self._on_country_item_changed)
        body.addWidget(self._country_list)

        self._no_countries_hint = QLabel(tr('No countries detected yet'))
        self._no_countries_hint.setStyleSheet(FILTER_EMPTY_HINT_STYLESHEET)
        self._no_countries_hint.setVisible(False)
        body.addWidget(self._no_countries_hint)

        self._all_countries_btn = QPushButton(tr('All Countries\u2026'))
        self._all_countries_btn.setStyleSheet(FILTER_SECONDARY_BUTTON_STYLESHEET)
        self._all_countries_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._all_countries_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._all_countries_btn.clicked.connect(self._open_all_countries_dialog)
        body.addWidget(self._all_countries_btn)

        self._add_field_label(body, 'Continents')
        self._continents_mode_toggle = SegmentedToggle(
            (('include', 'Include'), ('exclude', 'Exclude')),
            default_value='include',
        )
        self._continents_mode_toggle.value_changed.connect(self._on_continents_mode_changed)
        body.addWidget(self._continents_mode_toggle)

        self._continents_btn = QPushButton(tr('Select Continents\u2026'))
        self._continents_btn.setStyleSheet(FILTER_SECONDARY_BUTTON_STYLESHEET)
        self._continents_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._continents_btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._continents_btn.clicked.connect(self._open_continents_dialog)
        body.addWidget(self._continents_btn)

        self._continents_summary_label = QLabel('')
        self._continents_summary_label.setStyleSheet(FILTER_EMPTY_HINT_STYLESHEET)
        self._continents_summary_label.setWordWrap(True)
        self._continents_summary_label.setVisible(False)
        body.addWidget(self._continents_summary_label)

        self._add_field_label(body, 'Region / City')
        self._region_city_edit = QLineEdit()
        self._region_city_edit.setStyleSheet(FILTER_INPUT_STYLESHEET)
        self._region_city_edit.setPlaceholderText(tr('e.g. California, Paris\u2026'))
        self._region_city_edit.setClearButtonEnabled(True)
        self._region_city_edit.textChanged.connect(self._on_filter_text_edited)
        body.addWidget(self._region_city_edit)

        self._sections_layout.addWidget(section)

    def _build_traffic_section(self) -> None:
        section = FilterAccordionSection('Traffic & Ports', expanded=False)
        self._sections['traffic'] = section
        body = section.body_layout()

        for key, label_key in self._TRAFFIC_COUNT_SPECS:
            self._add_field_label(body, label_key)
            row = RangeFilterRow(allow_decimals=False)
            row.range_changed.connect(self._emit_criteria_changed)
            self._range_rows[key] = row
            body.addWidget(row)

        for key, label_key in self._BANDWIDTH_SPECS:
            self._add_field_label(body, label_key)
            row = RangeFilterRow(unit_multipliers=BANDWIDTH_UNIT_BYTES, default_unit='KB', allow_decimals=True)
            row.range_changed.connect(self._emit_criteria_changed)
            self._range_rows[key] = row
            body.addWidget(row)

        self._add_field_label(body, 'BPS')
        bps_row = RangeFilterRow(unit_multipliers=RATE_UNIT_BYTES, default_unit='KB/s', allow_decimals=True)
        bps_row.range_changed.connect(self._emit_criteria_changed)
        self._range_rows['bps'] = bps_row
        body.addWidget(bps_row)

        self._add_field_label(body, 'Ports')
        self._ports_edit = QLineEdit()
        self._ports_edit.setStyleSheet(FILTER_INPUT_STYLESHEET)
        self._ports_edit.setPlaceholderText(tr('e.g. 6672, 61455'))
        self._ports_edit.setClearButtonEnabled(True)
        self._ports_edit.textChanged.connect(self._on_filter_text_edited)
        body.addWidget(self._ports_edit)

        self._sections_layout.addWidget(section)

    def _build_network_section(self) -> None:
        section = FilterAccordionSection('Network', expanded=False)
        self._sections['network'] = section
        body = section.body_layout()

        self._add_field_label(body, 'ASN / ISP')
        self._asn_isp_edit = QLineEdit()
        self._asn_isp_edit.setStyleSheet(FILTER_INPUT_STYLESHEET)
        self._asn_isp_edit.setPlaceholderText(tr('e.g. Comcast, Mullvad, AS15169\u2026'))
        self._asn_isp_edit.setClearButtonEnabled(True)
        self._asn_isp_edit.textChanged.connect(self._on_filter_text_edited)
        body.addWidget(self._asn_isp_edit)

        self._sections_layout.addWidget(section)

    def current_criteria(self) -> PlayerFilterCriteria:
        """Build and return an immutable `PlayerFilterCriteria` from current sidebar controls."""
        is_gta5 = Settings.is_gta5_feature_set()
        return PlayerFilterCriteria(
            table_scope=parse_table_scope(self._table_scope_toggle.value()),
            vpn=parse_tristate(self._tristate_toggles['vpn'].value()),
            mobile=parse_tristate(self._tristate_toggles['mobile'].value()),
            hosting=parse_tristate(self._tristate_toggles['hosting'].value()),
            pinging=parse_tristate(self._tristate_toggles['pinging'].value()),
            has_username=parse_tristate(self._tristate_toggles['has_username'].value()),
            is_userip=parse_tristate(self._tristate_toggles['is_userip'].value()),
            is_third_party_server=parse_tristate(self._tristate_toggles['is_third_party_server'].value()),
            is_gta5_relay=parse_tristate(self._tristate_toggles['is_gta5_relay'].value()) if is_gta5 else 'any',
            session_time=self._range_rows['session_time'].get_range(),
            total_session_time=self._range_rows['total_session_time'].get_range(),
            last_seen_ago=self._range_rows['last_seen_ago'].get_range(),
            first_seen_ago=self._range_rows['first_seen_ago'].get_range(),
            rejoins=self._range_rows['rejoins'].get_range(),
            packets=self._range_rows['packets'].get_range(),
            total_packets=self._range_rows['total_packets'].get_range(),
            pps=self._range_rows['pps'].get_range(),
            bandwidth=self._range_rows['bandwidth'].get_range(),
            total_bandwidth=self._range_rows['total_bandwidth'].get_range(),
            bps=self._range_rows['bps'].get_range(),
            ports=parse_ports_filter_text(self._ports_edit.text()),
            countries=self._selected_countries,
            countries_mode=parse_geo_mode(self._countries_mode_toggle.value()),
            continents=self._selected_continents,
            continents_mode=parse_geo_mode(self._continents_mode_toggle.value()),
            region_or_city=self._region_city_edit.text().strip(),
            asn_or_isp=self._asn_isp_edit.text().strip(),
        )

    def reset_all_filters(self, *, reset_session: bool = True) -> None:
        """Reset all filter controls to defaults and emit updated criteria."""
        self._text_debounce.stop()
        self._table_scope_toggle.set_value('all', emit=False)
        for toggle in self._tristate_toggles.values():
            toggle.set_value('any', emit=False)
        for row in self._range_rows.values():
            row.clear(emit=False)

        self._selected_countries = frozenset()
        self._selected_continents = frozenset()
        self._countries_mode_toggle.set_value('include', emit=False)
        self._continents_mode_toggle.set_value('include', emit=False)
        with (
            QSignalBlocker(self._country_search_edit),
            QSignalBlocker(self._region_city_edit),
            QSignalBlocker(self._ports_edit),
            QSignalBlocker(self._asn_isp_edit),
        ):
            self._country_search_edit.clear()
            self._region_city_edit.clear()
            self._ports_edit.clear()
            self._asn_isp_edit.clear()

        self._update_continents_summary()
        self._rebuild_country_list(force=True)
        if reset_session and SessionFilterState.get_selected_session() != SessionFilterState.FILTER_ALL:
            self.sync_session_selection(SessionFilterState.FILTER_ALL)
            self.session_filter_requested.emit(SessionFilterState.FILTER_ALL)
        self._emit_criteria_changed()

    def clear_filter_key(self, filter_key: str) -> None:
        """Clear a single filter facet identified by *filter_key*."""
        if filter_key == 'session':
            self.sync_session_selection(SessionFilterState.FILTER_ALL)
            self.session_filter_requested.emit(SessionFilterState.FILTER_ALL)
        elif filter_key == 'table_scope':
            self._table_scope_toggle.set_value('all', emit=True)
        elif filter_key in self._tristate_toggles:
            self._tristate_toggles[filter_key].set_value('any', emit=True)
        elif filter_key in self._range_rows:
            self._range_rows[filter_key].clear(emit=True)
        else:
            self._clear_text_or_geo_filter_key(filter_key)

    def _clear_text_or_geo_filter_key(self, filter_key: str) -> None:
        text_edits = {
            'ports': self._ports_edit,
            'region_or_city': self._region_city_edit,
            'asn_or_isp': self._asn_isp_edit,
        }
        if (edit := text_edits.get(filter_key)) is not None:
            self._text_debounce.stop()
            with QSignalBlocker(edit):
                edit.clear()
            self._emit_criteria_changed()
            return
        if filter_key == 'countries' or filter_key.startswith('country:'):
            code = filter_key.split(':', 1)[1] if ':' in filter_key else ''
            self._selected_countries = frozenset(c for c in self._selected_countries if code and c != code)
            self._rebuild_country_list(force=True)
            self._emit_criteria_changed()
            return
        if filter_key == 'continents' or filter_key.startswith('continent:'):
            code = filter_key.split(':', 1)[1] if ':' in filter_key else ''
            self._selected_continents = frozenset(c for c in self._selected_continents if code and c != code)
            self._update_continents_summary()
            self._emit_criteria_changed()

    def sync_session_selection(self, session_id: int) -> None:
        """Synchronize the sidebar Session dropdown with *session_id* without emitting changes."""
        self._refresh_session_combo(target_session=session_id, force=True)

    def sync_feature_set_visibility(self) -> None:
        """Show or hide GTA V-only filter rows when the active feature set changes."""
        is_gta5 = Settings.is_gta5_feature_set()
        if self._gta5_relay_row is not None:
            self._gta5_relay_row.setVisible(is_gta5)
        if not is_gta5 and self._tristate_toggles['is_gta5_relay'].value() != 'any':
            self._tristate_toggles['is_gta5_relay'].set_value('any', emit=True)
        self.update_status_indicators(SessionFilterState.get_selected_session())

    def refresh_dynamic_facets(self, *, force: bool = False) -> None:
        """Refresh the Session dropdown and detected Countries list from live player state."""
        self._refresh_session_combo(target_session=SessionFilterState.get_selected_session(), force=force)
        self._rebuild_country_list(force=force)

    def update_status_indicators(self, selected_session: int) -> None:
        """Update header badge, Reset button state, and section active dots."""
        criteria = self.current_criteria()
        session_active = selected_session != SessionFilterState.FILTER_ALL
        total_active = criteria.active_count(session_filter_active=session_active)
        self._count_badge.setText(str(total_active))
        self._count_badge.setVisible(total_active > 0)
        self._reset_btn.setEnabled(total_active > 0)

        self._sections['scope'].set_has_active(active=session_active or criteria.table_scope != 'all')
        self._sections['status'].set_has_active(
            active=any(
                val != 'any'
                for val in (
                    criteria.vpn,
                    criteria.mobile,
                    criteria.hosting,
                    criteria.pinging,
                    criteria.has_username,
                    criteria.is_userip,
                    criteria.is_third_party_server,
                    criteria.is_gta5_relay,
                )
            ),
        )
        self._sections['time'].set_has_active(
            active=any(
                rng.is_active()
                for rng in (
                    criteria.session_time,
                    criteria.total_session_time,
                    criteria.last_seen_ago,
                    criteria.first_seen_ago,
                )
            ),
        )
        self._sections['location'].set_has_active(
            active=bool(criteria.countries or criteria.continents or criteria.region_or_city),
        )
        self._sections['traffic'].set_has_active(
            active=any(
                rng.is_active()
                for rng in (
                    criteria.rejoins,
                    criteria.packets,
                    criteria.total_packets,
                    criteria.pps,
                    criteria.bandwidth,
                    criteria.total_bandwidth,
                    criteria.bps,
                )
            )
            or bool(criteria.ports),
        )
        self._sections['network'].set_has_active(active=bool(criteria.asn_or_isp))

    def active_chip_specs(self, selected_session: int) -> list[tuple[str, str]]:
        """Build `(filter_key, localized_label)` tuples for `ActiveFilterChipsBar`."""
        criteria = self.current_criteria()
        chips: list[tuple[str, str]] = []

        if selected_session != SessionFilterState.FILTER_ALL:
            if selected_session == SessionFilterState.FILTER_CURRENT:
                session_text = tr('Current Session ({label})', label=format_session_label(SessionTracker.get_current_session_id()))
            else:
                session_text = tr('Past Session ({label})', label=format_session_label(selected_session))
            chips.append(('session', f"{tr('Session')}: {session_text}"))

        if criteria.table_scope == 'connected':
            chips.append(('table_scope', tr('Connected Only')))
        elif criteria.table_scope == 'disconnected':
            chips.append(('table_scope', tr('Disconnected Only')))

        for key, label_key in self._TRISTATE_SPECS:
            if key == 'is_gta5_relay' and not Settings.is_gta5_feature_set():
                continue
            val = self._tristate_toggles[key].value()
            if val != 'any':
                chips.append((key, f"{tr(label_key)}: {tr('Yes') if val == 'yes' else tr('No')}"))

        for key, label_key in (*self._TIME_RANGE_SPECS, *self._TRAFFIC_COUNT_SPECS, *self._BANDWIDTH_SPECS, ('bps', 'BPS')):
            summary = self._range_rows[key].format_summary()
            if summary is not None:
                chips.append((key, f'{tr(label_key)}: {summary}'))

        if criteria.ports:
            ports_text = ', '.join(str(port) for port in sorted(criteria.ports))
            chips.append(('ports', f"{tr('Ports')}: {ports_text}"))

        for code in sorted(criteria.countries):
            name = COUNTRY_NAMES.get(code, code)
            display = f'{name} ({code})'
            label = tr('Exclude {label}', label=display) if criteria.countries_mode == 'exclude' else f"{tr('Country')}: {display}"
            chips.append((f'country:{code}', label))

        for code in sorted(criteria.continents):
            name = CONTINENT_NAMES.get(code, code)
            label = tr('Exclude {label}', label=name) if criteria.continents_mode == 'exclude' else f"{tr('Continent')}: {name}"
            chips.append((f'continent:{code}', label))

        if criteria.region_or_city:
            chips.append(('region_or_city', f"{tr('Region / City')}: {criteria.region_or_city}"))

        if criteria.asn_or_isp:
            chips.append(('asn_or_isp', f"{tr('ASN / ISP')}: {criteria.asn_or_isp}"))

        return chips

    def _emit_criteria_changed(self) -> None:
        criteria = self.current_criteria()
        self.update_status_indicators(SessionFilterState.get_selected_session())
        self.criteria_changed.emit(criteria)

    def _on_toggle_changed(self, _value: str) -> None:
        self._emit_criteria_changed()

    def _on_countries_mode_changed(self, _value: str) -> None:
        self._on_geo_mode_changed(has_selection=bool(self._selected_countries))

    def _on_continents_mode_changed(self, _value: str) -> None:
        self._on_geo_mode_changed(has_selection=bool(self._selected_continents))

    def _on_filter_text_edited(self, _text: str) -> None:
        self._text_debounce.start()

    def _on_geo_mode_changed(self, *, has_selection: bool) -> None:
        if has_selection:
            self._emit_criteria_changed()

    def _on_session_combo_changed(self, index: int) -> None:
        if index < 0:
            return
        data = self._session_combo.itemData(index, Qt.ItemDataRole.UserRole)
        if isinstance(data, int) and data != SessionFilterState.get_selected_session():
            self.session_filter_requested.emit(data)

    def _refresh_session_combo(self, *, target_session: int, force: bool = False) -> None:
        current_session_id = SessionTracker.get_current_session_id()
        all_sessions = SessionTracker.get_all_session_ids()
        past_sessions = [sid for sid in all_sessions if sid < current_session_id]

        entries: list[tuple[int, str]] = [
            (SessionFilterState.FILTER_ALL, tr('All Sessions')),
            (SessionFilterState.FILTER_CURRENT, tr('Current Session ({label})', label=format_session_label(current_session_id))),
        ]
        entries.extend(
            (sid, tr('Past Session ({label})', label=format_session_label(sid)))
            for sid in reversed(past_sessions)
        )

        signature = (tuple(entries), target_session)
        if not force and signature == self._last_session_signature:
            return
        self._last_session_signature = signature

        with QSignalBlocker(self._session_combo):
            self._session_combo.clear()
            for sid, label in entries:
                self._session_combo.addItem(label, sid)
            idx = self._session_combo.findData(target_session)
            self._session_combo.setCurrentIndex(max(0, idx))

    def _collect_country_counts(self) -> dict[str, int]:
        players_by_ip = {player.ip: player for player in SessionTracker.get_all_snapshot_players()}
        players_by_ip.update({player.ip: player for player in PlayersRegistry.get_all_players()})
        counts: dict[str, int] = {}
        for player in players_by_ip.values():
            country_name, country_code = player.iplookup.resolve_country()
            resolved_code: str | None = None
            if country_code not in {'', '...', 'N/A'}:
                resolved_code = country_code.strip().upper()
            elif country_name not in {'', '...', 'N/A'}:
                resolved_code = get_country_flag_code(country_name)
            if resolved_code is not None:
                counts[resolved_code] = counts.get(resolved_code, 0) + 1
        return counts

    def _rebuild_country_list(self, *, force: bool = False) -> None:
        counts = self._collect_country_counts()
        all_codes = sorted(
            set(counts.keys()) | set(self._selected_countries),
            key=lambda c: (-counts.get(c, 0), COUNTRY_NAMES.get(c, c)),
        )
        signature = (
            tuple((code, counts.get(code, 0), code in self._selected_countries) for code in all_codes),
        )
        if not force and signature == self._last_country_signature:
            return
        self._last_country_signature = signature

        scroll_bar = self._country_list.verticalScrollBar()
        saved_scroll = scroll_bar.value()

        with QSignalBlocker(self._country_list):
            self._country_list.clear()
            for code in all_codes:
                name = COUNTRY_NAMES.get(code, code)
                count = counts.get(code, 0)
                item = QListWidgetItem(f'{name} ({code}) - {count}')
                item.setData(Qt.ItemDataRole.UserRole, code)
                item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable)
                item.setCheckState(Qt.CheckState.Checked if code in self._selected_countries else Qt.CheckState.Unchecked)
                if (icon := load_country_flag_icon(code)) is not None:
                    item.setIcon(icon)
                self._country_list.addItem(item)

        has_items = bool(all_codes)
        self._country_list.setVisible(has_items)
        self._country_search_edit.setVisible(has_items)
        self._no_countries_hint.setVisible(not has_items)
        self._filter_country_list(self._country_search_edit.text())
        scroll_bar.setValue(saved_scroll)

    def _filter_country_list(self, text: str) -> None:
        query = text.strip().casefold()
        for i in range(self._country_list.count()):
            item = self._country_list.item(i)
            item.setHidden(bool(query) and query not in item.text().casefold())

    def _on_country_item_changed(self, _item: QListWidgetItem) -> None:
        selected: set[str] = set()
        for i in range(self._country_list.count()):
            row_item = self._country_list.item(i)
            if row_item.checkState() == Qt.CheckState.Checked:
                code = row_item.data(Qt.ItemDataRole.UserRole)
                if isinstance(code, str) and code:
                    selected.add(code)
        self._selected_countries = frozenset(selected)
        self._emit_criteria_changed()

    def _open_all_countries_dialog(self) -> None:
        preselected = [COUNTRY_NAMES.get(code, code) for code in self._selected_countries]
        dialog = CountrySelectionDialog(self.window(), preselected_countries=preselected)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            codes: set[str] = set()
            for name in dialog.selected_countries():
                if (code := get_country_flag_code(name)) is not None:
                    codes.add(code)
            self._selected_countries = frozenset(codes)
            self._rebuild_country_list(force=True)
            self._emit_criteria_changed()

    def _open_continents_dialog(self) -> None:
        preselected = [CONTINENT_NAMES.get(code, code) for code in self._selected_continents]
        dialog = ContinentSelectionDialog(self.window(), preselected_continents=preselected)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            codes: set[str] = set()
            for name in dialog.selected_continents():
                if (code := get_continent_code(name)) is not None:
                    codes.add(code)
            self._selected_continents = frozenset(codes)
            self._update_continents_summary()
            self._emit_criteria_changed()

    def _update_continents_summary(self) -> None:
        if not self._selected_continents:
            self._continents_summary_label.setText('')
            self._continents_summary_label.setVisible(False)
            return
        names = [CONTINENT_NAMES.get(code, code) for code in sorted(self._selected_continents)]
        text = ', '.join(names) if len(names) <= _MAX_VISIBLE_CONTINENT_NAMES else tr('{count} selected', count=len(names))
        self._continents_summary_label.setText(text)
        self._continents_summary_label.setVisible(True)

    def is_session_pick_mode_active(self) -> bool:
        """Return `True` when click-to-pick session mode is currently armed."""
        return self._pick_session_btn.isChecked()

    def set_session_pick_mode(self, *, active: bool) -> None:
        """Arm or disarm click-to-pick session mode and notify listeners on change."""
        changed = self._pick_session_btn.isChecked() != active
        with QSignalBlocker(self._pick_session_btn):
            self._pick_session_btn.setChecked(active)
        self._sync_pick_session_button_visuals()
        if changed:
            self.session_pick_mode_changed.emit()

    @override
    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Cancel click-to-pick session mode when pressing Escape."""
        if event.key() == Qt.Key.Key_Escape and self.is_session_pick_mode_active():
            self.set_session_pick_mode(active=False)
            event.accept()
            return
        super().keyPressEvent(event)

    def _on_pick_session_button_clicked(self) -> None:
        self._sync_pick_session_button_visuals()
        self.session_pick_mode_changed.emit()

    def _sync_pick_session_button_visuals(self) -> None:
        active = self._pick_session_btn.isChecked()
        small_px = scale_by_ui(_SMALL_ICON_PX)
        icon_color = '#22c55e' if active else '#94a3b8'
        self._pick_session_btn.setIcon(render_svg_icon_from_resource('target.svg', small_px, small_px, icon_color))
        tooltip_key = (
            'Click a player row in the table to filter by their session (Esc to cancel)'
            if active
            else 'Pick session from table: click any player row to filter by their session'
        )
        self._pick_session_btn.setToolTip(tr(tooltip_key))

    def _refresh_header_icons(self) -> None:
        header_px = scale_by_ui(_HEADER_ICON_PX)
        small_px = scale_by_ui(_SMALL_ICON_PX)
        reset_px = scale_by_ui(12)
        self._header_icon_label.setPixmap(render_svg_pixmap_from_resource('sliders-horizontal.svg', header_px, header_px, '#22c55e'))
        self._reset_btn.setIcon(render_svg_icon_from_resource('rotate-ccw.svg', reset_px, reset_px, '#94a3b8'))
        self._close_btn.setIcon(render_svg_icon_from_resource('x.svg', small_px, small_px, '#94a3b8'))

    def _refresh_theme(self) -> None:
        self._refresh_header_icons()
        self._sync_pick_session_button_visuals()
        for section in self._sections.values():
            section.refresh_theme()

    def _refresh_language(self) -> None:
        self._title_label.setText(tr('Filters'))
        self._reset_btn.setText(tr('Reset'))
        self._reset_btn.setToolTip(tr('Reset all active filters'))
        self._close_btn.setToolTip(tr('Close filters sidebar'))
        for section in self._sections.values():
            section.refresh_language()
        for label, key in self._field_labels:
            label.setText(tr(key))
        self._table_scope_toggle.refresh_language()
        for toggle in self._tristate_toggles.values():
            toggle.refresh_language()
        for row in self._range_rows.values():
            row.refresh_language()
        self._countries_mode_toggle.refresh_language()
        self._continents_mode_toggle.refresh_language()
        self._country_search_edit.setPlaceholderText(tr('Search countries\u2026'))
        self._no_countries_hint.setText(tr('No countries detected yet'))
        self._all_countries_btn.setText(tr('All Countries\u2026'))
        self._continents_btn.setText(tr('Select Continents\u2026'))
        self._region_city_edit.setPlaceholderText(tr('e.g. California, Paris\u2026'))
        self._ports_edit.setPlaceholderText(tr('e.g. 6672, 61455'))
        self._asn_isp_edit.setPlaceholderText(tr('e.g. Comcast, Mullvad, AS15169\u2026'))
        self._update_continents_summary()
        self._sync_pick_session_button_visuals()
        self._refresh_session_combo(target_session=SessionFilterState.get_selected_session(), force=True)
