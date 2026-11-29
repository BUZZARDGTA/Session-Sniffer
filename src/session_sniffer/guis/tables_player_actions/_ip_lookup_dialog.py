"""IPLookupDetailsDialog and show_detailed_ip_lookup helper."""

import dataclasses
import logging
from dataclasses import dataclass
from http import HTTPStatus
from threading import Event, Thread
from typing import TYPE_CHECKING, override

import requests
from pydantic import ValidationError
from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices, QIcon
from PySide6.QtWidgets import (
    QHBoxLayout,
    QPushButton,
    QVBoxLayout,
)
from shiboken6 import isValid

from session_sniffer.constants.standalone import LOOKY_BASE_HOST, TITLE
from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.looky_text import configure_looky_action, get_looky_restriction
from session_sniffer.guis.tables_player_actions._actions import ping_ip, tcp_port_ping, web_ping
from session_sniffer.guis.tables_player_actions._format import (
    format_bool,
    format_looky_last_seens,
    format_looky_rockstarids,
    format_looky_usernames,
    format_packets_and_stats,
    format_ping_status,
    format_ping_times,
    format_rtt_summary,
    format_text,
    format_userip_database,
)
from session_sniffer.guis.tables_player_actions._player_info_dialog_mixin import PlayerInfoDialogMixin
from session_sniffer.guis.tables_player_actions.looky_system._looky_lookup_dialog import show_looky_lookup
from session_sniffer.guis.theming import ICONS_DIR_PATH
from session_sniffer.guis.userip_manager_helpers import refresh_userip_and_wake_renderer
from session_sniffer.guis.utils import (
    ActiveDialogRegistry,
    apply_adaptive_window_size,
    format_player_display,
    set_dialog_window_flags,
)
from session_sniffer.i18n import tr, tr_plural
from session_sniffer.models import IPAPI_FIELDS, IPAPI_ITEM_ADAPTER, IpApiResponse
from session_sniffer.models.player_lookup import (
    PlayerIPLookup,
    PlayerLooky,
    PlayerPing,
    PlayerReverseDNS,
)
from session_sniffer.networking.exceptions import AllEndpointsExhaustedError
from session_sniffer.networking.geolite2 import (
    query_geolite2_asn,
    query_geolite2_city,
    query_geolite2_country,
)
from session_sniffer.networking.http_session import session
from session_sniffer.networking.looky_system import LookyState, get_looky_user_url, lookup_ip
from session_sniffer.networking.ping import ping_player
from session_sniffer.networking.reverse_dns import reverse_dns_lookup
from session_sniffer.networking.third_party_servers import is_third_party_server_ip
from session_sniffer.player.looky_rids import resolve_player_rockstar_ids
from session_sniffer.player.registry import PlayersRegistry
from session_sniffer.player.userip import UserIP, UserIPDatabases
from session_sniffer.player.userip_groups import get_excluded_looky_usernames_cf, record_looky_db_correlation
from session_sniffer.player.userip_loader import sync_userip_username_casing
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings.settings import Settings
from session_sniffer.utils import build_canonical_username_map, dedup_usernames_preserve_order

if TYPE_CHECKING:
    from collections.abc import Sequence

    from session_sniffer.models.player import Player

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class _StandalonePorts:
    """Placeholder port information for standalone IP lookups."""

    first: str = 'N/A'
    middle: list[str] = dataclasses.field(default_factory=list[str])
    last: str = 'N/A'


@dataclass(slots=True)
class StandaloneIPLookup:
    """Holds lookup information for an IP address without requiring a Player session."""

    ip: str
    usernames: list[str] = dataclasses.field(default_factory=list[str])
    reverse_dns: PlayerReverseDNS = dataclasses.field(default_factory=PlayerReverseDNS)
    looky_system: PlayerLooky = dataclasses.field(default_factory=PlayerLooky)
    iplookup: PlayerIPLookup = dataclasses.field(default_factory=PlayerIPLookup)
    ping: PlayerPing = dataclasses.field(default_factory=PlayerPing)
    ports: _StandalonePorts = dataclasses.field(default_factory=_StandalonePorts)
    userip: UserIP | None = None

    @property
    def is_third_party_server(self) -> bool:
        """Return whether the standalone IP belongs to a known third-party server range."""
        return is_third_party_server_ip(self.ip)

    def rebuild_usernames(self, *, looky_usernames: Sequence[str] = ()) -> None:
        """Rebuild case-insensitively deduplicated `usernames` from UserIP and Looky sources."""
        self.usernames = dedup_usernames_preserve_order(
            self.userip.usernames if self.userip is not None else (),
            looky_usernames,
            canonical_by_cf=build_canonical_username_map(looky_usernames),
        )


type IPLookupTarget = Player | StandaloneIPLookup


def _resolve_standalone_lookup(lookup: StandaloneIPLookup) -> None:
    """Background worker to resolve Reverse DNS, GeoLite2, IP-API, and Ping for a standalone IP."""
    # 1. UserIP resolution
    if not lookup.usernames:
        resolved_userip = UserIPDatabases.resolve_userip(lookup.ip)
        if resolved_userip is not None:
            lookup.userip = resolved_userip
            lookup.usernames = dedup_usernames_preserve_order(lookup.usernames, resolved_userip.usernames)

    # 2. Reverse DNS
    if not lookup.reverse_dns.is_initialized:
        try:
            lookup.reverse_dns.hostname = reverse_dns_lookup(lookup.ip)
        except OSError:
            lookup.reverse_dns.hostname = 'N/A'
        lookup.reverse_dns.is_initialized = True

    # 3. GeoLite2
    if not lookup.iplookup.geolite2.is_initialized:
        (
            lookup.iplookup.geolite2.continent,
            lookup.iplookup.geolite2.continent_code,
            lookup.iplookup.geolite2.country,
            lookup.iplookup.geolite2.country_code,
        ) = query_geolite2_country(lookup.ip)
        lookup.iplookup.geolite2.city = query_geolite2_city(lookup.ip)
        lookup.iplookup.geolite2.asn = query_geolite2_asn(lookup.ip)
        lookup.iplookup.geolite2.is_initialized = True

    # 4. IP-API single query
    if not lookup.iplookup.ipapi.is_initialized:
        try:
            response = session.get(
                f'http://ip-api.com/json/{lookup.ip}',
                params={'fields': IPAPI_FIELDS},
                timeout=3,
            )
            response.raise_for_status()
            parsed = IPAPI_ITEM_ADAPTER.validate_json(response.content)
            if isinstance(parsed, IpApiResponse):
                lookup.iplookup.ipapi.apply_response(parsed)
            else:
                logger.debug('IP-API returned fail for standalone IP %s (%s)', parsed.query or lookup.ip, parsed.message)
                lookup.iplookup.ipapi.is_initialized = True
        except (requests.exceptions.RequestException, ValidationError) as e:
            logger.warning('IP-API lookup failed: %s', e)
            lookup.iplookup.ipapi.is_initialized = True

    # 5. Ping
    if not lookup.ping.is_initialized:
        try:
            ping_result = ping_player(lookup.ip)
            lookup.ping.apply_result(ping_result)
        except (AllEndpointsExhaustedError, requests.exceptions.RequestException, OSError) as e:
            logger.debug('Ping failed: %s', e)
            lookup.ping.is_pinging = False
            lookup.ping.is_initialized = True

    # 6. Looky System
    api_key = Settings.looky_api_key or ''
    can_lookup_looky = (
        bool(api_key)
        and Settings.looky_enabled
        and LookyState.api_access
        and Settings.is_gta5_feature_set()
        and CaptureState.is_local_capture()
        and not lookup.is_third_party_server
    )
    if can_lookup_looky and not lookup.looky_system.is_initialized and get_looky_restriction([lookup]) is None:
        try:
            looky_players = lookup_ip(lookup.ip, api_key, Settings.looky_game_version.lower())
            lookup.looky_system.apply_results(looky_players, excluded_cfs=get_excluded_looky_usernames_cf(lookup.ip))
            with lookup.looky_system.lock:
                looky_names = list(lookup.looky_system.usernames)
            casing_updated = sync_userip_username_casing(build_canonical_username_map(looky_names))
            correlated = record_looky_db_correlation(looky_names, UserIPDatabases.get_known_username_dbs_cf())
            if correlated or casing_updated:
                refresh_userip_and_wake_renderer()
                lookup.userip = UserIPDatabases.resolve_userip(lookup.ip)
            lookup.rebuild_usernames(looky_usernames=looky_names)
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == HTTPStatus.NOT_FOUND:
                lookup.looky_system.mark_fetched()
            else:
                logger.debug('Looky lookup HTTP error for standalone IP %s: %s', lookup.ip, e)
                with lookup.looky_system.lock:
                    lookup.looky_system.is_initialized = True
        except (requests.exceptions.RequestException, ValidationError) as e:
            logger.debug('Looky lookup failed for standalone IP %s: %s', lookup.ip, e)
            with lookup.looky_system.lock:
                lookup.looky_system.is_initialized = True


def _start_standalone_lookup(lookup: StandaloneIPLookup) -> None:
    """Launch background resolution thread for a standalone IP lookup."""
    thread = Thread(target=_resolve_standalone_lookup, args=(lookup,), daemon=True)
    thread.start()


class IPLookupDetailsDialog(PlayerInfoDialogMixin):
    """A non-modal dialog showing live, copyable IP lookup details for a player or IP address.

    The dialog refreshes its values periodically so reverse-DNS, IP-API,
    GeoLite2 and ping data appear as they are resolved.
    """

    _REFRESH_INTERVAL_MS = 500

    def __init__(self, target: IPLookupTarget) -> None:
        """Build the dialog, install the periodic refresh timer, and show initial values."""
        super().__init__(None)
        set_dialog_window_flags(self)
        self._target: IPLookupTarget = target
        self._closed_event = Event()
        self._looky_lookup_button: QPushButton | None = None
        self._website_button: QPushButton | None = None

        display = format_player_display(self._target.ip, self._target.usernames)
        self.setWindowTitle(f'{TITLE} - {tr("IP Lookup Details")} ({display})')
        apply_adaptive_window_size(self, min_size=(560, 420), size_1080p=(820, 680), size_720p=(720, 600))

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(10, 10, 10, 10)
        outer_layout.setSpacing(8)

        self._header_label = self._add_header_label(
            outer_layout,
            f'{tr("IP Lookup Details")} — {display}',
            '#2b6cb0',
            '#4c51bf',
        )

        scroll_layout = self._init_scroll_area(outer_layout)

        self._build_player_info_group(scroll_layout)
        if Settings.is_gta5_feature_set() and CaptureState.is_local_capture() and not self._target.is_third_party_server:
            self._build_looky_group(scroll_layout)
        self._build_iplookup_group(scroll_layout)
        self._build_ping_group(scroll_layout)
        scroll_layout.addStretch(1)

        self._add_close_button_box(outer_layout)

        self._timer = self._init_refresh_timer(self._REFRESH_INTERVAL_MS, self._refresh)

        self._ping_thread = Thread(target=self._live_ping_loop, daemon=True)
        self._ping_thread.start()

        register_language_refresh(self, self._refresh)
        self._refresh()

    def _live_ping_loop(self) -> None:
        """Continuously perform background pings to update ping stats live while dialog is open."""
        while not self._closed_event.is_set():
            try:
                ping_result = ping_player(self._target.ip)
                self._target.ping.apply_result(ping_result)
            except (AllEndpointsExhaustedError, requests.exceptions.RequestException, OSError) as e:
                logger.debug('Continuous ping failed: %s', e)
                if not self._target.ping.is_initialized:
                    self._target.ping.is_pinging = False
                    self._target.ping.is_initialized = True

            # Cooldown between ping checks (interruptible upon dialog close)
            if self._closed_event.wait(3.0):
                return

    def _build_player_info_group(self, parent_layout: QVBoxLayout) -> None:
        """Add the 'Player Info' section to the scroll layout."""
        target = self._target
        group, form = self._make_group(tr('Player Info'), accent='#2b6cb0')
        self._add_live_row(form, 'IP Address', lambda: target.ip)
        self._add_live_row(
            form,
            'Hostname',
            lambda: tr('N/A') if target.reverse_dns.hostname == 'N/A' else format_text(target.reverse_dns.hostname),
        )
        self._add_live_row(
            form,
            lambda: tr_plural('Username', 'Usernames', len(target.usernames)),
            lambda: ', '.join(target.usernames) or tr('N/A'),
        )
        self._add_live_row(form, 'In UserIP database', lambda: format_userip_database(target.userip))
        self._add_live_row(form, 'First Port', lambda: tr('N/A') if target.ports.first == 'N/A' else str(target.ports.first))
        self._add_live_row(
            form,
            lambda: tr_plural('Middle Port', 'Middle Ports', len(target.ports.middle)),
            lambda: ', '.join(map(str, reversed(target.ports.middle))) or '',
        )
        self._add_live_row(form, 'Last Port', lambda: tr('N/A') if target.ports.last == 'N/A' else str(target.ports.last))
        parent_layout.addWidget(group)

    def _build_looky_group(self, parent_layout: QVBoxLayout) -> None:
        """Add the 'Looky System' section to the scroll layout."""
        target = self._target
        group, form = self._make_group(tr('Looky System'), accent='@lock[#4c1d95]')

        def _looky_usernames_label() -> str:
            with target.looky_system.lock:
                return tr_plural('Username', 'Usernames', len(target.looky_system.usernames))

        def _looky_rockstarids_label() -> str:
            with target.looky_system.lock:
                return tr_plural('Rockstar ID', 'Rockstar IDs', len(target.looky_system.rockstarids))

        self._add_live_row(
            form,
            _looky_usernames_label,
            lambda: format_looky_usernames(target.looky_system, is_restricted=get_looky_restriction([target]) is not None),
        )
        self._add_live_row(
            form,
            _looky_rockstarids_label,
            lambda: format_looky_rockstarids(target.looky_system, is_restricted=get_looky_restriction([target]) is not None),
        )
        self._add_live_row(
            form,
            'Last Seen',
            lambda: format_looky_last_seens(target.looky_system, is_restricted=get_looky_restriction([target]) is not None),
        )

        buttons_layout = QHBoxLayout()
        buttons_layout.setContentsMargins(0, 6, 0, 0)
        buttons_layout.setSpacing(10)

        lookup_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'user-round.svg')), f' {tr("Looky Lookup…")}')
        lookup_button.clicked.connect(lambda: show_looky_lookup(self, self._target))
        self._looky_lookup_button = lookup_button
        configure_looky_action(
            lookup_button,
            default_tooltip=tr('Query the Looky System API to view full player details for this IP.'),
            restriction=get_looky_restriction([self._target]),
        )
        buttons_layout.addWidget(lookup_button)

        website_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'globe.svg')), f' {tr("Looky Website")}')
        website_button.setToolTip(tr('Open the Looky System website in your default browser.'))
        self._website_button = website_button

        def _on_website_clicked() -> None:
            resolved_rids = resolve_player_rockstar_ids(self._target)
            if len(resolved_rids) == 1:
                QDesktopServices.openUrl(QUrl(get_looky_user_url(resolved_rids[0][1])))
            else:
                QDesktopServices.openUrl(QUrl(LOOKY_BASE_HOST))

        website_button.clicked.connect(_on_website_clicked)
        buttons_layout.addWidget(website_button)

        form.addRow('', buttons_layout)
        parent_layout.addWidget(group)

    def _build_iplookup_group(self, parent_layout: QVBoxLayout) -> None:
        """Add the 'IP Lookup Details' section to the scroll layout."""
        target = self._target
        group, form = self._make_group(tr('IP Lookup Details'), accent='#38a169')
        self._add_live_row(form, 'Continent', lambda: format_text(target.iplookup.resolve_continent()[0]))
        self._add_live_row(form, 'Continent Code', lambda: format_text(target.iplookup.resolve_continent()[1]))
        self._add_live_row(form, 'Country', lambda: format_text(target.iplookup.resolve_country()[0]))
        self._add_live_row(form, 'Country Code', lambda: format_text(target.iplookup.resolve_country_code()))
        self._add_live_row(form, 'Region', lambda: format_text(target.iplookup.ipapi.region))
        self._add_live_row(form, 'Region Code', lambda: format_text(target.iplookup.ipapi.region_code))
        self._add_live_row(form, 'City', lambda: format_text(target.iplookup.resolve_city()))
        self._add_live_row(form, 'District', lambda: format_text(target.iplookup.ipapi.district))
        self._add_live_row(form, 'ZIP Code', lambda: format_text(target.iplookup.ipapi.zip_code))
        self._add_live_row(form, 'Latitude', lambda: format_text(target.iplookup.ipapi.lat))
        self._add_live_row(form, 'Longitude', lambda: format_text(target.iplookup.ipapi.lon))
        self._add_live_row(form, 'Time Zone', lambda: format_text(target.iplookup.ipapi.time_zone))
        self._add_live_row(form, 'UTC Offset', lambda: format_text(target.iplookup.ipapi.offset))
        self._add_live_row(form, 'Currency', lambda: format_text(target.iplookup.ipapi.currency))
        self._add_live_row(form, 'Organization', lambda: format_text(target.iplookup.ipapi.org))
        self._add_live_row(form, 'ISP', lambda: format_text(target.iplookup.ipapi.isp))
        self._add_live_row(form, 'GeoLite2 ASN / ISP', lambda: format_text(target.iplookup.geolite2.asn))
        self._add_live_row(form, 'AS Number', lambda: format_text(target.iplookup.ipapi.asn))
        self._add_live_row(form, 'AS Name', lambda: format_text(target.iplookup.ipapi.as_name))
        self._add_live_row(form, 'Mobile (cellular)', lambda: format_bool(target.iplookup.ipapi.mobile))
        self._add_live_row(form, 'Proxy / VPN / Tor', lambda: format_bool(target.iplookup.ipapi.proxy))
        self._add_live_row(form, 'Hosting / Datacenter', lambda: format_bool(target.iplookup.ipapi.hosting))
        parent_layout.addWidget(group)

    def _build_ping_group(self, parent_layout: QVBoxLayout) -> None:
        """Add the 'Ping Response' section to the scroll layout, with cleaner formatting."""
        target = self._target
        group, form = self._make_group(tr('Ping Response'), accent='#d69e2e')
        self._add_live_row(form, 'Status', lambda: format_ping_status(target.ping.is_pinging))
        self._add_live_row(
            form,
            'Packets',
            lambda: format_packets_and_stats(
                target.ping.packets_transmitted,
                target.ping.packets_received,
                target.ping.packet_loss,
                target.ping.packet_errors,
                target.ping.packet_duplicates,
            ),
        )
        self._add_live_row(form, 'RTT Min/Avg/Max', lambda: format_rtt_summary(target.ping.rtt_min, target.ping.rtt_avg, target.ping.rtt_max, target.ping.rtt_mdev))
        self._add_live_row(form, 'Per-Packet RTT', lambda: format_ping_times(target.ping.ping_times))

        buttons_layout = QHBoxLayout()
        buttons_layout.setContentsMargins(0, 6, 0, 0)
        buttons_layout.setSpacing(10)

        self._icmp_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'radio-tower.svg')), f' {tr("ICMP Ping")}')
        self._icmp_button.setToolTip(tr('Launch continuous ICMP ping diagnostics window for this IP.'))
        self._icmp_button.clicked.connect(lambda: ping_ip(self._target.ip))
        buttons_layout.addWidget(self._icmp_button)

        self._tcp_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'radio-tower.svg')), f' {tr("TCP Port Ping…")}')
        self._tcp_button.setToolTip(tr('Launch TCP port ping diagnostics window for this IP.'))
        self._tcp_button.clicked.connect(lambda: tcp_port_ping(self, self._target.ip))
        buttons_layout.addWidget(self._tcp_button)

        self._web_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'radio-tower.svg')), f' {tr("Web (Check-Host)…")}')
        self._web_button.setToolTip(tr('Launch multi-vantage Check-Host.net ping diagnostics window for this IP.'))
        self._web_button.clicked.connect(lambda: web_ping(self._target.ip))
        buttons_layout.addWidget(self._web_button)

        form.addRow('', buttons_layout)
        parent_layout.addWidget(group)

    def _refresh(self) -> None:
        """Re-evaluate every row provider and update the value widget text."""
        if not isValid(self):
            return
        display = format_player_display(self._target.ip, self._target.usernames)
        new_title = f'{TITLE} - {tr("IP Lookup Details")} ({display})'
        if self.windowTitle() != new_title:
            self.setWindowTitle(new_title)
        new_header = f'{tr("IP Lookup Details")} — {display}'
        if self._header_label.text() != new_header:
            self._header_label.setText(new_header)
        if self._looky_lookup_button is not None:
            lookup_label = f' {tr("Looky Lookup…")}'
            if self._looky_lookup_button.text() != lookup_label:
                self._looky_lookup_button.setText(lookup_label)
            configure_looky_action(
                self._looky_lookup_button,
                default_tooltip=tr('Query the Looky System API to view full player details for this IP.'),
                restriction=get_looky_restriction([self._target]),
            )
        if self._website_button is not None:
            self._website_button.setText(f' {tr("Looky Website")}')
            self._website_button.setToolTip(tr('Open the Looky System website in your default browser.'))
        self._icmp_button.setText(f' {tr("ICMP Ping")}')
        self._icmp_button.setToolTip(tr('Launch continuous ICMP ping diagnostics window for this IP.'))
        self._tcp_button.setText(f' {tr("TCP Port Ping…")}')
        self._tcp_button.setToolTip(tr('Launch TCP port ping diagnostics window for this IP.'))
        self._web_button.setText(f' {tr("Web (Check-Host)…")}')
        self._web_button.setToolTip(tr('Launch multi-vantage Check-Host.net ping diagnostics window for this IP.'))
        self._refresh_live_rows()

    @override
    def _on_dialog_closing(self) -> None:
        """Stop the refresh timer and live ping worker when the dialog is closing."""
        self._closed_event.set()
        super()._on_dialog_closing()


_active_dialogs: ActiveDialogRegistry[str, IPLookupDetailsDialog] = ActiveDialogRegistry()


def show_detailed_ip_lookup(target: Player | StandaloneIPLookup | str) -> None:
    """Open the live IP Lookup Details dialog for a player or IP address."""
    ip = target if isinstance(target, str) else target.ip

    def _factory() -> IPLookupDetailsDialog:
        if isinstance(target, str):
            matched_player = PlayersRegistry.get_player_by_ip(target)
            if matched_player is not None:
                return IPLookupDetailsDialog(matched_player)
            standalone_lookup = StandaloneIPLookup(ip=target)
            _start_standalone_lookup(standalone_lookup)
            return IPLookupDetailsDialog(standalone_lookup)
        return IPLookupDetailsDialog(target)

    _active_dialogs.show_or_focus(ip, _factory)
