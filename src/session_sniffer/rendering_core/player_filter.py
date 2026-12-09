"""Session-only player filter criteria and matching helpers."""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal

from session_sniffer.guis.country_data import get_continent_code, get_country_flag_code
from session_sniffer.settings import Settings

if TYPE_CHECKING:
    from datetime import datetime

    from session_sniffer.models.player import Player

type TriStateFilter = Literal['any', 'yes', 'no']
type TableScopeFilter = Literal['all', 'connected', 'disconnected']
type GeoMatchMode = Literal['include', 'exclude']

DURATION_UNIT_SECONDS: Final[dict[str, float]] = {
    's': 1.0,
    'm': 60.0,
    'h': 3600.0,
}

BANDWIDTH_UNIT_BYTES: Final[dict[str, float]] = {
    'B': 1.0,
    'KB': 1024.0,
    'MB': 1_048_576.0,
    'GB': 1_073_741_824.0,
}

RATE_UNIT_BYTES: Final[dict[str, float]] = {
    'B/s': 1.0,
    'KB/s': 1024.0,
    'MB/s': 1_048_576.0,
}

_MAX_PORT_NUMBER: Final[int] = 65535
_MAX_PORT_DIGITS: Final[int] = len(str(_MAX_PORT_NUMBER))
_MAX_PORT_RANGE_SPAN: Final[int] = 1024
_PLACEHOLDER_VALUES: Final[frozenset[str]] = frozenset({'', '...', 'N/A'})


@dataclass(frozen=True, slots=True)
class NumericRangeFilter:
    """Inclusive min/max numeric threshold filter."""

    min_value: float | None = None
    max_value: float | None = None

    def is_active(self) -> bool:
        """Return `True` when either a minimum or maximum bound is configured."""
        return self.min_value is not None or self.max_value is not None

    def matches(self, value: float) -> bool:
        """Return `True` when *value* falls within the configured `[min_value, max_value]` bounds."""
        return (self.min_value is None or value >= self.min_value) and (self.max_value is None or value <= self.max_value)


@dataclass(frozen=True, slots=True)
class PlayerFilterCriteria:
    """Immutable snapshot of all active Amazon-style faceted player filters."""

    # Scope
    table_scope: TableScopeFilter = 'all'

    # Status & Flags
    vpn: TriStateFilter = 'any'
    mobile: TriStateFilter = 'any'
    hosting: TriStateFilter = 'any'
    pinging: TriStateFilter = 'any'
    has_username: TriStateFilter = 'any'
    is_userip: TriStateFilter = 'any'
    is_third_party_server: TriStateFilter = 'any'
    is_gta5_relay: TriStateFilter = 'any'

    # Time and duration thresholds in seconds
    session_time: NumericRangeFilter = NumericRangeFilter()
    total_session_time: NumericRangeFilter = NumericRangeFilter()
    last_seen_ago: NumericRangeFilter = NumericRangeFilter()
    first_seen_ago: NumericRangeFilter = NumericRangeFilter()

    # Traffic & Ports
    rejoins: NumericRangeFilter = NumericRangeFilter()
    packets: NumericRangeFilter = NumericRangeFilter()
    total_packets: NumericRangeFilter = NumericRangeFilter()
    pps: NumericRangeFilter = NumericRangeFilter()
    bandwidth: NumericRangeFilter = NumericRangeFilter()
    total_bandwidth: NumericRangeFilter = NumericRangeFilter()
    bps: NumericRangeFilter = NumericRangeFilter()
    ports: frozenset[int] = frozenset()

    # Location & Network
    countries: frozenset[str] = frozenset()
    countries_mode: GeoMatchMode = 'include'
    continents: frozenset[str] = frozenset()
    continents_mode: GeoMatchMode = 'include'
    region_or_city: str = ''
    asn_or_isp: str = ''

    def is_active(self) -> bool:
        """Return `True` when at least one criterion differs from its default."""
        return bool(self.active_count())

    def active_count(self, *, session_filter_active: bool = False) -> int:
        """Return the number of active criteria plus optional session filter."""
        tristate_active = sum(
            val != 'any'
            for val in (
                self.vpn,
                self.mobile,
                self.hosting,
                self.pinging,
                self.has_username,
                self.is_userip,
                self.is_third_party_server,
                self.is_gta5_relay,
            )
        )
        range_active = sum(
            rng.is_active()
            for rng in (
                self.session_time,
                self.total_session_time,
                self.last_seen_ago,
                self.first_seen_ago,
                self.rejoins,
                self.packets,
                self.total_packets,
                self.pps,
                self.bandwidth,
                self.total_bandwidth,
                self.bps,
            )
        )
        return (
            (1 if session_filter_active else 0)
            + (1 if self.table_scope != 'all' else 0)
            + tristate_active
            + range_active
            + (1 if self.ports else 0)
            + (1 if self.countries else 0)
            + (1 if self.continents else 0)
            + (1 if self.region_or_city.strip() else 0)
            + (1 if self.asn_or_isp.strip() else 0)
        )


def parse_table_scope(value: str) -> TableScopeFilter:
    """Validate and coerce *value* into a `TableScopeFilter` literal."""
    if value == 'connected':
        return 'connected'
    if value == 'disconnected':
        return 'disconnected'
    return 'all'


def parse_tristate(value: str) -> TriStateFilter:
    """Validate and coerce *value* into a `TriStateFilter` literal."""
    if value == 'yes':
        return 'yes'
    if value == 'no':
        return 'no'
    return 'any'


def parse_geo_mode(value: str) -> GeoMatchMode:
    """Validate and coerce *value* into a `GeoMatchMode` literal."""
    if value == 'exclude':
        return 'exclude'
    return 'include'


def _parse_single_port(token: str) -> int | None:
    if not token or not token.isascii() or not token.isdigit():
        return None
    trimmed = token.lstrip('0')
    if not trimmed:
        return 0
    if len(trimmed) > _MAX_PORT_DIGITS:
        return None
    port_num = int(trimmed)
    return port_num if port_num <= _MAX_PORT_NUMBER else None


def parse_ports_filter_text(raw_text: str) -> frozenset[int]:
    """Parse comma/space/semicolon-separated ports and `start-end` ranges into port numbers."""
    ports: set[int] = set()
    normalized = raw_text.replace(';', ',').replace(' ', ',')
    for raw_token in normalized.split(','):
        part = raw_token.strip()
        if not part:
            continue
        if '-' in part:
            start_raw, end_raw = part.split('-', maxsplit=1)
            start_port = _parse_single_port(start_raw.strip())
            end_port = _parse_single_port(end_raw.strip())
            if start_port is not None and end_port is not None and start_port <= end_port and (end_port - start_port) <= _MAX_PORT_RANGE_SPAN:
                ports.update(range(start_port, end_port + 1))
        elif (port_num := _parse_single_port(part)) is not None:
            ports.add(port_num)
    return frozenset(ports)


def _matches_tristate(expected: TriStateFilter, value: object, *, is_initialized: bool = True) -> bool:
    if expected == 'any':
        return True
    if not is_initialized:
        return False
    return bool(value) if expected == 'yes' else not bool(value)


def _has_resolved_username(player: Player) -> bool:
    if player.usernames:
        return True
    if Settings.looky_enabled and Settings.is_gta5_feature_set():
        with player.looky_system.lock:
            return player.looky_system.is_initialized and bool(player.looky_system.usernames)
    return False


def _resolve_player_country_code(player: Player) -> str | None:
    country_name, country_code = player.iplookup.resolve_country()
    if country_code not in _PLACEHOLDER_VALUES:
        return country_code.strip().upper()
    if country_name not in _PLACEHOLDER_VALUES:
        return get_country_flag_code(country_name)
    return None


def _resolve_player_continent_code(player: Player) -> str | None:
    continent_name, continent_code = player.iplookup.resolve_continent()
    if continent_code not in _PLACEHOLDER_VALUES:
        return continent_code.strip().upper()
    if continent_name not in _PLACEHOLDER_VALUES:
        return get_continent_code(continent_name)
    return None


def _matches_geo_selection(code: str | None, selected: frozenset[str], mode: GeoMatchMode) -> bool:
    if not selected:
        return True
    if mode == 'include':
        return code is not None and code in selected
    return code is None or code not in selected


def _matches_text_candidates(query: str, *candidates: object) -> bool:
    cleaned = query.strip().casefold()
    if not cleaned:
        return True
    for candidate in candidates:
        if not isinstance(candidate, str) or candidate in _PLACEHOLDER_VALUES:
            continue
        if cleaned in candidate.casefold():
            return True
    return False


def _matches_flag_filters(player: Player, criteria: PlayerFilterCriteria) -> bool:
    ipapi = player.iplookup.ipapi
    flags_ok = (
        _matches_tristate(criteria.vpn, ipapi.proxy, is_initialized=ipapi.is_initialized)
        and _matches_tristate(criteria.mobile, ipapi.mobile, is_initialized=ipapi.is_initialized)
        and _matches_tristate(criteria.hosting, ipapi.hosting, is_initialized=ipapi.is_initialized)
        and _matches_tristate(criteria.pinging, player.ping.is_pinging, is_initialized=player.ping.is_initialized)
        and _matches_tristate(criteria.has_username, _has_resolved_username(player))
        and _matches_tristate(criteria.is_userip, bool(player.userip and player.userip.usernames))
        and _matches_tristate(criteria.is_third_party_server, player.is_third_party_server)
    )
    if not flags_ok:
        return False
    return not Settings.is_gta5_feature_set() or _matches_tristate(criteria.is_gta5_relay, player.is_gta5_relay)


def _matches_duration_filters(player: Player, criteria: PlayerFilterCriteria, *, now: datetime) -> bool:
    return (
        (not criteria.session_time.is_active() or criteria.session_time.matches(player.datetime.get_session_time().total_seconds()))
        and (
            not criteria.total_session_time.is_active()
            or criteria.total_session_time.matches(player.datetime.get_total_session_time().total_seconds())
        )
        and (
            not criteria.last_seen_ago.is_active()
            or criteria.last_seen_ago.matches(max(0.0, (now - player.datetime.last_seen).total_seconds()))
        )
        and (
            not criteria.first_seen_ago.is_active()
            or criteria.first_seen_ago.matches(max(0.0, (now - player.datetime.first_seen).total_seconds()))
        )
    )


def _matches_traffic_filters(player: Player, criteria: PlayerFilterCriteria, *, is_disconnected: bool) -> bool:
    pps_val = 0.0 if is_disconnected else float(player.packets.pps.calculated_rate)
    bps_val = 0.0 if is_disconnected else float(player.bandwidth.bps.calculated_rate)
    return (
        (not criteria.rejoins.is_active() or criteria.rejoins.matches(float(player.rejoins)))
        and (not criteria.packets.is_active() or criteria.packets.matches(float(player.packets.exchanged)))
        and (not criteria.total_packets.is_active() or criteria.total_packets.matches(float(player.packets.total_exchanged)))
        and (not criteria.pps.is_active() or criteria.pps.matches(pps_val))
        and (not criteria.bandwidth.is_active() or criteria.bandwidth.matches(float(player.bandwidth.exchanged)))
        and (not criteria.total_bandwidth.is_active() or criteria.total_bandwidth.matches(float(player.bandwidth.total_exchanged)))
        and (not criteria.bps.is_active() or criteria.bps.matches(bps_val))
        and (not criteria.ports or any(port in criteria.ports for port in player.ports.all))
    )


def _matches_location_and_network_filters(player: Player, criteria: PlayerFilterCriteria) -> bool:
    ipapi = player.iplookup.ipapi
    return (
        (not criteria.countries or _matches_geo_selection(_resolve_player_country_code(player), criteria.countries, criteria.countries_mode))
        and (not criteria.continents or _matches_geo_selection(_resolve_player_continent_code(player), criteria.continents, criteria.continents_mode))
        and (
            not criteria.region_or_city.strip()
            or _matches_text_candidates(
                criteria.region_or_city,
                ipapi.region,
                ipapi.region_code,
                player.iplookup.resolve_city(),
                ipapi.district,
                ipapi.zip_code,
            )
        )
        and (
            not criteria.asn_or_isp.strip()
            or _matches_text_candidates(
                criteria.asn_or_isp,
                player.iplookup.geolite2.asn,
                ipapi.isp,
                ipapi.org,
                ipapi.asn,
                ipapi.as_name,
            )
        )
    )


def matches_player_filter(
    player: Player,
    criteria: PlayerFilterCriteria,
    *,
    now: datetime,
    is_disconnected: bool,
) -> bool:
    """Return `True` if *player* satisfies all active faceted criteria in *criteria*."""
    if not criteria.is_active():
        return True
    return (
        _matches_flag_filters(player, criteria)
        and _matches_duration_filters(player, criteria, now=now)
        and _matches_traffic_filters(player, criteria, is_disconnected=is_disconnected)
        and _matches_location_and_network_filters(player, criteria)
    )
