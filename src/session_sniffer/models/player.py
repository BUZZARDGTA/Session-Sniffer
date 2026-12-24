"""Player data models for tracking remote players and their session metadata."""

import copy
from threading import Event
from typing import TYPE_CHECKING, Self

from session_sniffer.models.player_lookup import (
    PlayerCountryFlag,
    PlayerIPLookup,
    PlayerLooky,
    PlayerModMenus,
    PlayerPing,
    PlayerReverseDNS,
    PlayerUserIPDetection,
)
from session_sniffer.models.player_traffic import (
    PacketInfo,
    PlayerBandwidth,
    PlayerDateTime,
    PlayerJoin,
    PlayerPackets,
    PlayerPorts,
)
from session_sniffer.networking.third_party_servers import is_third_party_server_ip
from session_sniffer.player.registry import PlayersRegistry
from session_sniffer.settings import Settings
from session_sniffer.utils import build_canonical_username_map, dedup_usernames_preserve_order

if TYPE_CHECKING:
    from collections.abc import Sequence
    from datetime import datetime as datetime_type

    from session_sniffer.player.userip import UserIP

__all__ = [
    'Player',
]


class Player:
    """Represent a remote player identified by IP and derived session metadata."""

    __slots__ = (
        '_ip',
        'bandwidth',
        'country_flag',
        'datetime',
        'detached_userip_usernames_cf',
        'detection_checked',
        'iplookup',
        'is_gta5_process',
        'is_gta5_relay',
        'is_rdr2_process',
        'is_third_party_server',
        'joins',
        'left_event',
        'looky_system',
        'mod_menus',
        'packets',
        'ping',
        'ports',
        'ps3_username',
        'rejoins',
        'relay_monitor_started',
        'reverse_dns',
        'session_id',
        'userip',
        'userip_detection',
        'usernames',
    )

    bandwidth: PlayerBandwidth
    country_flag: PlayerCountryFlag | None
    datetime: PlayerDateTime
    detached_userip_usernames_cf: set[str]
    detection_checked: bool
    iplookup: PlayerIPLookup
    is_gta5_process: bool
    is_gta5_relay: bool
    is_rdr2_process: bool
    is_third_party_server: bool
    joins: list[PlayerJoin]
    left_event: Event
    looky_system: PlayerLooky
    mod_menus: PlayerModMenus | None
    packets: PlayerPackets
    ping: PlayerPing
    ports: PlayerPorts
    ps3_username: str | None
    rejoins: int
    relay_monitor_started: bool
    reverse_dns: PlayerReverseDNS
    session_id: int
    userip: UserIP | None
    userip_detection: PlayerUserIPDetection | None
    usernames: list[str]

    def __init__(self, *, ip: str, packet: PacketInfo, session_id: int = 1) -> None:
        """Initialize a `Player` from the first observed packet.

        Args:
            ip: The player's IP address.
            packet: The first observed packet's metadata.
            session_id: The session sequence number during which this player joined.
        """
        self._ip = ip
        self.left_event = Event()
        self.rejoins = 0
        self.session_id = session_id
        self.detection_checked = False
        self.relay_monitor_started = False
        self.is_gta5_relay = False
        self.usernames = []
        self.is_gta5_process = False
        self.is_rdr2_process = False
        self.is_third_party_server = is_third_party_server_ip(ip)

        initial_join = PlayerJoin(
            join_index=1,
            joined_at=packet.datetime,
            last_seen=packet.datetime,
            ports=PlayerPorts.from_packet_port(packet.port),
            packets=PlayerPackets.from_packet_direction(packet_length=packet.length, sent_by_local_host=packet.sent_by_local_host),
            bandwidth=PlayerBandwidth.from_packet_direction(packet_length=packet.length, sent_by_local_host=packet.sent_by_local_host),
            is_active=True,
        )
        self.datetime = PlayerDateTime.from_packet_datetime(packet.datetime)
        self.packets = PlayerPackets.from_packet_direction(packet_length=packet.length, sent_by_local_host=packet.sent_by_local_host)
        self.bandwidth = PlayerBandwidth.from_packet_direction(packet_length=packet.length, sent_by_local_host=packet.sent_by_local_host)
        self.ports = PlayerPorts.from_packet_port(packet.port)
        self.joins = [initial_join]

        self.reverse_dns = PlayerReverseDNS()
        self.iplookup = PlayerIPLookup()
        self.ping = PlayerPing()

        self.country_flag = None
        self.detached_userip_usernames_cf = set()
        self.userip = None
        self.userip_detection = None
        self.mod_menus = None
        self.looky_system = PlayerLooky()
        self.ps3_username = None

    @property
    def ip(self) -> str:
        """The player's IP address."""
        return self._ip

    @property
    def has_relay_mod_menus(self) -> bool:
        """Return True if this player has session-local relay usernames from a mod menu."""
        return self.mod_menus is not None and self.mod_menus.is_relay

    def clear_relay_usernames(self) -> None:
        """Clear session-local relay mod menu usernames and rebuild `usernames`."""
        if not self.has_relay_mod_menus:
            return
        self.mod_menus = None
        if self.looky_system.is_initialized:
            with self.looky_system.lock:
                looky_names: Sequence[str] = tuple(self.looky_system.usernames)
        else:
            looky_names = ()
        self.rebuild_usernames(looky_usernames=looky_names)

    def reset_session_relay_state(self) -> None:
        """Reset session-local relay detection and relay mod menu usernames."""
        self.detection_checked = False
        self.relay_monitor_started = False
        self.is_gta5_relay = False
        self.clear_relay_usernames()

    def mark_as_seen(self, *, port: int, packet_datetime: datetime_type, packet_length: int, sent_by_local_host: bool) -> None:
        """Update per-player state from an observed packet."""
        self.datetime.last_seen = max(self.datetime.last_seen, packet_datetime)
        self.packets.increment(packet_length=packet_length, sent_by_local_host=sent_by_local_host)
        self.bandwidth.increment(packet_length=packet_length, sent_by_local_host=sent_by_local_host)

        self.ports.add_port(port)

        if self.joins:
            self.joins[-1].mark_as_seen(
                port=port,
                packet_datetime=packet_datetime,
                packet_length=packet_length,
                sent_by_local_host=sent_by_local_host,
            )

    def mark_as_rejoined(
        self,
        *,
        packet_datetime: datetime_type,
        packet_length: int,
        port: int,
        sent_by_local_host: bool,
        session_id: int,
    ) -> None:
        """Handle a player rejoin by resetting current-session counters."""
        self.left_event.clear()
        self.rejoins += 1
        self.session_id = session_id
        self.reset_session_relay_state()

        self.datetime.accumulate_session_to_total()
        self.datetime.last_rejoin = packet_datetime
        self.datetime.last_seen = packet_datetime
        self.packets.reset_current_session(packet_length=packet_length, sent_by_local_host=sent_by_local_host)
        self.bandwidth.reset_current_session(packet_length=packet_length, sent_by_local_host=sent_by_local_host)

        if Settings.gui_reset_ports_on_rejoins:
            self.ports.reset(port)

        if self.joins and self.joins[-1].is_active:
            self.joins[-1].mark_as_left()

        new_join = PlayerJoin(
            join_index=len(self.joins) + 1,
            joined_at=packet_datetime,
            last_seen=packet_datetime,
            ports=PlayerPorts.from_packet_port(port),
            packets=PlayerPackets.from_packet_direction(packet_length=packet_length, sent_by_local_host=sent_by_local_host),
            bandwidth=PlayerBandwidth.from_packet_direction(packet_length=packet_length, sent_by_local_host=sent_by_local_host),
            is_active=True,
        )
        self.joins.append(new_join)

    def mark_as_left(self) -> bool:
        """Mark the player as disconnected and move it to the disconnected registry.

        Returns `False` if the player was concurrently removed from the connected registry.
        """
        self.left_event.set()
        self.detection_checked = False
        self.relay_monitor_started = False
        self.clear_relay_usernames()

        self.datetime.set_session_time()
        self.packets.pps.reset()
        self.packets.ppm.reset()
        self.bandwidth.bps.reset()
        self.bandwidth.bpm.reset()

        if self.joins:
            self.joins[-1].mark_as_left()

        return PlayersRegistry.move_player_to_disconnected(self)

    def get_authoritative_username_casing_map(
        self,
        *,
        looky_usernames: Sequence[str] | None = None,
        include_looky: bool = False,
    ) -> dict[str, str]:
        """Return `{casefold: canonical_username}` ordered by source of truth (Mod Menu > PS3 > Looky)."""
        if looky_usernames is None:
            if include_looky and self.looky_system.is_initialized:
                with self.looky_system.lock:
                    resolved_looky: Sequence[str] = tuple(self.looky_system.usernames)
            else:
                resolved_looky = ()
        else:
            resolved_looky = looky_usernames
        return build_canonical_username_map(
            self.mod_menus.usernames if self.mod_menus is not None else (),
            (self.ps3_username,) if self.ps3_username is not None and self.ps3_username else (),
            resolved_looky,
        )

    def get_live_non_userip_usernames(self, *, include_looky: bool) -> list[str]:
        """Return case-insensitively deduplicated live-resolved usernames (mod menu, PS3, and optional Looky) excluding UserIP."""
        if include_looky and self.looky_system.is_initialized:
            with self.looky_system.lock:
                looky_names: Sequence[str] = tuple(self.looky_system.usernames)
        else:
            looky_names = ()
        return dedup_usernames_preserve_order(
            self.mod_menus.usernames if self.mod_menus is not None else (),
            (self.ps3_username,) if self.ps3_username is not None and self.ps3_username else (),
            looky_names,
        )

    def get_persisted_usernames(self, *, include_looky: bool = False) -> list[str]:
        """Return case-insensitively deduplicated usernames suitable for persistent logs, excluding session-local relay mod menu usernames."""
        if not self.has_relay_mod_menus:
            if self.usernames:
                return list(self.usernames)
            if include_looky and self.looky_system.is_initialized:
                with self.looky_system.lock:
                    return dedup_usernames_preserve_order(self.looky_system.usernames)
            return []
        if include_looky and self.looky_system.is_initialized:
            with self.looky_system.lock:
                looky_names: Sequence[str] = tuple(self.looky_system.usernames)
        else:
            looky_names = ()
        canonical_by_cf = build_canonical_username_map(
            (self.ps3_username,) if self.ps3_username is not None and self.ps3_username else (),
            looky_names,
        )
        return dedup_usernames_preserve_order(
            (self.ps3_username,) if self.ps3_username is not None and self.ps3_username else (),
            self.userip.usernames if self.userip is not None else (),
            looky_names,
            canonical_by_cf=canonical_by_cf,
        )

    def rebuild_usernames(self, *, looky_usernames: Sequence[str] = ()) -> None:
        """Rebuild case-insensitively deduplicated `usernames` using source-of-truth casing (Mod Menu > PS3 > Looky > UserIP)."""
        ps3_username = self.ps3_username
        has_usernames = bool(
            ps3_username
            or (self.userip is not None and self.userip.usernames)
            or (self.mod_menus is not None and self.mod_menus.usernames)
            or looky_usernames,
        )
        if not has_usernames:
            if self.usernames:
                self.usernames = []
            return
        canonical_by_cf = self.get_authoritative_username_casing_map(looky_usernames=looky_usernames)
        self.usernames = dedup_usernames_preserve_order(
            self.mod_menus.usernames if self.mod_menus is not None else (),
            (ps3_username,) if ps3_username is not None and ps3_username else (),
            self.userip.usernames if self.userip is not None else (),
            looky_usernames,
            canonical_by_cf=canonical_by_cf,
        )

    def snapshot(self, *, session_id: int | None = None) -> Self:
        """Create an immutable snapshot clone of this player for a given session."""
        clone = copy.copy(self)
        clone_left_event = Event()
        clone_left_event.set()
        clone.left_event = clone_left_event
        if session_id is not None:
            clone.session_id = session_id
        clone.usernames = list(self.usernames)
        clone.detached_userip_usernames_cf = set(self.detached_userip_usernames_cf)
        if self.mod_menus is not None:
            if self.mod_menus.is_relay:
                clone.clear_relay_usernames()
            else:
                clone.mod_menus = PlayerModMenus(usernames=list(self.mod_menus.usernames))
        if self.userip_detection is not None:
            clone.userip_detection = copy.copy(self.userip_detection)
        clone.ping = copy.copy(self.ping)
        clone.datetime = self.datetime.snapshot()
        clone.packets = self.packets.snapshot()
        clone.packets.pps.reset()
        clone.packets.ppm.reset()
        clone.bandwidth = self.bandwidth.snapshot()
        clone.bandwidth.bps.reset()
        clone.bandwidth.bpm.reset()
        clone.ports = self.ports.snapshot()
        clone.joins = [join.snapshot() for join in self.joins]
        return clone
