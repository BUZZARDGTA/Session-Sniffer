"""Session host detection, diagnostic snapshots, and candidate tracking."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import nsmallest
from operator import attrgetter
from typing import TYPE_CHECKING, ClassVar

from session_sniffer.constants.standard import LOCAL_TZ
from session_sniffer.exceptions import UnexpectedPlayerCountError
from session_sniffer.i18n import tr, tr_plural
from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.rendering_core.modmenu_logs_parser import ModMenuLogsParser
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings import Settings
from session_sniffer.text_utils import format_elapsed_time
from session_sniffer.utils import build_canonical_username_map, dedup_usernames_preserve_order

if TYPE_CHECKING:
    from session_sniffer.models.player import Player

MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST = 9
MAXIMUM_PACKETS_FOR_RELAY_SESSION_HOST = 40
SESSION_HOST_MAX_PACKETS_FOR_DETECTION = 1000
SESSION_HOST_CANDIDATE_PLAYERS_COUNT = 2
SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS = 50
SESSION_HOST_AMBIGUITY_MAX_THRESHOLD_MS = 1600
SESSION_HOST_SEARCH_TIMEOUT_SECONDS = 30
SESSION_HOST_STARTUP_WINDOW_SECONDS = 1.0
_SESSION_HOST_AMBIGUITY_MIN_TD = timedelta(milliseconds=SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS)
_SESSION_HOST_AMBIGUITY_MAX_TD = timedelta(milliseconds=SESSION_HOST_AMBIGUITY_MAX_THRESHOLD_MS)


@dataclass(slots=True)
class HostCandidateDiagnostic:
    """Diagnostic details for a candidate evaluated during session host detection."""

    ip: str
    usernames: list[str]
    country_code: str
    last_rejoin: datetime
    packets_sent: int
    packets_received: int
    packets_exchanged: int
    packet_status: str
    is_host: bool
    is_pending_disconnection: bool
    is_relayed: bool
    is_disconnected: bool


@dataclass(slots=True)
class HostDiagnosticsSnapshot:
    """Comprehensive diagnostic snapshot from a session host detection evaluation."""

    timestamp: datetime
    success: bool
    outcome: str
    rejection_reason: str | None
    detected_host_ip: str | None
    detected_host_usernames: list[str]
    detected_host_country_code: str
    total_evaluated_players: int
    direct_p2p_players: int
    filtered_server_ips: int
    timing_gap_seconds: float | None
    timing_resolution: str | None
    candidates: list[HostCandidateDiagnostic]
    filtered_servers: list[tuple[str, int]]
    raw_details: str
    modmenu_source: str | None = None
    modmenu_host_ip: str | None = None
    modmenu_host_username: str | None = None


@dataclass(slots=True)
class HostHistoryEntry:
    """Snapshot of a session host at the time of detection."""

    ip: str
    detected_at: datetime
    country_code: str
    diagnostics: HostDiagnosticsSnapshot | None = None
    session_id: int | None = None

    @property
    def dialog_key(self) -> str:
        """Return the unique dialog key for this host history entry."""
        return f'host_history_{self.ip}_{self.detected_at.isoformat()}'


@dataclass(slots=True)
class _DetectionEvaluationResult:
    """Internal evaluation outcome and details for session host detection."""

    outcome: str
    rejection_reason: str | None = None
    detected_host: Player | None = None
    timing_gap: float | None = None
    modmenu_source: str | None = None
    modmenu_host_ip: str | None = None
    modmenu_host_username: str | None = None


def _build_host_diagnostics_snapshot(
    session_players: list[Player],
    candidates: list[Player],
    result: _DetectionEvaluationResult,
) -> HostDiagnosticsSnapshot:
    """Build a structured diagnostic snapshot and raw formatted details for session host detection."""
    now = datetime.now(tz=LOCAL_TZ)
    p2p_players = [player for player in session_players if not player.is_third_party_server]

    candidate_diagnostics: list[HostCandidateDiagnostic] = []
    for player in candidates:
        if result.modmenu_source is not None:
            packets_status = 'Authoritative (Mod Menu Lua)' if result.detected_host is not None and player.ip == result.detected_host.ip else 'Connected P2P'
        elif player.packets.sent < MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST:
            packets_status = 'Not enough sent'
        elif player.packets.exchanged > SESSION_HOST_MAX_PACKETS_FOR_DETECTION:
            packets_status = 'Exceeds maximum exchanged'
        else:
            packets_status = 'Eligible'

        country = player.iplookup.resolve_country_code()
        candidate_usernames = (
            dedup_usernames_preserve_order(
                player.usernames,
                [result.modmenu_host_username],
                canonical_by_cf=build_canonical_username_map([result.modmenu_host_username]),
            )
            if result.modmenu_host_username is not None and player.ip == result.modmenu_host_ip
            else list(player.usernames)
        )

        candidate_diagnostics.append(
            HostCandidateDiagnostic(
                ip=player.ip,
                usernames=candidate_usernames,
                country_code=country,
                last_rejoin=player.datetime.last_rejoin,
                packets_sent=player.packets.sent,
                packets_received=player.packets.received,
                packets_exchanged=player.packets.exchanged,
                packet_status=packets_status,
                is_host=result.detected_host is not None and player.ip == result.detected_host.ip,
                is_pending_disconnection=player in SessionHost.players_pending_for_disconnection,
                is_relayed=not bool(player.packets.received),
                is_disconnected=player.left_event.is_set(),
            ),
        )

    filtered_servers = [
        (player.ip, player.packets.exchanged)
        for player in session_players
        if player.is_third_party_server
    ]

    timing_resolution: str | None = None
    if result.modmenu_source is None:
        if result.timing_gap is not None:
            gap_milliseconds = result.timing_gap * 1000
            time_difference_text = f'{result.timing_gap:.3f}s ({gap_milliseconds:.1f}ms)' if result.timing_gap >= 1.0 else f'{gap_milliseconds:.1f}ms'
            if SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS <= gap_milliseconds <= SESSION_HOST_AMBIGUITY_MAX_THRESHOLD_MS:
                timing_resolution = tr(
                    '2 candidates were evaluated, and candidate #1 joined earlier\n'
                    'within the valid timing window ({min_ms}ms - {max_ms}ms).',
                    min_ms=SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS,
                    max_ms=SESSION_HOST_AMBIGUITY_MAX_THRESHOLD_MS,
                )
            elif gap_milliseconds < SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS:
                timing_resolution = tr(
                    'Rejected — {gap_ms:.1f}ms gap is below the {min_ms}ms minimum threshold\n'
                    '(players connected almost simultaneously, timing is ambiguous).',
                    gap_ms=gap_milliseconds,
                    min_ms=SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS,
                )
            else:
                timing_resolution = tr(
                    'Rejected — {time_diff} gap exceeds the {max_ms}ms maximum threshold\n'
                    '(candidate #1 joined too far ahead of candidate #2).',
                    time_diff=time_difference_text,
                    max_ms=SESSION_HOST_AMBIGUITY_MAX_THRESHOLD_MS,
                )
        elif len(candidates) == 1:
            timing_resolution = tr('Only 1 non-server player was present, so timing comparison was skipped.')

    timing_resolution_summary = timing_resolution.replace('\n', ' ') if timing_resolution is not None else ''

    lines: list[str] = [
        tr('=== Session Host Detection Diagnostics ==='),
        tr('Outcome: {outcome}', outcome=result.outcome),
        '',
        tr('--- Session Overview ---'),
        '- ' + tr('Total Evaluated Players: {count}', count=len(session_players)),
        '- ' + tr('Direct P2P Players: {count}', count=len(p2p_players)),
        '- ' + tr('Filtered Server IPs: {count}', count=len(session_players) - len(p2p_players)),
        '',
    ]

    if result.modmenu_source is not None:
        reported_host_text = (
            f'{result.modmenu_host_ip} ({result.modmenu_host_username})'
            if result.modmenu_host_ip is not None and bool(result.modmenu_host_username)
            else (result.modmenu_host_ip or tr('None'))
        )
        lines.extend([
            tr('--- Detection Source ---'),
            '- ' + tr('Source of Truth: {source} Lua Plugin (session_host.txt)', source=result.modmenu_source),
            '- ' + tr('Reported Host: {host}', host=reported_host_text),
        ])
    else:
        lines.extend([
            tr('--- Detection Criteria ---'),
            '- ' + tr(
                'Candidate Timing Gap Window: {min_ms}ms - {max_ms}ms',
                min_ms=SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS,
                max_ms=SESSION_HOST_AMBIGUITY_MAX_THRESHOLD_MS,
            ),
            '- ' + tr('Minimum Sent Packets Required: {count}', count=MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST),
            '- ' + tr('Maximum Exchanged Packets Limit: {count}', count=SESSION_HOST_MAX_PACKETS_FOR_DETECTION),
        ])
        if result.timing_gap is not None:
            gap_milliseconds = result.timing_gap * 1000
            time_difference_text = f'{result.timing_gap:.3f}s ({gap_milliseconds:.1f}ms)' if result.timing_gap >= 1.0 else f'{gap_milliseconds:.1f}ms'
            lines.extend([
                '',
                tr('--- Timing Analysis ---'),
                '- ' + tr('Time Difference: {diff}', diff=time_difference_text),
                '- ' + tr('Timing Gap Resolution: {resolution}', resolution=timing_resolution_summary),
            ])
        elif len(candidates) == 1:
            lines.extend([
                '',
                tr('--- Timing Analysis ---'),
                '- ' + tr('Sole P2P Player: {resolution}', resolution=timing_resolution_summary),
            ])

    if candidates:
        lines.extend([
            '',
            tr('--- Evaluated Candidates ---'),
        ])
        for index, player in enumerate(candidates, start=1):
            rejoin_time = player.datetime.last_rejoin.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
            rejoin_ago = format_elapsed_time(now - player.datetime.last_rejoin)
            if result.modmenu_source is not None:
                packets_status_text = tr('Mod Menu Lua Host') if result.detected_host is not None and player.ip == result.detected_host.ip else tr('Connected P2P')
            elif player.packets.sent < MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST:
                packets_status_text = tr('Not enough sent')
            elif player.packets.exchanged > SESSION_HOST_MAX_PACKETS_FOR_DETECTION:
                packets_status_text = tr('Exceeds maximum exchanged')
            else:
                packets_status_text = tr('Enough')
            candidate_usernames = candidate_diagnostics[index - 1].usernames
            username_suffix = f' ({", ".join(candidate_usernames)})' if candidate_usernames else ''
            candidate_lines = [
                tr('Candidate #{index}:', index=index),
                '  ' + tr('IP Address: {ip}{username_suffix}', ip=player.ip, username_suffix=username_suffix),
                '  ' + tr('Last Rejoin: {time} ({ago} ago)', time=rejoin_time, ago=rejoin_ago),
                '  ' + tr('Packets Sent: {count} ({status})', count=player.packets.sent, status=packets_status_text),
                '  ' + tr('Packets Received: {count}', count=player.packets.received),
                '  ' + tr('Packets Exchanged: {count}', count=player.packets.exchanged),
            ]
            if player in SessionHost.players_pending_for_disconnection:
                candidate_lines.append('  ' + tr('Note: Pending Disconnection'))
            if not player.packets.received:
                candidate_lines.append('  ' + tr('Note: Relayed (0 received packets)'))
            if player.left_event.is_set():
                candidate_lines.append('  ' + tr('Note: Disconnected'))
            lines.extend(candidate_lines)

    if filtered_servers:
        lines.extend([
            '',
            tr('--- Filtered Server List ---'),
            *(
                '  - ' + tr_plural('{ip} ({count} packet)', '{ip} ({count} packets)', exchanged, ip=server_ip)
                for server_ip, exchanged in filtered_servers
            ),
        ])

    detected_host = result.detected_host
    host_ip = detected_host.ip if detected_host is not None else None
    host_usernames = (
        dedup_usernames_preserve_order(
            detected_host.usernames,
            [result.modmenu_host_username] if result.modmenu_host_username is not None else (),
            canonical_by_cf=build_canonical_username_map([result.modmenu_host_username]) if result.modmenu_host_username is not None else None,
        )
        if detected_host is not None
        else []
    )
    host_country = detected_host.iplookup.resolve_country_code() if detected_host is not None else ''

    return HostDiagnosticsSnapshot(
        timestamp=now,
        success=detected_host is not None,
        outcome=result.outcome,
        rejection_reason=result.rejection_reason,
        detected_host_ip=host_ip,
        detected_host_usernames=host_usernames,
        detected_host_country_code=host_country,
        total_evaluated_players=len(session_players),
        direct_p2p_players=len(p2p_players),
        filtered_server_ips=len(session_players) - len(p2p_players),
        timing_gap_seconds=result.timing_gap,
        timing_resolution=timing_resolution,
        candidates=candidate_diagnostics,
        filtered_servers=filtered_servers,
        raw_details='\n'.join(lines),
        modmenu_source=result.modmenu_source,
        modmenu_host_ip=result.modmenu_host_ip,
        modmenu_host_username=result.modmenu_host_username,
    )


class SessionHost:
    """Track the inferred session host and pending disconnections."""

    _player: ClassVar[Player | None] = None
    search_player: ClassVar[bool] = False
    manual_redetect: ClassVar[bool] = False
    search_start_time: ClassVar[float | None] = None
    players_pending_for_disconnection: ClassVar[list[Player]] = []
    last_timing_gap_candidate: ClassVar[tuple[str, str] | None] = None
    last_diagnostics: ClassVar[HostDiagnosticsSnapshot | None] = None
    _history: ClassVar[list[HostHistoryEntry]] = []
    _manually_cleared_session_ids: ClassVar[set[int]] = set()

    @classmethod
    def get_player(cls) -> Player | None:
        """Return the currently detected session host player."""
        return cls._player

    @classmethod
    def set_player(cls, player: Player | None) -> None:
        """Set the currently detected session host player."""
        cls._player = player

    @classmethod
    def has_player(cls) -> bool:
        """Return True if a session host player is currently detected."""
        return cls._player is not None

    @classmethod
    def is_host(cls, player_ip: str) -> bool:
        """Return True if player_ip is the currently detected session host."""
        return cls._player is not None and cls._player.ip == player_ip

    @classmethod
    def is_relay_host_candidate(cls, player: Player) -> bool:
        """Return True if the player matches the criteria for a relay session host."""
        return (
            cls.is_game_packet_confirmed(player)
            and not player.is_third_party_server
            and not player.packets.received
            and MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST <= player.packets.sent <= MAXIMUM_PACKETS_FOR_RELAY_SESSION_HOST
        )

    @staticmethod
    def is_game_packet_confirmed(player: Player) -> bool:
        """Return True when the player was seen on a UDP port owned by the active game."""
        if not CaptureState.is_local_capture():
            return Settings.is_session_host_feature_set()
        if Settings.is_gta5_feature_set():
            return player.is_gta5_process
        if Settings.is_rdr2_feature_set():
            return player.is_rdr2_process
        return False

    @classmethod
    def filter_confirmed_p2p_players(cls, players: list[Player]) -> list[Player]:
        """Return non-server players confirmed on the active game's UDP port."""
        return [
            player
            for player in players
            if not player.is_third_party_server and cls.is_game_packet_confirmed(player)
        ]

    @classmethod
    def is_manually_cleared(cls, session_id: int | None = None) -> bool:
        """Return True if the session host was manually cleared for the given or current session."""
        if session_id is None:
            session_id = SessionTracker.get_current_session_id()
        return session_id in cls._manually_cleared_session_ids

    @classmethod
    def clear_session_host_data(
        cls,
        *,
        clear_pending_disconnections: bool = True,
        clear_current_session_history: bool = False,
        mark_manually_cleared: bool = False,
        clear_last_diagnostics: bool = True,
    ) -> None:
        """Clear active session host data and optionally pending disconnections and current session history."""
        if clear_pending_disconnections:
            cls.players_pending_for_disconnection.clear()
        current_session_id = SessionTracker.get_current_session_id()
        if clear_current_session_history or mark_manually_cleared:
            cls.prune_history_for_session(current_session_id)
        if clear_last_diagnostics or clear_current_session_history or mark_manually_cleared:
            cls.last_diagnostics = None
        if mark_manually_cleared:
            cls._manually_cleared_session_ids.add(current_session_id)
        elif clear_pending_disconnections or clear_current_session_history:
            cls._manually_cleared_session_ids.discard(current_session_id)
        cls.search_player = False
        cls.manual_redetect = False
        cls.search_start_time = None
        cls._player = None
        cls.last_timing_gap_candidate = None

    @classmethod
    def record_host(
        cls,
        player: Player,
        diagnostics: HostDiagnosticsSnapshot | None = None,
        session_id: int | None = None,
    ) -> None:
        """Snapshot the given player as a detected session host and append to history."""
        country_code = player.iplookup.resolve_country_code()
        if session_id is None:
            session_id = SessionTracker.get_current_session_id()
        if cls._history and cls._history[-1].session_id == session_id and cls._history[-1].ip == player.ip:
            if diagnostics is not None:
                cls._history[-1].diagnostics = diagnostics
            if country_code not in {'...', 'N/A', ''}:
                cls._history[-1].country_code = country_code
            return
        cls._history.append(
            HostHistoryEntry(
                ip=player.ip,
                detected_at=datetime.now(tz=LOCAL_TZ),
                country_code=country_code,
                diagnostics=diagnostics,
                session_id=session_id,
            ),
        )

    @classmethod
    def update_latest_host_metadata(
        cls,
        player: Player,
        diagnostics: HostDiagnosticsSnapshot | None = None,
        session_id: int | None = None,
    ) -> None:
        """Update the latest host history entry in-place if it matches `(session_id, player.ip)`."""
        if session_id is None:
            session_id = SessionTracker.get_current_session_id()
        country_code = player.iplookup.resolve_country_code()
        valid_country = country_code if country_code not in {'...', 'N/A', ''} else ''
        for snap in (diagnostics, cls.last_diagnostics):
            if snap is not None and snap.success and snap.detected_host_ip == player.ip:
                if valid_country and snap.detected_host_country_code in {'...', 'N/A', ''}:
                    snap.detected_host_country_code = valid_country
                if player.usernames:
                    snap.detected_host_usernames = dedup_usernames_preserve_order(
                        player.usernames,
                        [snap.modmenu_host_username] if snap.modmenu_host_username is not None else (),
                        canonical_by_cf=build_canonical_username_map([snap.modmenu_host_username]) if snap.modmenu_host_username is not None else None,
                    )
                for candidate in snap.candidates:
                    if candidate.ip == player.ip:
                        if valid_country and candidate.country_code in {'...', 'N/A', ''}:
                            candidate.country_code = valid_country
                        if snap.detected_host_usernames:
                            candidate.usernames = list(snap.detected_host_usernames)
        if cls._history and cls._history[-1].session_id == session_id and cls._history[-1].ip == player.ip:
            if diagnostics is not None and diagnostics.success and diagnostics.detected_host_ip == player.ip:
                cls._history[-1].diagnostics = diagnostics
            if valid_country:
                cls._history[-1].country_code = valid_country

    @classmethod
    def get_history(cls, session_id: int | None = None) -> list[HostHistoryEntry]:
        """Return a snapshot list of the in-memory session host history, optionally filtered by session."""
        if session_id is not None:
            return [entry for entry in cls._history if entry.session_id == session_id]
        return list(cls._history)

    @classmethod
    def clear_history(cls) -> None:
        """Clear the in-memory session host history."""
        cls._history.clear()
        cls._manually_cleared_session_ids.clear()

    @classmethod
    def clear_past_sessions_history(cls, current_session_id: int) -> None:
        """Remove host history entries and manual-clear flags belonging to sessions older than `current_session_id`."""
        cls._history = [entry for entry in cls._history if entry.session_id == current_session_id]
        cls._manually_cleared_session_ids.intersection_update({current_session_id})

    @classmethod
    def prune_history_for_session(cls, session_id: int) -> None:
        """Remove host history entries belonging to the specified session."""
        cls._history = [entry for entry in cls._history if entry.session_id != session_id]
        cls._manually_cleared_session_ids.discard(session_id)

    @staticmethod
    def is_modmenu_lua_source_of_truth() -> bool:
        """Return True when session host resolution is governed exclusively by mod menu Lua plugins."""
        return Settings.is_gta5_feature_set() and CaptureState.is_local_capture()

    @classmethod
    def _resolve_modmenu_host_player(cls, session_connected: list[Player], current_session_id: int) -> None:
        """Resolve and cache the session host exclusively from the mod menu Lua session_host.txt file."""
        current_session_connected = [player for player in session_connected if player.session_id in (0, current_session_id)]
        confirmed_session_players = [player for player in current_session_connected if cls.is_game_packet_confirmed(player)]
        p2p_players = cls.filter_confirmed_p2p_players(confirmed_session_players)
        active_p2p_players = [player for player in p2p_players if not player.left_event.is_set() and player not in cls.players_pending_for_disconnection]

        host_entry = ModMenuLogsParser.get_session_host_entry()
        active_menu_name = ModMenuLogsParser.get_active_host_menu_name()
        source_label = host_entry.menu_name if host_entry is not None else (active_menu_name or 'Mod Menu')

        cls.search_player = False
        cls.manual_redetect = False
        cls.search_start_time = None
        cls.last_timing_gap_candidate = None

        if host_entry is None:
            cls.set_player(None)
            if active_menu_name is None:
                outcome = tr('No Mod Menu Lua session_host.txt file found.')
                rejection_reason = tr('No Mod Menu Lua session_host.txt file was found.\n\nLoad the Session Sniffer Lua plugin in your mod menu to resolve the session host.')
            else:
                outcome = tr('No remote session host reported by {menu} Lua plugin.', menu=active_menu_name)
                rejection_reason = tr(
                    'The {menu} Lua plugin did not report a remote session host (you may be the session host, not in a session, or the host IP is hidden/relayed).',
                    menu=active_menu_name,
                )
            cls.last_diagnostics = _build_host_diagnostics_snapshot(
                session_players=confirmed_session_players,
                candidates=active_p2p_players,
                result=_DetectionEvaluationResult(
                    outcome=outcome,
                    rejection_reason=rejection_reason,
                    modmenu_source=source_label,
                ),
            )
            return

        matched_player = next(
            (player for player in active_p2p_players if player.ip == host_entry.ip),
            None,
        )
        if matched_player is None:
            cls.set_player(None)
            cls.last_diagnostics = _build_host_diagnostics_snapshot(
                session_players=confirmed_session_players,
                candidates=active_p2p_players,
                result=_DetectionEvaluationResult(
                    outcome=tr(
                        '{menu} Lua host {ip} ({username}) is not currently connected in captured P2P traffic.',
                        menu=host_entry.menu_name,
                        ip=host_entry.ip,
                        username=host_entry.username,
                    ),
                    rejection_reason=tr(
                        'The {menu} Lua plugin reported {username} ({ip}) '
                        'as the session host, but no active GTA V P2P traffic from that IP is currently connected.',
                        menu=host_entry.menu_name,
                        username=host_entry.username,
                        ip=host_entry.ip,
                    ),
                    modmenu_source=host_entry.menu_name,
                    modmenu_host_ip=host_entry.ip,
                    modmenu_host_username=host_entry.username,
                ),
            )
            return

        cls.set_player(matched_player)
        cls.last_diagnostics = _build_host_diagnostics_snapshot(
            session_players=confirmed_session_players,
            candidates=[matched_player],
            result=_DetectionEvaluationResult(
                outcome=tr(
                    'Session host resolved via {menu} Lua plugin: {ip} ({username})',
                    menu=host_entry.menu_name,
                    ip=matched_player.ip,
                    username=host_entry.username,
                ),
                rejection_reason=None,
                detected_host=matched_player,
                modmenu_source=host_entry.menu_name,
                modmenu_host_ip=host_entry.ip,
                modmenu_host_username=host_entry.username,
            ),
        )
        cls.record_host(
            matched_player,
            diagnostics=cls.last_diagnostics,
            session_id=current_session_id,
        )

    @classmethod
    def get_host_player(cls, session_connected: list[Player]) -> None:
        """Infer and cache the session host from currently connected players and eligible relay candidates."""
        # Only consider IPs confirmed by traffic on the active game's UDP port. Other captured
        # traffic can still appear in the session tables, but must not influence host selection.
        current_session_id = SessionTracker.get_current_session_id()
        if cls.is_modmenu_lua_source_of_truth():
            cls._resolve_modmenu_host_player(session_connected, current_session_id)
            return
        cls.set_player(None)
        current_session_connected = [
            player
            for player in session_connected
            if player.session_id in (0, current_session_id)
        ]
        confirmed_session_players = [player for player in current_session_connected if cls.is_game_packet_confirmed(player)]
        if not current_session_connected or not confirmed_session_players:
            if current_session_connected:
                game_name = 'GTA V' if Settings.is_gta5_feature_set() else 'RDR2'
                rejection_reason = tr('No connected players have been confirmed by packets on a {game} UDP port.', game=game_name)
                outcome = tr('No {game} UDP-port-confirmed players found in current session.', game=game_name)
            else:
                rejection_reason = tr('No other players are currently connected in your session.')
                outcome = tr('No connected players found in current session.')
            cls.last_diagnostics = _build_host_diagnostics_snapshot(
                session_players=confirmed_session_players,
                candidates=[],
                result=_DetectionEvaluationResult(
                    outcome=outcome,
                    rejection_reason=rejection_reason,
                ),
            )
            return

        candidates = list(confirmed_session_players)
        p2p_connected = cls.filter_confirmed_p2p_players(confirmed_session_players)
        if p2p_connected:
            active_p2p_connected = [
                player for player in p2p_connected if player not in cls.players_pending_for_disconnection
            ] or p2p_connected
            earliest_connected_time = min(player.datetime.last_rejoin for player in active_p2p_connected)
            for disconnected_player in PlayersRegistry.get_disconnected_players():
                if (
                    disconnected_player.session_id in (0, current_session_id)
                    and cls.is_relay_host_candidate(disconnected_player)
                    and abs(earliest_connected_time - disconnected_player.datetime.last_rejoin) <= _SESSION_HOST_AMBIGUITY_MAX_TD
                    and disconnected_player not in candidates
                ):
                    candidates.append(disconnected_player)

        p2p_players = [player for player in candidates if not player.is_third_party_server]
        if not p2p_players:
            cls.last_diagnostics = _build_host_diagnostics_snapshot(
                session_players=candidates,
                candidates=[],
                result=_DetectionEvaluationResult(
                    outcome=tr('All connected IPs matched known server ranges.'),
                    rejection_reason=tr_plural(
                        'All {count} connected IP is a game or relay server, not a direct peer-to-peer player.',
                        'All {count} connected IPs are game or relay servers, not direct peer-to-peer players.',
                        len(candidates),
                    ),
                ),
            )
            return
        active_p2p_players = [
            player
            for player in p2p_players
            if (not player.left_event.is_set() or cls.is_relay_host_candidate(player))
            and player not in cls.players_pending_for_disconnection
        ]
        if not active_p2p_players:
            cls.last_diagnostics = _build_host_diagnostics_snapshot(
                session_players=candidates,
                candidates=[],
                result=_DetectionEvaluationResult(
                    outcome=tr_plural(
                        'All connected P2P player is pending disconnection.',
                        'All connected P2P players are pending disconnection.',
                        len(p2p_players),
                    ),
                    rejection_reason=tr_plural(
                        'All connected peer-to-peer player is disconnecting, so the session host cannot be determined.',
                        'All connected peer-to-peer players are disconnecting, so the session host cannot be determined.',
                        len(p2p_players),
                    ),
                ),
            )
            cls.search_player = False
            cls.search_start_time = None
            return
        connected_players: list[Player] = nsmallest(SESSION_HOST_CANDIDATE_PLAYERS_COUNT, active_p2p_players, key=attrgetter('datetime.last_rejoin'))

        potential_session_host_player: Player
        gap_seconds: float | None = None

        if len(connected_players) == 1:
            potential_session_host_player = connected_players[0]
        elif len(connected_players) == SESSION_HOST_CANDIDATE_PLAYERS_COUNT:
            time_difference = connected_players[1].datetime.last_rejoin - connected_players[0].datetime.last_rejoin
            gap_seconds = time_difference.total_seconds()
            if not _SESSION_HOST_AMBIGUITY_MIN_TD <= time_difference <= _SESSION_HOST_AMBIGUITY_MAX_TD:
                cls.search_player = False
                cls.search_start_time = None
                if time_difference > _SESSION_HOST_AMBIGUITY_MAX_TD:
                    rejection_reason = tr(
                        'The connection time gap between the first two players is too large ({gap_s:.1f}s gap).\n\n'
                        'Host detection requires players to connect together during session creation.',
                        gap_s=gap_seconds,
                    )
                    outcome = tr(
                        'Connection time gap is too large: {gap_s:.1f}s gap exceeds maximum threshold '
                        '({max_ms}ms); players did not connect together.',
                        gap_s=gap_seconds,
                        max_ms=SESSION_HOST_AMBIGUITY_MAX_THRESHOLD_MS,
                    )
                else:
                    gap_milliseconds = gap_seconds * 1000
                    rejection_reason = tr(
                        'The first two players connected almost at the exact same moment ({gap_ms:.1f}ms apart).\n\n'
                        'Their connection times are too close to determine who hosted the session.',
                        gap_ms=gap_milliseconds,
                    )
                    outcome = tr(
                        'Connection times are too close to determine host: first two players connected almost simultaneously '
                        '({gap_ms:.1f}ms apart; minimum separation is {min_ms}ms).',
                        gap_ms=gap_milliseconds,
                        min_ms=SESSION_HOST_AMBIGUITY_MIN_THRESHOLD_MS,
                    )
                cls.last_diagnostics = _build_host_diagnostics_snapshot(
                    session_players=candidates,
                    candidates=connected_players,
                    result=_DetectionEvaluationResult(
                        outcome=outcome,
                        rejection_reason=rejection_reason,
                        timing_gap=gap_seconds,
                    ),
                )
                return
            potential_session_host_player = connected_players[0]
        else:
            raise UnexpectedPlayerCountError(len(connected_players))

        # Both sole-candidate and two-candidate paths use MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST.
        # GTA5 matchmaking briefly probes other sessions' hosts (9-40 sent packet transient handshakes)
        # — a lone candidate in that range could be a probe, but it could equally be a relay host
        # that disconnected while alone in the session. Using the minimum threshold for both paths
        # ensures relay hosts with few packets are detected rather than silently missed.
        is_sole_p2p_candidate = len(connected_players) == 1

        if (
            # The lower this value, the riskier it becomes, as it could potentially flag a player who ultimately isn't part of the newly discovered session.
            # In such scenarios, a better approach might involve checking around 25-100 packets.
            # However, increasing this value also increases the risk, as the host may have already disconnected.
            potential_session_host_player.packets.sent < MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST
            # A candidate with too many packets has been connected far too long to be the host of a
            # newly joined session — host detection only applies at session join time.
            # Skip this check for manual re-detects: the user explicitly requested re-detection,
            # so packet count is irrelevant (the session is already in progress).
            or (not cls.manual_redetect and potential_session_host_player.packets.exchanged > SESSION_HOST_MAX_PACKETS_FOR_DETECTION)
        ):
            if potential_session_host_player.packets.exchanged > SESSION_HOST_MAX_PACKETS_FOR_DETECTION:
                cls.search_player = False
                cls.search_start_time = None
                cls.last_diagnostics = _build_host_diagnostics_snapshot(
                    session_players=candidates,
                    candidates=connected_players,
                    result=_DetectionEvaluationResult(
                        outcome=tr(
                            'Candidate {ip} packet count ({exchanged}) exceeds maximum allowed threshold ({limit}).',
                            ip=potential_session_host_player.ip,
                            exchanged=potential_session_host_player.packets.exchanged,
                            limit=SESSION_HOST_MAX_PACKETS_FOR_DETECTION,
                        ),
                        rejection_reason=tr(
                            'Candidate player {ip} has already exchanged too many packets to determine if they originally hosted the session.',
                            ip=potential_session_host_player.ip,
                        ),
                        timing_gap=gap_seconds,
                    ),
                )
            else:
                if not is_sole_p2p_candidate:
                    cls.last_timing_gap_candidate = (connected_players[0].ip, connected_players[1].ip)
                    cls.search_player = False
                    cls.search_start_time = None
                cls.last_diagnostics = _build_host_diagnostics_snapshot(
                    session_players=candidates,
                    candidates=connected_players,
                    result=_DetectionEvaluationResult(
                        outcome=tr(
                            'Candidate {ip} has only sent {sent} packets (minimum sent required: {minimum}).',
                            ip=potential_session_host_player.ip,
                            sent=potential_session_host_player.packets.sent,
                            minimum=MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST,
                        ),
                        rejection_reason=tr(
                            'Not enough network packets sent yet to candidate {ip} '
                            '({sent} / {minimum} sent packets).\n\n'
                            'Please wait a few moments for packets to be sent and try again.',
                            ip=potential_session_host_player.ip,
                            sent=potential_session_host_player.packets.sent,
                            minimum=MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST,
                        ),
                        timing_gap=gap_seconds,
                    ),
                )
            return

        cls.set_player(potential_session_host_player)
        cls.search_player = False
        cls.manual_redetect = False
        cls.search_start_time = None
        cls.last_diagnostics = _build_host_diagnostics_snapshot(
            session_players=candidates,
            candidates=connected_players,
            result=_DetectionEvaluationResult(
                outcome=tr('Session host detected: {ip}', ip=potential_session_host_player.ip),
                rejection_reason=None,
                detected_host=potential_session_host_player,
                timing_gap=gap_seconds,
            ),
        )
        cls.record_host(
            potential_session_host_player,
            diagnostics=cls.last_diagnostics,
            session_id=current_session_id,
        )
