"""Session transition tracking and session host detection state machine."""

import time
from dataclasses import dataclass, field
from operator import attrgetter
from typing import TYPE_CHECKING, NamedTuple

from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.player.session_host import (
    MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST,
    SESSION_HOST_CANDIDATE_PLAYERS_COUNT,
    SESSION_HOST_MAX_PACKETS_FOR_DETECTION,
    SESSION_HOST_SEARCH_TIMEOUT_SECONDS,
    SESSION_HOST_STARTUP_WINDOW_SECONDS,
    SessionHost,
)
from session_sniffer.rendering_core.modmenu_logs_parser import ModMenuLogsParser
from session_sniffer.rendering_core.types import SessionFilterState
from session_sniffer.settings import Settings

if TYPE_CHECKING:
    from session_sniffer.models.player import Player

_PENDING_RECOVERY_MIN_PACKETS = 5


class PendingDisconnectionBaseline(NamedTuple):
    """Packet and rejoin baseline recorded when a player becomes pending disconnection."""

    rejoins: int
    total_sent: int
    total_received: int


@dataclass(slots=True)
class SessionTransitionState:
    """Mutable per-loop state tracking session transitions and host detection."""

    sniffer_just_started: bool = True
    sniffer_start_time: float = field(default_factory=time.monotonic)
    session_host_was_active: bool = False
    session_transitioned_for_pending_disconnections: bool = False
    pending_disconnection_baselines: dict[str, PendingDisconnectionBaseline] = field(default_factory=dict[str, PendingDisconnectionBaseline])


def is_p2p_player_idle(player: Player) -> bool:
    """Return True when a connected player has completed its initial PPS window with zero rate."""
    return not player.packets.pps.is_first_calculation and not player.packets.pps.calculated_rate


def has_pending_player_recovered(player: Player, pending_baselines: dict[str, PendingDisconnectionBaseline]) -> bool:
    """Return True when a pending-disconnection player resumes sustained bidirectional traffic rather than stray packets."""
    if player.left_event.is_set() or is_p2p_player_idle(player):
        return False
    baseline = pending_baselines.get(player.ip)
    if baseline is None:
        return True
    if player.rejoins != baseline.rejoins:
        return True
    delta_sent = player.packets.total_sent - baseline.total_sent
    delta_received = player.packets.total_received - baseline.total_received
    return delta_sent > 0 and delta_received > 0 and (delta_sent + delta_received) >= _PENDING_RECOVERY_MIN_PACKETS


def record_pending_disconnections(
    players: list[Player],
    pending_baselines: dict[str, PendingDisconnectionBaseline],
    *,
    replace: bool,
) -> None:
    """Register *players* as pending disconnection and snapshot their packet baselines for recovery filtering."""
    if replace:
        SessionHost.players_pending_for_disconnection = list(players)
        pending_baselines.clear()
        for player in players:
            pending_baselines[player.ip] = PendingDisconnectionBaseline(
                rejoins=player.rejoins,
                total_sent=player.packets.total_sent,
                total_received=player.packets.total_received,
            )
        return
    existing_ips = {player.ip for player in SessionHost.players_pending_for_disconnection}
    for player in players:
        if player.ip not in existing_ips:
            SessionHost.players_pending_for_disconnection.append(player)
            existing_ips.add(player.ip)
        pending_baselines.setdefault(
            player.ip,
            PendingDisconnectionBaseline(
                rejoins=player.rejoins,
                total_sent=player.packets.total_sent,
                total_received=player.packets.total_received,
            ),
        )


def prune_recovered_pending_disconnections(
    *,
    session_transitioned: bool,
    pending_baselines: dict[str, PendingDisconnectionBaseline],
    host_detection_enabled: bool,
) -> bool:
    """Remove truly recovered players from `SessionHost.players_pending_for_disconnection` and return updated transition state."""
    current_session_id = SessionTracker.get_current_session_id()
    recovered_players = [
        player
        for player in SessionHost.players_pending_for_disconnection
        if has_pending_player_recovered(player, pending_baselines)
    ]
    if not recovered_players:
        return session_transitioned

    recovered_current = [player for player in recovered_players if player.session_id in (0, current_session_id)]
    recovered_past = [player for player in recovered_players if 0 < player.session_id < current_session_id]

    updated_transitioned = session_transitioned
    if recovered_current:
        current_pending = [player for player in SessionHost.players_pending_for_disconnection if player.session_id in (0, current_session_id)]
        had_departed_pending_player = any(player.left_event.is_set() for player in current_pending)
        SessionHost.players_pending_for_disconnection = [
            player for player in SessionHost.players_pending_for_disconnection if player.session_id not in (0, current_session_id)
        ]
        for player in current_pending:
            pending_baselines.pop(player.ip, None)
        if SessionHost.players_pending_for_disconnection:
            updated_transitioned = True
        if (
            host_detection_enabled
            and had_departed_pending_player
            and not SessionHost.has_player()
            and not SessionHost.is_manually_cleared()
            and not SessionHost.is_modmenu_lua_source_of_truth()
        ):
            SessionHost.search_player = True
            SessionHost.search_start_time = None

    if not recovered_past:
        return updated_transitioned

    affected_session_ids: set[int] = set()
    recovered_past_ips: set[str] = set()
    for player in recovered_past:
        old_session_id = player.session_id
        if SessionTracker.remove_session_player(old_session_id, player.ip, recovered=True):
            affected_session_ids.add(old_session_id)
        player.session_id = current_session_id
        recovered_past_ips.add(player.ip)
        pending_baselines.pop(player.ip, None)
    SessionHost.players_pending_for_disconnection = [
        player for player in SessionHost.players_pending_for_disconnection if player.ip not in recovered_past_ips
    ]
    for old_session_id in sorted(affected_session_ids):
        _sync_pruned_or_collapsed_session(old_session_id, host_detection_enabled=host_detection_enabled)

    return updated_transitioned


def _sync_pruned_or_collapsed_session(old_session_id: int, *, host_detection_enabled: bool) -> None:
    """Prune or collapse *old_session_id* after recovery and synchronize host history and session filter."""
    pruned_or_collapsed = SessionTracker.prune_empty_past_session(old_session_id)
    if pruned_or_collapsed is None:
        return
    if pruned_or_collapsed != old_session_id:
        SessionHost.prune_history_for_session(pruned_or_collapsed)
        if host_detection_enabled:
            existing_history = SessionHost.get_history(session_id=old_session_id)
            restored_host = PlayersRegistry.get_player_by_ip(existing_history[-1].ip) if existing_history else None
            SessionHost.last_diagnostics = existing_history[-1].diagnostics if existing_history else None
            if restored_host is not None and (
                (not restored_host.left_event.is_set() and PlayersRegistry.is_player_connected(restored_host))
                or (not SessionHost.is_modmenu_lua_source_of_truth() and SessionHost.is_relay_host_candidate(restored_host))
            ):
                SessionHost.set_player(restored_host)
                SessionHost.search_player = False
            else:
                SessionHost.set_player(None)
                SessionHost.search_player = not SessionHost.is_manually_cleared(old_session_id) and not SessionHost.is_modmenu_lua_source_of_truth()
            SessionHost.search_start_time = None
        if SessionFilterState.get_selected_session() in (old_session_id, pruned_or_collapsed):
            SessionFilterState.set_selected_session(session_id=SessionFilterState.FILTER_ALL)
        return
    SessionHost.prune_history_for_session(old_session_id)
    if SessionFilterState.get_selected_session() == old_session_id:
        SessionFilterState.set_selected_session(session_id=SessionFilterState.FILTER_ALL)


def _sync_modmenu_session_host(session_connected: list[Player], p2p_session_connected: list[Player]) -> None:
    """Keep SessionHost synchronized with the active Mod Menu Lua session_host.txt state."""
    SessionHost.search_player = False
    SessionHost.search_start_time = None
    if SessionHost.is_manually_cleared():
        return

    current_session_id = SessionTracker.get_current_session_id()
    active_p2p_connected = [
        player
        for player in p2p_session_connected
        if player.session_id in (0, current_session_id) and not player.left_event.is_set() and player not in SessionHost.players_pending_for_disconnection
    ]
    host_entry = ModMenuLogsParser.get_session_host_entry()
    expected_host_ip = host_entry.ip if host_entry is not None else None
    expected_host_username = host_entry.username if host_entry is not None else None
    expected_menu_name = host_entry.menu_name if host_entry is not None else (ModMenuLogsParser.get_active_host_menu_name() or 'Mod Menu')
    matched_lua_host = next((player for player in active_p2p_connected if player.ip == expected_host_ip), None) if expected_host_ip is not None else None
    expected_detected_ip = matched_lua_host.ip if matched_lua_host is not None else None
    last_diag = SessionHost.last_diagnostics
    if (
        SessionHost.get_player() is not matched_lua_host
        or last_diag is None
        or (last_diag.detected_host_ip, last_diag.modmenu_source, last_diag.modmenu_host_ip, last_diag.modmenu_host_username)
        != (expected_detected_ip, expected_menu_name, expected_host_ip, expected_host_username)
    ):
        SessionHost.get_host_player(session_connected)


def _reset_host_for_new_session(*, host_detection_enabled: bool, modmenu_lua_authoritative: bool) -> None:
    """Reset active host state when advancing to a newly joined session."""
    if not host_detection_enabled:
        return
    SessionHost.set_player(None)
    SessionHost.search_player = not modmenu_lua_authoritative
    SessionHost.search_start_time = None


def _handle_active_pending_disconnections(
    session_connected: list[Player],
    p2p_session_connected: list[Player],
    state: SessionTransitionState,
    *,
    host_detection_enabled: bool,
    modmenu_lua_authoritative: bool,
) -> None:
    """Process pending-disconnection players when some have not yet finished disconnecting."""
    if not state.session_transitioned_for_pending_disconnections:
        new_active_players = [
            player
            for player in p2p_session_connected
            if player not in SessionHost.players_pending_for_disconnection and not is_p2p_player_idle(player)
        ]
        if not new_active_players:
            return
        remaining_connected = [player for player in session_connected if player not in SessionHost.players_pending_for_disconnection]
        new_p2p_connected = [player for player in p2p_session_connected if player not in SessionHost.players_pending_for_disconnection]
        state.session_transitioned_for_pending_disconnections = True
        _reset_host_for_new_session(host_detection_enabled=host_detection_enabled, modmenu_lua_authoritative=modmenu_lua_authoritative)
        SessionTracker.advance_session(
            players=remaining_connected,
            p2p_players=new_p2p_connected,
            excluded_players=SessionHost.players_pending_for_disconnection,
        )
        return

    active_sid = SessionTracker.get_current_session_id()
    SessionHost.players_pending_for_disconnection = [
        player
        for player in SessionHost.players_pending_for_disconnection
        if not (player.left_event.is_set() and 0 < player.session_id < active_sid)
    ]
    remaining_pending_ips = {player.ip for player in SessionHost.players_pending_for_disconnection}
    for cached_ip in list(state.pending_disconnection_baselines):
        if cached_ip not in remaining_pending_ips:
            del state.pending_disconnection_baselines[cached_ip]

    current_session_p2p = [
        player
        for player in p2p_session_connected
        if player not in SessionHost.players_pending_for_disconnection and player.session_id in (0, active_sid)
    ]
    if not current_session_p2p:
        return
    if all(is_p2p_player_idle(player) for player in current_session_p2p):
        record_pending_disconnections(current_session_p2p, state.pending_disconnection_baselines, replace=False)
        state.session_transitioned_for_pending_disconnections = False


def _run_host_detection(
    session_connected: list[Player],
    p2p_session_connected: list[Player],
    *,
    modmenu_lua_authoritative: bool,
) -> None:
    """Run active session host resolution when host detection is enabled and the session is steady."""
    if modmenu_lua_authoritative:
        _sync_modmenu_session_host(session_connected, p2p_session_connected)
        return
    if SessionHost.search_player:
        if SessionHost.search_start_time is None:
            SessionHost.search_start_time = time.monotonic()
        if (time.monotonic() - SessionHost.search_start_time) >= SESSION_HOST_SEARCH_TIMEOUT_SECONDS:
            SessionHost.clear_session_host_data(clear_pending_disconnections=False, clear_last_diagnostics=False)
        elif len(p2p_session_connected) != 1 or p2p_session_connected[0].packets.sent >= MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST:
            SessionHost.get_host_player(session_connected)
        return
    if not SessionHost.has_player() and SessionHost.last_timing_gap_candidate is not None and len(p2p_session_connected) >= SESSION_HOST_CANDIDATE_PLAYERS_COUNT:
        top2 = sorted(p2p_session_connected, key=attrgetter('datetime.last_rejoin'))[:SESSION_HOST_CANDIDATE_PLAYERS_COUNT]
        current_pair = (top2[0].ip, top2[1].ip)
        if current_pair != SessionHost.last_timing_gap_candidate:
            SessionHost.last_timing_gap_candidate = None
            SessionHost.search_player = True
        elif top2[0].packets.exchanged > SESSION_HOST_MAX_PACKETS_FOR_DETECTION:
            SessionHost.last_timing_gap_candidate = None
        elif top2[0].packets.sent >= MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST:
            SessionHost.last_timing_gap_candidate = None
            SessionHost.search_player = True


def update_session_transitions(session_connected: list[Player], state: SessionTransitionState) -> None:
    """Advance session tracking and run session host detection for the current rendering tick."""
    if not Settings.is_session_host_feature_set():
        return

    host_detection_enabled = Settings.gui_session_host_detection
    modmenu_lua_authoritative = SessionHost.is_modmenu_lua_source_of_truth()
    p2p_session_connected = SessionHost.filter_confirmed_p2p_players(session_connected)

    if not host_detection_enabled:
        if (
            SessionHost.has_player()
            or SessionHost.search_player
            or SessionHost.last_timing_gap_candidate is not None
            or SessionHost.last_diagnostics is not None
        ):
            SessionHost.clear_session_host_data(clear_pending_disconnections=False)
    else:
        current_session_host = SessionHost.get_player()
        is_relay_host = not modmenu_lua_authoritative and current_session_host is not None and SessionHost.is_relay_host_candidate(current_session_host)
        if current_session_host is not None and current_session_host.left_event.is_set() and not is_relay_host:
            SessionHost.set_player(None)
            SessionHost.search_player = not modmenu_lua_authoritative and any(
                not is_p2p_player_idle(player)
                for player in p2p_session_connected
                if player.ip != current_session_host.ip
            )
            SessionHost.search_start_time = None

    if SessionHost.players_pending_for_disconnection:
        state.session_transitioned_for_pending_disconnections = prune_recovered_pending_disconnections(
            session_transitioned=state.session_transitioned_for_pending_disconnections,
            pending_baselines=state.pending_disconnection_baselines,
            host_detection_enabled=host_detection_enabled,
        )
    else:
        state.pending_disconnection_baselines.clear()
    if not SessionHost.players_pending_for_disconnection:
        state.session_transitioned_for_pending_disconnections = False
        state.pending_disconnection_baselines.clear()

    if SessionHost.players_pending_for_disconnection and all(player.left_event.is_set() for player in SessionHost.players_pending_for_disconnection):
        new_p2p_connected = [player for player in p2p_session_connected if player not in SessionHost.players_pending_for_disconnection]
        if not state.session_transitioned_for_pending_disconnections and new_p2p_connected:
            remaining_connected = [player for player in session_connected if player not in SessionHost.players_pending_for_disconnection]
            SessionTracker.advance_session(
                players=remaining_connected,
                p2p_players=new_p2p_connected,
                excluded_players=SessionHost.players_pending_for_disconnection,
            )
        if not state.session_transitioned_for_pending_disconnections and host_detection_enabled:
            SessionHost.set_player(None)
            SessionHost.search_player = not modmenu_lua_authoritative and not SessionHost.is_manually_cleared()
            SessionHost.search_start_time = None
        SessionHost.players_pending_for_disconnection.clear()
        state.pending_disconnection_baselines.clear()
        state.session_transitioned_for_pending_disconnections = False
    elif SessionHost.players_pending_for_disconnection:
        _handle_active_pending_disconnections(
            session_connected,
            p2p_session_connected,
            state,
            host_detection_enabled=host_detection_enabled,
            modmenu_lua_authoritative=modmenu_lua_authoritative,
        )

    if state.sniffer_just_started:
        elapsed_seconds = time.monotonic() - state.sniffer_start_time
        if elapsed_seconds >= SESSION_HOST_STARTUP_WINDOW_SECONDS:
            state.sniffer_just_started = False
        if host_detection_enabled and p2p_session_connected:
            SessionHost.search_player = False

    if p2p_session_connected:
        state.session_host_was_active = True

    if not p2p_session_connected:
        if state.session_host_was_active:
            SessionTracker.advance_session(players=session_connected, p2p_players=())
        SessionHost.clear_session_host_data(
            clear_pending_disconnections=state.session_host_was_active,
            clear_last_diagnostics=state.session_host_was_active,
        )
        if state.session_host_was_active:
            state.pending_disconnection_baselines.clear()
        state.session_host_was_active = False
        state.session_transitioned_for_pending_disconnections = False
        if host_detection_enabled:
            SessionHost.search_player = not modmenu_lua_authoritative
    elif all(is_p2p_player_idle(player) for player in p2p_session_connected):
        if not SessionHost.players_pending_for_disconnection:
            record_pending_disconnections(p2p_session_connected, state.pending_disconnection_baselines, replace=True)
            state.session_transitioned_for_pending_disconnections = False
    elif host_detection_enabled:
        _run_host_detection(session_connected, p2p_session_connected, modmenu_lua_authoritative=modmenu_lua_authoritative)
