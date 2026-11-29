"""Core rendering loop that compiles GUI payloads from runtime state."""

import logging
import threading
import time
from datetime import datetime
from itertools import chain
from operator import attrgetter
from threading import Thread
from typing import TYPE_CHECKING

from session_sniffer.background.cores import is_looky_eligible
from session_sniffer.background.events import gui_closed__event
from session_sniffer.background.tasks import (
    handle_detection_notification,
    process_userip_task,
    spawn_connected_userip_detection,
    submit_global_detections_check,
    trigger_auto_username_userip,
)
from session_sniffer.constants.local import SESSIONS_LOGGING_DIR_PATH
from session_sniffer.constants.standard import LOCAL_TZ
from session_sniffer.core import ScriptControl
from session_sniffer.discord.rpc import DiscordRPC
from session_sniffer.discord.webhook import DiscordWebhookPayload, DiscordWebhookSender
from session_sniffer.gta5.suspend_manager import GTASuspendManager
from session_sniffer.models import SessionLogFile
from session_sniffer.models.player_lookup import PlayerModMenus
from session_sniffer.models.player_traffic import PlayerBandwidth
from session_sniffer.networking.geolite2 import extract_asn_info, extract_city_info, extract_country_info
from session_sniffer.networking.looky_system import LookyState
from session_sniffer.networking.port_scanner import get_active_port_scan_threads
from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.player.session_host import (
    MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST,
    SESSION_HOST_CANDIDATE_PLAYERS_COUNT,
    SESSION_HOST_MAX_PACKETS_FOR_DETECTION,
    SESSION_HOST_SEARCH_TIMEOUT_SECONDS,
    SESSION_HOST_STARTUP_WINDOW_SECONDS,
    SessionHost,
)
from session_sniffer.player.userip import UserIPDatabases
from session_sniffer.player.userip_loader import sync_userip_username_casing, update_userip_databases
from session_sniffer.rdr2.suspend_manager import RDR2SuspendManager
from session_sniffer.rendering_core.country_flags import get_country_flag
from session_sniffer.rendering_core.events import rendering_wake_event
from session_sniffer.rendering_core.modmenu_logs_parser import ModMenuLogsParser
from session_sniffer.rendering_core.session_table_renderer import (
    SessionTableRenderContext,
    build_session_table_snapshot,
    format_player_ip,
    format_player_middle_ports,
    format_player_ports,
    format_player_usernames,
)
from session_sniffer.rendering_core.status_bar_renderer import build_gui_status_sections
from session_sniffer.rendering_core.types import (
    CaptureState,
    CaptureStats,
    GeoIP2Readers,
    GUIColumnConfig,
    GUIRenderingSnapshot,
    GUIRenderingState,
    GUIStatusTexts,
    GUITableData,
    SessionFilterState,
    SessionTableSnapshot,
    TableMergeState,
)
from session_sniffer.rendering_core.webhook_text_renderer import build_webhook_mobile_text, build_webhook_table_text
from session_sniffer.settings import Settings
from session_sniffer.text_utils import format_elapsed_time, pluralize
from session_sniffer.utils import atomic_write_text, get_session_log_path

if TYPE_CHECKING:
    from session_sniffer.capture.packet_capture import CaptureHolder
    from session_sniffer.models.player import Player

logger = logging.getLogger(__name__)

_THREAD_COUNT_WARN_THRESHOLD = 150
_RELAY_PROCESS_START_GRACE_SECONDS = 2


DISCORD_APPLICATION_ID = 1313304495958261781
SESSIONS_LOGGING_PATH = get_session_log_path(SESSIONS_LOGGING_DIR_PATH, LOCAL_TZ)
DISCORD_PRESENCE_UPDATE_INTERVAL_SECONDS = 3.0
DISCORD_WEBHOOK_UPDATE_INTERVAL_SECONDS = 1.0


def _prune_recovered_pending_disconnections(*, session_transitioned: bool) -> None:
    """Remove recovered players from `SessionHost.players_pending_for_disconnection`."""
    recovered_players = [
        player
        for player in SessionHost.players_pending_for_disconnection
        if not player.left_event.is_set() and (player.packets.pps.is_first_calculation or player.packets.pps.calculated_rate)
    ]
    if not recovered_players:
        return
    if not session_transitioned:
        had_departed_pending_player = any(player.left_event.is_set() for player in SessionHost.players_pending_for_disconnection)
        SessionHost.players_pending_for_disconnection.clear()
        if had_departed_pending_player and not SessionHost.has_player() and not SessionHost.is_manually_cleared() and not SessionHost.is_modmenu_lua_source_of_truth():
            SessionHost.search_player = True
            SessionHost.search_start_time = None
        return
    current_session_id = SessionTracker.get_current_session_id()
    affected_session_ids: set[int] = set()
    for player in recovered_players:
        if player.session_id != current_session_id:
            old_session_id = player.session_id
            if SessionTracker.remove_session_player(old_session_id, player.ip, recovered=True):
                affected_session_ids.add(old_session_id)
        player.session_id = current_session_id
    SessionHost.players_pending_for_disconnection = [player for player in SessionHost.players_pending_for_disconnection if player not in recovered_players]
    for old_session_id in sorted(affected_session_ids):
        pruned_or_collapsed = SessionTracker.prune_empty_past_session(old_session_id)
        if pruned_or_collapsed is not None and pruned_or_collapsed != old_session_id:
            SessionHost.prune_history_for_session(pruned_or_collapsed)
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
        elif pruned_or_collapsed == old_session_id:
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


def rendering_core(
    capture_holder: CaptureHolder,
    geoip2_readers: GeoIP2Readers,
) -> None:
    """Compile GUI payloads from runtime state and emit updates."""

    def get_country_info(ip_address: str) -> tuple[str, str, str, str]:
        reader = geoip2_readers.country_reader if geoip2_readers.enabled else None
        return extract_country_info(reader, ip_address)

    def get_city_info(ip_address: str) -> str:
        reader = geoip2_readers.city_reader if geoip2_readers.enabled else None
        return extract_city_info(reader, ip_address)

    def get_asn_info(ip_address: str) -> str:
        reader = geoip2_readers.asn_reader if geoip2_readers.enabled else None
        return extract_asn_info(reader, ip_address)

    def _populate_player_geoip_and_flag(target_player: Player) -> None:
        if not target_player.iplookup.geolite2.is_initialized:
            (
                target_player.iplookup.geolite2.continent,
                target_player.iplookup.geolite2.continent_code,
                target_player.iplookup.geolite2.country,
                target_player.iplookup.geolite2.country_code,
            ) = get_country_info(target_player.ip)
            target_player.iplookup.geolite2.city = get_city_info(target_player.ip)
            target_player.iplookup.geolite2.asn = get_asn_info(target_player.ip)
            target_player.iplookup.geolite2.is_initialized = True
        if target_player.country_flag is None:
            country_code_value = target_player.iplookup.resolve_country_code()
            if country_code_value not in {'', '...', 'N/A'}:
                target_player.country_flag = get_country_flag(country_code_value)

    _disconnected_json_cache: dict[str, tuple[tuple[object, ...], dict[str, object]]] = {}
    _session_logging_writing: bool = False
    _session_logging_lock = threading.Lock()
    _last_written_session_json: str | None = None

    def process_session_logging() -> None:
        nonlocal _session_logging_writing
        # JSON session snapshots are the canonical persisted format.

        def format_player_logging_datetime(player_datetime: datetime) -> str:
            return player_datetime.strftime('%m/%d/%Y %H:%M:%S.%f')[:-3]

        def _player_columns(player: Player) -> dict[str, object]:
            mobile_value = None if not player.iplookup.ipapi.is_initialized else player.iplookup.ipapi.mobile
            vpn_value = None if not player.iplookup.ipapi.is_initialized else player.iplookup.ipapi.proxy
            hosting_value = None if not player.iplookup.ipapi.is_initialized else player.iplookup.ipapi.hosting
            continent_name, _ = player.iplookup.resolve_continent()
            country_name, _ = player.iplookup.resolve_country()

            return {
                'Usernames': format_player_usernames(player, include_relay_mod_menus=False),
                'First Seen': format_player_logging_datetime(player.datetime.first_seen),
                'Last Rejoin': format_player_logging_datetime(player.datetime.last_rejoin),
                'Last Seen': format_player_logging_datetime(player.datetime.last_seen),
                'T. Session Time': format_elapsed_time(player.datetime.get_total_session_time()),
                'Session Time': format_elapsed_time(player.datetime.get_session_time()),
                'Biggest Session Time': format_elapsed_time(player.datetime.get_biggest_session_time()),
                'Lowest Session Time': format_elapsed_time(player.datetime.get_lowest_session_time()),
                'Rejoins': player.rejoins,
                'T. Packets': player.packets.total_exchanged,
                'Packets': player.packets.exchanged,
                'T. Packets Received': player.packets.total_received,
                'Packets Received': player.packets.received,
                'T. Packets Sent': player.packets.total_sent,
                'Packets Sent': player.packets.sent,
                'T. Min Packet Length': player.packets.total_min_len,
                'Min Packet Length': player.packets.min_len,
                'T. Avg Packet Length': round(player.packets.total_avg_len, 1),
                'Avg Packet Length': round(player.packets.avg_len, 1),
                'T. Max Packet Length': player.packets.total_max_len,
                'Max Packet Length': player.packets.max_len,
                'PPS': player.packets.pps.calculated_rate,
                'PPM': player.packets.ppm.calculated_rate,
                'T. Bandwidth': PlayerBandwidth.format_bytes(player.bandwidth.total_exchanged),
                'Bandwidth': PlayerBandwidth.format_bytes(player.bandwidth.exchanged),
                'T. Download': PlayerBandwidth.format_bytes(player.bandwidth.total_download),
                'Download': PlayerBandwidth.format_bytes(player.bandwidth.download),
                'T. Upload': PlayerBandwidth.format_bytes(player.bandwidth.total_upload),
                'Upload': PlayerBandwidth.format_bytes(player.bandwidth.upload),
                'BPS': PlayerBandwidth.format_bytes(player.bandwidth.bps.calculated_rate),
                'BPM': PlayerBandwidth.format_bytes(player.bandwidth.bpm.calculated_rate),
                'IP Address': format_player_ip(player.ip),
                'Hostname': player.reverse_dns.hostname,
                'Ports': format_player_ports(player),
                'Last Port': player.ports.last,
                'Middle Ports': format_player_middle_ports(player),
                'First Port': player.ports.first,
                'Continent': continent_name,
                'Country': country_name,
                'Region': player.iplookup.ipapi.region,
                'R. Code': player.iplookup.ipapi.region_code,
                'City': player.iplookup.resolve_city(),
                'District': player.iplookup.ipapi.district,
                'ZIP Code': player.iplookup.ipapi.zip_code,
                'Lat': str(player.iplookup.ipapi.lat),
                'Lon': str(player.iplookup.ipapi.lon),
                'Time Zone': player.iplookup.ipapi.time_zone,
                'Offset': str(player.iplookup.ipapi.offset),
                'Currency': player.iplookup.ipapi.currency,
                'Organization': player.iplookup.ipapi.org,
                'ISP': player.iplookup.ipapi.isp,
                'ASN / ISP': player.iplookup.geolite2.asn,
                'AS': player.iplookup.ipapi.asn,
                'ASN': player.iplookup.ipapi.as_name,
                'Mobile': mobile_value,
                'VPN': vpn_value,
                'Hosting': hosting_value,
                'Pinging': player.ping.is_pinging if player.ping.is_initialized else None,
            }

        def _player_to_json_dict(player: Player) -> dict[str, object]:
            columns = _player_columns(player)
            continent_name, _ = player.iplookup.resolve_continent()
            country_name, country_code = player.iplookup.resolve_country()
            include_looky = Settings.looky_enabled and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()
            return {
                'Usernames': player.get_persisted_usernames(include_looky=include_looky),
                'First Seen': player.datetime.first_seen.isoformat(),
                'Last Rejoin': player.datetime.last_rejoin.isoformat(),
                'Last Seen': player.datetime.last_seen.isoformat(),
                'T. Session Time': player.datetime.get_total_session_time().total_seconds(),
                'Session Time': player.datetime.get_session_time().total_seconds(),
                'Biggest Session Time': player.datetime.get_biggest_session_time().total_seconds(),
                'Lowest Session Time': player.datetime.get_lowest_session_time().total_seconds(),
                'Rejoins': player.rejoins,
                'T. Packets': player.packets.total_exchanged,
                'Packets': player.packets.exchanged,
                'T. Packets Received': player.packets.total_received,
                'Packets Received': player.packets.received,
                'T. Packets Sent': player.packets.total_sent,
                'Packets Sent': player.packets.sent,
                'T. Min Packet Length': player.packets.total_min_len,
                'Min Packet Length': player.packets.min_len,
                'T. Avg Packet Length': player.packets.total_avg_len,
                'Avg Packet Length': player.packets.avg_len,
                'T. Max Packet Length': player.packets.total_max_len,
                'Max Packet Length': player.packets.max_len,
                'PPS': player.packets.pps.calculated_rate,
                'PPM': player.packets.ppm.calculated_rate,
                'T. Bandwidth': player.bandwidth.total_exchanged,
                'Bandwidth': player.bandwidth.exchanged,
                'T. Download': player.bandwidth.total_download,
                'Download': player.bandwidth.download,
                'T. Upload': player.bandwidth.total_upload,
                'Upload': player.bandwidth.upload,
                'BPS': player.bandwidth.bps.calculated_rate,
                'BPM': player.bandwidth.bpm.calculated_rate,
                'IP Address': format_player_ip(player.ip),
                'Hostname': player.reverse_dns.hostname,
                'Ports': format_player_ports(player),
                'Last Port': player.ports.last,
                'Middle Ports': format_player_middle_ports(player),
                'First Port': player.ports.first,
                'Continent': continent_name,
                'Country': country_name,
                'Country Code': country_code,
                'Region': player.iplookup.ipapi.region,
                'R. Code': player.iplookup.ipapi.region_code,
                'City': player.iplookup.resolve_city(),
                'District': player.iplookup.ipapi.district,
                'ZIP Code': player.iplookup.ipapi.zip_code,
                'Lat': player.iplookup.ipapi.lat,
                'Lon': player.iplookup.ipapi.lon,
                'Time Zone': player.iplookup.ipapi.time_zone,
                'Offset': player.iplookup.ipapi.offset,
                'Currency': player.iplookup.ipapi.currency,
                'Organization': player.iplookup.ipapi.org,
                'ISP': player.iplookup.ipapi.isp,
                'ASN / ISP': player.iplookup.geolite2.asn,
                'AS': player.iplookup.ipapi.asn,
                'ASN': player.iplookup.ipapi.as_name,
                'Mobile': player.iplookup.ipapi.mobile,
                'VPN': player.iplookup.ipapi.proxy,
                'Hosting': player.iplookup.ipapi.hosting,
                'Pinging': player.ping.is_pinging,
                'columns': columns,
            }

        def _get_player_json_dict(player: Player) -> dict[str, object]:
            if player.left_event.is_set():
                lookup_key = (
                    player.rejoins,
                    tuple(player.usernames),
                    tuple(player.userip.notes) if player.userip is not None else (),
                    Settings.gui_columns_usernames_show_notes,
                    player.iplookup.geolite2.is_initialized,
                    player.iplookup.ipapi.is_initialized,
                    player.reverse_dns.is_initialized,
                    player.looky_system.is_initialized,
                    player.ping.is_initialized,
                    player.ping.is_pinging,
                )
                cached = _disconnected_json_cache.get(player.ip)
                if cached is not None and cached[0] == lookup_key:
                    return cached[1]
                data = _player_to_json_dict(player)
                _disconnected_json_cache[player.ip] = (lookup_key, data)
                return data
            return _player_to_json_dict(player)

        with _session_logging_lock:
            if _session_logging_writing:
                return
            _session_logging_writing = True

        active_disconnected_ips = {player.ip for player in session_disconnected}
        for cached_ip in list(_disconnected_json_cache):
            if cached_ip not in active_disconnected_ips:
                del _disconnected_json_cache[cached_ip]

        sorted_session_connected = sorted(session_connected, key=attrgetter('datetime.last_rejoin'))
        sorted_session_disconnected = sorted(session_disconnected, key=attrgetter('datetime.last_seen'), reverse=True)
        snapshot_model = SessionLogFile(
            connected={player.ip: _get_player_json_dict(player) for player in sorted_session_connected},
            disconnected={player.ip: _get_player_json_dict(player) for player in sorted_session_disconnected},
        )

        def _write_session_logging_task(model_snapshot: SessionLogFile) -> None:
            nonlocal _last_written_session_json, _session_logging_writing
            try:
                json_content = model_snapshot.model_dump_json(by_alias=True)
                file_exists = SESSIONS_LOGGING_PATH.is_file()
                if json_content == _last_written_session_json and file_exists:
                    return
                atomic_write_text(SESSIONS_LOGGING_PATH, json_content)
                _last_written_session_json = json_content
            except OSError as e:
                logger.warning('Failed to write session log to %s: %s', SESSIONS_LOGGING_PATH, e)
            finally:
                with _session_logging_lock:
                    _session_logging_writing = False

        Thread(target=_write_session_logging_task, args=(snapshot_model,), name='SessionLoggingWriter', daemon=True).start()

    def process_gui_session_tables_rendering(*, is_merged: bool) -> SessionTableSnapshot:
        if is_merged:
            render_connected = [*session_connected, *session_disconnected]
            render_disconnected: list[Player] = []
        else:
            render_connected = session_connected
            render_disconnected = session_disconnected
        return build_session_table_snapshot(
            SessionTableRenderContext(
                session_connected=render_connected,
                session_disconnected=render_disconnected,
                connected_shown_columns=connected_shown_columns,
                disconnected_shown_columns=disconnected_shown_columns,
                connected_num_columns=connected_num_columns,
                disconnected_num_columns=disconnected_num_columns,
                connected_column_mapping=connected_column_mapping,
            ),
        )

    last_userip_parse_time = None
    last_session_logging_processing_time = None
    last_modmenu_refresh_time: float | None = None
    _last_recorded_host_key: tuple[int, str] | None = None
    _sniffer_just_started: bool = True
    _sniffer_start_time: float = time.monotonic()
    _session_host_was_active: bool = False
    _session_transitioned_for_pending_disconnections: bool = False
    last_webhook_submit_time: float | None = None
    discord_rpc_manager: DiscordRPC | None = None
    discord_webhook_sender: DiscordWebhookSender | None = None
    _last_column_key: tuple[tuple[str, ...], tuple[str, ...]] | None = None
    connected_shown_columns: set[str] = set()
    disconnected_shown_columns: set[str] = set()
    connected_column_names: list[str] = []
    disconnected_column_names: list[str] = []
    connected_num_columns = 0
    disconnected_num_columns = 0
    connected_column_mapping: dict[str, int] = {}
    _userip_not_found: set[str] = set()
    last_seen_userip_build_version: int = UserIPDatabases.build_version
    last_seen_modmenu_version: int = -1
    _last_userip_auto_feed: bool = Settings.userip_auto_feed_from_usernames and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()
    _last_looky_active: bool = Settings.looky_enabled and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()
    _last_relay_tracking_active: bool = False

    def _promote_active_past_session_player(player: Player, active_session_id: int) -> None:
        if (
            player.left_event.is_set()
            or not (0 < player.session_id < active_session_id)
            or not (player.packets.pps.is_first_calculation or player.packets.pps.calculated_rate)
        ):
            return
        is_past_session_relay = player.is_gta5_relay or player.has_relay_mod_menus
        if not is_past_session_relay and player in SessionHost.players_pending_for_disconnection:
            return
        old_session_id = player.session_id
        player.session_id = active_session_id
        if is_past_session_relay:
            player.reset_session_relay_state()
        else:
            SessionTracker.remove_session_player(old_session_id, player.ip, recovered=True)

    def _process_player_disconnections(connected: list[Player], disconnected: list[Player]) -> list[int]:
        to_disconnect: list[int] = []
        now = datetime.now(tz=LOCAL_TZ)
        for i, player in enumerate(connected):
            if player.left_event.is_set() or (now - player.datetime.last_seen).total_seconds() < Settings.gui_disconnected_players_timer:
                continue
            player.mark_as_left()
            to_disconnect.append(i)
            disconnected.append(player)

            if player.userip_detection and player.userip_detection.as_processed_task:
                player.userip_detection.as_processed_task = False
                disconnected_userip = player.userip or UserIPDatabases.resolve_userip_for_player(player)
                if disconnected_userip is None:
                    logger.warning('No UserIP found for disconnecting player ip=%s — skipping disconnected UserIP task', player.ip)
                else:
                    Thread(
                        target=process_userip_task,
                        name=f'ProcessUserIPTask-{player.ip}-disconnected',
                        args=(player, disconnected_userip, 'disconnected'),
                        daemon=True,
                    ).start()

            handle_detection_notification(player, 'player_left_session')
        return to_disconnect

    while not gui_closed__event.is_set():
        capture = capture_holder.get()  # Resolve the active capture each iteration

        if ScriptControl.has_crashed():
            break

        _userip_db_rebuilt = False
        _poll_interval = 1.0 if PlayersRegistry.get_total_count() > 0 else 5.0
        if last_userip_parse_time is None or time.monotonic() - last_userip_parse_time >= 1.0:
            parse_ts, _userip_db_rebuilt = update_userip_databases(blocking=last_userip_parse_time is None)
            last_userip_parse_time = parse_ts if parse_ts > 0.0 else last_userip_parse_time
        if UserIPDatabases.build_version != last_seen_userip_build_version:
            last_seen_userip_build_version = UserIPDatabases.build_version
            _userip_db_rebuilt = True
        if _userip_db_rebuilt:
            _userip_not_found.clear()
        _newly_resolvable_usernames = UserIPDatabases.consume_newly_resolvable_usernames()
        _current_auto_feed_active = Settings.userip_auto_feed_from_usernames and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()
        _auto_feed_retriggered = _current_auto_feed_active and not _last_userip_auto_feed
        _last_userip_auto_feed = _current_auto_feed_active
        _current_looky_active = Settings.looky_enabled and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()
        _looky_active_changed = _current_looky_active != _last_looky_active
        _last_looky_active = _current_looky_active

        if Settings.is_gta5_feature_set():
            relay_tracking_active = CaptureState.is_local_capture() and CaptureState.gta5_is_running
            relay_newly_activated = relay_tracking_active and not _last_relay_tracking_active
            _last_relay_tracking_active = relay_tracking_active
            if last_modmenu_refresh_time is None or relay_newly_activated or time.monotonic() - last_modmenu_refresh_time >= _poll_interval:
                ModMenuLogsParser.refresh(include_relays=relay_tracking_active)
                last_modmenu_refresh_time = time.monotonic()
            modmenu_version_changed = ModMenuLogsParser.version != last_seen_modmenu_version
            if modmenu_version_changed:
                last_seen_modmenu_version = ModMenuLogsParser.version
            if (modmenu_version_changed or _userip_db_rebuilt) and sync_userip_username_casing(
                ModMenuLogsParser.get_canonical_usernames_by_cf(),
                rebuild_immediately=True,
            ):
                last_seen_userip_build_version = UserIPDatabases.build_version
                _userip_db_rebuilt = True
                _userip_not_found.clear()
            all_modmenu_usernames = ModMenuLogsParser.get_all_ip_to_usernames_map()
            if relay_tracking_active:
                gta5_creation_time = CaptureState.gta5_creation_time
                min_relay_timestamp = int(gta5_creation_time) - _RELAY_PROCESS_START_GRACE_SECONDS if gta5_creation_time is not None else None
                all_relay_usernames = ModMenuLogsParser.get_relay_ip_to_usernames_map(min_timestamp=min_relay_timestamp)
            else:
                all_relay_usernames = {}
        else:
            _last_relay_tracking_active = False
            all_modmenu_usernames = {}
            all_relay_usernames = {}

        session_connected, session_disconnected = PlayersRegistry.get_connected_and_disconnected_players()
        players_to_disconnect = _process_player_disconnections(session_connected, session_disconnected)

        # Nudge the GTA5 / RDR2 suspend monitor so reasons waiting on a player 'left' event
        # resume the process immediately instead of waiting for the next poll cycle.
        if players_to_disconnect:
            if Settings.is_gta5_feature_set():
                GTASuspendManager.wake()
            elif Settings.is_rdr2_feature_set():
                RDR2SuspendManager.wake()
            if 0 < Settings.gui_disconnected_players_limit < len(session_disconnected):
                session_disconnected = PlayersRegistry.get_disconnected_players()

        _active_threads = threading.active_count()
        _effective_threshold = _THREAD_COUNT_WARN_THRESHOLD + get_active_port_scan_threads()
        if _active_threads > _effective_threshold:
            logger.warning('High thread count detected: %d active threads (threshold: %d)', _active_threads, _effective_threshold)

        # Remove disconnected players from session_connected in reverse index order
        for i in reversed(players_to_disconnect):
            del session_connected[i]

        current_session_id = SessionTracker.get_current_session_id()
        player_authoritative_casing: dict[str, str] = {}
        for player in chain(session_connected, session_disconnected):
            _promote_active_past_session_player(player, current_session_id)

            has_geo = player.country_flag is not None or (player.iplookup.ipapi.is_initialized and player.iplookup.ipapi.country_code in {'', '...', 'N/A'})
            with player.looky_system.lock:
                looky_usernames = list(player.looky_system.usernames)
                looky_initialized = player.looky_system.is_initialized
                looky_needs_refresh = player.looky_system.needs_refresh
                looky_userip_checked = player.looky_system.as_userip_checked

            if _current_looky_active:
                can_fetch_looky = bool(Settings.looky_api_key) and LookyState.api_access and is_looky_eligible(player)
                modmenu_cfs: set[str] = {name.casefold() for name in player.mod_menus.usernames} if player.mod_menus is not None else set()
                looky_complete = (
                    (looky_initialized or not can_fetch_looky)
                    and (not looky_needs_refresh or not can_fetch_looky)
                    and (not looky_initialized or not looky_usernames or looky_userip_checked)
                    and (not looky_initialized or all(name in player.usernames or name.casefold() in modmenu_cfs for name in looky_usernames))
                )
            else:
                looky_complete = not _looky_active_changed
            modmenu_usernames_for_player = all_modmenu_usernames.get(player.ip)
            relay_usernames_for_player = (
                all_relay_usernames.get(player.ip)
                if all_relay_usernames and not player.left_event.is_set() and player.is_gta5_process
                else None
            )
            if relay_usernames_for_player is not None and relay_usernames_for_player:
                modmenu_complete = (
                    player.mod_menus is not None
                    and player.mod_menus.is_relay
                    and player.mod_menus.usernames == relay_usernames_for_player
                    and player.is_gta5_relay
                )
            else:
                modmenu_complete = (
                    not bool(modmenu_usernames_for_player)
                    if player.mod_menus is None
                    else (not player.mod_menus.is_relay and player.mod_menus.usernames == modmenu_usernames_for_player)
                )
            ps3_complete = not bool(player.ps3_username) or player.ps3_username in player.usernames
            usernames_complete = looky_complete and modmenu_complete and ps3_complete and not _auto_feed_retriggered
            if player.left_event.is_set() and not _userip_db_rebuilt and player.iplookup.geolite2.is_initialized and has_geo and usernames_complete:
                continue

            if _userip_db_rebuilt:
                if player.userip is None:
                    _userip_not_found.add(player.ip)
                    if not player.left_event.is_set() and not player.detection_checked:
                        player.detection_checked = True
                        submit_global_detections_check(player)
            elif player.userip is None and player.ip not in _userip_not_found:
                resolved = UserIPDatabases.resolve_userip_for_player(player)
                if resolved is None:
                    _userip_not_found.add(player.ip)
                else:
                    player.userip = resolved

            if not player.left_event.is_set() and player.userip is not None and (player.userip_detection is None or not player.userip_detection.as_processed_task):
                spawn_connected_userip_detection(player, player.userip)

            newly_detected_relay = False
            if relay_usernames_for_player is not None and relay_usernames_for_player:
                modmenu_changed = (
                    player.mod_menus is None
                    or not player.mod_menus.is_relay
                    or player.mod_menus.usernames != relay_usernames_for_player
                )
                if player.mod_menus is None:
                    player.mod_menus = PlayerModMenus(
                        usernames=list(relay_usernames_for_player),
                        is_relay=True,
                    )
                else:
                    player.mod_menus.usernames[:] = relay_usernames_for_player
                    player.mod_menus.is_relay = True
                if not player.is_gta5_relay:
                    player.is_gta5_relay = True
                    newly_detected_relay = not player.left_event.is_set()
            elif modmenu_usernames_for_player is not None and modmenu_usernames_for_player:
                modmenu_changed = (
                    player.mod_menus is None
                    or player.mod_menus.is_relay
                    or player.mod_menus.usernames != modmenu_usernames_for_player
                )
                if player.mod_menus is None:
                    player.mod_menus = PlayerModMenus(
                        usernames=list(modmenu_usernames_for_player),
                    )
                else:
                    player.mod_menus.usernames[:] = modmenu_usernames_for_player
                    player.mod_menus.is_relay = False
            else:
                modmenu_changed = player.mod_menus is not None
                player.mod_menus = None

            include_looky = _current_looky_active and looky_initialized
            looky_newly_checked = False
            if include_looky and looky_usernames and not looky_userip_checked:
                with player.looky_system.lock:
                    player.looky_system.as_userip_checked = True
                looky_newly_checked = True

            if player.userip is not None and (modmenu_changed or looky_newly_checked):
                player.userip = UserIPDatabases.resolve_userip_for_player(player)

            player.rebuild_usernames(looky_usernames=looky_usernames if include_looky else ())

            if modmenu_changed or looky_newly_checked or not ps3_complete or _userip_db_rebuilt or _looky_active_changed:
                for cf, canonical_name in player.get_authoritative_username_casing_map(
                    looky_usernames=looky_usernames if include_looky else (),
                ).items():
                    player_authoritative_casing.setdefault(cf, canonical_name)

            if newly_detected_relay:
                submit_global_detections_check(player)

            should_recheck_usernames = _auto_feed_retriggered or bool(
                _newly_resolvable_usernames and any(name.casefold() in _newly_resolvable_usernames for name in player.usernames),
            )
            is_relay_player = player.is_gta5_relay or player.has_relay_mod_menus
            should_trigger_auto_feed = modmenu_changed or looky_newly_checked or (player.userip is None and should_recheck_usernames)
            if not is_relay_player and bool(player.usernames) and should_trigger_auto_feed:
                trigger_auto_username_userip(player, list(player.usernames))

            _populate_player_geoip_and_flag(player)

            SessionTracker.update_session_player_snapshot(player, metadata_only=True)

        if player_authoritative_casing and sync_userip_username_casing(player_authoritative_casing, rebuild_immediately=True):
            last_seen_userip_build_version = UserIPDatabases.build_version
            _userip_not_found.clear()

        for snapshot_player in SessionTracker.get_all_snapshot_players():
            _populate_player_geoip_and_flag(snapshot_player)
            if _userip_db_rebuilt:
                snapshot_player.userip = UserIPDatabases.resolve_userip_for_player(snapshot_player)
            elif snapshot_player.userip is None and snapshot_player.ip not in _userip_not_found:
                resolved = UserIPDatabases.resolve_userip_for_player(snapshot_player)
                if resolved is None:
                    _userip_not_found.add(snapshot_player.ip)
                else:
                    snapshot_player.userip = resolved
            snapshot_modmenu = all_modmenu_usernames.get(snapshot_player.ip)
            snapshot_player.mod_menus = (
                PlayerModMenus(usernames=list(snapshot_modmenu))
                if snapshot_modmenu is not None and snapshot_modmenu
                else None
            )
            with snapshot_player.looky_system.lock:
                snapshot_looky_usernames = list(snapshot_player.looky_system.usernames) if _current_looky_active and snapshot_player.looky_system.is_initialized else ()
            snapshot_player.rebuild_usernames(looky_usernames=snapshot_looky_usernames)

        if Settings.is_session_host_feature_set():
            p2p_session_connected = SessionHost.filter_confirmed_p2p_players(session_connected)
            if not Settings.gui_session_host_detection:
                if SessionHost.has_player() or SessionHost.players_pending_for_disconnection or SessionHost.search_player or SessionHost.last_timing_gap_candidate is not None:
                    SessionHost.clear_session_host_data()
                    _session_transitioned_for_pending_disconnections = False
                if _session_host_was_active and not p2p_session_connected:
                    SessionTracker.advance_session(players=session_connected, p2p_players=())
                    _session_host_was_active = False
            else:
                modmenu_lua_authoritative = SessionHost.is_modmenu_lua_source_of_truth()
                current_session_host = SessionHost.get_player()
                is_relay_host = not modmenu_lua_authoritative and current_session_host is not None and SessionHost.is_relay_host_candidate(current_session_host)
                if current_session_host is not None and current_session_host.left_event.is_set() and not is_relay_host:
                    SessionHost.set_player(None)
                    SessionHost.search_player = not modmenu_lua_authoritative and any(
                        player.packets.pps.is_first_calculation or player.packets.pps.calculated_rate
                        for player in p2p_session_connected
                        if player.ip != current_session_host.ip
                    )
                    SessionHost.search_start_time = None
                if SessionHost.players_pending_for_disconnection:
                    _prune_recovered_pending_disconnections(session_transitioned=_session_transitioned_for_pending_disconnections)
                if not SessionHost.players_pending_for_disconnection:
                    _session_transitioned_for_pending_disconnections = False

                # Trigger search once every pending player has completed disconnection
                if SessionHost.players_pending_for_disconnection and all(player.left_event.is_set() for player in SessionHost.players_pending_for_disconnection):
                    new_p2p_connected = [player for player in p2p_session_connected if player not in SessionHost.players_pending_for_disconnection]
                    if not _session_transitioned_for_pending_disconnections and new_p2p_connected:
                        remaining_connected = [player for player in session_connected if player not in SessionHost.players_pending_for_disconnection]
                        SessionTracker.advance_session(
                            players=remaining_connected,
                            p2p_players=new_p2p_connected,
                            excluded_players=SessionHost.players_pending_for_disconnection,
                        )
                    if not _session_transitioned_for_pending_disconnections:
                        SessionHost.set_player(None)
                        SessionHost.search_player = not modmenu_lua_authoritative and not SessionHost.is_manually_cleared()
                        SessionHost.search_start_time = None
                    SessionHost.players_pending_for_disconnection.clear()
                    _session_transitioned_for_pending_disconnections = False
                elif SessionHost.players_pending_for_disconnection:
                    new_active_players = [
                        player
                        for player in p2p_session_connected
                        if player not in SessionHost.players_pending_for_disconnection and (player.packets.pps.is_first_calculation or player.packets.pps.calculated_rate)
                    ]
                    if new_active_players and not _session_transitioned_for_pending_disconnections:
                        remaining_connected = [player for player in session_connected if player not in SessionHost.players_pending_for_disconnection]
                        new_p2p_connected = [player for player in p2p_session_connected if player not in SessionHost.players_pending_for_disconnection]
                        _session_transitioned_for_pending_disconnections = True
                        SessionHost.set_player(None)
                        SessionHost.search_player = not modmenu_lua_authoritative
                        SessionHost.search_start_time = None
                        SessionTracker.advance_session(
                            players=remaining_connected,
                            p2p_players=new_p2p_connected,
                            excluded_players=SessionHost.players_pending_for_disconnection,
                        )

                # Sniffer startup: wait the full window before deciding.
                # Players seen before the window expires suppress the search; once the window
                # elapses we snapshot whoever is still connected and either skip or allow search.
                if _sniffer_just_started:
                    elapsed_seconds = time.monotonic() - _sniffer_start_time
                    past_window = elapsed_seconds >= SESSION_HOST_STARTUP_WINDOW_SECONDS
                    if past_window:
                        _sniffer_just_started = False
                    if p2p_session_connected:
                        SessionHost.search_player = False

                if p2p_session_connected:
                    _session_host_was_active = True

                if not p2p_session_connected:
                    if _session_host_was_active:
                        SessionTracker.advance_session(players=session_connected, p2p_players=())
                    SessionHost.clear_session_host_data(
                        clear_pending_disconnections=_session_host_was_active,
                        clear_last_diagnostics=_session_host_was_active,
                    )
                    _session_host_was_active = False
                    _session_transitioned_for_pending_disconnections = False
                    SessionHost.search_player = not modmenu_lua_authoritative
                elif all(not player.packets.pps.is_first_calculation and not player.packets.pps.calculated_rate for player in p2p_session_connected):
                    if not SessionHost.players_pending_for_disconnection:
                        SessionHost.players_pending_for_disconnection = list(p2p_session_connected)
                        _session_transitioned_for_pending_disconnections = False
                elif modmenu_lua_authoritative:
                    _sync_modmenu_session_host(session_connected, p2p_session_connected)
                elif SessionHost.search_player:
                    if SessionHost.search_start_time is None:
                        SessionHost.search_start_time = time.monotonic()
                    if (time.monotonic() - SessionHost.search_start_time) >= SESSION_HOST_SEARCH_TIMEOUT_SECONDS:
                        SessionHost.clear_session_host_data(clear_pending_disconnections=False, clear_last_diagnostics=False)
                    elif len(p2p_session_connected) != 1 or p2p_session_connected[0].packets.sent >= MINIMUM_PACKETS_FOR_RELAY_SESSION_HOST:
                        SessionHost.get_host_player(session_connected)
                elif not SessionHost.has_player() and SessionHost.last_timing_gap_candidate is not None and len(p2p_session_connected) >= SESSION_HOST_CANDIDATE_PLAYERS_COUNT:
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

        current_session_host = SessionHost.get_player()
        if current_session_host is not None:
            active_session_id = SessionTracker.get_current_session_id()
            host_key = (active_session_id, current_session_host.ip)
            if host_key != _last_recorded_host_key:
                SessionHost.record_host(
                    current_session_host,
                    diagnostics=SessionHost.last_diagnostics,
                    session_id=active_session_id,
                )
                _last_recorded_host_key = host_key
            else:
                SessionHost.update_latest_host_metadata(
                    current_session_host,
                    diagnostics=SessionHost.last_diagnostics,
                    session_id=active_session_id,
                )
        elif _last_recorded_host_key is not None:
            _last_recorded_host_key = None

        if Settings.gui_sessions_logging and (last_session_logging_processing_time is None or (time.monotonic() - last_session_logging_processing_time) >= 1.0):
            last_session_logging_processing_time = time.monotonic()
            process_session_logging()

        # Runtime Discord RPC toggle: create or close based on current setting
        if Settings.discord_presence and discord_rpc_manager is None:
            discord_rpc_manager = DiscordRPC(client_id=DISCORD_APPLICATION_ID)
        elif not Settings.discord_presence and discord_rpc_manager is not None:
            discord_rpc_manager.close()
            discord_rpc_manager = None

        CaptureState.discord_rpc_connected = discord_rpc_manager is not None and discord_rpc_manager.connection_status.is_set()

        if discord_rpc_manager is not None and (
            discord_rpc_manager.last_update_time is None or (time.monotonic() - discord_rpc_manager.last_update_time) >= DISCORD_PRESENCE_UPDATE_INTERVAL_SECONDS
        ):
            discord_rpc_manager.update(
                state_message=f'{len(session_connected)} player{pluralize(len(session_connected))} connected',
                details=Settings.discord_presence_title or None,
            )

        # Runtime Discord Webhook toggle: create or close based on current setting
        if Settings.discord_webhook_enabled and discord_webhook_sender is None:
            discord_webhook_sender = DiscordWebhookSender.instance()
        elif not Settings.discord_webhook_enabled and discord_webhook_sender is not None:
            discord_webhook_sender.close()
            discord_webhook_sender = None

        if discord_webhook_sender is not None and (
            last_webhook_submit_time is None or (time.monotonic() - last_webhook_submit_time) >= DISCORD_WEBHOOK_UPDATE_INTERVAL_SECONDS
        ):
            last_webhook_submit_time = time.monotonic()
            use_mobile_text = Settings.discord_webhook_format == 'Mobile'
            sorted_webhook_connected = sorted(session_connected, key=lambda player: player.datetime.last_rejoin)
            sorted_webhook_disconnected = sorted(session_disconnected, key=lambda player: player.datetime.last_seen, reverse=True)
            webhook_connected = (
                sorted_webhook_connected[: Settings.discord_webhook_max_connected_players] if Settings.discord_webhook_max_connected_players > 0 else sorted_webhook_connected
            )
            webhook_disconnected = (
                sorted_webhook_disconnected[: Settings.discord_webhook_max_disconnected_players]
                if Settings.discord_webhook_max_disconnected_players > 0
                else sorted_webhook_disconnected
            )
            if Settings.discord_webhook_include_connected:
                connected_text = (
                    build_webhook_mobile_text(webhook_connected, Settings.discord_webhook_columns_connected)
                    if use_mobile_text
                    else build_webhook_table_text(
                        webhook_connected,
                        columns=Settings.discord_webhook_columns_connected,
                        title=f'Connected ({len(session_connected)})',
                    )
                )
            else:
                connected_text = None
            if Settings.discord_webhook_include_disconnected:
                disconnected_text = (
                    build_webhook_mobile_text(webhook_disconnected, Settings.discord_webhook_columns_disconnected)
                    if use_mobile_text
                    else build_webhook_table_text(
                        webhook_disconnected,
                        columns=Settings.discord_webhook_columns_disconnected,
                        title=f'Disconnected ({len(session_disconnected)})',
                    )
                )
            else:
                disconnected_text = None
            discord_webhook_sender.submit(
                DiscordWebhookPayload(
                    connected_text=connected_text,
                    disconnected_text=disconnected_text,
                    connected_count=len(session_connected),
                    disconnected_count=len(session_disconnected),
                    generated_at=datetime.now(tz=LOCAL_TZ),
                    capture_running=capture.is_running(),
                ),
            )

        _column_key = (Settings.gui_columns_connected_shown, Settings.gui_columns_disconnected_shown)
        if _column_key != _last_column_key:
            _last_column_key = _column_key
            connected_shown_columns = set(Settings.gui_columns_connected_shown)
            disconnected_shown_columns = set(Settings.gui_columns_disconnected_shown)
            connected_column_names = [
                column_name for column_name in Settings.GUI_ALL_CONNECTED_COLUMNS if column_name in connected_shown_columns or column_name in Settings.GUI_FORCED_COLUMNS
            ]
            disconnected_column_names = [
                column_name for column_name in Settings.GUI_ALL_DISCONNECTED_COLUMNS if column_name in disconnected_shown_columns or column_name in Settings.GUI_FORCED_COLUMNS
            ]
            connected_num_columns = len(connected_column_names)
            disconnected_num_columns = len(disconnected_column_names)
            connected_column_mapping = {header: i for i, header in enumerate(connected_column_names)}
        capture_running = capture.is_running()
        uptime_seconds = max(0, int(time.monotonic() - CaptureStats.capture_started_at)) if capture_running and CaptureStats.capture_started_at > 0 else 0
        is_merged = TableMergeState.is_merged()
        status_sections = build_gui_status_sections(
            capture=capture,
            discord_rpc_manager=discord_rpc_manager,
        )
        session_table_snapshot = process_gui_session_tables_rendering(is_merged=is_merged)

        GUIRenderingState.publish_rendering_snapshot(
            GUIRenderingSnapshot(
                column_config=GUIColumnConfig(
                    connected_shown_columns=connected_shown_columns,
                    disconnected_shown_columns=disconnected_shown_columns,
                    connected_column_names=connected_column_names,
                    disconnected_column_names=disconnected_column_names,
                ),
                status=GUIStatusTexts(
                    capture_running=capture_running,
                    uptime_seconds=uptime_seconds,
                    total_packets=CaptureStats.total_packets_captured,
                    is_merged=is_merged,
                    status_sections=status_sections,
                ),
                connected=GUITableData(
                    row_count=session_table_snapshot.connected_count,
                    rows_with_colors=session_table_snapshot.connected_rows_with_colors,
                ),
                disconnected=GUITableData(
                    row_count=session_table_snapshot.disconnected_count,
                    rows_with_colors=session_table_snapshot.disconnected_rows_with_colors,
                ),
                past_sessions={
                    session_id: GUITableData(
                        row_count=len(rows),
                        rows_with_colors=rows,
                    )
                    for session_id, rows in session_table_snapshot.past_sessions_with_colors.items()
                },
            ),
        )

        if not gui_closed__event.is_set():
            rendering_wake_event.wait(1.0)
            rendering_wake_event.clear()

    if discord_rpc_manager is not None:
        discord_rpc_manager.close()
    if discord_webhook_sender is not None:
        discord_webhook_sender.close()
