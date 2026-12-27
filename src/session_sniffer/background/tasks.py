"""Background tasks for UserIP processing and detection notifications."""

import csv
import logging
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta
from threading import Lock, Thread
from typing import TYPE_CHECKING, Literal, NamedTuple, TypedDict, cast

from session_sniffer.background.cores import enqueue_player_for_resolution, register_ipapi_ready_callback
from session_sniffer.background.events import gui_closed__event
from session_sniffer.constants.local import DETECTION_LOGGING_PATH, PROTECTION_LOGGING_PATH, TTS_DIR_PATH, USERIP_DATABASES_DIR_PATH, USERIP_LOGGING_PATH
from session_sniffer.constants.standard import LOCAL_TZ
from session_sniffer.core import ScriptControl, terminate_on_uncaught_exception
from session_sniffer.gta5.suspend_manager import GTASuspendManager
from session_sniffer.guis.country_data import matches_continent, matches_country
from session_sniffer.guis.utils import find_main_window
from session_sniffer.i18n import tr
from session_sniffer.models.combo_rules import format_combo_conditions_summary
from session_sniffer.models.player_lookup import PlayerUserIPDetection
from session_sniffer.networking.third_party_servers import is_gta5_relay_ip
from session_sniffer.notifications_state import notifications_state
from session_sniffer.player.combo_rules import ComboRulesManager, matches_asn_entry, matches_player_isp
from session_sniffer.player.detections import GUIDetectionSettings
from session_sniffer.player.registry import PlayersRegistry
from session_sniffer.player.userip import UserIP, UserIPDatabases, gui_dispatcher
from session_sniffer.player.userip_loader import (
    append_userip_entry_if_missing,
    record_userip_detection,
    record_userip_last_seen,
    sync_userip_username_casing,
    update_userip_databases,
)
from session_sniffer.rendering_core.events import wake_rendering_core
from session_sniffer.rendering_core.types import CaptureState, CaptureStats
from session_sniffer.settings import Settings
from session_sniffer.utils import dedup_usernames_preserve_order
lazy from session_sniffer.background.voice_notifications import queue_voice_notification, tts_voice_name
lazy from session_sniffer.guis.tables_player_actions._detection_dialogs import (
    DetectionNotificationInfo,
    NotificationType,
    PlayerDetectionInfo,
    show_detection_notification_dialog,
    show_player_detection_dialog,
)
lazy from session_sniffer.guis.tables_player_actions._userip_dialog import show_userip_detected_dialog
lazy from session_sniffer.networking.geolite2 import query_geolite2_asn, query_geolite2_city, query_geolite2_country

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from session_sniffer.models.player import Player

_DETECTION_CSV_HEADERS = ('Detection', 'Usernames', 'IP', 'Date', 'Time', 'Country')
_USERIP_CSV_HEADERS = ('Database', 'Usernames', 'IP', 'Date', 'Time', 'Country')

logger = logging.getLogger(__name__)


class _DetectionSettings(NamedTuple):
    voice: Literal['Male', 'Female'] | bool
    log: bool
    msgbox: bool
    tts_filename: str
    suspend_enabled: bool
    suspend_duration: int | Literal['Auto']
    suspension_name: str


def _on_pool_task_done(future: Future[None]) -> None:
    """Crash the app when a pool task raised an unexpected exception."""
    exc = future.exception()
    if exc is None:
        return
    terminate_on_uncaught_exception(exc)


_detection_logging_file_write_lock = Lock()
_protection_logging_file_write_lock = Lock()
_userip_logging_file_write_lock = Lock()


def _append_csv_log_row(lock: Lock, csv_path: Path, headers: Sequence[str], row: Sequence[str]) -> None:
    """Thread-safely append a row to a CSV log file, writing headers if the file is new or empty."""
    with lock:
        try:
            csv_path.parent.mkdir(parents=True, exist_ok=True)
            write_csv_header = not csv_path.exists() or not csv_path.stat().st_size
            with csv_path.open('a', newline='', encoding='utf-8') as file:
                writer = csv.writer(file)
                if write_csv_header:
                    writer.writerow(headers)
                writer.writerow(row)
        except OSError as e:
            logger.warning('Failed to append row to CSV log %s: %s', csv_path, e)


def _log_to_protection_csv(detection: str, usernames: str, ip: str, country: str) -> None:
    """Append a protection event entry to Protection_Logging.csv."""
    now = datetime.now(tz=LOCAL_TZ)
    row = [detection, usernames, ip, now.strftime('%Y-%m-%d'), now.strftime('%H:%M:%S'), country]
    _append_csv_log_row(_protection_logging_file_write_lock, PROTECTION_LOGGING_PATH, _DETECTION_CSV_HEADERS, row)


def _format_persisted_player_usernames(player: Player) -> str:
    """Format player usernames for persistent CSV logs, excluding session-local relay mod menu usernames."""
    include_looky = Settings.looky_enabled and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()
    return ', '.join(player.get_persisted_usernames(include_looky=include_looky))


_active_userip_tasks: set[tuple[str, Literal['connected', 'disconnected']]] = set()
_active_userip_tasks_lock = Lock()
_active_detection_check_ips: set[str] = set()
_pending_detection_rescan_ips: set[str] = set()
_detection_check_lock = Lock()
_fired_detections: dict[tuple[str, int], dict[str, tuple[bool, int | Literal['Auto'] | None, Literal['Male', 'Female'] | bool, bool, bool]]] = {}
_active_global_suspend_reasons: dict[str, set[str]] = {}
_fired_detections_lock = Lock()
_MINUTE_INTERVAL_SECONDS = 60.0
_ONE_SECOND_TD = timedelta(seconds=1)
_notification_pool = ThreadPoolExecutor(max_workers=20, thread_name_prefix='Notification')
_detection_check_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix='DetectionCheck')


def _check_userip_usernames(player: Player) -> bool:
    """Check if player has usernames in userip data."""
    return isinstance(player.userip, UserIP) and len(player.userip.usernames) > 0


def _check_reverse_dns_hostname(player: Player) -> bool:
    """Check if player reverse DNS is initialized."""
    return player.reverse_dns.is_initialized


def _check_iplookup_geolite2(player: Player) -> bool:
    """Check if player GeoLite2 data is initialized."""
    if not player.iplookup.geolite2.is_initialized:
        (
            player.iplookup.geolite2.continent,
            player.iplookup.geolite2.continent_code,
            player.iplookup.geolite2.country,
            player.iplookup.geolite2.country_code,
        ) = query_geolite2_country(player.ip)
        player.iplookup.geolite2.city = query_geolite2_city(player.ip)
        player.iplookup.geolite2.asn = query_geolite2_asn(player.ip)
        player.iplookup.geolite2.is_initialized = True
    return True


def _check_iplookup_ipapi(player: Player) -> bool:
    """Check if player IP API data is initialized."""
    return player.iplookup.ipapi.is_initialized


_FIELD_CHECKERS: dict[str, Callable[[Player], bool]] = {
    'userip.usernames': _check_userip_usernames,
    'reverse_dns.hostname': _check_reverse_dns_hostname,
    'iplookup.geolite2': _check_iplookup_geolite2,
    'iplookup.ipapi': _check_iplookup_ipapi,
}


def wait_for_player_data_ready(
    player: Player,
    *,
    data_fields: tuple[Literal['userip.usernames', 'reverse_dns.hostname', 'iplookup.geolite2', 'iplookup.ipapi'], ...],
    timeout: float,
) -> bool:
    """Wait for specific player data fields to be ready for display before `timeout` expires."""
    deadline = time.monotonic() + timeout
    checker_items = [_FIELD_CHECKERS[field] for field in data_fields if field in _FIELD_CHECKERS]
    while True:
        if gui_closed__event.is_set():
            break
        if all(checker(player) for checker in checker_items):
            return True
        if player.left_event.is_set():
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        gui_closed__event.wait(min(0.02, remaining))
    return False


class NotificationConfig(TypedDict):
    """Type definition for notification configuration."""

    title: str
    description: str


_NOTIFICATION_TYPE_SETTING_PREFIX: dict[NotificationType, str] = {
    'player_joined_session': 'player_join',
    'player_rejoined_session': 'player_rejoin',
    'player_left_session': 'player_leave',
}

_NOTIFICATION_CONFIGS: dict[NotificationType, NotificationConfig] = {
    'player_joined_session': {'title': 'PLAYER JOINED SESSION!', 'description': 'A new player has joined your session!'},
    'player_rejoined_session': {'title': 'PLAYER REJOINED SESSION!', 'description': 'A player has rejoined your session after disconnecting!'},
    'player_left_session': {'title': 'PLAYER LEFT SESSION!', 'description': 'A player has left your session!'},
}

_NOTIFICATION_TO_EVENT: dict[NotificationType, str] = {
    'player_joined_session': 'join',
    'player_rejoined_session': 'rejoin',
    'player_left_session': 'leave',
}


def _localize_combo_event(combo_event: str) -> str:
    """Return a localized label for a combo rule trigger event."""
    if combo_event == 'join':
        return tr('Join')
    if combo_event == 'rejoin':
        return tr('Rejoin')
    if combo_event == 'leave':
        return tr('Leave')
    return combo_event


def _resolve_standalone_notification_data(player: Player, *, msgbox_setting: bool, logging_setting: bool) -> bool:
    """Prepare enrichment fields required by enabled standalone event notification outputs."""
    if msgbox_setting:
        return wait_for_player_data_ready(player, data_fields=('iplookup.geolite2', 'reverse_dns.hostname', 'iplookup.ipapi'), timeout=3.0)
    if logging_setting:
        _check_iplookup_geolite2(player)
        if player.iplookup.geolite2.country_code in ('...', 'N/A'):
            return wait_for_player_data_ready(player, data_fields=('iplookup.geolite2', 'iplookup.ipapi'), timeout=2.0)
        return player.iplookup.ipapi.is_initialized
    return False


def handle_detection_notification(player: Player, notification_type: NotificationType) -> None:
    """Handle voice notifications, logging, message box popups, and suspension actions for player connection events."""
    prefix = _NOTIFICATION_TYPE_SETTING_PREFIX[notification_type]
    enabled = cast('bool', getattr(GUIDetectionSettings, f'{prefix}_enabled'))
    voice_setting = cast('Literal["Male", "Female"] | bool', getattr(GUIDetectionSettings, f'{prefix}_voice_notifications'))
    logging_setting = cast('bool', getattr(GUIDetectionSettings, f'{prefix}_logging'))
    msgbox_setting = cast('bool', getattr(GUIDetectionSettings, f'{prefix}_message_box'))

    has_event_combo_rules = any(rule.has_event_condition for rule in ComboRulesManager.rules if rule.enabled)
    standalone_active = (
        enabled
        or (notifications_state.voice_enabled and bool(voice_setting))
        or logging_setting
        or (notifications_state.visual_enabled and msgbox_setting)
    )
    if not standalone_active and not has_event_combo_rules:
        return

    def notification_thread() -> None:
        """Thread function to handle voice, logging, message box, and suspension actions."""
        config = _NOTIFICATION_CONFIGS[notification_type]
        data_ready = False

        if standalone_active:
            duration = cast('int | Literal["Auto"]', getattr(GUIDetectionSettings, f'{prefix}_duration'))
            if enabled and Settings.is_gta5_feature_set() and CaptureState.is_local_capture():
                GTASuspendManager.request_suspend(reason_key=f'event:{notification_type}:{player.ip}', left_event=player.left_event, duration=duration)

            if notifications_state.voice_enabled and voice_setting:
                tts_candidate_path = TTS_DIR_PATH / tts_voice_name(voice_setting=voice_setting) / 'event' / f'{notification_type}.wav'
                queue_voice_notification(tts_candidate_path)

            effective_msgbox = notifications_state.visual_enabled and msgbox_setting
            data_ready = _resolve_standalone_notification_data(player, msgbox_setting=effective_msgbox, logging_setting=logging_setting)

            if logging_setting:
                now = datetime.now(tz=LOCAL_TZ)
                _append_csv_log_row(
                    _detection_logging_file_write_lock,
                    DETECTION_LOGGING_PATH,
                    _DETECTION_CSV_HEADERS,
                    [
                        config['title'],
                        _format_persisted_player_usernames(player),
                        player.ip,
                        now.strftime('%Y-%m-%d'),
                        now.strftime('%H:%M:%S'),
                        player.iplookup.resolve_country()[0],
                    ],
                )

            if effective_msgbox:
                _event_time = datetime.now(tz=LOCAL_TZ).strftime('%H:%M:%S')

                def _show_detection_dialog() -> None:
                    info = PlayerDetectionInfo(
                        event_type=notification_type, title=config['title'], description=config['description'],
                        event_time=_event_time, data_ready=data_ready,
                    )
                    show_player_detection_dialog(find_main_window(), player, info)

                gui_dispatcher.invoke(_show_detection_dialog)

        combo_event = _NOTIFICATION_TO_EVENT.get(notification_type)
        if combo_event is not None:
            _check_iplookup_geolite2(player)
            geo_missing = player.iplookup.geolite2.country_code in ('...', 'N/A') or player.iplookup.geolite2.continent_code in ('...', 'N/A')
            if not data_ready and ComboRulesManager.needs_ipapi(event_rules=True, geo_country_missing=geo_missing):
                wait_for_player_data_ready(player, data_fields=('iplookup.geolite2', 'iplookup.ipapi'), timeout=10.0)

            matched_combo_rules = ComboRulesManager.evaluate(player, event_type=combo_event)
            for rule in matched_combo_rules:
                if rule.protection_enabled and Settings.is_gta5_feature_set() and CaptureState.is_local_capture():
                    GTASuspendManager.request_suspend(reason_key=f'combo:{rule.name}:{player.ip}', left_event=player.left_event, duration=rule.duration)

                if notifications_state.voice_enabled and rule.voice_notifications:
                    tts_candidate_path = TTS_DIR_PATH / tts_voice_name(voice_setting=rule.voice_notifications) / 'detection' / 'combo_rule_detected.wav'
                    queue_voice_notification(tts_candidate_path)

                if rule.logging:
                    _log_to_protection_csv(
                        f'COMBO RULE MATCHED: {rule.name}',
                        _format_persisted_player_usernames(player),
                        player.ip,
                        player.iplookup.resolve_country()[0],
                    )

                if notifications_state.visual_enabled and rule.message_box:
                    conditions_summary = format_combo_conditions_summary(rule.conditions, include_event=False)
                    _display_title = tr('Combo Rule Matched: {name}', name=rule.name)
                    _extra: list[tuple[str, str]] = [('Event', _localize_combo_event(combo_event)), ('Conditions', conditions_summary)]
                    _et = datetime.now(tz=LOCAL_TZ).strftime('%H:%M:%S')

                    def _make_event_combo_notif(title: str, extra_fields: list[tuple[str, str]], event_time_str: str) -> None:
                        def _callback() -> None:
                            show_detection_notification_dialog(
                                find_main_window(), player,
                                DetectionNotificationInfo(display_title=title, extra_detection_fields=extra_fields, event_time=event_time_str),
                            )

                        gui_dispatcher.invoke(_callback)

                    _make_event_combo_notif(_display_title, _extra, _et)

    _notification_pool.submit(notification_thread).add_done_callback(_on_pool_task_done)


def process_userip_task(
    player: Player,
    userip: UserIP,
    connection_type: Literal['connected', 'disconnected'],
) -> None:
    """Process a queued UserIP task for a player on a background thread.

    Args:
        player: The player object to process.
        userip: The resolved UserIP snapshot captured at task-spawn time.
            Passed directly so this task never depends on `player.userip`,
            which may be temporarily `None` during a database re-parse.
        connection_type: Either `'connected'` or `'disconnected'`.
    """
    userip_detection = player.userip_detection
    if userip_detection is None:
        return

    task_key: tuple[str, Literal['connected', 'disconnected']] = (player.ip, connection_type)
    with _active_userip_tasks_lock:
        if task_key in _active_userip_tasks:
            return
        _active_userip_tasks.add(task_key)

    try:
        if connection_type == 'connected':
            if userip_detection.last_db_path is not None and userip_detection.last_db_path != userip.db_path:
                userip_detection.reset_fired_actions()
            userip_detection.last_db_path = userip.db_path

        # We want to run this as fast as possible so it's on top of the function.
        # Protection actions are skipped when protection is not supported.
        protection_triggered = (
            connection_type == 'connected'
            and userip.settings.protection.enabled
            and Settings.is_gta5_feature_set()
            and CaptureState.is_local_capture()
        )
        if protection_triggered:
            GTASuspendManager.request_suspend(
                reason_key=f'userip:{player.ip}',
                left_event=player.left_event,
                duration=userip.settings.protection.suspend_process_mode,
            )

        effective_voice: Literal['Male', 'Female'] | bool = (
            userip.settings.voice_notifications if notifications_state.voice_enabled and userip.settings.voice_notifications else False
        )
        if connection_type == 'connected':
            if effective_voice and effective_voice != userip_detection.fired_voice:
                queue_voice_notification(TTS_DIR_PATH / tts_voice_name(voice_setting=effective_voice) / 'userip' / 'connected.wav')
            userip_detection.fired_voice = effective_voice
            updated_userip = record_userip_detection(userip.db_path, player.ip, player.datetime.last_rejoin) if not userip_detection.counted_detection else None
            userip_detection.counted_detection = True
        else:
            if effective_voice:
                queue_voice_notification(TTS_DIR_PATH / tts_voice_name(voice_setting=effective_voice) / 'userip' / 'disconnected.wav')
            updated_userip = record_userip_last_seen(userip.db_path, player.ip, player.datetime.last_seen)

        if updated_userip is not None:
            userip = updated_userip
            player.userip = updated_userip
            wake_rendering_core()

        if player.userip is None and UserIPDatabases.resolve_userip(player.ip) is not None:
            player.userip = userip
        if userip.usernames:
            canonical_by_cf = player.get_authoritative_username_casing_map(looky_usernames=_get_active_looky_usernames(player))
            player.usernames = dedup_usernames_preserve_order(player.usernames, userip.usernames, canonical_by_cf=canonical_by_cf)

        if connection_type == 'connected':
            effective_visual = notifications_state.visual_enabled and userip.settings.notifications
            if effective_visual and not userip_detection.fired_notification:
                gui_dispatcher.invoke(lambda: show_userip_detected_dialog(find_main_window(), player, userip))
            userip_detection.fired_notification = effective_visual

            need_prot_log = protection_triggered and not userip_detection.fired_protection_log
            need_userip_log = userip.settings.log and not userip_detection.fired_log
            if need_prot_log or need_userip_log:
                wait_for_player_data_ready(player, data_fields=('userip.usernames', 'iplookup.geolite2'), timeout=10.0)
                relative_database_path = userip.db_path.relative_to(USERIP_DATABASES_DIR_PATH).with_suffix('')
                date_part, time_part = userip_detection.date_time.split('_', maxsplit=1)
                usernames_display = _format_persisted_player_usernames(player) or ', '.join(userip.usernames)
                resolved_country, _ = player.iplookup.resolve_country()

                if need_prot_log:
                    userip_detection.fired_protection_log = True
                    _log_to_protection_csv(f'USERIP PROTECTION: {relative_database_path}', usernames_display, player.ip, resolved_country)

                if need_userip_log:
                    userip_detection.fired_log = True
                    _append_csv_log_row(
                        _userip_logging_file_write_lock,
                        USERIP_LOGGING_PATH,
                        _USERIP_CSV_HEADERS,
                        [str(relative_database_path), ', '.join(userip.usernames), player.ip, date_part, time_part, resolved_country],
                    )
    finally:
        with _active_userip_tasks_lock:
            _active_userip_tasks.discard(task_key)


def _get_active_looky_usernames(player: Player) -> tuple[str, ...]:
    """Return active Looky usernames for *player* when Looky is enabled on a local GTA V capture."""
    if not (Settings.looky_enabled and Settings.is_gta5_feature_set() and CaptureState.is_local_capture() and player.looky_system.is_initialized):
        return ()
    with player.looky_system.lock:
        return tuple(player.looky_system.usernames)


def spawn_connected_userip_detection(
    player: Player,
    userip: UserIP,
    *,
    detection_type: Literal['Static IP', 'Username'] | None = None,
    detected_at: datetime | None = None,
) -> None:
    """Assign `userip` and `userip_detection` on `player` and start `process_userip_task`."""
    player.userip = userip
    if userip.usernames:
        player.rebuild_usernames(looky_usernames=_get_active_looky_usernames(player))
    prev = player.userip_detection
    if prev is not None and prev.rejoin_index == player.rejoins and not player.left_event.is_set():
        prev.as_processed_task = True
        if detection_type is not None:
            prev.type = detection_type
    else:
        ts = detected_at if detected_at is not None else datetime.now(tz=LOCAL_TZ)
        player.userip_detection = PlayerUserIPDetection(
            time=ts.strftime('%H:%M:%S'),
            date_time=ts.strftime('%Y-%m-%d_%H:%M:%S'),
            rejoin_index=player.rejoins,
            type=detection_type if detection_type is not None else (prev.type if prev is not None else 'Static IP'),
        )
    Thread(target=process_userip_task, name=f'ProcessUserIPTask-{player.ip}-connected', args=(player, userip, 'connected'), daemon=True).start()


def trigger_auto_username_userip(player: Player, detected_usernames: Sequence[str]) -> None:
    """Auto-detect player UserIP from username and auto-feed matching database (GTA V local capture only)."""
    if not (Settings.userip_auto_feed_from_usernames and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()):
        return
    if not detected_usernames or player.is_gta5_relay or player.has_relay_mod_menus or is_gta5_relay_ip(player.ip):
        return
    if player.userip is not None or UserIPDatabases.is_known_ip(player.ip) or UserIPDatabases.is_conflicting_ip(player.ip):
        return

    matched = UserIPDatabases.resolve_userip_by_usernames(dedup_usernames_preserve_order(detected_usernames, player.usernames), player.ip)
    if matched is None:
        return
    resolved_userip, matched_usernames = matched

    should_trigger_detection = not player.left_event.is_set() and (player.userip_detection is None or not player.userip_detection.as_processed_task)
    if should_trigger_detection:
        now = datetime.now(tz=LOCAL_TZ)
        player.userip_detection = PlayerUserIPDetection(
            time=now.strftime('%H:%M:%S'), date_time=now.strftime('%Y-%m-%d_%H:%M:%S'), rejoin_index=player.rejoins, type='Username',
        )

    looky_names = _get_active_looky_usernames(player)
    looky_cfs = {name.casefold() for name in looky_names}
    authoritative_by_cf = player.get_authoritative_username_casing_map(looky_usernames=looky_names)
    casing_updated = sync_userip_username_casing({
        matched_cf: canonical
        for matched_username in matched_usernames
        if (canonical := authoritative_by_cf.get(matched_cf := matched_username.casefold())) is not None and canonical != matched_username
    })
    appended = False
    for matched_username in matched_usernames:
        effective_username = authoritative_by_cf.get(matched_username.casefold(), matched_username)
        if append_userip_entry_if_missing(resolved_userip.db_path, effective_username, player.ip, is_looky=effective_username.casefold() in looky_cfs):
            appended = True
    if appended or casing_updated:
        update_userip_databases()
        resolved_userip = UserIPDatabases.resolve_userip(player.ip) or resolved_userip

    if UserIPDatabases.is_conflicting_ip(player.ip):
        if should_trigger_detection:
            player.userip_detection = None
        return

    if should_trigger_detection:
        spawn_connected_userip_detection(player, resolved_userip, detection_type='Username')
    else:
        player.userip = resolved_userip
        if resolved_userip.usernames:
            player.rebuild_usernames(looky_usernames=looky_names)

    wake_rendering_core()


def monitor_gta5_relay_task(player: Player) -> None:
    """Monitor a GTA5 relay IP, flag it in the table once relay traffic is sustained, and submit a detections check."""
    if not Settings.is_gta5_feature_set() or not is_gta5_relay_ip(player.ip) or player.is_gta5_relay:
        return

    initial_rejoins = player.rejoins
    prev_exchanged = player.packets.exchanged
    wave_start_exchanged, wave_start_download, wave_start_upload = 0, 0, 0
    last_pps_update_time = player.packets.pps.last_update_time
    streak_seconds = 0.0
    max_streak_seconds = 0.0

    while (
        not player.left_event.is_set()
        and player.rejoins == initial_rejoins
        and not gui_closed__event.is_set()
        and PlayersRegistry.is_player_connected(player)
    ):
        if not Settings.is_gta5_feature_set() or (CaptureState.is_local_capture() and not CaptureState.gta5_is_running):
            player.relay_monitor_started = False
            return

        curr_exchanged = player.packets.exchanged
        if curr_exchanged < prev_exchanged:
            wave_start_exchanged, wave_start_download, wave_start_upload = 0, 0, 0
            streak_seconds, max_streak_seconds = 0.0, 0.0
        prev_exchanged = curr_exchanged

        curr_pps_update_time = player.packets.pps.last_update_time
        if curr_pps_update_time > last_pps_update_time:
            curr_pps = player.packets.pps.calculated_rate if (not CaptureState.is_local_capture() or player.is_gta5_process) else 0
            if not curr_pps:
                wave_start_exchanged = curr_exchanged - player.packets.pps.accumulated
                wave_start_download = player.bandwidth.download
                wave_start_upload = player.bandwidth.upload
                streak_seconds, max_streak_seconds = 0.0, 0.0
            elif curr_pps >= Settings.gta5_relay_min_pps:
                streak_seconds += curr_pps_update_time - last_pps_update_time
                max_streak_seconds = max(max_streak_seconds, streak_seconds)
            else:
                streak_seconds = 0.0
            last_pps_update_time = curr_pps_update_time

            if (
                max_streak_seconds >= Settings.gta5_relay_streak_duration
                and (curr_exchanged - wave_start_exchanged) >= Settings.gta5_relay_packet_threshold
                and max(player.bandwidth.download - wave_start_download, player.bandwidth.upload - wave_start_upload)
                >= Settings.gta5_relay_min_bandwidth_kb * 1024
            ):
                break

        gui_closed__event.wait(0.25)

    if (
        player.left_event.is_set()
        or player.rejoins != initial_rejoins
        or gui_closed__event.is_set()
        or not PlayersRegistry.is_player_connected(player)
    ):
        return

    player.is_gta5_relay = True
    wake_rendering_core()
    submit_global_detections_check(player)


def check_global_detections(player: Player) -> None:
    """Check and apply global detection settings from Detections Manager.

    This function evaluates various detection rules configured in the Detections Manager
    and triggers appropriate actions when conditions are met.

    Args:
        player: The player object to check detections against.
    """
    _check_iplookup_geolite2(player)
    if player.left_event.is_set() or not PlayersRegistry.is_player_connected(player):
        return

    join_key = (player.ip, player.rejoins)
    with _fired_detections_lock:
        for stale_key in [key for key in _fired_detections if key[0] == player.ip and key[1] != player.rejoins]:
            del _fired_detections[stale_key]
        fired_map = _fired_detections.setdefault(join_key, {})
    current_active_titles: set[str] = set()
    current_suspend_reasons: set[str] = set()

    def execute_suspension_action(duration: int | Literal['Auto'], suspension_name: str) -> None:
        """Execute a suspension action."""
        if not Settings.is_gta5_feature_set() or not CaptureState.is_local_capture():
            return
        GTASuspendManager.request_suspend(reason_key=f'global:{suspension_name}:{player.ip}', left_event=player.left_event, duration=duration)

    def handle_detection_notifications(
        detection_title: str,
        display_title: str,
        extra_detection_fields: list[tuple[str, str]],
        settings: _DetectionSettings,
        *,
        allow_userip_message_box: bool = False,
    ) -> None:
        """Handle per-join deduplication, suspension, voice, logging, and message box for a detection."""
        effective_suspend = settings.suspend_enabled and bool(settings.suspension_name) and Settings.is_gta5_feature_set() and CaptureState.is_local_capture()
        effective_duration = settings.suspend_duration if effective_suspend else None
        effective_voice: Literal['Male', 'Female'] | bool = settings.voice if notifications_state.voice_enabled and settings.voice else False
        effective_log = settings.log
        effective_msgbox = notifications_state.visual_enabled and settings.msgbox and (player.userip is None or allow_userip_message_box)
        if not (effective_suspend or bool(effective_voice) or effective_log or effective_msgbox):
            return
        current_active_titles.add(detection_title)
        if effective_suspend:
            current_suspend_reasons.add(f'global:{settings.suspension_name}:{player.ip}')
        signature = (effective_suspend, effective_duration, effective_voice, effective_log, effective_msgbox)
        with _fired_detections_lock:
            prev_sig = fired_map.get(detection_title)
            if prev_sig == signature:
                return
            fired_map[detection_title] = signature
        prev_suspend, prev_duration, prev_voice, prev_log, prev_msgbox = prev_sig if prev_sig is not None else (False, None, False, False, False)

        if effective_suspend and (not prev_suspend or prev_duration != effective_duration):
            execute_suspension_action(settings.suspend_duration, settings.suspension_name)

        if effective_voice and effective_voice != prev_voice:
            tts_candidate_path = TTS_DIR_PATH / tts_voice_name(voice_setting=effective_voice) / 'detection' / f'{settings.tts_filename}.wav'
            queue_voice_notification(tts_candidate_path)

        if effective_log and not prev_log:
            _log_to_protection_csv(detection_title, _format_persisted_player_usernames(player), player.ip, player.iplookup.resolve_country()[0])

        if effective_msgbox and not prev_msgbox:
            _event_time = datetime.now(tz=LOCAL_TZ).strftime('%H:%M:%S')

            def _show_detection_notif() -> None:
                info = DetectionNotificationInfo(display_title=display_title, extra_detection_fields=extra_detection_fields, event_time=_event_time)
                show_detection_notification_dialog(find_main_window(), player, info)

            gui_dispatcher.invoke(_show_detection_notif)

    is_server_ip = player.is_third_party_server

    # Mobile Connection Detection
    if player.iplookup.ipapi.is_initialized and player.iplookup.ipapi.mobile is True:
        handle_detection_notifications(
            detection_title='MOBILE CONNECTION DETECTED!',
            display_title='Mobile Connection Detected',
            extra_detection_fields=[],
            settings=_DetectionSettings(
                voice=False if is_server_ip else GUIDetectionSettings.mobile_voice_notifications,
                log=GUIDetectionSettings.mobile_logging,
                msgbox=GUIDetectionSettings.mobile_message_box,
                tts_filename='mobile_connection_detected',
                suspend_enabled=GUIDetectionSettings.mobile_suspend_enabled,
                suspend_duration=GUIDetectionSettings.mobile_suspend_duration,
                suspension_name='MobileDetection',
            ),
        )

    # VPN/Proxy/Tor Detection
    if player.iplookup.ipapi.is_initialized and player.iplookup.ipapi.proxy is True:
        handle_detection_notifications(
            detection_title='VPN/PROXY/TOR CONNECTION DETECTED!',
            display_title='VPN/Proxy/Tor Connection Detected',
            extra_detection_fields=[],
            settings=_DetectionSettings(
                voice=False if is_server_ip else GUIDetectionSettings.vpn_voice_notifications,
                log=GUIDetectionSettings.vpn_logging,
                msgbox=GUIDetectionSettings.vpn_message_box,
                tts_filename='vpn_connection_detected',
                suspend_enabled=GUIDetectionSettings.vpn_suspend_enabled,
                suspend_duration=GUIDetectionSettings.vpn_suspend_duration,
                suspension_name='VPNDetection',
            ),
        )

    # Hosting/Data Center Detection
    if player.iplookup.ipapi.is_initialized and player.iplookup.ipapi.hosting is True:
        handle_detection_notifications(
            detection_title='HOSTING/DATA CENTER CONNECTION DETECTED!',
            display_title='Hosting/Data Center Connection Detected',
            extra_detection_fields=[],
            settings=_DetectionSettings(
                voice=False if is_server_ip else GUIDetectionSettings.hosting_voice_notifications,
                log=GUIDetectionSettings.hosting_logging,
                msgbox=GUIDetectionSettings.hosting_message_box,
                tts_filename='hosting_connection_detected',
                suspend_enabled=GUIDetectionSettings.hosting_suspend_enabled,
                suspend_duration=GUIDetectionSettings.hosting_suspend_duration,
                suspension_name='HostingDetection',
            ),
        )

    # Continent Detection
    if GUIDetectionSettings.continent_detection_list and any(
        matches_continent(
            continent,
            player.iplookup.geolite2.continent,
            player.iplookup.geolite2.continent_code,
            player.iplookup.ipapi.continent,
            player.iplookup.ipapi.continent_code,
        )
        for continent in GUIDetectionSettings.continent_detection_list
    ):
        handle_detection_notifications(
            detection_title='BLOCKED CONTINENT DETECTED!',
            display_title='Blocked Continent Detected',
            extra_detection_fields=[],
            settings=_DetectionSettings(
                voice=GUIDetectionSettings.continent_voice_notifications,
                log=GUIDetectionSettings.continent_logging,
                msgbox=GUIDetectionSettings.continent_message_box,
                tts_filename='continent_detected',
                suspend_enabled=GUIDetectionSettings.continent_suspend_enabled,
                suspend_duration=GUIDetectionSettings.continent_suspend_duration,
                suspension_name='ContinentDetection',
            ),
        )

    # Country Detection
    if GUIDetectionSettings.country_detection_list and any(
        matches_country(country, player.iplookup.geolite2.country, player.iplookup.geolite2.country_code, player.iplookup.ipapi.country, player.iplookup.ipapi.country_code)
        for country in GUIDetectionSettings.country_detection_list
    ):
        handle_detection_notifications(
            detection_title='BLOCKED COUNTRY DETECTED!',
            display_title='Blocked Country Detected',
            extra_detection_fields=[],
            settings=_DetectionSettings(
                voice=GUIDetectionSettings.country_voice_notifications,
                log=GUIDetectionSettings.country_logging,
                msgbox=GUIDetectionSettings.country_message_box,
                tts_filename='country_detected',
                suspend_enabled=GUIDetectionSettings.country_suspend_enabled,
                suspend_duration=GUIDetectionSettings.country_suspend_duration,
                suspension_name='CountryDetection',
            ),
        )

    # ISP Detection
    if GUIDetectionSettings.isp_detection_list and (player.iplookup.ipapi.is_initialized or player.iplookup.geolite2.is_initialized):
        matched_isp = next((block_entry for block_entry in GUIDetectionSettings.isp_detection_list if matches_player_isp(block_entry, player)), None)

        if matched_isp is not None:
            handle_detection_notifications(
                detection_title='BLOCKED ISP DETECTED!',
                display_title='Blocked ISP Detected',
                extra_detection_fields=[('Matched Entry', matched_isp)],
                settings=_DetectionSettings(
                    voice=GUIDetectionSettings.isp_voice_notifications,
                    log=GUIDetectionSettings.isp_logging,
                    msgbox=GUIDetectionSettings.isp_message_box,
                    tts_filename='isp_detected',
                    suspend_enabled=GUIDetectionSettings.isp_suspend_enabled,
                    suspend_duration=GUIDetectionSettings.isp_suspend_duration,
                    suspension_name='ISPDetection',
                ),
            )

    # ASN Detection
    if GUIDetectionSettings.asn_detection_list:
        asns_to_check: list[str] = []
        if player.iplookup.ipapi.is_initialized and player.iplookup.ipapi.asn and player.iplookup.ipapi.asn not in ('...', 'N/A'):
            asns_to_check.append(player.iplookup.ipapi.asn)
        if player.iplookup.geolite2.is_initialized and player.iplookup.geolite2.asn and player.iplookup.geolite2.asn not in ('...', 'N/A'):
            asns_to_check.append(player.iplookup.geolite2.asn)

        if asns_to_check:
            matched_asn = None
            for block_entry in GUIDetectionSettings.asn_detection_list:
                for asn in asns_to_check:
                    if matches_asn_entry(block_entry, asn):
                        matched_asn = asn
                        break
                if matched_asn is not None:
                    break

            if matched_asn is not None:
                if player.iplookup.ipapi.is_initialized and player.iplookup.geolite2.is_initialized:
                    asn_display = (
                        f'IP-API: {player.iplookup.ipapi.asn}, GeoLite2: {player.iplookup.geolite2.asn}'
                        if player.iplookup.ipapi.asn != player.iplookup.geolite2.asn
                        else matched_asn
                    )
                else:
                    asn_display = matched_asn
                handle_detection_notifications(
                    detection_title='BLOCKED ASN DETECTED!',
                    display_title='Blocked ASN Detected',
                    extra_detection_fields=[('ASN', asn_display)],
                    settings=_DetectionSettings(
                        voice=GUIDetectionSettings.asn_voice_notifications,
                        log=GUIDetectionSettings.asn_logging,
                        msgbox=GUIDetectionSettings.asn_message_box,
                        tts_filename='asn_detected',
                        suspend_enabled=GUIDetectionSettings.asn_suspend_enabled,
                        suspend_duration=GUIDetectionSettings.asn_suspend_duration,
                        suspension_name='ASNDetection',
                    ),
                )

    # GTA5 Relay Detection (relay IPs are servers by definition, so voice is not muted for server IPs)
    if player.is_gta5_relay and Settings.is_gta5_feature_set() and (CaptureState.gta5_is_running or not CaptureState.is_local_capture()):
        handle_detection_notifications(
            detection_title='GTA5 RELAY DETECTED!',
            display_title='GTA5 Relay Detected',
            extra_detection_fields=[('Packets', str(player.packets.exchanged))],
            settings=_DetectionSettings(
                voice=GUIDetectionSettings.gta5_relay_voice_notifications,
                log=GUIDetectionSettings.gta5_relay_logging,
                msgbox=GUIDetectionSettings.gta5_relay_message_box,
                tts_filename='gta5_relay_detected',
                suspend_enabled=GUIDetectionSettings.gta5_relay_enabled,
                suspend_duration=GUIDetectionSettings.gta5_relay_duration,
                suspension_name='GTA5Relay',
            ),
        )

    # Combo Rules evaluation (rules without event condition fire here at join-time)
    matched_combo_rules = ComboRulesManager.evaluate(player, event_type=None)
    for rule in matched_combo_rules:
        conditions_summary = format_combo_conditions_summary(rule.conditions, include_event=False)
        handle_detection_notifications(
            detection_title=f'COMBO RULE MATCHED: {rule.name}',
            display_title=tr('Combo Rule Matched: {name}', name=rule.name),
            extra_detection_fields=[('Conditions', conditions_summary)],
            settings=_DetectionSettings(
                voice=rule.voice_notifications,
                log=rule.logging,
                msgbox=rule.message_box,
                tts_filename='combo_rule_detected',
                suspend_enabled=rule.protection_enabled,
                suspend_duration=rule.duration,
                suspension_name=f'ComboRule:{rule.name}',
            ),
            allow_userip_message_box=True,
        )

    with _fired_detections_lock:
        for stale_title in [title for title in fired_map if title not in current_active_titles]:
            del fired_map[stale_title]
        prev_suspend_reasons = _active_global_suspend_reasons.get(player.ip, set())
        stale_suspend_reasons = prev_suspend_reasons - current_suspend_reasons
        if current_suspend_reasons:
            _active_global_suspend_reasons[player.ip] = current_suspend_reasons
        else:
            _active_global_suspend_reasons.pop(player.ip, None)
    for stale_reason in stale_suspend_reasons:
        GTASuspendManager.release_reason_global(stale_reason)


def _run_global_detections_check(player: Player) -> None:
    """Run `check_global_detections(player)`, re-running once if a rescan was requested while active."""
    try:
        while True:
            check_global_detections(player)
            with _detection_check_lock:
                if player.ip in _pending_detection_rescan_ips and not player.left_event.is_set() and PlayersRegistry.is_player_connected(player):
                    _pending_detection_rescan_ips.discard(player.ip)
                    continue
                _pending_detection_rescan_ips.discard(player.ip)
                _active_detection_check_ips.discard(player.ip)
                return
    except BaseException:
        with _detection_check_lock:
            _pending_detection_rescan_ips.discard(player.ip)
            _active_detection_check_ips.discard(player.ip)
        raise


def submit_global_detections_check(player: Player) -> None:
    """Submit global detection checks to the background detection worker pool."""
    enqueue_player_for_resolution(player)
    has_non_event_combo_rules = any(not rule.has_event_condition for rule in ComboRulesManager.rules if rule.enabled)
    has_relay_actions = player.is_gta5_relay and GUIDetectionSettings.has_any_gta5_relay_action_enabled()
    if not GUIDetectionSettings.has_any_global_detection_enabled() and not has_non_event_combo_rules and not has_relay_actions:
        with _fired_detections_lock:
            _fired_detections.pop((player.ip, player.rejoins), None)
            stale_reasons = _active_global_suspend_reasons.pop(player.ip, set())
        for stale_reason in stale_reasons:
            GTASuspendManager.release_reason_global(stale_reason)
        return
    with _detection_check_lock:
        if player.ip in _active_detection_check_ips:
            _pending_detection_rescan_ips.add(player.ip)
            return
        _active_detection_check_ips.add(player.ip)
    _detection_check_pool.submit(_run_global_detections_check, player).add_done_callback(_on_pool_task_done)


register_ipapi_ready_callback(submit_global_detections_check)


def retrigger_detections_scan() -> None:
    """Re-evaluate global detections, combo rules, and GTA5 relay monitoring for all connected players."""
    relay_active = Settings.is_gta5_feature_set() and (CaptureState.gta5_is_running or not CaptureState.is_local_capture())
    for player in PlayersRegistry.get_connected_players():
        if player.left_event.is_set():
            continue
        player.detection_checked = True
        submit_global_detections_check(player)
        if relay_active and not player.relay_monitor_started and (player.is_gta5_process or not CaptureState.is_local_capture()) and is_gta5_relay_ip(player.ip):
            player.relay_monitor_started = True
            Thread(target=monitor_gta5_relay_task, name=f'GTA5RelayMonitor-{player.ip}', args=(player,), daemon=True).start()


def player_rates_core() -> None:
    """Compute per-player rate metrics and aggregate global capture stats at 1-second intervals.

    Runs in a dedicated background thread so that PPS/PPM/BPS/BPM calculations stay on a
    precise 1-second timer, independent of the rendering loop cadence.
    """
    while not gui_closed__event.is_set():
        _start = time.monotonic()

        if ScriptControl.has_crashed():
            return

        global_bandwidth = global_download = global_upload = 0
        global_bps_rate = global_bpm_rate = global_pps_rate = 0

        current_time = time.monotonic()
        for index, player in enumerate(PlayersRegistry.get_connected_players()):
            if player.left_event.is_set():
                continue

            if index > 0 and not index % 500:
                time.sleep(0)

            if (current_time - player.packets.pps.last_update_time) >= 1.0:
                player.packets.pps.calculate_and_update_rate(current_time)
            if (current_time - player.packets.ppm.last_update_time) >= _MINUTE_INTERVAL_SECONDS:
                player.packets.ppm.calculate_and_update_rate(current_time)
            if (current_time - player.bandwidth.bps.last_update_time) >= 1.0:
                player.bandwidth.bps.calculate_and_update_rate(current_time)
            if (current_time - player.bandwidth.bpm.last_update_time) >= _MINUTE_INTERVAL_SECONDS:
                player.bandwidth.bpm.calculate_and_update_rate(current_time)

            global_bandwidth += player.bandwidth.exchanged
            global_download += player.bandwidth.download
            global_upload += player.bandwidth.upload
            global_bps_rate += player.bandwidth.bps.calculated_rate
            global_bpm_rate += player.bandwidth.bpm.calculated_rate
            global_pps_rate += player.packets.pps.calculated_rate

        CaptureStats.global_bandwidth = global_bandwidth
        CaptureStats.global_download = global_download
        CaptureStats.global_upload = global_upload
        CaptureStats.global_bps_rate = global_bps_rate
        CaptureStats.global_bpm_rate = global_bpm_rate
        CaptureStats.global_pps_rate = global_pps_rate
        CaptureStats.peak_bps_rate = max(CaptureStats.peak_bps_rate, global_bps_rate)
        CaptureStats.peak_bpm_rate = max(CaptureStats.peak_bpm_rate, global_bpm_rate)
        CaptureStats.peak_pps_rate = max(CaptureStats.peak_pps_rate, global_pps_rate)

        one_second_ago = datetime.now(tz=LOCAL_TZ) - _ONE_SECOND_TD
        recent_latencies_total_ms = 0.0
        recent_latencies_count = 0
        for timestamp, latency in reversed(tuple(CaptureStats.packets_latencies)):
            if timestamp < one_second_ago:
                break
            recent_latencies_total_ms += latency.total_seconds() * 1000
            recent_latencies_count += 1
        CaptureStats.global_avg_latency_ms = recent_latencies_total_ms / recent_latencies_count if recent_latencies_count else 0.0

        gui_closed__event.wait(max(0.05, 1.0 - (time.monotonic() - _start)))
