"""Settings loading, validation, and persistence."""

import json
import logging
from typing import TYPE_CHECKING, Any, ClassVar, cast

from session_sniffer import msgbox
from session_sniffer.constants.local import SETTINGS_PATH
from session_sniffer.constants.standalone import (
    CAPTURE_FILTER_BLOCK_SETTINGS,
    TITLE,
)
from session_sniffer.constants.tables import (
    BANDWIDTH_STAT_COLUMNS,
    CONNECTED_RATE_STAT_COLUMNS,
    DATETIME_TRACKING_COLUMNS,
    LOCATION_COLUMNS,
    ORGANIZATION_COLUMNS,
    PACKET_STAT_COLUMNS,
    PORT_COLUMNS,
    SESSION_TRACKING_COLUMNS,
    STATUS_COLUMNS,
)
from session_sniffer.error_messages import format_invalid_datetime_columns_settings_message
from session_sniffer.logging_setup import clear_secret_cache
from session_sniffer.models.settings_model import SettingsModel, SettingsValidationConfig
from session_sniffer.models.themes import load_themes_file
from session_sniffer.networking.ip_range import IPRange, parse_ip_range
from session_sniffer.networking.third_party_servers import ALL_THIRD_PARTY_SERVER_NAMES
from session_sniffer.settings.defaults import SETTING_DEFAULTS
from session_sniffer.text_utils import format_triple_quoted_text
from session_sniffer.utils import FileSignature, atomic_write_text, get_file_signature, validate_file

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

logger = logging.getLogger(__name__)


class Settings:
    """Load, validate, and persist user settings for the application."""

    capture_interface_name: str | None = SETTING_DEFAULTS['capture_interface_name']
    capture_ip_address: str | None = SETTING_DEFAULTS['capture_ip_address']
    capture_mac_address: str | None = SETTING_DEFAULTS['capture_mac_address']
    capture_arp_spoofing: bool = SETTING_DEFAULTS['capture_arp_spoofing']
    capture_block_third_party_servers: tuple[str, ...] = SETTING_DEFAULTS['capture_block_third_party_servers']
    capture_blocked_ips: tuple[str, ...] = SETTING_DEFAULTS['capture_blocked_ips']
    capture_filtered_isps: tuple[str, ...] = SETTING_DEFAULTS['capture_filtered_isps']
    capture_feature_set: str | None = SETTING_DEFAULTS['capture_feature_set']
    capture_filter_process_pid: int = SETTING_DEFAULTS['capture_filter_process_pid']
    capture_filter_process_name: str | None = SETTING_DEFAULTS['capture_filter_process_name']
    capture_filter_process_track_by_name: bool = SETTING_DEFAULTS['capture_filter_process_track_by_name']
    capture_overflow_timer: int = SETTING_DEFAULTS['capture_overflow_timer']
    capture_ps3_name_resolver: bool = SETTING_DEFAULTS['capture_ps3_name_resolver']
    capture_prepend_custom_capture_filter: str | None = SETTING_DEFAULTS['capture_prepend_custom_capture_filter']
    capture_filter_block_rtcp: bool = SETTING_DEFAULTS['capture_filter_block_rtcp']
    capture_filter_block_ssdp: bool = SETTING_DEFAULTS['capture_filter_block_ssdp']
    capture_filter_block_raknet: bool = SETTING_DEFAULTS['capture_filter_block_raknet']
    capture_filter_block_dtls: bool = SETTING_DEFAULTS['capture_filter_block_dtls']
    capture_filter_block_uaudp: bool = SETTING_DEFAULTS['capture_filter_block_uaudp']
    capture_filter_block_classicstun: bool = SETTING_DEFAULTS['capture_filter_block_classicstun']
    capture_filter_block_llmnr: bool = SETTING_DEFAULTS['capture_filter_block_llmnr']
    gui_language_follow_system: bool = SETTING_DEFAULTS['gui_language_follow_system']
    gui_language: str = SETTING_DEFAULTS['gui_language']
    gui_theme_follow_system: bool = SETTING_DEFAULTS['gui_theme_follow_system']
    gui_theme: str = SETTING_DEFAULTS['gui_theme']
    gui_christmas_snowfall: str = SETTING_DEFAULTS['gui_christmas_snowfall']
    gui_always_on_top: bool = SETTING_DEFAULTS['gui_always_on_top']
    gui_remember_window_layout: bool = SETTING_DEFAULTS['gui_remember_window_layout']
    gui_servers_color_enabled: bool = SETTING_DEFAULTS['gui_servers_color_enabled']
    gui_servers_color: str = SETTING_DEFAULTS['gui_servers_color']
    gui_interface_selection_auto_connect: bool = SETTING_DEFAULTS['gui_interface_selection_auto_connect']
    gui_interface_selection_hide_inactive: bool = SETTING_DEFAULTS['gui_interface_selection_hide_inactive']
    gui_interface_selection_hide_neighbours: bool = SETTING_DEFAULTS['gui_interface_selection_hide_neighbours']
    gui_sessions_logging: bool = SETTING_DEFAULTS['gui_sessions_logging']
    gui_sessions_logging_delete_empty_files: bool = SETTING_DEFAULTS['gui_sessions_logging_delete_empty_files']
    gui_sessions_logging_delete_empty_folders: bool = SETTING_DEFAULTS['gui_sessions_logging_delete_empty_folders']
    gui_reset_ports_on_rejoins: bool = SETTING_DEFAULTS['gui_reset_ports_on_rejoins']
    gui_session_host_detection: bool = SETTING_DEFAULTS['gui_session_host_detection']
    gui_session_host_icon: bool = SETTING_DEFAULTS['gui_session_host_icon']
    gui_columns_connected_shown: tuple[str, ...] = SETTING_DEFAULTS['gui_columns_connected_shown']
    gui_columns_disconnected_shown: tuple[str, ...] = SETTING_DEFAULTS['gui_columns_disconnected_shown']
    gui_columns_datetime_show_date: bool = SETTING_DEFAULTS['gui_columns_datetime_show_date']
    gui_columns_datetime_show_time: bool = SETTING_DEFAULTS['gui_columns_datetime_show_time']
    gui_columns_datetime_show_elapsed_time: bool = SETTING_DEFAULTS['gui_columns_datetime_show_elapsed_time']
    gui_columns_timezone_display: str = SETTING_DEFAULTS['gui_columns_timezone_display']
    gui_columns_geo_country_append_alpha2: bool = SETTING_DEFAULTS['gui_columns_geo_country_append_alpha2']
    gui_columns_geo_continent_append_alpha2: bool = SETTING_DEFAULTS['gui_columns_geo_continent_append_alpha2']
    gui_columns_usernames_show_notes: bool = SETTING_DEFAULTS['gui_columns_usernames_show_notes']
    gui_connected_table_rows_per_page: int = SETTING_DEFAULTS['gui_connected_table_rows_per_page']
    gui_connected_table_sort_column: str = SETTING_DEFAULTS['gui_connected_table_sort_column']
    gui_connected_table_sort_order: str = SETTING_DEFAULTS['gui_connected_table_sort_order']
    gui_disconnected_players_enabled: bool = SETTING_DEFAULTS['gui_disconnected_players_enabled']
    gui_disconnected_table_rows_per_page: int = SETTING_DEFAULTS['gui_disconnected_table_rows_per_page']
    gui_disconnected_table_sort_column: str = SETTING_DEFAULTS['gui_disconnected_table_sort_column']
    gui_disconnected_table_sort_order: str = SETTING_DEFAULTS['gui_disconnected_table_sort_order']
    gui_disconnected_players_timer: int = SETTING_DEFAULTS['gui_disconnected_players_timer']
    gui_disconnected_players_limit: int = SETTING_DEFAULTS['gui_disconnected_players_limit']
    gui_ignore_screen_resolution_warning: bool = SETTING_DEFAULTS['gui_ignore_screen_resolution_warning']
    pinger_local: bool = SETTING_DEFAULTS['pinger_local']
    ping_count: int = SETTING_DEFAULTS['ping_count']
    ping_interval_ms: int = SETTING_DEFAULTS['ping_interval_ms']
    ping_timeout_ms: int = SETTING_DEFAULTS['ping_timeout_ms']
    ping_payload_bytes: int = SETTING_DEFAULTS['ping_payload_bytes']
    discord_presence: bool = SETTING_DEFAULTS['discord_presence']
    discord_presence_title: str = SETTING_DEFAULTS['discord_presence_title']
    show_discord_popup: bool = SETTING_DEFAULTS['show_discord_popup']
    discord_webhook_enabled: bool = SETTING_DEFAULTS['discord_webhook_enabled']
    discord_webhook_url: str | None = SETTING_DEFAULTS['discord_webhook_url']
    discord_webhook_refresh_interval: int = SETTING_DEFAULTS['discord_webhook_refresh_interval']
    discord_webhook_include_connected: bool = SETTING_DEFAULTS['discord_webhook_include_connected']
    discord_webhook_include_disconnected: bool = SETTING_DEFAULTS['discord_webhook_include_disconnected']
    discord_webhook_max_rows_per_table: int = SETTING_DEFAULTS['discord_webhook_max_rows_per_table']
    discord_webhook_max_connected_players: int = SETTING_DEFAULTS['discord_webhook_max_connected_players']
    discord_webhook_max_disconnected_players: int = SETTING_DEFAULTS['discord_webhook_max_disconnected_players']
    discord_webhook_format: str = SETTING_DEFAULTS['discord_webhook_format']
    discord_webhook_columns_connected: tuple[str, ...] = SETTING_DEFAULTS['discord_webhook_columns_connected']
    discord_webhook_columns_disconnected: tuple[str, ...] = SETTING_DEFAULTS['discord_webhook_columns_disconnected']
    discord_webhook_message_ids: str | None = SETTING_DEFAULTS['discord_webhook_message_ids']
    webserver_enabled: bool = SETTING_DEFAULTS['webserver_enabled']
    webserver_host: str = SETTING_DEFAULTS['webserver_host']
    webserver_port: int = SETTING_DEFAULTS['webserver_port']
    webserver_username: str | None = SETTING_DEFAULTS['webserver_username']
    webserver_password: str | None = SETTING_DEFAULTS['webserver_password']
    updater_channel: str | None = SETTING_DEFAULTS['updater_channel']
    updater_skipped_version: str | None = SETTING_DEFAULTS['updater_skipped_version']
    userip_backup_frequency: str = SETTING_DEFAULTS['userip_backup_frequency']
    userip_backup_retention_limit: int = SETTING_DEFAULTS['userip_backup_retention_limit']
    userip_sync_known_alts: bool = SETTING_DEFAULTS['userip_sync_known_alts']
    userip_auto_feed_from_usernames: bool = SETTING_DEFAULTS['userip_auto_feed_from_usernames']
    looky_enabled: bool = SETTING_DEFAULTS['looky_enabled']
    looky_game_version: str = SETTING_DEFAULTS['looky_game_version']
    looky_api_key: str | None = SETTING_DEFAULTS['looky_api_key']
    high_rate_monitor_mode: str = SETTING_DEFAULTS['high_rate_monitor_mode']
    high_rate_monitor_icon: bool = SETTING_DEFAULTS['high_rate_monitor_icon']
    high_rate_monitor_run_in_background: bool = SETTING_DEFAULTS['high_rate_monitor_run_in_background']
    high_rate_monitor_auto_select: bool = SETTING_DEFAULTS['high_rate_monitor_auto_select']
    high_rate_monitor_spike_sound_enabled: bool = SETTING_DEFAULTS['high_rate_monitor_spike_sound_enabled']
    high_rate_monitor_spike_sound_mode: str = SETTING_DEFAULTS['high_rate_monitor_spike_sound_mode']
    high_rate_monitor_spike_repeat_interval: int = SETTING_DEFAULTS['high_rate_monitor_spike_repeat_interval']
    high_rate_monitor_spike_sound_preset: str = SETTING_DEFAULTS['high_rate_monitor_spike_sound_preset']
    high_rate_monitor_spike_sound_volume: int = SETTING_DEFAULTS['high_rate_monitor_spike_sound_volume']
    high_rate_monitor_spike_trigger_metric: str = SETTING_DEFAULTS['high_rate_monitor_spike_trigger_metric']
    high_rate_monitor_spike_visual_alert: bool = SETTING_DEFAULTS['high_rate_monitor_spike_visual_alert']
    high_rate_monitor_auto_open_graph: bool = SETTING_DEFAULTS['high_rate_monitor_auto_open_graph']
    solo_session_duration: int = SETTING_DEFAULTS['solo_session_duration']
    shortcuts_enabled: bool = SETTING_DEFAULTS['shortcuts_enabled']
    shortcut_focus_search_enabled: bool = SETTING_DEFAULTS['shortcut_focus_search_enabled']
    shortcut_focus_search: str | None = SETTING_DEFAULTS['shortcut_focus_search']
    shortcut_merge_tables_enabled: bool = SETTING_DEFAULTS['shortcut_merge_tables_enabled']
    shortcut_merge_tables: str | None = SETTING_DEFAULTS['shortcut_merge_tables']
    shortcut_open_settings_enabled: bool = SETTING_DEFAULTS['shortcut_open_settings_enabled']
    shortcut_open_settings: str | None = SETTING_DEFAULTS['shortcut_open_settings']
    shortcut_clear_connected_enabled: bool = SETTING_DEFAULTS['shortcut_clear_connected_enabled']
    shortcut_clear_connected: str | None = SETTING_DEFAULTS['shortcut_clear_connected']
    shortcut_clear_disconnected_enabled: bool = SETTING_DEFAULTS['shortcut_clear_disconnected_enabled']
    shortcut_clear_disconnected: str | None = SETTING_DEFAULTS['shortcut_clear_disconnected']
    toggle_capture_hotkey_enabled: bool = SETTING_DEFAULTS['toggle_capture_hotkey_enabled']
    toggle_capture_hotkey: str | None = SETTING_DEFAULTS['toggle_capture_hotkey']
    toggle_visual_notifications_hotkey_enabled: bool = SETTING_DEFAULTS['toggle_visual_notifications_hotkey_enabled']
    toggle_visual_notifications_hotkey: str | None = SETTING_DEFAULTS['toggle_visual_notifications_hotkey']
    toggle_voice_notifications_hotkey_enabled: bool = SETTING_DEFAULTS['toggle_voice_notifications_hotkey_enabled']
    toggle_voice_notifications_hotkey: str | None = SETTING_DEFAULTS['toggle_voice_notifications_hotkey']
    toggle_all_notifications_hotkey_enabled: bool = SETTING_DEFAULTS['toggle_all_notifications_hotkey_enabled']
    toggle_all_notifications_hotkey: str | None = SETTING_DEFAULTS['toggle_all_notifications_hotkey']
    solo_session_hotkey_enabled: bool = SETTING_DEFAULTS['solo_session_hotkey_enabled']
    solo_session_hotkey: str | None = SETTING_DEFAULTS['solo_session_hotkey']
    suspend_process_hotkey_enabled: bool = SETTING_DEFAULTS['suspend_process_hotkey_enabled']
    suspend_process_hotkey: str | None = SETTING_DEFAULTS['suspend_process_hotkey']
    player_resolver_hotkey_enabled: bool = SETTING_DEFAULTS['player_resolver_hotkey_enabled']
    player_resolver_hotkey: str | None = SETTING_DEFAULTS['player_resolver_hotkey']
    redetect_host_hotkey_enabled: bool = SETTING_DEFAULTS['redetect_host_hotkey_enabled']
    redetect_host_hotkey: str | None = SETTING_DEFAULTS['redetect_host_hotkey']
    looky_crawler_hotkey_enabled: bool = SETTING_DEFAULTS['looky_crawler_hotkey_enabled']
    looky_crawler_hotkey: str | None = SETTING_DEFAULTS['looky_crawler_hotkey']
    looky_rescan_hotkey_enabled: bool = SETTING_DEFAULTS['looky_rescan_hotkey_enabled']
    looky_rescan_hotkey: str | None = SETTING_DEFAULTS['looky_rescan_hotkey']
    high_rate_monitor_pps_threshold: int = SETTING_DEFAULTS['high_rate_monitor_pps_threshold']
    high_rate_monitor_bps_threshold: int = SETTING_DEFAULTS['high_rate_monitor_bps_threshold']
    high_rate_monitor_duration_threshold: int = SETTING_DEFAULTS['high_rate_monitor_duration_threshold']
    player_identifier_icon: bool = SETTING_DEFAULTS['player_identifier_icon']
    player_identifier_spike_zscore: float = SETTING_DEFAULTS['player_identifier_spike_zscore']
    player_identifier_spike_seconds: int = SETTING_DEFAULTS['player_identifier_spike_seconds']
    player_identifier_baseline_seconds: int = SETTING_DEFAULTS['player_identifier_baseline_seconds']
    player_identifier_contamination_zscore: float = SETTING_DEFAULTS['player_identifier_contamination_zscore']
    player_identifier_contamination_seconds: int = SETTING_DEFAULTS['player_identifier_contamination_seconds']
    player_identifier_contamination_min_samples: int = SETTING_DEFAULTS['player_identifier_contamination_min_samples']
    player_identifier_baseline_timeout: int = SETTING_DEFAULTS['player_identifier_baseline_timeout']
    player_identifier_session_drift_zscore: float = SETTING_DEFAULTS['player_identifier_session_drift_zscore']
    gta5_relay_icon: bool = SETTING_DEFAULTS['gta5_relay_icon']
    gta5_relay_packet_threshold: int = SETTING_DEFAULTS['gta5_relay_packet_threshold']
    gta5_relay_min_pps: int = SETTING_DEFAULTS['gta5_relay_min_pps']
    gta5_relay_streak_duration: int = SETTING_DEFAULTS['gta5_relay_streak_duration']
    gta5_relay_min_bandwidth_kb: int = SETTING_DEFAULTS['gta5_relay_min_bandwidth_kb']

    blocked_ip_ranges: ClassVar[list[IPRange]] = []

    ALL_SETTINGS: ClassVar[tuple[str, ...]] = (
        'CAPTURE_INTERFACE_NAME',
        'CAPTURE_IP_ADDRESS',
        'CAPTURE_MAC_ADDRESS',
        'CAPTURE_ARP_SPOOFING',
        'CAPTURE_BLOCK_THIRD_PARTY_SERVERS',
        'CAPTURE_BLOCKED_IPS',
        'CAPTURE_FILTERED_ISPS',
        'CAPTURE_FEATURE_SET',
        'CAPTURE_FILTER_PROCESS_PID',
        'CAPTURE_FILTER_PROCESS_NAME',
        'CAPTURE_FILTER_PROCESS_TRACK_BY_NAME',
        'CAPTURE_OVERFLOW_TIMER',
        'CAPTURE_PS3_NAME_RESOLVER',
        'CAPTURE_PREPEND_CUSTOM_CAPTURE_FILTER',
        *CAPTURE_FILTER_BLOCK_SETTINGS,
        'GUI_LANGUAGE_FOLLOW_SYSTEM',
        'GUI_LANGUAGE',
        'GUI_THEME_FOLLOW_SYSTEM',
        'GUI_THEME',
        'GUI_CHRISTMAS_SNOWFALL',
        'GUI_ALWAYS_ON_TOP',
        'GUI_REMEMBER_WINDOW_LAYOUT',
        'GUI_SERVERS_COLOR_ENABLED',
        'GUI_SERVERS_COLOR',
        'GUI_INTERFACE_SELECTION_AUTO_CONNECT',
        'GUI_INTERFACE_SELECTION_HIDE_INACTIVE',
        'GUI_INTERFACE_SELECTION_HIDE_NEIGHBOURS',
        'GUI_SESSIONS_LOGGING',
        'GUI_SESSIONS_LOGGING_DELETE_EMPTY_FILES',
        'GUI_SESSIONS_LOGGING_DELETE_EMPTY_FOLDERS',
        'GUI_RESET_PORTS_ON_REJOINS',
        'GUI_SESSION_HOST_DETECTION',
        'GUI_SESSION_HOST_ICON',
        'GUI_COLUMNS_CONNECTED_SHOWN',
        'GUI_COLUMNS_DISCONNECTED_SHOWN',
        'GUI_COLUMNS_DATETIME_SHOW_DATE',
        'GUI_COLUMNS_DATETIME_SHOW_TIME',
        'GUI_COLUMNS_DATETIME_SHOW_ELAPSED_TIME',
        'GUI_COLUMNS_TIMEZONE_DISPLAY',
        'GUI_COLUMNS_GEO_COUNTRY_APPEND_ALPHA2',
        'GUI_COLUMNS_GEO_CONTINENT_APPEND_ALPHA2',
        'GUI_COLUMNS_USERNAMES_SHOW_NOTES',
        'GUI_CONNECTED_TABLE_ROWS_PER_PAGE',
        'GUI_CONNECTED_TABLE_SORT_COLUMN',
        'GUI_CONNECTED_TABLE_SORT_ORDER',
        'GUI_DISCONNECTED_PLAYERS_ENABLED',
        'GUI_DISCONNECTED_TABLE_ROWS_PER_PAGE',
        'GUI_DISCONNECTED_TABLE_SORT_COLUMN',
        'GUI_DISCONNECTED_TABLE_SORT_ORDER',
        'GUI_DISCONNECTED_PLAYERS_TIMER',
        'GUI_DISCONNECTED_PLAYERS_LIMIT',
        'GUI_IGNORE_SCREEN_RESOLUTION_WARNING',
        'DISCORD_PRESENCE',
        'DISCORD_PRESENCE_TITLE',
        'SHOW_DISCORD_POPUP',
        'DISCORD_WEBHOOK_ENABLED',
        'DISCORD_WEBHOOK_URL',
        'DISCORD_WEBHOOK_REFRESH_INTERVAL',
        'DISCORD_WEBHOOK_INCLUDE_CONNECTED',
        'DISCORD_WEBHOOK_INCLUDE_DISCONNECTED',
        'DISCORD_WEBHOOK_MAX_ROWS_PER_TABLE',
        'DISCORD_WEBHOOK_MAX_CONNECTED_PLAYERS',
        'DISCORD_WEBHOOK_MAX_DISCONNECTED_PLAYERS',
        'DISCORD_WEBHOOK_FORMAT',
        'DISCORD_WEBHOOK_COLUMNS_CONNECTED',
        'DISCORD_WEBHOOK_COLUMNS_DISCONNECTED',
        'DISCORD_WEBHOOK_MESSAGE_IDS',
        'WEBSERVER_ENABLED',
        'WEBSERVER_HOST',
        'WEBSERVER_PORT',
        'WEBSERVER_USERNAME',
        'WEBSERVER_PASSWORD',
        'UPDATER_CHANNEL',
        'UPDATER_SKIPPED_VERSION',
        'USERIP_BACKUP_FREQUENCY',
        'USERIP_BACKUP_RETENTION_LIMIT',
        'USERIP_SYNC_KNOWN_ALTS',
        'USERIP_AUTO_FEED_FROM_USERNAMES',
        'LOOKY_ENABLED',
        'LOOKY_GAME_VERSION',
        'LOOKY_API_KEY',
        'PINGER_LOCAL',
        'PING_COUNT',
        'PING_INTERVAL_MS',
        'PING_TIMEOUT_MS',
        'PING_PAYLOAD_BYTES',
        'HIGH_RATE_MONITOR_MODE',
        'HIGH_RATE_MONITOR_ICON',
        'HIGH_RATE_MONITOR_RUN_IN_BACKGROUND',
        'HIGH_RATE_MONITOR_AUTO_SELECT',
        'HIGH_RATE_MONITOR_SPIKE_SOUND_ENABLED',
        'HIGH_RATE_MONITOR_SPIKE_SOUND_MODE',
        'HIGH_RATE_MONITOR_SPIKE_REPEAT_INTERVAL',
        'HIGH_RATE_MONITOR_SPIKE_SOUND_PRESET',
        'HIGH_RATE_MONITOR_SPIKE_SOUND_VOLUME',
        'HIGH_RATE_MONITOR_SPIKE_TRIGGER_METRIC',
        'HIGH_RATE_MONITOR_SPIKE_VISUAL_ALERT',
        'HIGH_RATE_MONITOR_AUTO_OPEN_GRAPH',
        'SOLO_SESSION_DURATION',
        'SHORTCUTS_ENABLED',
        'SHORTCUT_FOCUS_SEARCH_ENABLED',
        'SHORTCUT_FOCUS_SEARCH',
        'SHORTCUT_MERGE_TABLES_ENABLED',
        'SHORTCUT_MERGE_TABLES',
        'SHORTCUT_OPEN_SETTINGS_ENABLED',
        'SHORTCUT_OPEN_SETTINGS',
        'SHORTCUT_CLEAR_CONNECTED_ENABLED',
        'SHORTCUT_CLEAR_CONNECTED',
        'SHORTCUT_CLEAR_DISCONNECTED_ENABLED',
        'SHORTCUT_CLEAR_DISCONNECTED',
        'TOGGLE_CAPTURE_HOTKEY_ENABLED',
        'TOGGLE_CAPTURE_HOTKEY',
        'TOGGLE_VISUAL_NOTIFICATIONS_HOTKEY_ENABLED',
        'TOGGLE_VISUAL_NOTIFICATIONS_HOTKEY',
        'TOGGLE_VOICE_NOTIFICATIONS_HOTKEY_ENABLED',
        'TOGGLE_VOICE_NOTIFICATIONS_HOTKEY',
        'TOGGLE_ALL_NOTIFICATIONS_HOTKEY_ENABLED',
        'TOGGLE_ALL_NOTIFICATIONS_HOTKEY',
        'SOLO_SESSION_HOTKEY_ENABLED',
        'SOLO_SESSION_HOTKEY',
        'SUSPEND_PROCESS_HOTKEY_ENABLED',
        'SUSPEND_PROCESS_HOTKEY',
        'PLAYER_RESOLVER_HOTKEY_ENABLED',
        'PLAYER_RESOLVER_HOTKEY',
        'REDETECT_HOST_HOTKEY_ENABLED',
        'REDETECT_HOST_HOTKEY',
        'LOOKY_CRAWLER_HOTKEY_ENABLED',
        'LOOKY_CRAWLER_HOTKEY',
        'LOOKY_RESCAN_HOTKEY_ENABLED',
        'LOOKY_RESCAN_HOTKEY',
        'HIGH_RATE_MONITOR_PPS_THRESHOLD',
        'HIGH_RATE_MONITOR_BPS_THRESHOLD',
        'HIGH_RATE_MONITOR_DURATION_THRESHOLD',
        'PLAYER_IDENTIFIER_ICON',
        'PLAYER_IDENTIFIER_SPIKE_ZSCORE',
        'PLAYER_IDENTIFIER_SPIKE_SECONDS',
        'PLAYER_IDENTIFIER_BASELINE_SECONDS',
        'PLAYER_IDENTIFIER_CONTAMINATION_ZSCORE',
        'PLAYER_IDENTIFIER_CONTAMINATION_SECONDS',
        'PLAYER_IDENTIFIER_CONTAMINATION_MIN_SAMPLES',
        'PLAYER_IDENTIFIER_BASELINE_TIMEOUT',
        'PLAYER_IDENTIFIER_SESSION_DRIFT_ZSCORE',
        'GTA5_RELAY_ICON',
        'GTA5_RELAY_PACKET_THRESHOLD',
        'GTA5_RELAY_MIN_PPS',
        'GTA5_RELAY_STREAK_DURATION',
        'GTA5_RELAY_MIN_BANDWIDTH_KB',
    )

    GUI_FORCED_COLUMNS: ClassVar[tuple[str, ...]] = ('Usernames', 'First Seen', 'Last Rejoin', 'Last Seen', 'Rejoins', 'IP Address')
    _last_file_signature: ClassVar[FileSignature | None] = None
    ALL_THIRD_PARTY_SERVERS: ClassVar[tuple[str, ...]] = ALL_THIRD_PARTY_SERVER_NAMES
    GUI_TOGGLEABLE_CONNECTED_COLUMNS: ClassVar[tuple[str, ...]] = (
        'T. Session Time',
        'Session Time',
        'Biggest Session Time',
        'Lowest Session Time',
        *CONNECTED_RATE_STAT_COLUMNS,
        'Hostname',
        *PORT_COLUMNS,
        *LOCATION_COLUMNS,
        *ORGANIZATION_COLUMNS,
        *STATUS_COLUMNS,
    )
    GUI_TOGGLEABLE_DISCONNECTED_COLUMNS: ClassVar[tuple[str, ...]] = (
        'T. Session Time',
        'Session Time',
        'Biggest Session Time',
        'Lowest Session Time',
        *PACKET_STAT_COLUMNS,
        *BANDWIDTH_STAT_COLUMNS,
        'Hostname',
        *PORT_COLUMNS,
        *LOCATION_COLUMNS,
        *ORGANIZATION_COLUMNS,
        *STATUS_COLUMNS,
    )
    GUI_ALL_CONNECTED_COLUMNS: ClassVar[tuple[str, ...]] = (
        'Usernames',
        'First Seen',
        'Last Rejoin',
        *SESSION_TRACKING_COLUMNS,
        *CONNECTED_RATE_STAT_COLUMNS,
        'IP Address',
        'Hostname',
        *PORT_COLUMNS,
        *LOCATION_COLUMNS,
        *ORGANIZATION_COLUMNS,
        *STATUS_COLUMNS,
    )
    GUI_ALL_DISCONNECTED_COLUMNS: ClassVar[tuple[str, ...]] = (
        'Usernames',
        *DATETIME_TRACKING_COLUMNS,
        *SESSION_TRACKING_COLUMNS,
        *PACKET_STAT_COLUMNS,
        *BANDWIDTH_STAT_COLUMNS,
        'IP Address',
        'Hostname',
        *PORT_COLUMNS,
        *LOCATION_COLUMNS,
        *ORGANIZATION_COLUMNS,
        *STATUS_COLUMNS,
    )

    @classmethod
    def iterate_over_settings(cls) -> Iterator[tuple[str, Any]]:
        """Iterate over all settings and their current values."""
        for setting_name in cls.ALL_SETTINGS:
            yield setting_name, getattr(cls, setting_name.lower())

    @classmethod
    def is_process_filter_active(cls) -> bool:
        """Return `True` if target process filtering is active (by PID or by tracked executable name)."""
        return cls.capture_filter_process_pid > 0 or (cls.capture_filter_process_track_by_name and bool(cls.capture_filter_process_name))

    @classmethod
    def is_gta5_feature_set(cls) -> bool:
        """Return `True` when the active capture feature set is GTA V."""
        return cls.capture_feature_set == 'GTA V'

    @classmethod
    def is_rdr2_feature_set(cls) -> bool:
        """Return `True` when the active capture feature set is RDR2."""
        return cls.capture_feature_set == 'RDR2'

    @classmethod
    def is_rockstar_feature_set(cls) -> bool:
        """Return `True` when the active capture feature set is a Rockstar title (GTA V or RDR2)."""
        return cls.capture_feature_set in ('GTA V', 'RDR2')

    @classmethod
    def is_session_host_feature_set(cls) -> bool:
        """Return `True` when the active capture feature set supports session host detection."""
        return cls.is_rockstar_feature_set()

    @classmethod
    def get_active_shortcut(cls, setting_key: str) -> str | None:
        """Return the configured shortcut chord for *setting_key* when shortcuts and this binding are enabled, else `None`."""
        if not cls.shortcuts_enabled or not bool(getattr(cls, f'{setting_key}_enabled', False)):
            return None
        chord = getattr(cls, setting_key, None)
        return chord if isinstance(chord, str) and chord else None

    @classmethod
    def rebuild_blocked_ip_ranges(cls) -> None:
        """Rebuild the in-memory list of parsed IPRange objects from `capture_blocked_ips`."""
        ranges: list[IPRange] = []
        for raw in cls.capture_blocked_ips:
            try:
                ranges.append(parse_ip_range(raw))
            except (ValueError, TypeError) as e:
                logger.warning('Failed to parse blocked IP range %r: %s', raw, e)
        cls.blocked_ip_ranges = ranges

    @classmethod
    def serialize_to_json(cls) -> str:
        """Serialize all current in-memory settings to a formatted JSON string."""
        data: dict[str, Any] = {
            setting_name: list(cast('tuple[object, ...]', setting_value)) if isinstance(setting_value, tuple) else setting_value
            for setting_name, setting_value in cls.iterate_over_settings()
        }
        return json.dumps(data, indent=4, ensure_ascii=False) + '\n'

    @classmethod
    def has_external_file_change(cls, settings_path: Path = SETTINGS_PATH) -> bool:
        """Return whether `settings_path` on disk differs from the last loaded/written signature."""
        return get_file_signature(settings_path) != cls._last_file_signature

    @classmethod
    def rewrite_settings_file(cls, settings_path: Path = SETTINGS_PATH) -> None:
        """Rewrite *settings_path* from current in-memory values."""
        atomic_write_text(settings_path, cls.serialize_to_json())
        if settings_path == SETTINGS_PATH:
            cls._last_file_signature = get_file_signature(SETTINGS_PATH)
            clear_secret_cache()

    @staticmethod
    def parse_settings_json_file(json_path: Path, *, strict: bool = False) -> tuple[dict[str, Any], bool]:
        """Parse the settings JSON file and report whether it should be rewritten."""
        validate_file(json_path)

        try:
            json_text = json_path.read_text('utf-8')
            parsed: object = json.loads(json_text)
        except (ValueError, RecursionError) as e:
            if strict:
                raise
            logger.warning('Failed to parse settings file %s: %s; resetting to defaults.', json_path, e)
            return {}, True

        if not isinstance(parsed, dict):
            if strict:
                msg = 'Settings file root is not a JSON object.'
                raise TypeError(msg)
            logger.warning('Settings file %s root is not a JSON object; resetting to defaults.', json_path)
            return {}, True

        need_rewrite = False
        settings_dict: dict[str, Any] = {}

        for raw_key, raw_value in cast('dict[object, Any]', parsed).items():
            if not isinstance(raw_key, str):
                need_rewrite = True
                continue
            corrected_key = raw_key.strip()
            if not corrected_key:
                need_rewrite = True
                continue
            upper_key = corrected_key.upper()
            if upper_key != raw_key or upper_key in settings_dict:
                need_rewrite = True
            settings_dict[upper_key] = raw_value

        return settings_dict, need_rewrite

    @classmethod
    def _validate_raw_settings(cls, raw_settings: dict[str, object]) -> tuple[SettingsModel, set[str]]:
        """Validate normalized uppercase *raw_settings* against defaults without mutating `Settings`."""
        upper_defaults: dict[str, object] = {key.upper(): value for key, value in SETTING_DEFAULTS.items()}
        return SettingsModel.validate_and_get_rewrites(
            raw_settings,
            SettingsValidationConfig(
                defaults=upper_defaults,
                all_setting_names=cls.ALL_SETTINGS,
                toggleable_connected_columns=cls.GUI_TOGGLEABLE_CONNECTED_COLUMNS,
                toggleable_disconnected_columns=cls.GUI_TOGGLEABLE_DISCONNECTED_COLUMNS,
                all_connected_columns=cls.GUI_ALL_CONNECTED_COLUMNS,
                all_disconnected_columns=cls.GUI_ALL_DISCONNECTED_COLUMNS,
                all_third_party_servers=ALL_THIRD_PARTY_SERVER_NAMES,
                available_theme_names=tuple(theme.name for theme in load_themes_file()[0].all_themes()),
            ),
        )

    @classmethod
    def validate_settings_file(cls, settings_path: Path) -> tuple[SettingsModel, set[str]]:
        """Parse and validate *settings_path* without mutating `Settings` or writing to disk."""
        raw_settings, _ = cls.parse_settings_json_file(settings_path, strict=True)
        return cls._validate_raw_settings(raw_settings)

    @classmethod
    def load_from_settings_file(cls, settings_path: Path, *, rewrite_if_needed: bool = True) -> None:
        """Load settings from disk into `Settings` and rewrite when necessary."""
        try:
            raw_settings, need_rewrite_settings = cls.parse_settings_json_file(settings_path, strict=not rewrite_if_needed)
        except FileNotFoundError:
            if not rewrite_if_needed:
                raise
            logger.info('Settings file not found at %s; initializing defaults.', settings_path)
            raw_settings = {}
            need_rewrite_settings = True

        validated, flags = cls._validate_raw_settings(raw_settings)

        # Apply all validated fields to Settings class attrs (UPPER model field → lower class attr)
        for field_name in cls.ALL_SETTINGS:
            setattr(cls, field_name.lower(), getattr(validated, field_name))

        if 'should_rewrite' in flags:
            need_rewrite_settings = True

        if 'invalid_datetime_columns_corrected' in flags:
            msgbox.show(
                title=TITLE,
                text=format_triple_quoted_text(format_invalid_datetime_columns_settings_message()),
                style=msgbox.Style.MB_OK | msgbox.Style.MB_ICONEXCLAMATION | msgbox.Style.MB_SETFOREGROUND,
            )

        if rewrite_if_needed and need_rewrite_settings:
            cls.rewrite_settings_file(settings_path)
        elif settings_path == SETTINGS_PATH:
            cls._last_file_signature = get_file_signature(settings_path)
