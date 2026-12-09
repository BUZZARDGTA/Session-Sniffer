"""Default setting values and type definitions for Session Sniffer."""

from typing import TypedDict

from session_sniffer.constants.standalone import (
    DEFAULT_CHRISTMAS_SNOWFALL_MODE,
    DEFAULT_DETECTED_SERVER_COLOR,
    WEBSERVER_DEFAULT_HOST,
    WEBSERVER_DEFAULT_PORT,
)
from session_sniffer.i18n import DEFAULT_LANGUAGE
from session_sniffer.models.themes import DEFAULT_THEME_NAME
from session_sniffer.networking.third_party_servers import ALL_THIRD_PARTY_SERVER_NAMES


class SettingDefaults(TypedDict):
    """Strongly-typed structure for all application setting default values."""

    capture_interface_name: str | None
    capture_ip_address: str | None
    capture_mac_address: str | None
    capture_arp_spoofing: bool
    capture_block_third_party_servers: tuple[str, ...]
    capture_feature_set: str | None
    capture_filter_process_pid: int
    capture_filter_process_name: str | None
    capture_filter_process_track_by_name: bool
    capture_overflow_timer: int
    capture_ps3_name_resolver: bool
    capture_prepend_custom_capture_filter: str | None
    capture_blocked_ips: tuple[str, ...]
    capture_filtered_isps: tuple[str, ...]
    capture_filter_block_rtcp: bool
    capture_filter_block_ssdp: bool
    capture_filter_block_raknet: bool
    capture_filter_block_dtls: bool
    capture_filter_block_uaudp: bool
    capture_filter_block_classicstun: bool
    capture_filter_block_llmnr: bool
    gui_language_follow_system: bool
    gui_language: str
    gui_theme_follow_system: bool
    gui_theme: str
    gui_christmas_snowfall: str
    gui_always_on_top: bool
    gui_remember_window_layout: bool
    gui_servers_color_enabled: bool
    gui_servers_color: str
    gui_interface_selection_auto_connect: bool
    gui_interface_selection_hide_inactive: bool
    gui_interface_selection_hide_neighbours: bool
    gui_sessions_logging: bool
    gui_sessions_logging_delete_empty_files: bool
    gui_sessions_logging_delete_empty_folders: bool
    gui_reset_ports_on_rejoins: bool
    gui_session_host_detection: bool
    gui_session_host_icon: bool
    gui_columns_connected_shown: tuple[str, ...]
    gui_columns_disconnected_shown: tuple[str, ...]
    gui_columns_datetime_show_date: bool
    gui_columns_datetime_show_time: bool
    gui_columns_datetime_show_elapsed_time: bool
    gui_columns_timezone_display: str
    gui_columns_geo_country_append_alpha2: bool
    gui_columns_geo_continent_append_alpha2: bool
    gui_columns_usernames_show_notes: bool
    gui_connected_table_rows_per_page: int
    gui_connected_table_sort_column: str
    gui_connected_table_sort_order: str
    gui_disconnected_players_enabled: bool
    gui_disconnected_table_rows_per_page: int
    gui_disconnected_table_sort_column: str
    gui_disconnected_table_sort_order: str
    gui_disconnected_players_timer: int
    gui_disconnected_players_limit: int
    gui_ignore_screen_resolution_warning: bool
    pinger_local: bool
    ping_count: int
    ping_interval_ms: int
    ping_timeout_ms: int
    ping_payload_bytes: int
    discord_presence: bool
    discord_presence_title: str
    show_discord_popup: bool
    discord_webhook_enabled: bool
    discord_webhook_url: str | None
    discord_webhook_refresh_interval: int
    discord_webhook_include_connected: bool
    discord_webhook_include_disconnected: bool
    discord_webhook_max_rows_per_table: int
    discord_webhook_max_connected_players: int
    discord_webhook_max_disconnected_players: int
    discord_webhook_format: str
    discord_webhook_columns_connected: tuple[str, ...]
    discord_webhook_columns_disconnected: tuple[str, ...]
    discord_webhook_message_ids: str | None
    webserver_enabled: bool
    webserver_host: str
    webserver_port: int
    webserver_username: str | None
    webserver_password: str | None
    updater_channel: str | None
    updater_skipped_version: str | None
    userip_backup_frequency: str
    userip_backup_retention_limit: int
    userip_sync_known_alts: bool
    userip_auto_feed_from_usernames: bool
    looky_enabled: bool
    looky_game_version: str
    looky_api_key: str | None
    high_rate_monitor_mode: str
    high_rate_monitor_icon: bool
    high_rate_monitor_run_in_background: bool
    high_rate_monitor_auto_select: bool
    high_rate_monitor_spike_sound_enabled: bool
    high_rate_monitor_spike_sound_mode: str
    high_rate_monitor_spike_repeat_interval: int
    high_rate_monitor_spike_sound_preset: str
    high_rate_monitor_spike_sound_volume: int
    high_rate_monitor_spike_trigger_metric: str
    high_rate_monitor_spike_visual_alert: bool
    high_rate_monitor_auto_open_graph: bool
    solo_session_duration: int
    shortcuts_enabled: bool
    shortcut_focus_search_enabled: bool
    shortcut_focus_search: str | None
    shortcut_merge_tables_enabled: bool
    shortcut_merge_tables: str | None
    shortcut_open_settings_enabled: bool
    shortcut_open_settings: str | None
    shortcut_clear_connected_enabled: bool
    shortcut_clear_connected: str | None
    shortcut_clear_disconnected_enabled: bool
    shortcut_clear_disconnected: str | None
    toggle_capture_hotkey_enabled: bool
    toggle_capture_hotkey: str | None
    toggle_visual_notifications_hotkey_enabled: bool
    toggle_visual_notifications_hotkey: str | None
    toggle_voice_notifications_hotkey_enabled: bool
    toggle_voice_notifications_hotkey: str | None
    toggle_all_notifications_hotkey_enabled: bool
    toggle_all_notifications_hotkey: str | None
    solo_session_hotkey_enabled: bool
    solo_session_hotkey: str | None
    suspend_process_hotkey_enabled: bool
    suspend_process_hotkey: str | None
    player_resolver_hotkey_enabled: bool
    player_resolver_hotkey: str | None
    redetect_host_hotkey_enabled: bool
    redetect_host_hotkey: str | None
    looky_crawler_hotkey_enabled: bool
    looky_crawler_hotkey: str | None
    looky_rescan_hotkey_enabled: bool
    looky_rescan_hotkey: str | None
    high_rate_monitor_pps_threshold: int
    high_rate_monitor_bps_threshold: int
    high_rate_monitor_duration_threshold: int
    player_identifier_icon: bool
    player_identifier_spike_zscore: float
    player_identifier_spike_seconds: int
    player_identifier_baseline_seconds: int
    player_identifier_contamination_zscore: float
    player_identifier_contamination_seconds: int
    player_identifier_contamination_min_samples: int
    player_identifier_baseline_timeout: int
    player_identifier_session_drift_zscore: float
    gta5_relay_icon: bool
    gta5_relay_packet_threshold: int
    gta5_relay_min_pps: int
    gta5_relay_streak_duration: int
    gta5_relay_min_bandwidth_kb: int


SETTING_DEFAULTS: SettingDefaults = {
    'capture_interface_name': None,
    'capture_ip_address': None,
    'capture_mac_address': None,
    'capture_arp_spoofing': False,
    'capture_block_third_party_servers': ALL_THIRD_PARTY_SERVER_NAMES,
    'capture_feature_set': None,
    'capture_filter_process_pid': 0,
    'capture_filter_process_name': None,
    'capture_filter_process_track_by_name': True,
    'capture_overflow_timer': 3,
    'capture_ps3_name_resolver': False,
    'capture_prepend_custom_capture_filter': None,
    'capture_blocked_ips': (),
    'capture_filtered_isps': (),
    'capture_filter_block_rtcp': True,
    'capture_filter_block_ssdp': True,
    'capture_filter_block_raknet': True,
    'capture_filter_block_dtls': True,
    'capture_filter_block_uaudp': True,
    'capture_filter_block_classicstun': True,
    'capture_filter_block_llmnr': True,
    'gui_language_follow_system': True,
    'gui_language': DEFAULT_LANGUAGE,
    'gui_theme_follow_system': True,
    'gui_theme': DEFAULT_THEME_NAME,
    'gui_christmas_snowfall': DEFAULT_CHRISTMAS_SNOWFALL_MODE,
    'gui_always_on_top': False,
    'gui_remember_window_layout': False,
    'gui_servers_color_enabled': True,
    'gui_servers_color': DEFAULT_DETECTED_SERVER_COLOR,
    'gui_interface_selection_auto_connect': False,
    'gui_interface_selection_hide_inactive': True,
    'gui_interface_selection_hide_neighbours': False,
    'gui_sessions_logging': True,
    'gui_sessions_logging_delete_empty_files': False,
    'gui_sessions_logging_delete_empty_folders': False,
    'gui_reset_ports_on_rejoins': True,
    'gui_session_host_detection': True,
    'gui_session_host_icon': True,
    'gui_columns_connected_shown': (
        'Packets',
        'PPS',
        'Bandwidth',
        'BPS',
        'Hostname',
        'Ports',
        'Country',
        'Region',
        'ASN / ISP',
        'Mobile',
        'VPN',
        'Hosting',
        'Pinging',
    ),
    'gui_columns_disconnected_shown': (
        'T. Session Time',
        'Session Time',
        'Packets',
        'Bandwidth',
        'Hostname',
        'Ports',
        'Country',
        'Region',
        'ASN / ISP',
        'Mobile',
        'VPN',
        'Hosting',
        'Pinging',
    ),
    'gui_columns_datetime_show_date': False,
    'gui_columns_datetime_show_time': False,
    'gui_columns_datetime_show_elapsed_time': True,
    'gui_columns_timezone_display': 'Timezone',
    'gui_columns_geo_country_append_alpha2': True,
    'gui_columns_geo_continent_append_alpha2': True,
    'gui_columns_usernames_show_notes': True,
    'gui_connected_table_rows_per_page': 0,
    'gui_connected_table_sort_column': 'Last Rejoin',
    'gui_connected_table_sort_order': 'Descending',
    'gui_disconnected_players_enabled': True,
    'gui_disconnected_table_rows_per_page': 0,
    'gui_disconnected_table_sort_column': 'Last Seen',
    'gui_disconnected_table_sort_order': 'Ascending',
    'gui_disconnected_players_timer': 10,
    'gui_disconnected_players_limit': 500,
    'gui_ignore_screen_resolution_warning': False,
    'pinger_local': True,
    'ping_count': 4,
    'ping_interval_ms': 250,
    'ping_timeout_ms': 1000,
    'ping_payload_bytes': 32,
    'discord_presence': True,
    'discord_presence_title': 'Sniffing session traffic',
    'show_discord_popup': True,
    'discord_webhook_enabled': False,
    'discord_webhook_url': None,
    'discord_webhook_refresh_interval': 15,
    'discord_webhook_include_connected': True,
    'discord_webhook_include_disconnected': True,
    'discord_webhook_max_rows_per_table': 25,
    'discord_webhook_max_connected_players': 0,
    'discord_webhook_max_disconnected_players': 0,
    'discord_webhook_format': 'Desktop',
    'discord_webhook_columns_connected': (
        'Usernames',
        'IP Address',
        'Country',
        'Ports',
        'Packets',
        'Session Time',
        'Last Rejoin',
    ),
    'discord_webhook_columns_disconnected': (
        'Usernames',
        'IP Address',
        'Country',
        'Ports',
        'Packets',
        'Session Time',
        'Last Seen',
    ),
    'discord_webhook_message_ids': None,
    'webserver_enabled': False,
    'webserver_host': WEBSERVER_DEFAULT_HOST,
    'webserver_port': WEBSERVER_DEFAULT_PORT,
    'webserver_username': None,
    'webserver_password': None,
    'updater_channel': 'Stable',
    'updater_skipped_version': None,
    'userip_backup_frequency': 'Daily',
    'userip_backup_retention_limit': 10,
    'userip_sync_known_alts': True,
    'userip_auto_feed_from_usernames': True,
    'looky_enabled': True,
    'looky_game_version': 'Both',
    'looky_api_key': None,
    'high_rate_monitor_mode': 'Smart',
    'high_rate_monitor_icon': True,
    'high_rate_monitor_run_in_background': True,
    'high_rate_monitor_auto_select': True,
    'high_rate_monitor_spike_sound_enabled': True,
    'high_rate_monitor_spike_sound_mode': 'Repeating',
    'high_rate_monitor_spike_repeat_interval': 2,
    'high_rate_monitor_spike_sound_preset': 'Ding',
    'high_rate_monitor_spike_sound_volume': 100,
    'high_rate_monitor_spike_trigger_metric': 'Either (PPS or BPS)',
    'high_rate_monitor_spike_visual_alert': True,
    'high_rate_monitor_auto_open_graph': False,
    'solo_session_duration': 6,
    'shortcuts_enabled': True,
    'shortcut_focus_search_enabled': True,
    'shortcut_focus_search': 'Ctrl+F',
    'shortcut_merge_tables_enabled': True,
    'shortcut_merge_tables': 'Ctrl+M',
    'shortcut_open_settings_enabled': True,
    'shortcut_open_settings': 'Ctrl+,',
    'shortcut_clear_connected_enabled': True,
    'shortcut_clear_connected': None,
    'shortcut_clear_disconnected_enabled': True,
    'shortcut_clear_disconnected': None,
    'toggle_capture_hotkey_enabled': True,
    'toggle_capture_hotkey': None,
    'toggle_visual_notifications_hotkey_enabled': True,
    'toggle_visual_notifications_hotkey': None,
    'toggle_voice_notifications_hotkey_enabled': True,
    'toggle_voice_notifications_hotkey': None,
    'toggle_all_notifications_hotkey_enabled': True,
    'toggle_all_notifications_hotkey': None,
    'solo_session_hotkey_enabled': True,
    'solo_session_hotkey': None,
    'suspend_process_hotkey_enabled': True,
    'suspend_process_hotkey': None,
    'player_resolver_hotkey_enabled': True,
    'player_resolver_hotkey': None,
    'redetect_host_hotkey_enabled': True,
    'redetect_host_hotkey': None,
    'looky_crawler_hotkey_enabled': True,
    'looky_crawler_hotkey': None,
    'looky_rescan_hotkey_enabled': True,
    'looky_rescan_hotkey': None,
    'high_rate_monitor_pps_threshold': 30,
    'high_rate_monitor_bps_threshold': 5,
    'high_rate_monitor_duration_threshold': 3,
    'player_identifier_icon': True,
    'player_identifier_spike_zscore': 3.0,
    'player_identifier_spike_seconds': 3,
    'player_identifier_baseline_seconds': 10,
    'player_identifier_contamination_zscore': 10.0,
    'player_identifier_contamination_seconds': 5,
    'player_identifier_contamination_min_samples': 15,
    'player_identifier_baseline_timeout': 30,
    'player_identifier_session_drift_zscore': 6.0,
    'gta5_relay_icon': True,
    'gta5_relay_packet_threshold': 40,
    'gta5_relay_min_pps': 2,
    'gta5_relay_streak_duration': 3,
    'gta5_relay_min_bandwidth_kb': 5,
}
