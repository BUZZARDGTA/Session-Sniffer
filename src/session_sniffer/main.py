"""Session Sniffer application entry point and main GUI/capture orchestration."""

import atexit
import functools
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from threading import Event, Thread
from typing import TYPE_CHECKING

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QMessageBox

from session_sniffer import msgbox
from session_sniffer.background.cores import (
    enqueue_player_for_resolution,
    ensure_looky_core_running,
    hostname_core,
    iplookup_core,
    pinger_core,
    wake_all_player_cores,
    wake_looky_core,
)
from session_sniffer.background.events import gui_closed__event
from session_sniffer.background.tasks import (
    handle_detection_notification,
    monitor_gta5_relay_task,
    player_rates_core,
    spawn_connected_userip_detection,
    submit_global_detections_check,
)
from session_sniffer.capture.interface_setup import (
    get_filtered_capture_interfaces,
    populate_network_interfaces_info,
    prepare_capture_start,
    sync_recovered_adapter_identity,
    try_recover_lost_adapter,
)
from session_sniffer.capture.packet_capture import CaptureConfig, CaptureHolder, Packet, PacketCapture
from session_sniffer.capture.process_monitor import ensure_process_monitor_running
from session_sniffer.capture.utils.npcap_checker import ensure_npcap_installed, is_npcap_adapter_bound, reset_npcap_binding_repair_attempts
from session_sniffer.constants.local import (
    APP_DIR_LOCAL,
    APP_DIR_ROAMING,
    COMBO_RULES_PATH,
    DETECTIONS_JSON_PATH,
    SCRIPT_DIR,
    SESSIONS_LOGGING_DIR_PATH,
    SETTINGS_PATH,
    USER_SCRIPTS_DIR_PATH,
)
from session_sniffer.constants.standalone import TITLE
from session_sniffer.constants.standard import LOCAL_TZ
from session_sniffer.core import install_exception_handlers
from session_sniffer.ctypes_console import hide_console_window
from session_sniffer.error_messages import format_capture_interrupted_message, format_npcap_adapter_binding_disabled_message, format_outdated_packages_message
from session_sniffer.exceptions import UnsupportedPlatformError
from session_sniffer.guis._crashing_qthread import CrashingQThread
from session_sniffer.guis.app import app, focus_active_application_window
from session_sniffer.guis.exceptions import UnsupportedScreenResolutionError
from session_sniffer.guis.live_language import install_system_language_watcher
from session_sniffer.guis.live_theme import install_system_theme_watcher
from session_sniffer.guis.splash_screen import SplashScreen
from session_sniffer.guis.theme import get_stylesheet
from session_sniffer.guis.theming import log_theme_startup_warnings
from session_sniffer.guis.utils import compute_ui_scale, get_screen_size, initialize_ui_scale
from session_sniffer.i18n import tr
from session_sniffer.launcher.single_instance import acquire_single_instance, register_activation_handler, release_single_instance
from session_sniffer.logging_setup import register_secret_provider, setup_logging
from session_sniffer.models.player import Player
from session_sniffer.models.player_traffic import PacketInfo
from session_sniffer.networking.adapters_info import get_adapters_info, register_adapter_change_notification
from session_sniffer.networking.interface import AllInterfaces, Interface, SelectedInterfaceRow
from session_sniffer.networking.ip_range import check_ip_against_ranges
from session_sniffer.networking.manuf_lookup import MacLookup
from session_sniffer.networking.ps3_resolver import extract_ps3_username
from session_sniffer.networking.reverse_dns import reset_resolver_cache
from session_sniffer.networking.third_party_servers import is_gta5_relay_ip
from session_sniffer.player.combo_rules import ComboRulesManager
from session_sniffer.player.detections import GUIDetectionSettings
from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.player.userip import UserIPDatabases, gui_dispatcher
from session_sniffer.rendering_core.events import wake_rendering_core
from session_sniffer.rendering_core.renderer import SESSIONS_LOGGING_PATH, rendering_core
from session_sniffer.rendering_core.types import CaptureState, CaptureStats, GeoIP2Readers, GUIRenderingState
from session_sniffer.settings import Settings
from session_sniffer.utils import cleanup_session_logs, ensure_app_dir_ownership, is_pyinstaller_compiled
lazy from session_sniffer.capture.arp_spoofing import ArpSpoofingController
lazy from session_sniffer.capture.filters import build_capture_filters
lazy from session_sniffer.capture.utils.check_capture_filters import check_broadcast_multicast_support
lazy from session_sniffer.guis.interface_selection import select_interface
lazy from session_sniffer.guis.interface_selection_dialog import InterfaceSelectionDialog
lazy from session_sniffer.guis.loading_overlay import loading_overlay_scope, run_with_active_loading
lazy from session_sniffer.guis.main_window import MainWindow
lazy from session_sniffer.guis.relay_conflict import prompt_to_disable_gta5_relay_if_filtered
lazy from session_sniffer.launcher.cache_preloader import preload_application_caches, warm_table_gui_assets
lazy from session_sniffer.launcher.package_checker import check_packages_version, get_dependencies_from_pyproject
lazy from session_sniffer.launcher.smoke_test import run_smoke_test
lazy from session_sniffer.networking.geolite2.service import update_and_initialize_geolite2_readers
lazy from session_sniffer.player.userip_backup import run_userip_backup_async
lazy from session_sniffer.updater import UpdateCheckOutcome, check_for_updates
lazy from session_sniffer.webserver import WebServer, start_webserver_from_settings

if TYPE_CHECKING:
    from collections.abc import Callable

setup_logging(console_level=logging.INFO)
if '--smoke-test' not in sys.argv[1:]:
    install_exception_handlers()
logger = logging.getLogger(__name__)

USER_SCRIPTS_DIR_PATH.mkdir(parents=True, exist_ok=True)
ensure_app_dir_ownership(USER_SCRIPTS_DIR_PATH)


_MAX_ADAPTER_LOST_RECOVERY_ATTEMPTS = 60


def _on_process_exit() -> None:
    logger.info('Application process exit hook executed (atexit)')
    release_single_instance()
    ensure_app_dir_ownership(APP_DIR_LOCAL)
    ensure_app_dir_ownership(APP_DIR_ROAMING)


def main() -> None:
    """Run environment checks, initialize dependencies, and start the GUI."""
    atexit.register(_on_process_exit)
    log_theme_startup_warnings()

    if '--smoke-test' in sys.argv[1:]:
        run_smoke_test(sys.argv[1:])
        return

    if not acquire_single_instance():
        sys.exit(0)

    if is_pyinstaller_compiled():
        old_exe = Path(sys.executable).with_name(f'{Path(sys.executable).name}.old')
        if old_exe.is_file():
            try:
                old_exe.unlink()
            except OSError as e:
                logger.debug('Failed to remove old executable %s: %s', old_exe, e)

    hide_console_window()

    os.chdir(SCRIPT_DIR)

    if sys.platform not in ('win32', 'linux', 'darwin'):
        raise UnsupportedPlatformError(sys.platform)

    Settings.load_from_settings_file(SETTINGS_PATH)
    install_system_language_watcher()

    try:
        screen_size = get_screen_size()
    except UnsupportedScreenResolutionError as e:
        logger.warning('Unsupported screen resolution: %s', e)
        prompt_text = e.msgbox_text + '\n\n' + tr('Do you want to ignore this warning and continue anyway?')
        response = msgbox.show(
            title=tr('Unsupported Screen Resolution'),
            text=prompt_text,
            style=msgbox.Style.MB_YESNO | msgbox.Style.MB_ICONWARNING | msgbox.Style.MB_TOPMOST,
        )
        if response == msgbox.ReturnValues.IDYES:
            Settings.gui_ignore_screen_resolution_warning = True
            Settings.rewrite_settings_file()
            screen_size = get_screen_size()
        else:
            sys.exit(1)

    initialize_ui_scale(screen_size)
    app.setStyle('Fusion')
    app.setStyleSheet(get_stylesheet(compute_ui_scale(screen_size)))
    install_system_theme_watcher()

    splash = SplashScreen()
    splash.show()
    # Own splash msgboxes so they appear above it without being globally topmost
    msgbox.set_owner_hwnd(splash.winId())
    register_activation_handler(lambda: gui_dispatcher.invoke(focus_active_application_window))

    if not is_pyinstaller_compiled():
        splash.update_status(tr('Checking Python package versions'))
        dependencies = get_dependencies_from_pyproject()
        outdated_packages = check_packages_version(dependencies)
        if outdated_packages:
            msgbox_message = format_outdated_packages_message(
                app_title=TITLE,
                outdated_packages=outdated_packages,
            )

            msgbox_style = msgbox.Style.MB_YESNO | msgbox.Style.MB_ICONEXCLAMATION | msgbox.Style.MB_SETFOREGROUND
            msgbox_title = TITLE
            errorlevel = msgbox.show(msgbox_title, msgbox_message, msgbox_style)
            if errorlevel != msgbox.ReturnValues.IDYES:
                sys.exit(0)

    splash.update_status(tr('Applying custom settings from settings.json'))
    register_secret_provider(lambda: Settings.discord_webhook_url)
    register_secret_provider(lambda: Settings.looky_api_key)
    register_secret_provider(lambda: Settings.webserver_password)
    Settings.rebuild_blocked_ip_ranges()

    GUIDetectionSettings.load_from_file_or_defaults(DETECTIONS_JSON_PATH)
    ComboRulesManager.load_from_file(COMBO_RULES_PATH)

    splash.update_status(tr('Checking for updates'))
    outcome, pending_download = splash.run_with_spinner(check_for_updates, updater_channel=Settings.updater_channel)
    if outcome is UpdateCheckOutcome.ABORT:
        sys.exit(0)
    if pending_download is not None:
        splash.lower_to_back()
        pending_download()

    splash.update_status(tr('Verifying capture driver') if sys.platform != 'win32' else tr('Verifying Npcap driver'))
    splash.run_with_spinner(ensure_npcap_installed)

    preload_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix='Preload')
    geolite2_future = preload_executor.submit(
        update_and_initialize_geolite2_readers,
        progress_callback=functools.partial(splash.update_progress, target_message=tr('Initializing GeoLite2 databases')),
    )
    mac_lookup_future = preload_executor.submit(MacLookup.load)
    caches_future = preload_executor.submit(
        preload_application_caches,
        progress_callback=functools.partial(splash.update_progress, target_message=tr('Initializing caches')),
    )

    def _populate_interfaces_after_mac() -> None:
        mac_lookup_future.result()  # Vendor name lookups require MacLookup to be loaded first.
        populate_network_interfaces_info()

    network_interfaces_future = preload_executor.submit(_populate_interfaces_after_mac)

    splash.update_status(tr('Initializing GeoLite2 databases'))
    geoip2_enabled, geolite2_asn_reader, geolite2_city_reader, geolite2_country_reader = splash.run_with_spinner(geolite2_future.result)

    splash.update_status(tr('Initializing MAC lookup'))
    splash.run_with_spinner(mac_lookup_future.result)

    splash.update_status(tr('Initializing caches'))
    splash.run_with_spinner(caches_future.result)
    warm_table_gui_assets(
        progress_callback=functools.partial(splash.update_progress, target_message=tr('Initializing caches')),
    )

    if Settings.gui_sessions_logging_delete_empty_files or Settings.gui_sessions_logging_delete_empty_folders:
        splash.update_status(tr('Cleaning session logs'))
        splash.run_with_spinner(
            cleanup_session_logs,
            sessions_dir=SESSIONS_LOGGING_DIR_PATH,
            delete_empty_files=Settings.gui_sessions_logging_delete_empty_files,
            delete_empty_folders=Settings.gui_sessions_logging_delete_empty_folders,
            gui_sessions_logging=Settings.gui_sessions_logging,
            active_session_path=SESSIONS_LOGGING_PATH,
        )

    splash.update_status(tr('Network interface selection'))
    splash.run_with_spinner(network_interfaces_future.result)
    preload_executor.shutdown(wait=False)

    available_interfaces: list[Interface] = []
    capture_interfaces = splash.run_with_spinner(get_filtered_capture_interfaces)

    for device_name, friendly_name in capture_interfaces:
        interface = AllInterfaces.get_interface_by_name(friendly_name)
        if interface is None:
            continue

        interface.identity.device_name = device_name

        if (
            Settings.capture_interface_name is not None
            and interface.identity.name.casefold() == Settings.capture_interface_name.casefold()
            and interface.identity.name != Settings.capture_interface_name
        ):
            Settings.capture_interface_name = interface.identity.name
            Settings.rewrite_settings_file()

        available_interfaces.append(interface)

    msgbox.set_owner_hwnd(0)
    selected_interface = select_interface(
        available_interfaces,
        screen_size,
        before_dialog=splash.lower_to_back,
    )
    if selected_interface is None:
        gui_closed__event.set()
        sys.exit(0)

    CaptureState.apply_interface_names(
        is_neighbour=selected_interface.is_neighbour,
        name=selected_interface.name,
        ip=selected_interface.ip_address,
        interface_type=selected_interface.interface.interface_type,
    )

    splash.update_status(tr('Establishing connection'))
    need_rewrite_settings = False

    if Settings.capture_interface_name is None or selected_interface.name != Settings.capture_interface_name:
        Settings.capture_interface_name = selected_interface.name
        need_rewrite_settings = True

    if selected_interface.mac_address != Settings.capture_mac_address:
        Settings.capture_mac_address = selected_interface.mac_address
        need_rewrite_settings = True

    if selected_interface.ip_address != Settings.capture_ip_address:
        Settings.capture_ip_address = selected_interface.ip_address
        need_rewrite_settings = True

    if need_rewrite_settings:
        Settings.rewrite_settings_file()

    broadcast_support, multicast_support = splash.run_with_spinner(check_broadcast_multicast_support, selected_interface.device_name or selected_interface.name)

    capture_filter_str, display_filter_fn = build_capture_filters(
        capture_ip_address=selected_interface.ip_address,
        broadcast_support=broadcast_support,
        multicast_support=multicast_support,
    )

    splash.update_status(tr('Starting packet capture'))

    def packet_callback(packet: Packet) -> None:
        """Callback function to process each captured packet."""
        if capture_holder.is_restart_requested():
            return

        if packet.ip.src == Settings.capture_ip_address:
            target_ip = packet.ip.dst
            target_port = packet.port.dst
            local_port = packet.port.src
            sent_by_local_host = True
        elif packet.ip.dst == Settings.capture_ip_address:
            target_ip = packet.ip.src
            target_port = packet.port.src
            local_port = packet.port.dst
            sent_by_local_host = False
        else:
            return

        has_process_filter = Settings.is_process_filter_active()
        if (
            has_process_filter
            and CaptureState.is_local_capture()
            and (
                not CaptureState.target_process_running
                or local_port not in CaptureState.target_process_udp_ports
            )
        ):
            return

        if Settings.blocked_ip_ranges and check_ip_against_ranges(target_ip, Settings.blocked_ip_ranges):
            return

        packet_latency = datetime.now(tz=LOCAL_TZ) - packet.datetime
        CaptureStats.packets_latencies.append((packet.datetime, packet_latency))
        CaptureStats.total_packets_captured += 1

        is_local_capture = CaptureState.is_local_capture()
        is_gta5_packet = Settings.is_gta5_feature_set() and is_local_capture and local_port in CaptureState.gta5_udp_ports
        is_rdr2_packet = Settings.is_rdr2_feature_set() and is_local_capture and local_port in CaptureState.rdr2_udp_ports

        matched_player = PlayersRegistry.get_player_by_ip(target_ip)
        rejoined = False
        if matched_player is not None and not PlayersRegistry.is_player_connected(matched_player):
            matched_player.mark_as_rejoined(
                port=target_port, packet_datetime=packet.datetime, packet_length=packet.length,
                sent_by_local_host=sent_by_local_host, session_id=SessionTracker.get_current_session_id(),
            )
            if is_gta5_packet:
                matched_player.is_gta5_process = True
            if is_rdr2_packet:
                matched_player.is_rdr2_process = True
            if PlayersRegistry.move_player_to_connected(matched_player):
                rejoined = True
                wake_rendering_core()
                handle_detection_notification(matched_player, 'player_rejoined_session')
                enqueue_player_for_resolution(matched_player)
            else:
                matched_player = None

        if matched_player is None:
            player = Player(
                ip=target_ip,
                packet=PacketInfo(datetime=packet.datetime, length=packet.length, port=target_port, sent_by_local_host=sent_by_local_host),
                session_id=SessionTracker.get_current_session_id(),
            )
            if is_gta5_packet:
                player.is_gta5_process = True
            if is_rdr2_packet:
                player.is_rdr2_process = True
            matched_player = PlayersRegistry.add_connected_player(player)
            wake_rendering_core()
            handle_detection_notification(matched_player, 'player_joined_session')
            enqueue_player_for_resolution(matched_player)
        elif not rejoined:
            matched_player.mark_as_seen(
                port=target_port, packet_datetime=packet.datetime, packet_length=packet.length, sent_by_local_host=sent_by_local_host,
            )
            if is_gta5_packet and not matched_player.is_gta5_process:
                matched_player.is_gta5_process = True
                if not matched_player.is_third_party_server:
                    SessionTracker.record_session_player_activity(
                        matched_player.session_id,
                        matched_player.datetime.last_rejoin,
                        fallback_timestamp=packet.datetime,
                    )
                enqueue_player_for_resolution(matched_player)
            if is_rdr2_packet and not matched_player.is_rdr2_process:
                matched_player.is_rdr2_process = True
                if not matched_player.is_third_party_server:
                    SessionTracker.record_session_player_activity(
                        matched_player.session_id,
                        matched_player.datetime.last_rejoin,
                        fallback_timestamp=packet.datetime,
                    )
                enqueue_player_for_resolution(matched_player)

        if (
            matched_player.ps3_username is None
            and packet.payload is not None
            and bool(resolved_ps3_username := extract_ps3_username(packet.payload, sent_by_local_host=sent_by_local_host))
        ):
            matched_player.ps3_username = resolved_ps3_username
            if matched_player.userip is not None:
                matched_player.userip = UserIPDatabases.resolve_userip_for_player(matched_player)

        if not matched_player.detection_checked:
            matched_player.detection_checked = True
            submit_global_detections_check(matched_player)

        if not matched_player.relay_monitor_started and Settings.is_gta5_feature_set() and (matched_player.is_gta5_process or not is_local_capture):
            matched_player.relay_monitor_started = True
            if is_gta5_relay_ip(matched_player.ip):
                Thread(target=monitor_gta5_relay_task, name=f'GTA5RelayMonitor-{matched_player.ip}', args=(matched_player,), daemon=True).start()

        if (not matched_player.userip_detection or not matched_player.userip_detection.as_processed_task) and UserIPDatabases.is_known_ip(matched_player.ip):
            resolved_userip = UserIPDatabases.resolve_userip_for_player(matched_player)
            if resolved_userip is None:
                # is_known_ip() just returned True, so this should not happen; guard defensively.
                logger.warning('resolve_userip_for_player returned None immediately after is_known_ip for ip=%s — skipping UserIP task', matched_player.ip)
            else:
                spawn_connected_userip_detection(matched_player, resolved_userip, detected_at=packet.datetime)

    _adapter_lost_event = Event()

    def on_overflow_drop() -> None:
        CaptureStats.total_packets_captured += 1
        CaptureStats.packets_overflow_dropped += 1

    def on_overflow_restart(packet_latency: float, max_latency: float) -> None:
        CaptureStats.restarted_times += 1
        CaptureStats.packets_latencies.clear()
        logger.warning(
            'Packet capture buffer overflow persisted (latency=%.2fs >= %.2fs) — restarting capture handle (#%d).',
            packet_latency, max_latency, CaptureStats.restarted_times,
        )

    def _create_capture(
        iface: SelectedInterfaceRow, *, bcast: bool, mcast: bool, cap_filter: str | None, disp_filter: Callable[[Packet], bool] | None,
    ) -> PacketCapture:
        return PacketCapture(
            CaptureConfig(
                interface=iface, broadcast_support=bcast, multicast_support=mcast, capture_filter=cap_filter, display_filter_fn=disp_filter,
                include_payload=Settings.capture_ps3_name_resolver, callback=packet_callback, on_capture_lost=_adapter_lost_event.set,
                max_latency_seconds=lambda: float(Settings.capture_overflow_timer), on_overflow_drop=on_overflow_drop, on_overflow_restart=on_overflow_restart,
            ),
        )

    capture = _create_capture(selected_interface, bcast=broadcast_support, mcast=multicast_support, cap_filter=capture_filter_str, disp_filter=display_filter_fn)
    capture_holder = CaptureHolder(capture)

    splash.run_with_spinner(capture.start)
    CaptureStats.capture_started_at = time.monotonic()

    _arp_failed_event = Event()
    ArpSpoofingController.configure(capture_holder, on_failed=_arp_failed_event.set)
    if Settings.capture_arp_spoofing:
        ArpSpoofingController.start(selected_interface)

    splash.update_status(tr('Preparing GUI'))

    # Start rendering_core and player_rates_core now so they run concurrently with
    # MainWindow construction. By the time the window is built the first snapshot
    # is almost always already published, making the subsequent wait near-instant.
    player_rates_core__thread = Thread(target=player_rates_core, name='player_rates_core', daemon=True)
    player_rates_core__thread.start()

    rendering_core__thread = Thread(
        target=rendering_core,
        name='rendering_core',
        args=(
            capture_holder,
            GeoIP2Readers(
                enabled=geoip2_enabled,
                asn_reader=geolite2_asn_reader,
                city_reader=geolite2_city_reader,
                country_reader=geolite2_country_reader,
            ),
        ),
        daemon=True,
    )
    rendering_core__thread.start()

    _is_switching_interface = False
    _adapter_lost_attempts = 0

    def _switch_interface(*, initial_tab: int = 0) -> None:
        nonlocal _is_switching_interface, _adapter_lost_attempts
        active_dialog = InterfaceSelectionDialog.get_active_instance()
        if active_dialog is not None:
            if initial_tab == 1:
                active_dialog.select_hotspot_tab()
            active_dialog.raise_()
            active_dialog.activateWindow()
            return

        window.set_change_interface_button_enabled(enabled=False)

        # Build interface list from the existing registry without calling
        # refresh_available_interfaces(), which blocks the GUI thread via COM/ICS APIs.
        # The dialog's live-refresh timer handles that from within its own event loop.
        new_available_interfaces: list[Interface] = []
        for _device_name, _friendly_name in get_filtered_capture_interfaces():
            _interface = AllInterfaces.get_interface_by_name(_friendly_name)
            if _interface is None:
                continue
            _interface.identity.device_name = _device_name
            new_available_interfaces.append(_interface)

        new_interface = select_interface(new_available_interfaces, screen_size, force_dialog=True, initial_tab=initial_tab)
        if new_interface is None:
            window.set_change_interface_button_enabled(enabled=True)
            window.on_interface_switched(capture_toggle_enabled=not _adapter_lost_event.is_set())
            return

        reset_npcap_binding_repair_attempts()
        current_selected = capture_holder.config.interface
        current_adapter_guid = current_selected.interface.identity.adapter_guid
        new_adapter_guid = new_interface.interface.identity.adapter_guid

        is_same_adapter = False
        if new_interface.is_neighbour == current_selected.is_neighbour:
            if current_adapter_guid is not None and new_adapter_guid is not None:
                is_same_adapter = current_adapter_guid == new_adapter_guid and new_interface.ip_address == current_selected.ip_address
            else:
                is_same_adapter = (
                    new_interface.name == current_selected.name
                    and new_interface.ip_address == current_selected.ip_address
                    and new_interface.mac_address == current_selected.mac_address
                )

        if is_same_adapter and capture_holder.is_running():
            if Settings.capture_arp_spoofing:
                if not ArpSpoofingController.is_running():
                    ArpSpoofingController.start(new_interface)
            else:
                ArpSpoofingController.stop()
            window.set_change_interface_button_enabled(enabled=True)
            window.on_interface_switched()
            return

        _is_switching_interface = True
        try:
            window.set_interface_switching_mode(switching=True)
            # Stop ARP spoofing first: the old ARP thread must not observe the new capture starting.
            run_with_active_loading(ArpSpoofingController.stop)

            was_running = capture_holder.is_running()
            if was_running:
                run_with_active_loading(capture_holder.stop)

            # Run the filter probe off the Qt thread so the UI stays responsive.
            new_broadcast, new_multicast = run_with_active_loading(
                check_broadcast_multicast_support,
                new_interface.device_name or new_interface.name,
            )

            CaptureState.apply_interface_names(
                is_neighbour=new_interface.is_neighbour,
                name=new_interface.name,
                ip=new_interface.ip_address,
                interface_type=new_interface.interface.interface_type,
            )
            Settings.capture_interface_name = new_interface.name
            Settings.capture_mac_address = new_interface.mac_address
            Settings.capture_ip_address = new_interface.ip_address
            Settings.rewrite_settings_file()

            new_capture_filter, new_display_filter_fn = build_capture_filters(
                capture_ip_address=new_interface.ip_address,
                broadcast_support=new_broadcast,
                multicast_support=new_multicast,
            )

            reset_resolver_cache()

            if is_same_adapter:
                logger.info(
                    'Resuming capture on same interface "%s" (IP: %s) — preserving player tables.',
                    new_interface.name,
                    new_interface.ip_address,
                )
            else:
                is_same_physical_adapter = (
                    current_adapter_guid is not None and new_adapter_guid is not None and current_adapter_guid == new_adapter_guid
                ) or current_selected.name == new_interface.name
                if is_same_physical_adapter:
                    old_target = f'neighbour {current_selected.ip_address}' if current_selected.is_neighbour else f'host {current_selected.ip_address}'
                    new_target = f'neighbour {new_interface.ip_address}' if new_interface.is_neighbour else f'host {new_interface.ip_address}'
                    logger.info(
                        'Switching capture target on "%s" from %s to %s — resetting player tables.',
                        new_interface.name,
                        old_target,
                        new_target,
                    )
                else:
                    logger.info(
                        'Switching capture interface from "%s" to "%s" — resetting player tables.',
                        current_selected.name,
                        new_interface.name,
                    )
                CaptureStats.reset_on_interface_switch()
                window.reset_players_for_interface_switch()
                window.reset_session_graph()

            new_capture = _create_capture(
                new_interface,
                bcast=new_broadcast,
                mcast=new_multicast,
                cap_filter=new_capture_filter,
                disp_filter=new_display_filter_fn,
            )
            _adapter_lost_attempts = 0
            _adapter_lost_event.clear()
            _arp_failed_event.clear()
            capture_holder.set(new_capture)
            CaptureStats.capture_started_at = time.monotonic()
            run_with_active_loading(new_capture.start)
            if Settings.capture_arp_spoofing:
                run_with_active_loading(ArpSpoofingController.start, new_interface)
            window.on_interface_switched()
        finally:
            window.set_interface_switching_mode(switching=False)
            _is_switching_interface = False

    # Re-entry guard: adapter-lost and ARP-failed pollers can fire concurrently; skips the second invocation.
    _is_handling_capture_lost = False

    def _handle_capture_lost(*, stop_capture: bool, warning_message: str | None) -> None:
        """Shared handler for any event that requires stopping capture and re-selecting an interface."""
        nonlocal _is_handling_capture_lost
        if _is_handling_capture_lost:
            return
        _is_handling_capture_lost = True
        try:
            ArpSpoofingController.stop()
            if stop_capture and capture_holder.is_running():
                capture_holder.stop()
            window.on_interface_switched(capture_toggle_enabled=False)
            if InterfaceSelectionDialog.get_active_instance() is not None:
                return
            if warning_message is not None:
                QMessageBox.warning(window, tr('Capture Interrupted'), warning_message)
            _switch_interface()
        finally:
            _is_handling_capture_lost = False

    def _restart_capture_with_ip(
        new_ip: str, ipv4_addresses: list[str] | None = None, *, broadcast_support: bool | None = None, multicast_support: bool | None = None,
    ) -> None:
        """Silently restart packet capture with a specified IP address on the current interface."""
        nonlocal _adapter_lost_attempts
        # Stop ARP spoofing first: the old ARP thread must not observe the new capture starting.
        ArpSpoofingController.stop()
        if capture_holder.is_running():
            capture_holder.stop()

        effective_broadcast = capture_holder.config.broadcast_support if broadcast_support is None else broadcast_support
        effective_multicast = capture_holder.config.multicast_support if multicast_support is None else multicast_support
        new_capture_filter, new_display_filter_fn = build_capture_filters(
            capture_ip_address=new_ip, broadcast_support=effective_broadcast, multicast_support=effective_multicast,
        )

        Settings.capture_ip_address = new_ip
        Settings.rewrite_settings_file()

        resolved_ips = list(ipv4_addresses) if ipv4_addresses is not None and ipv4_addresses else [new_ip]
        new_selected_interface = SelectedInterfaceRow(
            interface=capture_holder.config.interface.interface, ip_address=new_ip, is_neighbour=capture_holder.config.interface.is_neighbour,
        )
        new_selected_interface.interface.ip_addresses = resolved_ips
        registered_interface = AllInterfaces.get_interface_by_name(new_selected_interface.name)
        if registered_interface is not None:
            registered_interface.ip_addresses = list(resolved_ips)

        CaptureState.apply_interface_names(
            is_neighbour=new_selected_interface.is_neighbour, name=new_selected_interface.name,
            ip=new_selected_interface.ip_address, interface_type=new_selected_interface.interface.interface_type,
        )
        reset_resolver_cache()

        new_capture = _create_capture(
            new_selected_interface, bcast=effective_broadcast, mcast=effective_multicast, cap_filter=new_capture_filter, disp_filter=new_display_filter_fn,
        )

        _adapter_lost_attempts = 0
        _adapter_lost_event.clear()
        _arp_failed_event.clear()
        capture_holder.set(new_capture)
        CaptureStats.capture_started_at = time.monotonic()
        new_capture.start()
        if Settings.capture_arp_spoofing:
            ArpSpoofingController.start(new_selected_interface)
        window.on_interface_switched()

    def _start_capture() -> None:
        """Validate the current adapter (repairing Npcap binding if needed) and start packet capture."""
        nonlocal _is_switching_interface, _adapter_lost_attempts
        if _is_switching_interface or _is_handling_capture_lost or capture_holder.is_running():
            return

        _adapter_lost_attempts = 0
        _adapter_lost_event.clear()
        _arp_failed_event.clear()
        current_selected = capture_holder.config.interface
        _is_switching_interface = True
        try:
            with loading_overlay_scope(window, tr('Starting Capture\u2026'), tr('Updating packet capture engine\u2026')):
                capture_config = capture_holder.config
                preparation = run_with_active_loading(
                    prepare_capture_start, current_selected, broadcast_support=capture_config.broadcast_support, multicast_support=capture_config.multicast_support,
                )
                if gui_closed__event.is_set():
                    return
                if preparation.status == 'ready':
                    matching_adapter = preparation.matching_adapter
                    probed_broadcast, probed_multicast = preparation.probed_filters if preparation.probed_filters is not None else (None, None)
                    target_ip = current_selected.ip_address
                    if not current_selected.is_neighbour and matching_adapter is not None:
                        sync_recovered_adapter_identity(current_selected, matching_adapter)
                        if target_ip not in matching_adapter.ipv4_addresses:
                            target_ip = matching_adapter.ipv4_addresses[0]
                    resolved_ipv4_addresses = list(matching_adapter.ipv4_addresses) if matching_adapter is not None else list(current_selected.interface.ip_addresses)
                    if target_ip != current_selected.ip_address or preparation.probed_filters is not None:
                        _restart_capture_with_ip(target_ip, resolved_ipv4_addresses, broadcast_support=probed_broadcast, multicast_support=probed_multicast)
                    else:
                        current_selected.interface.ip_addresses = resolved_ipv4_addresses
                        run_with_active_loading(capture_holder.start)
                        if Settings.capture_arp_spoofing and not ArpSpoofingController.is_running():
                            run_with_active_loading(ArpSpoofingController.start, current_selected)
                        window.on_interface_switched()
                    return
        finally:
            _is_switching_interface = False

        warning_message = format_capture_interrupted_message()
        if preparation.status == 'npcap_unbound':
            warning_message = format_npcap_adapter_binding_disabled_message(current_selected.name)
        _handle_capture_lost(stop_capture=False, warning_message=warning_message)

    window = MainWindow(
        screen_size, capture_holder, on_change_interface=_switch_interface,
        on_open_hotspot=lambda: _switch_interface(initial_tab=1), on_start_capture=_start_capture,
    )

    def _on_adapter_lost_poll(*, count_attempt: bool = True) -> None:
        """Poll for unexpected capture exits, attempt automatic silent recovery, or re-show the interface selection dialog."""
        nonlocal _adapter_lost_attempts

        if _is_switching_interface or _is_handling_capture_lost or gui_closed__event.is_set() or not window.isVisible():
            return

        if InterfaceSelectionDialog.get_active_instance() is not None:
            _adapter_lost_attempts = 0
            ArpSpoofingController.stop()
            if capture_holder.is_running():
                capture_holder.stop()
                window.on_interface_switched(capture_toggle_enabled=False)
            _adapter_lost_event.clear()
            return

        if not _adapter_lost_event.is_set():
            if capture_holder.is_running():
                _adapter_lost_attempts = 0
            return

        ArpSpoofingController.stop()
        if capture_holder.is_running() or not _adapter_lost_attempts:
            if capture_holder.is_running():
                capture_holder.stop()
            window.on_interface_switched(capture_toggle_enabled=False)

        current_selected = capture_holder.config.interface
        adapter_guid = current_selected.interface.identity.adapter_guid

        if sys.platform == 'win32' and adapter_guid is not None and not is_npcap_adapter_bound(adapter_guid):
            _adapter_lost_attempts = 0
            _adapter_lost_event.clear()
            _handle_capture_lost(stop_capture=False, warning_message=format_npcap_adapter_binding_disabled_message(current_selected.name))
            return

        if not current_selected.is_neighbour and adapter_guid is not None:
            if count_attempt or not _adapter_lost_attempts:
                _adapter_lost_attempts += 1
            if _adapter_lost_attempts <= _MAX_ADAPTER_LOST_RECOVERY_ATTEMPTS:
                recovered = try_recover_lost_adapter(current_selected, adapter_guid, _adapter_lost_attempts, _MAX_ADAPTER_LOST_RECOVERY_ATTEMPTS)
                if recovered is None:
                    return

                target_ip_address, recovered_ipv4s = recovered
                previous_ip_address = current_selected.ip_address
                _adapter_lost_attempts = 0
                _adapter_lost_event.clear()

                if previous_ip_address != target_ip_address:
                    logger.info('Capture interface "%s" IP changed from %s to %s — resuming capture.', current_selected.name, previous_ip_address, target_ip_address)
                else:
                    logger.info('Capture interface "%s" reconnected (IP unchanged: %s) — resuming capture.', current_selected.name, target_ip_address)
                _restart_capture_with_ip(target_ip_address, recovered_ipv4s)
                return

        _adapter_lost_attempts = 0
        _adapter_lost_event.clear()
        _handle_capture_lost(stop_capture=False, warning_message=format_capture_interrupted_message())

    def _on_os_adapter_change() -> None:
        """Handle OS kernel notifications when an adapter's IPv4 address or operational status changes."""
        if (
            _is_switching_interface or _is_handling_capture_lost or gui_closed__event.is_set()
            or not window.isVisible() or InterfaceSelectionDialog.get_active_instance() is not None
        ):
            return
        if _adapter_lost_event.is_set():
            _on_adapter_lost_poll(count_attempt=False)
            return
        if not capture_holder.is_running():
            return
        current_selected = capture_holder.config.interface
        adapter_guid = current_selected.interface.identity.adapter_guid
        if current_selected.is_neighbour or adapter_guid is None:
            return
        matching_adapter = next((adapter for adapter in get_adapters_info() if adapter.identity.adapter_guid == adapter_guid), None)
        if _adapter_lost_event.is_set():
            _on_adapter_lost_poll(count_attempt=False)
            return
        if matching_adapter is None or matching_adapter.status.operational_status != 1 or not matching_adapter.ipv4_addresses:
            logger.info('Capture interface "%s" went down or lost IPv4 assignment — pausing capture for recovery.', current_selected.name)
            ArpSpoofingController.stop()
            capture_holder.stop()
            window.on_interface_switched(capture_toggle_enabled=False)
            _adapter_lost_event.set()
        elif current_selected.ip_address not in matching_adapter.ipv4_addresses:
            sync_recovered_adapter_identity(current_selected, matching_adapter)
            new_ip_address = matching_adapter.ipv4_addresses[0]
            logger.info(
                'Capture interface "%s" IP changed from %s to %s — updating capture filter and restarting capture.',
                current_selected.name, current_selected.ip_address, new_ip_address,
            )
            _restart_capture_with_ip(new_ip_address, matching_adapter.ipv4_addresses)

    _unregister_adapter_change = register_adapter_change_notification(lambda: gui_dispatcher.invoke(_on_os_adapter_change))

    _adapter_lost_timer = QTimer()
    _adapter_lost_timer.setInterval(500)
    _adapter_lost_timer.timeout.connect(_on_adapter_lost_poll)
    _adapter_lost_timer.start()

    def _on_arp_failed_poll() -> None:
        """Poll for ARP spoofing failures and re-show the interface selection dialog."""
        if _is_switching_interface or _is_handling_capture_lost or gui_closed__event.is_set() or not window.isVisible():
            return
        if InterfaceSelectionDialog.get_active_instance() is not None:
            _arp_failed_event.clear()
            ArpSpoofingController.stop()
            if capture_holder.is_running():
                capture_holder.stop()
                window.on_interface_switched(capture_toggle_enabled=False)
            return
        if not _arp_failed_event.is_set():
            return
        _arp_failed_event.clear()
        _handle_capture_lost(stop_capture=True, warning_message=None)

    _arp_failed_timer = QTimer()
    _arp_failed_timer.setInterval(500)
    _arp_failed_timer.timeout.connect(_on_arp_failed_poll)
    _arp_failed_timer.start()

    ensure_process_monitor_running()

    splash.run_with_spinner(GUIRenderingState.wait_rendering_snapshot, last_seen_version=0)
    app.processEvents()

    splash.finish_loading()

    def _reveal_main_window() -> None:
        # Lower splash before showing main window so it can rise above it;
        # show while splash still owns the foreground to avoid activateWindow() being ignored.
        splash.lower_to_back()
        window.show()
        window.raise_()
        window.activateWindow()
        wake_rendering_core()
        QTimer.singleShot(50, splash.close_splash)

    QTimer.singleShot(100, _reveal_main_window)

    def _check_startup_relay_conflict() -> None:
        """Warn at startup when relay detection is enabled but relay IPs are being filtered out."""
        prompt_to_disable_gta5_relay_if_filtered(window, context='startup')

    QTimer.singleShot(2000, _check_startup_relay_conflict)

    if Settings.webserver_enabled:
        start_webserver_from_settings()

    hostname_core__thread = Thread(target=hostname_core, name='hostname_core', daemon=True)
    hostname_core__thread.start()

    iplookup_core__thread = Thread(target=iplookup_core, name='iplookup_core', daemon=True)
    iplookup_core__thread.start()

    pinger_core__thread = Thread(target=pinger_core, name='pinger_core', daemon=True)
    pinger_core__thread.start()

    ensure_looky_core_running()
    wake_looky_core()

    _userip_backup_timer = QTimer()
    _userip_backup_timer.setInterval(15 * 60 * 1000)
    _userip_backup_timer.timeout.connect(run_userip_backup_async)
    _userip_backup_timer.start()

    QTimer.singleShot(5000, run_userip_backup_async)

    def _show_discord_intro() -> None:
        window.show_discord_intro()

    if Settings.show_discord_popup:
        QTimer.singleShot(3000, _show_discord_intro)

    about_to_quit_executed = False

    def _on_app_about_to_quit() -> None:
        nonlocal about_to_quit_executed
        if about_to_quit_executed:
            return
        about_to_quit_executed = True
        logger.debug('_on_app_about_to_quit triggered: setting gui_closed, waking rendering state and player cores')
        _unregister_adapter_change()
        gui_closed__event.set()
        wake_rendering_core()
        GUIRenderingState.wake()
        wake_all_player_cores()
        ArpSpoofingController.stop()
        if capture_holder.is_running():
            logger.debug('Stopping packet capture during aboutToQuit')
            capture_holder.stop()
        if Settings.webserver_enabled:
            logger.debug('Stopping webserver during aboutToQuit')
            WebServer.stop_server()
        logger.debug('Stopping all active CrashingQThreads during aboutToQuit')
        CrashingQThread.stop_all_active_threads()
        logger.debug('_on_app_about_to_quit completed')

    def _on_last_window_closed() -> None:
        logger.debug('Qt lastWindowClosed signal received (quitOnLastWindowClosed=%s)', app.quitOnLastWindowClosed())

    app.lastWindowClosed.connect(_on_last_window_closed)
    app.aboutToQuit.connect(_on_app_about_to_quit)

    logger.debug('Entering Qt application event loop (app.exec())')
    exit_code = app.exec()
    logger.debug('Qt application event loop exited with code: %d', exit_code)
    _on_app_about_to_quit()
    sys.exit(exit_code)


if __name__ == '__main__':
    main()
