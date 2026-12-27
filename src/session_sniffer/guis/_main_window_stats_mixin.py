"""Statistics windows and player-display mixin for `MainWindow`."""

import time
from typing import TYPE_CHECKING

from PySide6.QtCore import QItemSelection, QItemSelectionModel, Qt
from PySide6.QtWidgets import QMainWindow, QMenuBar

from session_sniffer.gta5.suspend_manager import GTASuspendManager
from session_sniffer.guis.live_language import add_i18n_menu_actions
from session_sniffer.guis.theming import ICONS_DIR_PATH
from session_sniffer.guis.utils import show_or_focus_window
from session_sniffer.i18n import tr
from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.player.session_host import SessionHost
from session_sniffer.rdr2.suspend_manager import RDR2SuspendManager
from session_sniffer.rendering_core.events import wake_rendering_core
from session_sniffer.rendering_core.types import (
    CaptureStats,
    PaginationState,
    PlayerFilterState,
    SearchState,
    SessionFilterState,
    TableMergeState,
)
from session_sniffer.settings import Settings
lazy from session_sniffer.guis.capture_statistics_window import CaptureStatisticsWindow
lazy from session_sniffer.guis.country_breakdown import CountryBreakdownWindow
lazy from session_sniffer.guis.packets_latency_graph import PacketsLatencyGraphWindow
lazy from session_sniffer.guis.player_leaderboard import PlayerLeaderboardWindow
lazy from session_sniffer.guis.port_heatmap import PortHeatmapWindow
lazy from session_sniffer.guis.reconnect_frequency import ReconnectFrequencyWindow
lazy from session_sniffer.guis.session_bps_graph import SessionBpsGraphWindow
lazy from session_sniffer.guis.session_duration import SessionDurationWindow
lazy from session_sniffer.guis.session_pps_graph import SessionPpsGraphWindow
lazy from session_sniffer.guis.session_rate_graph import SessionRateGraphWindow
lazy from session_sniffer.guis.session_timeline import SessionTimelineWindow

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from PySide6.QtGui import QAction
    from PySide6.QtWidgets import QMenu

    from session_sniffer.capture.packet_capture import CaptureHolder
    from session_sniffer.guis._filter_sidebar import PlayerFilterSidebar
    from session_sniffer.guis._filter_widgets import ActiveFilterChipsBar
    from session_sniffer.guis._main_header import SessionHeader
    from session_sniffer.guis._session_table_section import SessionTableSection
    from session_sniffer.models.player import Player
    from session_sniffer.rendering_core.player_filter import PlayerFilterCriteria


class StatsMixin(QMainWindow):
    """Statistics windows and player-display mixin for `MainWindow`.

    Expects these attributes on the concrete class (set in `__init__`):
        `_connected`, `_disconnected`, `_leaderboard_window`,
        `_session_rate_graph_window`, `_session_pps_graph_window`,
        `_session_bps_graph_window`, `_packets_latency_graph_window`,
        `_country_breakdown_window`, `_reconnect_frequency_window`,
        `_session_timeline_window`, `_port_heatmap_window`,
        `_session_duration_window`, `_capture_statistics_window`
    """

    # -- Attribute stubs for type checkers --
    _connected: SessionTableSection
    _disconnected: SessionTableSection
    _filter_sidebar: PlayerFilterSidebar
    _active_filter_bar: ActiveFilterChipsBar
    _header: SessionHeader
    capture: CaptureHolder
    _leaderboard_window: PlayerLeaderboardWindow | None
    _session_rate_graph_window: SessionRateGraphWindow | None
    _session_pps_graph_window: SessionPpsGraphWindow | None
    _session_bps_graph_window: SessionBpsGraphWindow | None
    _packets_latency_graph_window: PacketsLatencyGraphWindow | None
    _country_breakdown_window: CountryBreakdownWindow | None
    _reconnect_frequency_window: ReconnectFrequencyWindow | None
    _session_timeline_window: SessionTimelineWindow | None
    _port_heatmap_window: PortHeatmapWindow | None
    _session_duration_window: SessionDurationWindow | None
    _capture_statistics_window: CaptureStatisticsWindow | None
    _statistics_menu: QMenu
    _statistics_menu_actions: list[tuple[QAction, str, str]]

    if TYPE_CHECKING:

        def _bump_min_accepted_snapshot_version(self) -> None: ...
        def _sync_game_process_button(self) -> None: ...
        def _update_current_session_menu(self) -> None: ...
        def _update_session_history_menu(self) -> None: ...

        def recalculate_capture_stats(self) -> None:
            """Recalculate capture statistics across connected and disconnected tables."""

    def _select_connected_ips(self, ip_addresses: list[str]) -> None:
        """Select and scroll to player rows by IP in the connected table."""
        selection = QItemSelection()
        first_index = None
        for ip in ip_addresses:
            row = self._connected.table_model.get_row_index_by_ip(ip)
            if row is None:
                continue
            top_left = self._connected.table_model.index(row, 0)
            bottom_right = self._connected.table_model.index(row, self._connected.table_model.columnCount() - 1)
            selection.select(top_left, bottom_right)
            if first_index is None:
                first_index = top_left
        if first_index is None:
            return
        if not self._connected.is_expanded:
            self._connected.expand()
        self._connected.table_view.selectionModel().select(selection, QItemSelectionModel.SelectionFlag.ClearAndSelect)
        self._connected.table_view.scrollTo(first_index)

    def _deselect_connected_ips(self, ip_addresses: list[str] | None = None) -> None:
        """Deselect player rows by IP in the connected table, or clear selection if None or empty."""
        if ip_addresses is None or not ip_addresses:
            self._connected.table_view.selectionModel().clearSelection()
            return
        selection = QItemSelection()
        for ip in ip_addresses:
            row = self._connected.table_model.get_row_index_by_ip(ip)
            if row is None:
                continue
            top_left = self._connected.table_model.index(row, 0)
            bottom_right = self._connected.table_model.index(row, self._connected.table_model.columnCount() - 1)
            selection.select(top_left, bottom_right)
        if not selection.isEmpty():
            self._connected.table_view.selectionModel().select(selection, QItemSelectionModel.SelectionFlag.Deselect)

    def _select_ips(self, ip_addresses: list[str]) -> None:
        """Select and scroll to player rows by IP, checking connected first then disconnected."""
        selected_session = SessionFilterState.get_selected_session()
        is_past_session = 0 < selected_session < SessionTracker.get_current_session_id()
        is_merged = TableMergeState.is_merged() and not is_past_session
        connected_selection = QItemSelection()
        disconnected_selection = QItemSelection()
        connected_first_index = None
        disconnected_first_index = None
        for ip in ip_addresses:
            row = None if is_past_session else self._connected.table_model.get_row_index_by_ip(ip)
            if row is not None:
                top_left = self._connected.table_model.index(row, 0)
                bottom_right = self._connected.table_model.index(row, self._connected.table_model.columnCount() - 1)
                connected_selection.select(top_left, bottom_right)
                if connected_first_index is None:
                    connected_first_index = top_left
            elif not is_merged:
                row = self._disconnected.table_model.get_row_index_by_ip(ip)
                if row is not None:
                    top_left = self._disconnected.table_model.index(row, 0)
                    bottom_right = self._disconnected.table_model.index(row, self._disconnected.table_model.columnCount() - 1)
                    disconnected_selection.select(top_left, bottom_right)
                    if disconnected_first_index is None:
                        disconnected_first_index = top_left
        if connected_first_index is not None:
            if not self._connected.is_expanded:
                self._connected.expand()
            self._connected.table_view.selectionModel().select(connected_selection, QItemSelectionModel.SelectionFlag.ClearAndSelect)
            self._connected.table_view.scrollTo(connected_first_index)
        if disconnected_first_index is not None:
            if not self._disconnected.is_expanded:
                self._disconnected.expand()
            self._disconnected.table_view.selectionModel().select(disconnected_selection, QItemSelectionModel.SelectionFlag.ClearAndSelect)
            self._disconnected.table_view.scrollTo(disconnected_first_index)

    def _open_player_leaderboard(self) -> None:
        """Open the Most Seen Players leaderboard, or focus the existing one."""
        show_or_focus_window(self, '_leaderboard_window', PlayerLeaderboardWindow, show_fn=lambda window: window.load_and_show())

    def reset_session_graph(self) -> None:
        """Reset graph history for all open statistics windows (called on capture restart)."""
        if self._session_rate_graph_window is not None:
            self._session_rate_graph_window.reset()
        if self._session_pps_graph_window is not None:
            self._session_pps_graph_window.reset()
        if self._session_bps_graph_window is not None:
            self._session_bps_graph_window.reset()
        if self._packets_latency_graph_window is not None:
            self._packets_latency_graph_window.reset()
        if self._capture_statistics_window is not None:
            self._capture_statistics_window.reset()

    def _open_session_rate_graph(self) -> None:
        """Open or focus the session-wide rate graph window."""
        show_or_focus_window(self, '_session_rate_graph_window', SessionRateGraphWindow)

    def _tick_stats(self) -> None:
        """Tick all open statistics windows with the latest data."""
        uptime = max(0, int(time.monotonic() - CaptureStats.capture_started_at)) if self.capture.is_running() and CaptureStats.capture_started_at > 0 else 0
        self._header.update_stats(uptime_seconds=uptime, total_packets=CaptureStats.total_packets_captured)

        CaptureStats.capture_health_samples.append(
            (
                CaptureStats.global_avg_latency_ms,
                CaptureStats.global_pps_rate,
                CaptureStats.global_bps_rate,
            ),
        )
        if self._session_rate_graph_window is not None and self._session_rate_graph_window.isVisible():
            self._session_rate_graph_window.update_rates(
                pps=CaptureStats.global_pps_rate,
                bps=CaptureStats.global_bps_rate,
            )
        if self._session_pps_graph_window is not None and self._session_pps_graph_window.isVisible():
            self._session_pps_graph_window.update_pps(CaptureStats.global_pps_rate)
        if self._session_bps_graph_window is not None and self._session_bps_graph_window.isVisible():
            self._session_bps_graph_window.update_bps(CaptureStats.global_bps_rate)
        if self._packets_latency_graph_window is not None and self._packets_latency_graph_window.isVisible():
            self._packets_latency_graph_window.update_latency(CaptureStats.global_avg_latency_ms)
        self._refresh_stat_breakdown_windows()
        if self._filter_sidebar.isVisible():
            self._filter_sidebar.refresh_dynamic_facets()

        # Sync game process control state every tick
        if Settings.is_rockstar_feature_set():
            self._sync_game_process_button()

    def _refresh_stat_breakdown_windows(self) -> None:
        """Refresh all visible statistics breakdown windows."""
        if self._country_breakdown_window is not None and self._country_breakdown_window.isVisible():
            self._country_breakdown_window.refresh()
        if self._reconnect_frequency_window is not None and self._reconnect_frequency_window.isVisible():
            self._reconnect_frequency_window.refresh()
        if self._session_timeline_window is not None and self._session_timeline_window.isVisible():
            self._session_timeline_window.refresh()
        if self._port_heatmap_window is not None and self._port_heatmap_window.isVisible():
            self._port_heatmap_window.refresh()
        if self._session_duration_window is not None and self._session_duration_window.isVisible():
            self._session_duration_window.refresh()

    def _open_session_pps_graph(self) -> None:
        """Open or focus the session-wide PPS graph window."""
        show_or_focus_window(self, '_session_pps_graph_window', SessionPpsGraphWindow)

    def _open_session_bps_graph(self) -> None:
        """Open or focus the session-wide BPS graph window."""
        show_or_focus_window(self, '_session_bps_graph_window', SessionBpsGraphWindow)

    def _open_packets_latency_graph(self) -> None:
        """Open or focus the packets latency graph window."""
        show_or_focus_window(self, '_packets_latency_graph_window', PacketsLatencyGraphWindow)

    def _open_country_breakdown(self) -> None:
        """Open or focus the country breakdown window."""
        window = show_or_focus_window(self, '_country_breakdown_window', lambda: CountryBreakdownWindow(always_on_top=True))
        window.refresh()

    def _open_reconnect_frequency(self) -> None:
        """Open or focus the reconnect frequency window."""
        window = show_or_focus_window(self, '_reconnect_frequency_window', lambda: ReconnectFrequencyWindow(always_on_top=True))
        window.refresh()

    def _open_session_timeline(self) -> None:
        """Open or focus the session timeline window."""
        window = show_or_focus_window(self, '_session_timeline_window', lambda: SessionTimelineWindow(always_on_top=True))
        window.refresh()

    def _open_port_heatmap(self) -> None:
        """Open or focus the port heatmap window."""
        window = show_or_focus_window(self, '_port_heatmap_window', lambda: PortHeatmapWindow(always_on_top=True))
        window.refresh()

    def _open_session_duration(self) -> None:
        """Open or focus the session duration window."""
        window = show_or_focus_window(self, '_session_duration_window', lambda: SessionDurationWindow(always_on_top=True))
        window.refresh()

    def _open_capture_health(self) -> None:
        """Open or focus the capture statistics window."""

        def _factory() -> CaptureStatisticsWindow:
            window = CaptureStatisticsWindow()
            window.open_session_pps_graph_requested.connect(self._open_session_pps_graph)
            window.open_session_bps_graph_requested.connect(self._open_session_bps_graph)
            window.open_packets_latency_graph_requested.connect(self._open_packets_latency_graph)
            return window

        window = show_or_focus_window(self, '_capture_statistics_window', _factory)
        window.refresh()

    def _build_statistics_menu(self, menu_bar: QMenuBar) -> None:
        """Build the Statistics menu and attach all graph and breakdown actions."""
        statistics_menu = menu_bar.addMenu(tr('Statistics'))
        if not statistics_menu:
            message = 'Failed to create Statistics menu'
            raise RuntimeError(message)
        statistics_menu.setToolTipsVisible(True)
        self._statistics_menu = statistics_menu
        self._statistics_menu_actions = []

        menu_specs: list[tuple[str, str, str, Callable[[], None]] | None] = [
            ('chart-line.svg', 'Capture Statistics', 'Capture restart count and packet latency statistics', self._open_capture_health),
            ('gauge.svg', 'Session Rate Graph', 'Live PPS and BPS graphs for the whole session', self._open_session_rate_graph),
            None,
            ('calendar-days.svg', 'Session Timeline', 'Gantt chart showing when each player was present', self._open_session_timeline),
            None,
            ('globe.svg', 'Country Breakdown', 'Rank players by country of origin', self._open_country_breakdown),
            ('activity.svg', 'Reconnect Frequency', 'List players sorted by reconnect count', self._open_reconnect_frequency),
            ('timer.svg', 'Session Duration', 'Disconnected players ranked by their session duration', self._open_session_duration),
            ('chart-scatter.svg', 'Port Heatmap', 'Rank observed ports by frequency across all players', self._open_port_heatmap),
        ]
        add_i18n_menu_actions(self, statistics_menu, ICONS_DIR_PATH, menu_specs, self._statistics_menu_actions)

    def _refresh_statistics_menu_language_texts(self) -> None:
        """Re-translate the Statistics menu title and actions on language change."""
        self._statistics_menu.setTitle(tr('Statistics'))
        for action, text_key, tooltip_key in self._statistics_menu_actions:
            action.setText(tr(text_key))
            action.setToolTip(tr(tooltip_key))

    def remove_player_from_connected(self, ip: str) -> None:
        """Remove a single player from connected table and registry by IP address."""
        removed_player: Player | None = PlayersRegistry.remove_connected_player(ip)
        if removed_player is None:
            if TableMergeState.is_merged():
                self.remove_player_from_disconnected(ip)
            return

        SessionHost.players_pending_for_disconnection = [player for player in SessionHost.players_pending_for_disconnection if player.ip != ip]
        if 0 < removed_player.session_id < SessionTracker.get_current_session_id() and SessionTracker.remove_session_player(removed_player.session_id, ip):
            self._prune_empty_past_sessions((removed_player.session_id,))

        self._connected.table_model.remove_player_by_ip(ip)
        self._refresh_session_gui_state()
        self._cleanup_removed_player_ips({ip})

    def _cleanup_removed_player_ips(
        self,
        removed_ips: set[str],
        *,
        remove_from_connected: bool = False,
        remove_from_disconnected: bool = False,
    ) -> None:
        """Clean pending disconnections, table rows, suspend reasons, and stats for removed IPs."""
        if not removed_ips:
            return
        SessionHost.players_pending_for_disconnection = [
            player for player in SessionHost.players_pending_for_disconnection if player.ip not in removed_ips
        ]
        for ip in removed_ips:
            if remove_from_connected:
                self._connected.table_model.remove_player_by_ip(ip)
            if remove_from_disconnected:
                self._disconnected.table_model.remove_player_by_ip(ip)
            GTASuspendManager.release_reasons_for_ip(ip)
            RDR2SuspendManager.release_reasons_for_ip(ip)
        self.recalculate_capture_stats()

    def _refresh_session_gui_state(self) -> None:
        """Wake rendering and synchronize session filter and menus."""
        self._bump_min_accepted_snapshot_version()
        SessionFilterState.bump_version()
        wake_rendering_core()
        self._update_current_session_menu()
        self._update_session_history_menu()
        self._disconnected.sync_session_filter()

    def _prune_empty_past_sessions(self, session_ids: Iterable[int]) -> None:
        """Prune or collapse empty past sessions and synchronize host history and session filter."""
        for past_session_id in sorted(session_ids):
            pruned_sid = SessionTracker.prune_empty_past_session(past_session_id)
            if pruned_sid is not None:
                SessionHost.prune_history_for_session(pruned_sid)
                if SessionFilterState.get_selected_session() in (past_session_id, pruned_sid):
                    self._disconnected.set_selected_session_filter(SessionFilterState.FILTER_ALL)

    def remove_player_from_disconnected(self, ip: str, *, all_sessions: bool = False) -> None:
        """Remove a single player from disconnected table and registry by IP address."""
        selected_session = SessionFilterState.get_selected_session()
        current_session_id = SessionTracker.get_current_session_id()
        if not all_sessions and 0 < selected_session < current_session_id:
            removed_snapshot = SessionTracker.remove_session_player(selected_session, ip)
            live_player = PlayersRegistry.get_player_by_ip(ip)
            removed_live: Player | None = None
            if live_player is not None and live_player.session_id == selected_session:
                removed_live = (
                    PlayersRegistry.remove_connected_player(ip)
                    if PlayersRegistry.is_player_connected(live_player)
                    else PlayersRegistry.remove_disconnected_player(ip)
                )
            if removed_snapshot or removed_live is not None:
                self._prune_empty_past_sessions((selected_session,))
                self._disconnected.table_model.remove_player_by_ip(ip)
                self._refresh_session_gui_state()
            if removed_live is not None:
                self._cleanup_removed_player_ips({ip}, remove_from_connected=True)
            return

        removed_player: Player | None = PlayersRegistry.remove_disconnected_player(ip)
        if removed_player is None:
            live_player = PlayersRegistry.get_player_by_ip(ip)
            if live_player is not None and (all_sessions or live_player.session_id < current_session_id):
                removed_player = PlayersRegistry.remove_connected_player(ip)
        removed_snapshot = False
        affected_past_sessions: set[int] = set()
        if removed_player is not None and 0 < removed_player.session_id < current_session_id:
            affected_past_sessions.add(removed_player.session_id)
            if SessionTracker.remove_session_player(removed_player.session_id, ip):
                removed_snapshot = True
        if all_sessions or selected_session == SessionFilterState.FILTER_ALL:
            for session_id in SessionTracker.get_all_session_ids():
                if (
                    session_id < current_session_id
                    and (removed_player is None or session_id != removed_player.session_id)
                    and SessionTracker.remove_session_player(session_id, ip)
                ):
                    removed_snapshot = True
                    affected_past_sessions.add(session_id)

        if removed_player is None and not removed_snapshot:
            return

        self._prune_empty_past_sessions(affected_past_sessions)

        self._disconnected.table_model.remove_player_by_ip(ip)
        if removed_player is not None or TableMergeState.is_merged():
            self._connected.table_model.remove_player_by_ip(ip)
        self._refresh_session_gui_state()
        if removed_player is not None:
            self._cleanup_removed_player_ips({ip})

    def _on_global_search_changed(self, text: str, column_name: str) -> None:
        """Update global search state across connected and disconnected tables."""
        SearchState.set_search(text, column_name)
        PaginationState.set_connected_page(1)
        PaginationState.set_disconnected_page(1)
        self._connected.table_view.viewport().update()
        self._disconnected.table_view.viewport().update()

    def _on_filter_panel_toggled(self) -> None:
        """Show or hide the filter sidebar in response to the header toggle button."""
        self._toggle_filter_sidebar(visible=self._header.filter_button.isChecked())

    def _close_filter_sidebar(self) -> None:
        """Hide the filter sidebar when requested by its header close button."""
        self._toggle_filter_sidebar(visible=False)

    def _toggle_filter_sidebar(self, *, visible: bool) -> None:
        """Show or hide the collapsible Amazon-style filter sidebar."""
        if not visible:
            self._filter_sidebar.set_session_pick_mode(active=False)
        self._filter_sidebar.setVisible(visible)
        if visible:
            self._filter_sidebar.refresh_dynamic_facets(force=True)
        self._sync_filter_ui_state()

    def _on_session_pick_mode_changed(self) -> None:
        """Arm or disarm table click-to-pick session mode across both tables."""
        active = self._filter_sidebar.is_session_pick_mode_active()
        for table_view in (self._connected.table_view, self._disconnected.table_view):
            table_view.session_pick_active = active
            if active:
                table_view.viewport().setCursor(Qt.CursorShape.CrossCursor)
            else:
                table_view.viewport().unsetCursor()

    def _on_table_session_picked(self, session_id: int | None) -> None:
        """Apply the picked player row's session filter and exit table pick mode."""
        self._filter_sidebar.set_session_pick_mode(active=False)
        if session_id is None:
            return
        target = SessionFilterState.FILTER_CURRENT if session_id == SessionTracker.get_current_session_id() else session_id
        self._disconnected.set_selected_session_filter(target)

    def _on_player_filter_changed(self, criteria: PlayerFilterCriteria) -> None:
        """Apply updated faceted player filter criteria and reset table pagination."""
        PlayerFilterState.set_criteria(criteria)
        PaginationState.set_connected_page(1)
        PaginationState.set_disconnected_page(1)
        self._sync_filter_ui_state()
        self._connected.table_view.viewport().update()
        self._disconnected.table_view.viewport().update()

    def _on_remove_single_filter(self, filter_key: str) -> None:
        """Remove a single active filter chip by its key."""
        self._filter_sidebar.clear_filter_key(filter_key)

    def _on_clear_all_filters(self) -> None:
        """Reset all active player filters and session filter."""
        self._filter_sidebar.reset_all_filters(reset_session=True)

    def _sync_filter_ui_state(self) -> None:
        """Synchronize header filter button badge, sidebar indicators, and active chips bar."""
        selected_session = SessionFilterState.get_selected_session()
        criteria = PlayerFilterState.get_criteria()
        active_count = criteria.active_count(session_filter_active=selected_session != SessionFilterState.FILTER_ALL)
        self._header.set_filter_button_state(panel_open=self._filter_sidebar.isVisible(), active_count=active_count)
        self._filter_sidebar.update_status_indicators(selected_session)
        self._active_filter_bar.set_chips(self._filter_sidebar.active_chip_specs(selected_session))
