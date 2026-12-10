"""Session table view for connected and disconnected players tables."""

from typing import TYPE_CHECKING, override

from PySide6.QtCore import QAbstractItemModel, QEvent, QItemSelection, QItemSelectionModel, QModelIndex, QObject, QRect, QRectF, QSize, Qt, Signal
from PySide6.QtGui import (
    QFont,
    QFontMetrics,
    QHoverEvent,
    QKeyEvent,
    QMouseEvent,
    QPainter,
    QPaintEvent,
    QResizeEvent,
    QShowEvent,
)
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QHeaderView,
    QMessageBox,
    QSizePolicy,
    QTableView,
    QToolTip,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.constants.standalone import TITLE
from session_sniffer.constants.tables import (
    DEFAULT_MIN_COLUMN_WIDTH,
    SESSION_TABLE_MAX_COLUMN_WIDTHS,
    SESSION_TABLE_MIN_COLUMN_WIDTHS,
)
from session_sniffer.error_messages import ensure_instance, format_type_error
from session_sniffer.guis.delegates import ElidedTextTooltipDelegate
from session_sniffer.guis.fonts import get_ui_font
from session_sniffer.guis.live_language import CANONICAL_HEADER_ROLE, register_language_refresh
from session_sniffer.guis.table_column_resizing import TableColumnLayoutController
from session_sniffer.guis.table_model import SessionTableModel
from session_sniffer.guis.tables_context_menu_mixin import TableContextMenuMixin
from session_sniffer.guis.tables_header_menu_mixin import TableHeaderMenuMixin
from session_sniffer.guis.theming import ICONS_DIR_PATH, get_theme_generation, themed_qcolor, themed_text_qcolor
from session_sniffer.guis.utils import scale_by_ui, set_clipboard_text
from session_sniffer.i18n import tr, tr_plural
from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.rendering_core.types import PaginationState, PlayerFilterState, SearchState, SessionFilterState, SortState, TableMergeState

if TYPE_CHECKING:
    from collections.abc import Callable

    from session_sniffer.models.player import Player


class SessionTableView(TableHeaderMenuMixin, TableContextMenuMixin, QTableView):
    """Render a session table view with custom selection and tooltips."""

    session_picked = Signal(object)

    def __init__(
        self,
        model: SessionTableModel,
        sort_column: int,
        sort_order: Qt.SortOrder,
        *,
        is_connected_table: bool,
    ) -> None:
        """Initialize a session table view.

        Args:
            model: The model to display.
            sort_column: Initial column index to sort by.
            sort_order: Initial sort order.
            is_connected_table: Whether this view represents the connected table.
        """
        super().__init__()

        self.is_connected_table = is_connected_table  # Store which table type this is
        self.min_column_widths: dict[str, int] = SESSION_TABLE_MIN_COLUMN_WIDTHS
        self.max_column_widths: dict[str, int] = SESSION_TABLE_MAX_COLUMN_WIDTHS
        self.open_rate_graph_callback: Callable[[str], None] | None = None  # Optional callback to open a rate graph for an IP
        self.blacklist_high_rate_callback: Callable[[list[str]], None] | None = None  # Optional callback to blacklist IPs from High Rate Monitor
        self.unblacklist_high_rate_callback: Callable[[list[str]], None] | None = None  # Optional callback to unblacklist IPs from High Rate Monitor
        self.is_high_rate_blacklisted_callback: Callable[[str], bool] | None = None  # Optional callback to check if an IP is blacklisted in High Rate Monitor
        self.session_pick_active: bool = False  # Whether clicking a row should pick its session for the filter sidebar
        self._drag_selecting: bool = False  # Track if the mouse is being dragged with Ctrl key
        self._previous_cell: QModelIndex | None = None  # Track the previously selected cell
        self._selection_anchor: QModelIndex | None = None  # Anchor cell for Shift+Click range selection
        self._saved_anchor: tuple[str, int] | None = None  # (ip, column) anchor across model refreshes
        self._previous_sort_section_index: int | None = sort_column
        self._saved_selection: list[tuple[str, int]] = []  # (ip, column) pairs for selection preservation
        self._saved_h_scroll: int | None = None
        self._saved_v_scroll: int | None = None
        self._has_auto_sized_with_data: bool = False
        self._recalculation_payloads_remaining: int = 0
        self._showing_flag_tooltip: bool = False
        self._column_layout: TableColumnLayoutController = TableColumnLayoutController(
            self,
            min_column_widths=self.min_column_widths,
            on_after_move=self.setup_static_column_resizing,
        )
        self._empty_icon_filename = 'user-round-check.svg' if is_connected_table else 'user-round-x.svg'
        self._empty_icon_gen = get_theme_generation()
        self._empty_icon_renderer = QSvgRenderer((ICONS_DIR_PATH / self._empty_icon_filename).as_posix())

        self.setModel(model)
        self.setMouseTracking(True)  # Track mouse without clicks
        self.viewport().setMouseTracking(True)
        self.viewport().installEventFilter(self)  # Install event filter
        # Configure table view settings
        vertical_header = self.verticalHeader()
        vertical_header.setVisible(False)  # Hide row index
        vertical_header.setSectionResizeMode(QHeaderView.ResizeMode.Fixed)  # Fixed row heights for faster layout
        self.setVerticalScrollMode(QTableView.ScrollMode.ScrollPerPixel)  # Smooth pixel-based scrolling
        self.setHorizontalScrollMode(QTableView.ScrollMode.ScrollPerPixel)
        self.verticalScrollBar().valueChanged.connect(self._on_vertical_scroll_changed)
        self.setAlternatingRowColors(True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        # Force the empty "void" space to match the slate blue table background via high CSS specificity
        self.viewport().setObjectName('TableViewport')

        horizontal_header = self.horizontalHeader()
        horizontal_header.setMinimumSectionSize(scale_by_ui(DEFAULT_MIN_COLUMN_WIDTH))
        horizontal_header.setSectionsClickable(True)
        horizontal_header.sectionClicked.connect(self._on_section_clicked)
        horizontal_header.sectionResized.connect(self._column_layout.on_section_resized)
        horizontal_header.sectionMoved.connect(self._column_layout.on_section_moved)
        horizontal_header.setSectionsMovable(True)
        horizontal_header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        horizontal_header.customContextMenuRequested.connect(self._show_header_context_menu)
        self.setSelectionMode(QTableView.SelectionMode.NoSelection)
        self.setSelectionBehavior(QTableView.SelectionBehavior.SelectItems)
        self.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self.setItemDelegate(ElidedTextTooltipDelegate(self))
        self.setIconSize(QSize(16, 16))
        self.setWordWrap(False)
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)

        # Set the sort indicator for the specified column
        self.setSortingEnabled(False)
        horizontal_header.setSortIndicator(sort_column, sort_order)
        horizontal_header.setSortIndicatorShown(True)
        self._push_sort_state(reset_page=False)

        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self.show_context_menu)
        register_language_refresh(self, self._on_language_refreshed)

    def _on_language_refreshed(self) -> None:
        """Re-apply column sizing and repaint empty-state text after a language change."""
        self.setup_static_column_resizing()
        self.viewport().update()

    @override
    def setModel(self, model: QAbstractItemModel | None) -> None:
        """Override the setModel method to ensure the model is of type SessionTableModel."""
        super().setModel(ensure_instance(model, SessionTableModel))

    @override
    def model(self) -> SessionTableModel:
        """Override the model method to ensure it returns a SessionTableModel."""
        return ensure_instance(super().model(), SessionTableModel)

    @override
    def selectionModel(self) -> QItemSelectionModel:
        """Override the selectionModel method to ensure it returns a QItemSelectionModel."""
        return ensure_instance(super().selectionModel(), QItemSelectionModel)

    @override
    def viewport(self) -> QWidget:
        """Override the viewport method to ensure it returns a QWidget."""
        return ensure_instance(super().viewport(), QWidget)

    @override
    def verticalHeader(self) -> QHeaderView:
        """Override the verticalHeader method to ensure it returns a QHeaderView."""
        return ensure_instance(super().verticalHeader(), QHeaderView)

    @override
    def horizontalHeader(self) -> QHeaderView:
        """Override the horizontalHeader method to ensure it returns a QHeaderView."""
        return ensure_instance(super().horizontalHeader(), QHeaderView)

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Show country flag tooltips on hover and forward other events."""
        if not isValid(watched):
            return False
        if watched == self.viewport() and isinstance(event, QHoverEvent):
            index = self.indexAt(event.position().toPoint())  # Get hovered cell
            handled_flag = False
            if index.isValid():
                model = self.model()
                if (country_column := model.get_column_index('Country')) is not None and country_column == index.column():
                    matched_player = model.get_player_for_row(index.row())
                    if matched_player is not None and matched_player.country_flag is not None:
                        handled_flag = self._show_flag_tooltip(event, index, matched_player)
            if not handled_flag and self._showing_flag_tooltip:
                self._showing_flag_tooltip = False
                QToolTip.hideText()

        return super().eventFilter(watched, event)

    @override
    def cancel_session_pick(self) -> None:
        """Emit cancellation of click-to-pick session mode."""
        self.session_picked.emit(None)

    @override
    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Handle Escape (session pick cancel), Ctrl+A, Ctrl+C, and Disconnected Delete."""
        if event.key() == Qt.Key.Key_Escape and self.session_pick_active:
            self.cancel_session_pick()
            event.accept()
            return

        if event.modifiers() == Qt.KeyboardModifier.ControlModifier:
            if event.key() == Qt.Key.Key_A:
                self.select_all_cells()
            elif event.key() == Qt.Key.Key_C:
                self.copy_selected_cells(self.model(), self.selectionModel().selectedIndexes())
            return

        if not self.is_connected_table and event.modifiers() == Qt.KeyboardModifier.NoModifier and event.key() == Qt.Key.Key_Delete:
            self._confirm_and_remove_selected_disconnected_players()
            return

        # Fall back to default behavior
        super().keyPressEvent(event)

    def _confirm_and_remove_selected_disconnected_players(self) -> None:
        """Prompt for confirmation and remove selected player row(s) from the Disconnected table."""
        model = self.model()
        selected_rows = sorted({idx.row() for idx in self.selectionModel().selectedIndexes() if idx.isValid()})
        if not selected_rows:
            return
        ips: list[str] = []
        first_user = ''
        user_col = model.get_column_index('User')
        for row in selected_rows:
            if not 0 <= row < model.rowCount():
                continue
            ip = model.get_ip_for_row(row)
            if ip and ip not in ips:
                if not ips and user_col is not None:
                    raw_user = model.get_display_text(model.index(row, user_col))
                    first_user = raw_user.strip() if raw_user is not None and raw_user.strip() not in {'', '...', 'N/A'} else ''
                ips.append(ip)
        if not ips:
            return
        if len(ips) == 1:
            prompt = (
                tr('Remove "{user}" ({ip}) from Disconnected?', user=first_user, ip=ips[0])
                if first_user
                else tr('Remove {ip} from Disconnected?', ip=ips[0])
            )
        else:
            prompt = tr_plural(
                'Remove {count} selected player from Disconnected?',
                'Remove {count} selected players from Disconnected?',
                len(ips),
            )
        reply = QMessageBox.question(
            self.window(),
            TITLE,
            prompt,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.remove_players_by_ip_from_table(set(ips))

    @override
    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Handle mouse press events for single-cell, Ctrl toggle/drag, and Shift range selection.

        Fall back to default behavior for non-cell areas.
        """
        index = self.indexAt(event.position().toPoint())  # Determine the index of the clicked item
        if self.session_pick_active:
            if event.button() == Qt.MouseButton.LeftButton:
                if index.isValid() and (picked_player := self.model().get_player_for_row(index.row())) is not None:
                    self.session_picked.emit(max(1, picked_player.session_id))
                    event.accept()
                    return
            elif event.button() == Qt.MouseButton.RightButton:
                event.accept()
                return

        if index.isValid():
            selection_model = self.selectionModel()
            modifiers = event.modifiers()
            selection_flag = None

            if event.button() == Qt.MouseButton.LeftButton:
                if bool(modifiers & Qt.KeyboardModifier.ShiftModifier):
                    model = self.model()
                    anchor = self._selection_anchor
                    if anchor is None or not anchor.isValid() or anchor.model() is not model:
                        current = selection_model.currentIndex()
                        anchor = current if current.isValid() and current.model() is model else None
                    if anchor is not None and 0 <= anchor.row() < model.rowCount() and 0 <= anchor.column() < model.columnCount():
                        if not bool(modifiers & Qt.KeyboardModifier.ControlModifier):
                            selection_model.clearSelection()
                        top_row, bottom_row = min(anchor.row(), index.row()), max(anchor.row(), index.row())
                        left_col, right_col = min(anchor.column(), index.column()), max(anchor.column(), index.column())
                        self._set_cell_range_selected(top_row, left_col, bottom_row, right_col, select=True)
                        selection_model.setCurrentIndex(index, QItemSelectionModel.SelectionFlag.NoUpdate)
                        self._selection_anchor = anchor
                        return
                    selection_flag = QItemSelectionModel.SelectionFlag.Select
                    self._selection_anchor = index
                elif modifiers == Qt.KeyboardModifier.ControlModifier:
                    selection_flag = QItemSelectionModel.SelectionFlag.Deselect if selection_model.isSelected(index) else QItemSelectionModel.SelectionFlag.Select
                    self._drag_selecting = True
                    self._previous_cell = index
                    self._selection_anchor = index
                elif modifiers == Qt.KeyboardModifier.NoModifier:
                    was_sole_selected = selection_model.isSelected(index) and len(selection_model.selectedIndexes()) == 1
                    selection_model.clearSelection()
                    selection_flag = QItemSelectionModel.SelectionFlag.Deselect if was_sole_selected else QItemSelectionModel.SelectionFlag.Select
                    self._selection_anchor = None if was_sole_selected else index

            elif event.button() == Qt.MouseButton.RightButton and not selection_model.isSelected(index):
                selection_flag = QItemSelectionModel.SelectionFlag.ClearAndSelect
                self._selection_anchor = index

            if selection_flag is not None:
                selection_model.setCurrentIndex(index, QItemSelectionModel.SelectionFlag.NoUpdate)
                selection_model.select(index, selection_flag)
                return

        # Fall back to default behavior
        super().mousePressEvent(event)

    @override
    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Handle mouse movement during Ctrl + Left-Click drag to toggle the selection of multiple cells."""
        index = self.indexAt(event.position().toPoint())  # Get the index under the cursor
        if index.isValid():
            selection_model = self.selectionModel()

            if (
                event.buttons() == Qt.MouseButton.LeftButton
                and event.modifiers() == Qt.KeyboardModifier.ControlModifier
                and self._drag_selecting
                and self._previous_cell != index
            ):
                self._previous_cell = index
                selection_model.setCurrentIndex(index, QItemSelectionModel.SelectionFlag.NoUpdate)
                selection_model.select(
                    index,
                    (QItemSelectionModel.SelectionFlag.Deselect if selection_model.isSelected(index) else QItemSelectionModel.SelectionFlag.Select),
                )
                return

        super().mouseMoveEvent(event)

    @override
    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Reset dragging state when the mouse button is released."""
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_selecting = False
            self._previous_cell = None

        super().mouseReleaseEvent(event)

    @override
    def resizeEvent(self, event: QResizeEvent) -> None:
        """Handle table viewport resize."""
        super().resizeEvent(event)
        self.setup_static_column_resizing()

    @override
    def showEvent(self, event: QShowEvent) -> None:
        """Handle table view becoming visible."""
        super().showEvent(event)
        self.check_initial_data_column_sizing()

    def _on_vertical_scroll_changed(self, _value: int) -> None:
        """Repaint viewport cleanly during pixel scrolling when session separators are visible."""
        if self.model().session_bands.boundaries:
            self.viewport().update()

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        """Paint table contents, session separator lines, or empty-state placeholder."""
        super().paintEvent(event)

        if not self.model().rowCount():
            self._paint_empty_state()
        else:
            self._paint_session_separators()

    def _paint_session_separators(self) -> None:
        """Render thick horizontal divider lines between adjacent rows belonging to different sessions."""
        model = self.model()
        boundaries = model.session_bands.boundaries
        if not boundaries:
            return
        viewport_rect = self.viewport().rect()
        if viewport_rect.width() <= 0 or viewport_rect.height() <= 0:
            return

        row_count = model.rowCount()
        first_row = self.rowAt(0)
        last_row = self.rowAt(viewport_rect.height() - 1)
        start_row = max(1, first_row)
        end_row = min(row_count - 1, (last_row if last_row >= 0 else row_count - 1) + 1)
        boundary_ys = [
            boundary_y
            for row in range(start_row, end_row + 1)
            if row < len(boundaries)
            and boundaries[row]
            and 0 < (boundary_y := self.rowViewportPosition(row)) < viewport_rect.height()
        ]
        if not boundary_ys:
            return

        line_color = themed_qcolor('@accent[#88c0d0]')
        line_color.setAlpha(235)
        shadow_color = themed_qcolor('@background[#0b0f14]')
        shadow_color.setAlpha(165)
        line_height = max(2, scale_by_ui(3))
        width = viewport_rect.width()

        painter = QPainter(self.viewport())
        try:
            for boundary_y in boundary_ys:
                top_y = boundary_y - line_height // 2
                painter.fillRect(0, top_y - 1, width, line_height + 2, shadow_color)
                painter.fillRect(0, top_y, width, line_height, line_color)
        finally:
            painter.end()

    def _paint_empty_state(self) -> None:
        """Render a centered icon, title, and subtitle when the table has no rows."""
        viewport_rect = self.viewport().rect()
        if viewport_rect.height() < scale_by_ui(50):
            return

        painter = QPainter(self.viewport())
        try:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)

            icon_size = scale_by_ui(38)
            icon_spacing = scale_by_ui(14)
            title_spacing = scale_by_ui(6)

            title_font = get_ui_font(scale_by_ui(11), QFont.Weight.DemiBold)
            subtitle_font = get_ui_font(scale_by_ui(9))

            title_fm = QFontMetrics(title_font)
            subtitle_fm = QFontMetrics(subtitle_font)

            total_height = icon_size + icon_spacing + title_fm.height() + title_spacing + subtitle_fm.height()
            start_y = max(scale_by_ui(10), (viewport_rect.height() - total_height) // 2)

            current_gen = get_theme_generation()
            if self._empty_icon_gen != current_gen:
                self._empty_icon_gen = current_gen
                self._empty_icon_renderer.load((ICONS_DIR_PATH / self._empty_icon_filename).as_posix())

            icon_x = (viewport_rect.width() - icon_size) // 2
            icon_rect = QRectF(icon_x, start_y, icon_size, icon_size)
            self._empty_icon_renderer.render(painter, icon_rect)

            has_search = bool(SearchState.get_text())
            has_filters = PlayerFilterState.is_active()
            is_merged = TableMergeState.is_merged()
            selected_session = SessionFilterState.get_selected_session()
            if not self.is_connected_table and 0 < selected_session < SessionTracker.get_current_session_id():
                has_registry_players = bool(SessionTracker.get_session_players(selected_session))
            else:
                has_registry_players = bool(
                    PlayersRegistry.get_default_sorted_players(
                        include_connected=self.is_connected_table,
                        include_disconnected=not self.is_connected_table or is_merged,
                    ),
                ) or (not self.is_connected_table and bool(SessionTracker.get_all_snapshot_players()))
            if (has_search or has_filters) and has_registry_players:
                title = (
                    (tr('No matching players') if is_merged else tr('No matching connected players'))
                    if self.is_connected_table
                    else tr('No matching disconnected players')
                )
                if has_search and has_filters:
                    subtitle = tr('No players match the current search and filters.')
                elif has_filters:
                    subtitle = tr('No players match the current filters.')
                else:
                    subtitle = tr('No players match the current search filter.')
            elif self.is_connected_table:
                title = tr('No players') if is_merged else tr('No connected players')
                subtitle = tr('Players will appear here.') if is_merged else tr('Connected players will appear here.')
            else:
                title = tr('No disconnected players')
                subtitle = tr('Disconnected players will appear here.')

            empty_bg = '@table~success[#101412]' if self.is_connected_table else '@table~danger[#180e11]'
            curr_y = start_y + icon_size + icon_spacing
            title_rect = QRect(0, curr_y, viewport_rect.width(), title_fm.height())
            painter.setFont(title_font)
            painter.setPen(themed_text_qcolor('@text[#e2e8f0]', empty_bg))
            painter.drawText(title_rect, Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter, title)

            curr_y += title_fm.height() + title_spacing
            subtitle_rect = QRect(0, curr_y, viewport_rect.width(), subtitle_fm.height())
            painter.setFont(subtitle_font)
            painter.setPen(themed_text_qcolor('@text_muted[#64748b]', empty_bg))
            painter.drawText(subtitle_rect, Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter, subtitle)
        finally:
            painter.end()

    # --------------------------------------------------------------------------
    # Custom / internal management methods
    # --------------------------------------------------------------------------

    def apply_sort(self, column_name: str, order: Qt.SortOrder) -> None:
        """Sort the table by column name and sort order."""
        model = self.model()
        column_index = model.get_column_index(column_name)
        if column_index is None:
            fallback = 'Last Rejoin' if self.is_connected_table else 'Last Seen'
            column_index = model.get_column_index(fallback)
            if column_index is None:
                if model.columnCount() > 0:
                    column_index = 0
                else:
                    return
        horizontal_header = self.horizontalHeader()
        sort_column_changed = self._previous_sort_section_index != column_index
        horizontal_header.setSortIndicator(column_index, order)
        self._previous_sort_section_index = column_index
        self.sort_current_column()
        self._push_sort_state(reset_page=False)
        if sort_column_changed:
            self.setup_static_column_resizing()

    def sort_current_column(self) -> None:
        """Sort the table by the currently indicated header column and order, preserving scroll position."""
        h_scroll = self.horizontalScrollBar().value()
        v_scroll = self.verticalScrollBar().value()
        model = self.model()
        horizontal_header = self.horizontalHeader()
        model.sort(horizontal_header.sortIndicatorSection(), horizontal_header.sortIndicatorOrder())
        self.horizontalScrollBar().setValue(h_scroll)
        self.verticalScrollBar().setValue(v_scroll)

    def _get_sorted_column(self) -> tuple[str, Qt.SortOrder]:
        """Get the currently sorted column and its order for this table view."""
        model = self.model()
        horizontal_header = self.horizontalHeader()

        # Get the index of the currently sorted column
        sorted_column_index = horizontal_header.sortIndicatorSection()

        # Get the sort order (ascending or descending)
        sort_order = horizontal_header.sortIndicatorOrder()

        # Get the canonical name of the sorted column from the model
        sorted_column_name = model.headerData(sorted_column_index, Qt.Orientation.Horizontal, CANONICAL_HEADER_ROLE)
        if sorted_column_name is None:
            raise TypeError(format_type_error(sorted_column_name, str))

        return sorted_column_name, sort_order

    def _push_sort_state(self, *, reset_page: bool = False) -> None:
        """Write current sort column and order to the shared SortState."""
        column_name, sort_order = self._get_sorted_column()
        if self.is_connected_table:
            if reset_page:
                PaginationState.set_connected_page(1)
            SortState.set_connected(column_name=column_name, order=sort_order)
        else:
            if reset_page:
                PaginationState.set_disconnected_page(1)
            SortState.set_disconnected(column_name=column_name, order=sort_order)

    def _on_section_clicked(self, section_index: int) -> None:
        """Sort the table by the clicked header section."""
        h_scroll = self.horizontalScrollBar().value()
        v_scroll = self.verticalScrollBar().value()
        model = self.model()
        horizontal_header = self.horizontalHeader()

        sort_column_changed = self._previous_sort_section_index != section_index

        # If it's the first click or sorting is being toggled
        if self._previous_sort_section_index is None or self._previous_sort_section_index != section_index:
            horizontal_header.setSortIndicator(section_index, Qt.SortOrder.DescendingOrder)

        # Sort the model
        model.sort(section_index, horizontal_header.sortIndicatorOrder())
        self._previous_sort_section_index = section_index
        self._push_sort_state(reset_page=True)
        if sort_column_changed:
            self.setup_static_column_resizing()
        self.horizontalScrollBar().setValue(h_scroll)
        self.verticalScrollBar().setValue(v_scroll)

    def _show_flag_tooltip(self, event: QHoverEvent, index: QModelIndex, player: Player) -> bool:
        """Show tooltip immediately when hovering over the flag icon; return True if shown."""
        cell_rect = self.visualRect(index)
        icon_size = self.iconSize()
        if not icon_size.isValid():
            icon_size = QSize(16, 16)
        flag_rect = QRect(
            cell_rect.left() + 6,
            cell_rect.top() + (cell_rect.height() - icon_size.height()) // 2,
            icon_size.width(),
            icon_size.height(),
        )
        if flag_rect.contains(event.position().toPoint()):
            country_name, _ = player.iplookup.resolve_country()
            if country_name not in {'', '...', 'N/A'}:
                row_tooltip = index.data(Qt.ItemDataRole.ToolTipRole)
                tooltip_text = f'{country_name}\n\n{row_tooltip}' if isinstance(row_tooltip, str) and row_tooltip else country_name
                self._showing_flag_tooltip = True
                QToolTip.showText(event.globalPosition().toPoint(), tooltip_text, self)
                return True
        return False

    def capture_selection(self) -> None:
        """Save the current cell selection by player IP and scroll positions for later restoration."""
        if not isValid(self):
            return
        self._saved_h_scroll = self.horizontalScrollBar().value()
        self._saved_v_scroll = self.verticalScrollBar().value()
        selection_model = self.selectionModel()
        if not isValid(selection_model):
            self._saved_selection.clear()
            return
        selected_indexes = selection_model.selectedIndexes()
        if not selected_indexes:
            self._saved_selection.clear()
            self._saved_anchor = None
            return

        model = self.model()
        if not isValid(model):
            self._saved_selection.clear()
            self._saved_anchor = None
            return
        self._saved_selection.clear()
        self._saved_anchor = None
        if self._selection_anchor is not None and self._selection_anchor.isValid():
            anchor_row, anchor_col = self._selection_anchor.row(), self._selection_anchor.column()
            if 0 <= anchor_row < model.rowCount() and 0 <= anchor_col < model.columnCount() and (anchor_ip := model.get_ip_for_row(anchor_row)):
                self._saved_anchor = (anchor_ip, anchor_col)
        for model_index in selected_indexes:
            if not model_index.isValid():
                continue
            row = model_index.row()
            column = model_index.column()
            if 0 <= row < model.rowCount() and 0 <= column < model.columnCount():
                ip = model.get_ip_for_row(row)
                if ip:
                    self._saved_selection.append((ip, column))

    def restore_selection(self) -> None:
        """Restore cell selection and scroll positions from previously captured state."""
        if not isValid(self):
            return
        if self._saved_h_scroll is not None:
            self.horizontalScrollBar().setValue(self._saved_h_scroll)
        if self._saved_v_scroll is not None:
            self.verticalScrollBar().setValue(self._saved_v_scroll)
        if not self._saved_selection:
            return

        model = self.model()
        if not isValid(model):
            return
        selection_model = self.selectionModel()
        if not isValid(selection_model):
            return

        selection = QItemSelection()

        for ip, column in self._saved_selection:
            row = model.get_row_index_by_ip(ip)
            if row is not None and 0 <= row < model.rowCount() and 0 <= column < model.columnCount():
                index = model.index(row, column)
                if index.isValid():
                    selection.select(index, index)

        if self._saved_anchor is not None:
            anchor_ip, anchor_col = self._saved_anchor
            anchor_row = model.get_row_index_by_ip(anchor_ip)
            if anchor_row is not None and 0 <= anchor_row < model.rowCount() and 0 <= anchor_col < model.columnCount():
                restored_anchor = model.index(anchor_row, anchor_col)
                self._selection_anchor = restored_anchor if restored_anchor.isValid() else None
            self._saved_anchor = None

        selection_model.select(selection, QItemSelectionModel.SelectionFlag.ClearAndSelect)
        self._saved_selection.clear()

    @override
    def copy_selected_cells(self, selected_model: SessionTableModel, selected_indexes: list[QModelIndex]) -> None:
        """Copy the selected cells data from the table to the clipboard."""
        selected_texts = [
            cell_text
            for model_index in selected_indexes
            if (cell_text := selected_model.get_display_text(model_index)) is not None
        ]
        if not selected_texts:
            return
        set_clipboard_text('\n'.join(selected_texts))

    def _set_cell_range_selected(
        self,
        top_row: int,
        left_column: int,
        bottom_row: int,
        right_column: int,
        *,
        select: bool,
    ) -> None:
        """Select or deselect a rectangular range of cells in the table."""
        selected_model = self.model()
        if not selected_model.rowCount():
            return
        top_left = selected_model.createIndex(top_row, left_column)
        bottom_right = selected_model.createIndex(bottom_row, right_column)
        selection = QItemSelection(top_left, bottom_right)
        flag = QItemSelectionModel.SelectionFlag.Select if select else QItemSelectionModel.SelectionFlag.Deselect
        self.selectionModel().select(selection, flag)

    @override
    def _select_all_cells_helper(self, *, select: bool) -> None:
        """Helper function to select or deselect all cells in the table.

        Args:
            select: If True, select all cells; if False, deselect them.
        """
        selected_model = self.model()
        self._set_cell_range_selected(0, 0, selected_model.rowCount() - 1, selected_model.columnCount() - 1, select=select)

    @override
    def _select_row_cells_helper(self, row: int, *, select: bool) -> None:
        """Helper function to select or unselect all cells in a specific row.

        Args:
            row: The index of the row to modify selection.
            select: If True, select the row; if False, unselect it.
        """
        selected_model = self.model()
        self._set_cell_range_selected(row, 0, row, selected_model.columnCount() - 1, select=select)

    @override
    def _select_column_cells_helper(self, column: int, *, select: bool) -> None:
        """Helper function to select or unselect all cells in a given column.

        Args:
            column: The index of the column to modify selection.
            select: If True, select the column; if False, unselect it.
        """
        selected_model = self.model()
        self._set_cell_range_selected(0, column, selected_model.rowCount() - 1, column, select=select)
