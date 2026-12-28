"""Tree-panel operations mixin for the UserIP Databases Manager dialog."""

import logging
from pathlib import Path
from typing import TYPE_CHECKING, cast, override

from PySide6.QtCore import (
    QEvent,
    QItemSelectionModel,
    QMimeData,
    QModelIndex,
    QObject,
    QPersistentModelIndex,
    QPoint,
    QRect,
    QRectF,
    QSignalBlocker,
    QSize,
    QSortFilterProxyModel,
    Qt,
    QUrl,
)
from PySide6.QtGui import QAction, QColor, QDesktopServices, QFont, QFontMetrics, QHelpEvent, QIcon, QMouseEvent, QPainter, QPainterPath, QPen, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QFileSystemModel,
    QFrame,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QStyle,
    QStyleOptionViewItem,
    QToolTip,
    QTreeView,
)
from shiboken6 import isValid

from session_sniffer.constants.local import USERIP_DATABASES_DIR_PATH
from session_sniffer.constants.standalone import TITLE
from session_sniffer.guis._userip_tree_batch_ops import (
    TreeBatchHooks,
    collect_json_databases_from_paths,
    delete_selected_tree_items,
    delete_single_tree_path,
    format_multi_tree_selection_info,
    get_selected_tree_paths,
    is_default_userip_db,
    is_reserved_default_userip_db_path,
    is_valid_userip_tree_drop,
    move_single_tree_item,
    partition_selected_tree_paths,
    populate_multi_tree_context_menu,
    reset_selected_default_databases,
    validate_tree_item_name,
)
from session_sniffer.guis.delegates import ElidedTextTooltipDelegate
from session_sniffer.guis.loading_overlay import has_active_loading_overlay, run_with_active_loading
from session_sniffer.guis.looky_text import configure_looky_action
from session_sniffer.guis.stylesheets import SVG_ICON_CONTEXT_MENU_STYLESHEET
from session_sniffer.guis.tables_player_actions.looky_system._looky_refresh_userip import looky_refresh_userip_entries
from session_sniffer.guis.theming import ICONS_DIR_PATH, themed_qcolor, themed_text_qcolor
from session_sniffer.guis.userip_manager_helpers import (
    NEW_DATABASE_SETTINGS,
    load_userip_database_model,
    refresh_userip_and_wake_renderer,
    save_userip_database_model,
)
from session_sniffer.guis.userip_manager_settings_mixin import load_userip_database_settings
from session_sniffer.guis.utils import open_file_location, scale_by_ui
from session_sniffer.i18n import tr, tr_plural
from session_sniffer.models.userip_settings_model import UserIPDatabaseFile
from session_sniffer.player.userip import UserIPDatabases
from session_sniffer.player.userip_loader import rebind_in_app_userip_db_path, userip_databases_lock
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings.settings import Settings

if TYPE_CHECKING:
    from collections.abc import Callable

    from session_sniffer.guis.color_picker_dialog import ColorPickerButton
    from session_sniffer.guis.file_watch import DebouncedFileWatcher
    from session_sniffer.models.userip_settings_model import UserIPSettingsModel

logger = logging.getLogger(__name__)


class UserIPDatabaseTreeSortProxy(QSortFilterProxyModel):
    """Sort proxy for the UserIP databases tree: folders first, then enabled databases, then disabled databases."""

    def __init__(self, parent: QObject | None, fs_model: QFileSystemModel, is_db_enabled: Callable[[Path], bool]) -> None:
        """Initialize the sort proxy with the source filesystem model and database enabled-state lookup."""
        super().__init__(parent)
        self._fs_model = fs_model
        self._is_db_enabled = is_db_enabled
        self.setSourceModel(fs_model)
        self.setDynamicSortFilter(True)
        self.sort(0, Qt.SortOrder.AscendingOrder)

    def _sort_key(self, source_index: QModelIndex | QPersistentModelIndex) -> tuple[int, str, str]:
        """Return `(group_rank, casefolded_name, raw_name)` for *source_index*."""
        name = self._fs_model.fileName(source_index)
        if self._fs_model.isDir(source_index):
            return 0, name.casefold(), name
        rank = 1
        if name.lower().endswith('.json'):
            file_path = Path(self._fs_model.filePath(source_index))
            if file_path.is_relative_to(USERIP_DATABASES_DIR_PATH):
                rank = 1 if self._is_db_enabled(file_path) else 2
        return rank, name.casefold(), name

    @override
    def lessThan(self, source_left: QModelIndex | QPersistentModelIndex, source_right: QModelIndex | QPersistentModelIndex) -> bool:
        """Order folders first, then enabled databases, then disabled databases, alphabetically within each group."""
        return self._sort_key(source_left) < self._sort_key(source_right)

    @override
    def flags(self, index: QModelIndex | QPersistentModelIndex) -> Qt.ItemFlag:
        """Disable drag-and-drop moves for root factory-default databases."""
        item_flags = super().flags(index)
        source_index = self.mapToSource(index)
        if source_index.isValid() and is_default_userip_db(Path(self._fs_model.filePath(source_index))):
            item_flags &= ~Qt.ItemFlag.ItemIsDragEnabled
        return item_flags

    @override
    def canDropMimeData(self, data: QMimeData, action: Qt.DropAction, row: int, column: int, parent: QModelIndex | QPersistentModelIndex) -> bool:
        """Reject drops that move factory-default databases or drop directories onto reserved default database paths."""
        if not is_valid_userip_tree_drop(self._fs_model, data, self.mapToSource(parent)):
            return False
        return super().canDropMimeData(data, action, row, column, parent)

    @override
    def dropMimeData(self, data: QMimeData, action: Qt.DropAction, row: int, column: int, parent: QModelIndex | QPersistentModelIndex) -> bool:
        """Guard tree drops against moving factory-default databases or colliding directories."""
        if not is_valid_userip_tree_drop(self._fs_model, data, self.mapToSource(parent)):
            return False
        return super().dropMimeData(data, action, row, column, parent)


class UserIPDatabaseTreeDelegate(ElidedTextTooltipDelegate):
    """Item delegate for the UserIP databases tree showing a color dot, strike-through when disabled, and a clickable ON/OFF toggle pill."""

    def __init__(
        self,
        parent: QAbstractItemView,
        get_db_visual: Callable[[QModelIndex | QPersistentModelIndex], tuple[bool, QColor] | None],
        on_toggle_db: Callable[[QModelIndex | QPersistentModelIndex], None],
    ) -> None:
        """Initialize the delegate with callbacks for database visual state and toggling."""
        super().__init__(parent)
        self._view = parent
        self._get_db_visual = get_db_visual
        self._on_toggle_db = on_toggle_db
        self._pressed_index: QPersistentModelIndex | None = None
        viewport = parent.viewport()
        viewport.setMouseTracking(True)
        viewport.installEventFilter(self)

    @staticmethod
    def _pill_font(base_font: QFont) -> QFont:
        """Return the compact bold font used inside the ON/OFF toggle pill."""
        pill_font = QFont(base_font)
        pill_font.setPointSizeF(7.5)
        pill_font.setBold(True)
        return pill_font

    def _pill_rect(self, row_rect: QRect, base_font: QFont | None = None) -> QRect:
        """Return the rectangle for the right-aligned ON/OFF toggle pill within *row_rect*."""
        fm = QFontMetrics(self._pill_font(base_font or self._view.font()))
        label_w = max(fm.horizontalAdvance(tr('ON')), fm.horizontalAdvance(tr('OFF')))
        min_needed = scale_by_ui(5) + scale_by_ui(11) + scale_by_ui(3) + label_w + scale_by_ui(6)
        pill_w = max(scale_by_ui(44), min_needed)
        pill_h = min(scale_by_ui(18), max(scale_by_ui(14), row_rect.height() - scale_by_ui(4)))
        pill_x = row_rect.left() + row_rect.width() - pill_w - scale_by_ui(6)
        pill_y = row_rect.top() + (row_rect.height() - pill_h) // 2
        return QRect(pill_x, pill_y, pill_w, pill_h)

    @override
    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex) -> QSize:
        """Ensure sufficient row height for the ON/OFF toggle pill."""
        size = super().sizeHint(option, index)
        return QSize(size.width(), max(size.height(), scale_by_ui(24)))

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Handle hover cursor and click events on the ON/OFF toggle pill without changing tree selection."""
        if not isValid(self._view) or not isValid(watched):
            return False
        viewport = self._view.viewport()
        if watched is not viewport:
            return super().eventFilter(watched, event)
        if not isinstance(event, QMouseEvent):
            if event.type() == QEvent.Type.Leave:
                viewport.unsetCursor()
            return False

        event_type = event.type()
        pos = event.position().toPoint()
        idx = self._view.indexAt(pos)
        on_pill = idx.isValid() and self._get_db_visual(idx) is not None and self._pill_rect(self._view.visualRect(idx)).contains(pos)

        if event_type == QEvent.Type.MouseMove:
            if on_pill:
                viewport.setCursor(Qt.CursorShape.PointingHandCursor)
            else:
                viewport.unsetCursor()
        elif event.button() == Qt.MouseButton.LeftButton:
            if event_type in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonDblClick) and on_pill:
                self._pressed_index = QPersistentModelIndex(idx)
                return True
            if event_type == QEvent.Type.MouseButtonRelease and self._pressed_index is not None:
                pressed = self._pressed_index
                self._pressed_index = None
                if pressed.isValid() and pressed == QPersistentModelIndex(idx) and on_pill:
                    self._on_toggle_db(idx)
                    new_idx = self._view.indexAt(pos)
                    still_on_pill = new_idx.isValid() and self._get_db_visual(new_idx) is not None and self._pill_rect(self._view.visualRect(new_idx)).contains(pos)
                    if still_on_pill:
                        viewport.setCursor(Qt.CursorShape.PointingHandCursor)
                    else:
                        viewport.unsetCursor()
                    viewport.update()
                return True

        return False

    @override
    def helpEvent(self, event: QHelpEvent, view: QAbstractItemView, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex) -> bool:
        """Show a tooltip when a database row's filename is truncated between its color dot and ON/OFF pill."""
        if not event or event.type() != QEvent.Type.ToolTip or self._get_db_visual(index) is None:
            return super().helpEvent(event, view, option, index)

        rect = cast('QRect', object.__getattribute__(option, 'rect'))
        if not rect.isValid():
            rect = view.visualRect(index)
        base_font = cast('QFont', object.__getattribute__(option, 'font'))
        pill_rect = self._pill_rect(rect, base_font)
        if pill_rect.contains(event.pos()):
            QToolTip.hideText()
            return True

        raw_text = index.data(Qt.ItemDataRole.DisplayRole)
        text = raw_text if isinstance(raw_text, str) else ''
        if not text:
            return super().helpEvent(event, view, option, index)

        text_left = rect.left() + scale_by_ui(6) + scale_by_ui(9) + scale_by_ui(7)
        text_w = max(0, pill_rect.left() - scale_by_ui(6) - text_left)
        if QFontMetrics(base_font).horizontalAdvance(text) > text_w:
            QToolTip.showText(event.globalPos(), text, view)
            return True

        QToolTip.hideText()
        return True

    @override
    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex) -> None:
        """Paint database rows with a color dot, strike-through when disabled, and a right-aligned ON/OFF toggle pill."""
        visual = self._get_db_visual(index)
        if visual is None or not painter:
            super().paint(painter, option, index)
            return

        is_enabled, db_color = visual
        self._paint_cell_background(painter, option, index, paint_selection=True)

        rect = cast('QRect', object.__getattribute__(option, 'rect'))
        base_font = cast('QFont', object.__getattribute__(option, 'font'))
        is_selected = bool(option.state & QStyle.StateFlag.State_Selected)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, on=True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, on=True)

        # 1. Left Color Dot
        dot_size = scale_by_ui(9)
        dot_x = rect.left() + scale_by_ui(6)
        dot_y = rect.top() + (rect.height() - dot_size) // 2
        dot_rect = QRectF(float(dot_x), float(dot_y), float(dot_size), float(dot_size))
        dot_fill = db_color if (is_enabled and db_color.isValid()) else themed_qcolor('#64748b')
        dot_border = themed_qcolor('#ffffff')
        dot_border.setAlpha(75 if is_enabled else 35)
        painter.setBrush(dot_fill)
        painter.setPen(QPen(dot_border, 1.0))
        painter.drawEllipse(dot_rect)

        # 2. Right-aligned ON / OFF Toggle Pill
        pill_rect = self._pill_rect(rect, base_font)
        pill_radius = float(scale_by_ui(4))
        pill_path = QPainterPath()
        pill_path.addRoundedRect(QRectF(pill_rect), pill_radius, pill_radius)

        row_bg_hex = '#284457' if is_selected else '#1e1e1e'
        pill_tint = themed_qcolor('#10b981' if is_enabled else '#64748b')
        pill_bg = QColor(pill_tint.red(), pill_tint.green(), pill_tint.blue(), 45 if is_enabled else 32)
        pill_border = QColor(pill_tint.red(), pill_tint.green(), pill_tint.blue(), 130 if is_enabled else 95)
        pill_fg = themed_text_qcolor('#34d399' if is_enabled else '#94a3b8', row_bg_hex)
        pill_text = tr('ON') if is_enabled else tr('OFF')

        painter.fillPath(pill_path, pill_bg)
        painter.setPen(QPen(pill_border, 1.0))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(pill_path)

        # Mini toggle switch icon inside pill
        sw_w, sw_h = float(scale_by_ui(11)), float(scale_by_ui(7))
        sw_x = float(pill_rect.left() + scale_by_ui(5))
        sw_y = float(pill_rect.top()) + (float(pill_rect.height()) - sw_h) / 2.0
        painter.setPen(QPen(pill_fg, 1.3))
        painter.drawRoundedRect(QRectF(sw_x, sw_y, sw_w, sw_h), sw_h / 2.0, sw_h / 2.0)
        knob_d = max(2.0, sw_h - 3.2)
        knob_x = (sw_x + sw_w - knob_d - 1.6) if is_enabled else (sw_x + 1.6)
        knob_y = sw_y + (sw_h - knob_d) / 2.0
        painter.setBrush(pill_fg)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(QRectF(knob_x, knob_y, knob_d, knob_d))

        painter.setFont(self._pill_font(base_font))
        painter.setPen(pill_fg)
        pill_text_left = int(sw_x + sw_w) + scale_by_ui(3)
        pill_text_rect = QRect(pill_text_left, pill_rect.top(), max(0, pill_rect.left() + pill_rect.width() - pill_text_left - scale_by_ui(3)), pill_rect.height())
        painter.drawText(pill_text_rect, Qt.AlignmentFlag.AlignCenter, pill_text)

        # 3. Database Filename
        raw_text = index.data(Qt.ItemDataRole.DisplayRole)
        text = raw_text if isinstance(raw_text, str) else ''
        text_left = dot_x + dot_size + scale_by_ui(7)
        text_w = max(0, pill_rect.left() - scale_by_ui(6) - text_left)
        if text and text_w > 0:
            name_font = QFont(base_font)
            name_font.setStrikeOut(not is_enabled)
            painter.setFont(name_font)
            text_fg_hex = ('#ffffff' if is_selected else '#e6edf3') if is_enabled else ('#94a3b8' if is_selected else '#64748b')
            painter.setPen(themed_text_qcolor(text_fg_hex, row_bg_hex))
            elided = QFontMetrics(name_font).elidedText(text, Qt.TextElideMode.ElideRight, text_w)
            painter.drawText(QRect(text_left, rect.top(), text_w, rect.height()), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, elided)

        painter.restore()


class TreeOperationsMixin(QDialog):
    """Mixin providing tree-panel context menu and file-system operations.

    Expects these attributes on the concrete class:
        _tree, _fs_model, _current_path, _dirty, _model, _open_db_button
    And these methods:
        _set_status, _refresh_stats, _load_database, _update_file_info
    """

    # -- Attribute stubs for type checkers --
    _tree: QTreeView
    _fs_model: QFileSystemModel
    _tree_proxy: UserIPDatabaseTreeSortProxy
    _current_path: Path | None
    _dirty: bool
    _settings_dirty: bool
    _settings_snapshot: UserIPSettingsModel
    _disk_snapshot: str
    _model: QStandardItemModel
    _open_db_button: QPushButton
    _export_selected_action: QAction | None
    _settings_container: QFrame
    _setting_enabled: QCheckBox
    _setting_color: ColorPickerButton
    _db_visual_cache: dict[Path, tuple[int, bool, QColor]]
    _add_button: QPushButton
    _edit_ip_button: QPushButton
    _delete_button: QPushButton
    _delete_tree_button: QPushButton
    _file_info_label: QLabel
    _status_label: QLabel
    _fs_watcher: DebouncedFileWatcher
    _global_search_active: bool
    _global_search_checkbox: QCheckBox
    _last_seen_build_version: int

    if TYPE_CHECKING:
        read_settings_from_widgets: Callable[[], UserIPSettingsModel]

        def _clear_dirty_state(self) -> None: ...
        def _sync_dirty_state(self) -> None: ...
        def _remember_entries_scroll(self) -> None: ...
        def _capture_settings_snapshot(self) -> None: ...
        def _update_enabled_body_visible(self) -> None: ...
        def _refresh_protection_visibility(self) -> None: ...
        def _refresh_stats(self) -> None: ...
        def _update_entry_counts(self) -> None: ...
        def _rebuild_fs_watch(self) -> None: ...
        def _load_all_databases(self) -> None: ...
        def _backup_databases_now(self) -> None: ...
        def _import_database_files(self) -> None: ...
        def _open_backups_folder(self) -> None: ...
        def _save_on_close(self) -> bool: ...
        def _set_status(self, _text: str, /) -> None: ...
        def _load_database(self, _path: Path, /) -> None: ...
        def _update_file_info(self, _path: Path | None, /) -> None: ...
        def _export_database_file(self, _path: Path, /) -> None: ...

    def _tree_source_index(self, index: QModelIndex | QPersistentModelIndex) -> QModelIndex:
        """Map a tree proxy *index* back to its source `QFileSystemModel` index."""
        return self._tree_proxy.mapToSource(index) if index.isValid() else QModelIndex()

    def _tree_index_path(self, index: QModelIndex | QPersistentModelIndex) -> Path | None:
        """Return the filesystem `Path` for a tree proxy *index*, or `None` if invalid."""
        source_index = self._tree_source_index(index)
        if not source_index.isValid():
            return None
        file_path_str = self._fs_model.filePath(source_index)
        return Path(file_path_str) if file_path_str else None

    def _tree_index_from_path(self, path: Path) -> QModelIndex:
        """Return the tree proxy `QModelIndex` corresponding to *path*."""
        source_index = self._fs_model.index(str(path))
        return self._tree_proxy.mapFromSource(source_index) if source_index.isValid() else QModelIndex()

    def _invalidate_tree_sort(self) -> None:
        """Re-sort the tree proxy model and preserve the root directory index."""
        self._tree_proxy.invalidate()
        root_index = self._tree_index_from_path(USERIP_DATABASES_DIR_PATH)
        if root_index.isValid() and self._tree.rootIndex() != root_index:
            self._tree.setRootIndex(root_index)

    def _refresh_tree_item_visual(self, path: Path | None = None, *, resort: bool = False) -> None:
        """Invalidate cached tree visual state for *path* (or all paths), optionally re-sort, and repaint."""
        if path is None:
            self._db_visual_cache.clear()
        else:
            self._db_visual_cache.pop(path, None)
        if resort:
            self._invalidate_tree_sort()
        if viewport := self._tree.viewport():
            viewport.update()

    def _refresh_tree_visuals(self) -> None:
        """Clear all cached tree visuals, re-sort the tree proxy, and repaint the tree viewport."""
        self._refresh_tree_item_visual(resort=True)

    def _refresh_after_tree_mutation(self) -> None:
        """Clear cached tree visuals, re-sort the tree, rebuild UserIP state, and re-arm the watcher."""
        self._refresh_tree_item_visual(resort=True)
        if has_active_loading_overlay():
            run_with_active_loading(refresh_userip_and_wake_renderer)
        else:
            refresh_userip_and_wake_renderer()
        self._rebuild_fs_watch()

    def _select_tree_path(self, path: Path) -> None:
        """Select and scroll to *path* in the tree without emitting selection signals."""
        tree_index = self._tree_index_from_path(path)
        selection = self._tree.selectionModel()
        if not tree_index.isValid() or not selection:
            return
        with QSignalBlocker(selection):
            selection.select(tree_index, QItemSelectionModel.SelectionFlag.ClearAndSelect | QItemSelectionModel.SelectionFlag.Rows)
            self._tree.setCurrentIndex(tree_index)
        self._tree.scrollTo(tree_index)

    def _unwatch_path(self, path: Path) -> None:
        """Remove *path* and any of its descendants from the filesystem watcher."""
        self._fs_watcher.remove_paths([path])

    # ------------------------------------------------------------------
    # Tree selection
    # ------------------------------------------------------------------

    def _selected_tree_paths(self) -> list[Path]:
        """Return unique filesystem paths for currently selected tree rows."""
        return get_selected_tree_paths(self._tree, self._tree_index_path)

    def _rebind_open_path_only(self, old_path: Path, new_path: Path) -> None:
        """Update `_current_path` when *old_path* or an ancestor was moved to *new_path*."""
        if self._current_path == old_path:
            self._current_path = new_path
        elif self._current_path is not None and old_path in self._current_path.parents:
            self._current_path = new_path / self._current_path.relative_to(old_path)

    def _clear_if_open_deleted(self, deleted_path: Path) -> None:
        """Clear the open single-database view when *deleted_path* matches or contains `_current_path`."""
        if self._current_path is not None and (self._current_path == deleted_path or deleted_path in self._current_path.parents):
            if self._global_search_active:
                self._current_path = None
            else:
                self._clear_open_database_view()

    def _finish_batch_tree_mutation(self, status_text: str) -> None:
        """Refresh tree visuals, file watcher, global search, stats, and status after a batch operation."""
        self._last_seen_build_version = UserIPDatabases.build_version
        self._refresh_tree_item_visual(resort=True)
        self._rebuild_fs_watch()
        if self._global_search_active:
            self._load_all_databases()
        elif self._current_path is not None and self._current_path.is_file():
            self._load_database(self._current_path)
        self._set_status(status_text)
        self._refresh_stats()

    def _tree_batch_hooks(self) -> TreeBatchHooks:
        """Build the `TreeBatchHooks` bundle for multi-selection tree operations."""
        return TreeBatchHooks(
            dialog=self, fs_watcher=self._fs_watcher, is_db_enabled=self._is_database_path_enabled, unwatch_path=self._unwatch_path,
            refresh_databases_looky=self._refresh_databases_looky, rebind_open_path=self._rebind_open_path_only,
            clear_if_open_deleted=self._clear_if_open_deleted, set_status=self._set_status, on_mutated=self._finish_batch_tree_mutation,
        )

    def _configure_delete_tree_button(self, *, enabled: bool, is_reset: bool = False, count: int = 1, tooltip: str | None = None) -> None:
        """Configure the tree toolbar Delete/Reset button state, icon, text, tooltip, and click handler."""
        self._delete_tree_button.setEnabled(enabled)
        if is_reset:
            default_tip = tr('Reset selected default databases to factory content') if count > 1 else tr('Reset this default database to factory content')
            button_text = f" {tr('Reset ({count})', count=count)}" if count > 1 else f" {tr('Reset')}"
            icon_name, slot = 'refresh-cw.svg', self._reset_tree_item
        else:
            default_tip = tr('Delete the selected databases or folders') if count > 1 else tr('Delete the selected database or folder')
            button_text = f" {tr('Delete ({count})', count=count)}" if count > 1 else f" {tr('Delete')}"
            icon_name, slot = 'trash.svg', self._delete_tree_item
        self._delete_tree_button.setIcon(QIcon(str(ICONS_DIR_PATH / icon_name)))
        self._delete_tree_button.setText(button_text)
        self._delete_tree_button.setToolTip(tooltip or default_tip)
        self._delete_tree_button.clicked.disconnect()
        self._delete_tree_button.clicked.connect(slot)

    def _apply_multi_selection_tree_controls(self, selected_paths: list[Path]) -> None:
        """Update tree delete/reset button and export action text for a multi-path tree selection."""
        deletable, default_dbs = partition_selected_tree_paths(selected_paths)
        if deletable:
            tip = tr('Delete selected custom items (factory-default databases in selection will be kept)') if default_dbs else None
            self._configure_delete_tree_button(enabled=True, is_reset=False, count=len(deletable), tooltip=tip)
        elif default_dbs:
            self._configure_delete_tree_button(enabled=True, is_reset=True, count=len(default_dbs))
        else:
            self._configure_delete_tree_button(enabled=False)
        if self._export_selected_action is not None:
            self._export_selected_action.setText(tr('Export selected as ZIP\u2026'))

    def _on_tree_selection_changed(self) -> None:
        """Load the selected database when a single `.json` file is clicked, or summarize multi-selection."""
        selected_paths = self._selected_tree_paths()
        if not selected_paths:
            self._configure_delete_tree_button(enabled=False)
            return

        if len(selected_paths) > 1:
            if self._dirty and not self._confirm_discard():
                self._reselect_current_path()
                return
            if not self._global_search_active:
                self._remember_entries_scroll()
                self._clear_open_database_view()
                info_html, status_html = format_multi_tree_selection_info(selected_paths)
                self._file_info_label.setText(info_html)
                self._status_label.setText(status_html)
            else:
                self._current_path = None
            self._apply_multi_selection_tree_controls(selected_paths)
            if self._export_selected_action is not None:
                self._export_selected_action.setEnabled(bool(collect_json_databases_from_paths(selected_paths)))
            return

        if self._export_selected_action is not None:
            self._export_selected_action.setText(tr('Export selected database\u2026'))
        path = selected_paths[0]
        self._configure_delete_tree_button(enabled=True, is_reset=is_default_userip_db(path))

        if not path.is_file() or path.suffix.lower() != '.json':
            return

        if path == self._current_path and not self._global_search_active:
            return

        if self._dirty and not self._confirm_discard():
            self._reselect_current_path()
            return

        self._current_path = path
        if self._global_search_active:
            self._global_search_checkbox.setChecked(False)
        else:
            self._load_database(path)
            self._open_db_button.setEnabled(True)
            self._add_button.setEnabled(True)
            if self._export_selected_action is not None:
                self._export_selected_action.setEnabled(True)

    def refresh_runtime_capabilities(self) -> None:
        """Refresh capability-gated controls after runtime feature set / interface changes."""
        if self._global_search_active or self._current_path is None:
            return
        self._refresh_protection_visibility()

    def _reselect_current_path(self) -> None:
        """Revert the tree selection back to the currently loaded database file."""
        if self._current_path is None or not (selection := self._tree.selectionModel()):
            return
        current_index = self._tree_index_from_path(self._current_path)
        if current_index.isValid():
            with QSignalBlocker(selection):
                selection.select(current_index, QItemSelectionModel.SelectionFlag.ClearAndSelect | QItemSelectionModel.SelectionFlag.Rows)
                self._tree.setCurrentIndex(current_index)

    # ------------------------------------------------------------------
    # Discard confirmation
    # ------------------------------------------------------------------

    def _confirm_discard(self) -> bool:
        """Prompt the user to save or discard unsaved changes before switching views."""
        buttons = QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel
        result = QMessageBox.warning(self, TITLE, tr('You have unsaved changes. Save before switching?'), buttons, QMessageBox.StandardButton.Save)
        return self._save_on_close() if result == QMessageBox.StandardButton.Save else result == QMessageBox.StandardButton.Discard

    # ------------------------------------------------------------------
    # Tree: context menu
    # ------------------------------------------------------------------

    def _refresh_databases_looky(self, db_paths: list[Path]) -> None:
        """Collect all entries from the given database files and refresh their IPs and usernames via Looky System."""
        entries: list[tuple[Path, list[str]]] = []
        for db_path in db_paths:
            if not db_path.is_file() or db_path.suffix.lower() != '.json':
                continue
            db_model = load_userip_database_model(db_path)
            if db_model.entries:
                entries.append((db_path, [entry.ip for entry in db_model.entries]))

        if not entries:
            QMessageBox.information(
                self, TITLE, tr_plural('No entries found in the selected database.', 'No entries found in the selected databases.', len(db_paths)),
            )
            return

        looky_refresh_userip_entries(self, entries)

    def _get_db_visual_for_path(self, file_path: Path) -> tuple[bool, QColor] | None:
        """Return `(is_enabled, color)` for a `.json` database path, or `None` for non-databases."""
        if file_path.suffix.lower() != '.json':
            return None
        if file_path == self._current_path and not self._global_search_active:
            return self._setting_enabled.isChecked(), QColor(self._setting_color.color())
        try:
            mtime_ns = file_path.stat().st_mtime_ns
        except OSError:
            return None
        cached = self._db_visual_cache.get(file_path)
        if cached is not None and cached[0] == mtime_ns:
            return cached[1], cached[2]
        settings = load_userip_database_settings(file_path)
        color = QColor(settings.COLOR)
        self._db_visual_cache[file_path] = (mtime_ns, settings.ENABLED, color)
        return settings.ENABLED, color

    def _is_database_path_enabled(self, file_path: Path) -> bool:
        """Return whether the `.json` database at *file_path* is enabled."""
        visual = self._get_db_visual_for_path(file_path)
        return visual[0] if visual is not None else True

    def _get_tree_index_db_visual(self, index: QModelIndex | QPersistentModelIndex) -> tuple[bool, QColor] | None:
        """Return `(is_enabled, color)` for a `.json` database tree index, or `None` for folders/non-databases."""
        source_index = self._tree_source_index(index)
        if not source_index.isValid() or self._fs_model.isDir(source_index):
            return None
        file_path_str = self._fs_model.filePath(source_index)
        return self._get_db_visual_for_path(Path(file_path_str)) if file_path_str else None

    def _toggle_tree_index_db(self, index: QModelIndex | QPersistentModelIndex) -> None:
        """Toggle the enabled state of the `.json` database at *index*."""
        visual = self._get_tree_index_db_visual(index)
        path = self._tree_index_path(index)
        if visual is not None and path is not None:
            self._set_database_enabled(path, enabled=not visual[0])

    def _set_database_enabled(self, path: Path, *, enabled: bool) -> None:
        """Enable or disable the UserIP database at *path* and persist the setting."""
        if not path.is_file() or path.suffix.lower() != '.json':
            return
        is_current = path == self._current_path and not self._global_search_active
        prev_enabled = self._setting_enabled.isChecked() if is_current else not enabled
        if is_current:
            self._setting_enabled.setChecked(enabled)
        if not is_current or self._settings_dirty:
            try:
                with QSignalBlocker(self._fs_watcher), userip_databases_lock():
                    db_model = load_userip_database_model(path)
                    if is_current:
                        db_model.settings = self.read_settings_from_widgets()
                    else:
                        db_model.settings.ENABLED = enabled
                    serialized = save_userip_database_model(path, db_model)
                    refresh_userip_and_wake_renderer()
            except OSError as e:
                logger.warning('Failed to save UserIP database "%s": %s', path, e)
                if is_current:
                    with QSignalBlocker(self._setting_enabled):
                        self._setting_enabled.setChecked(prev_enabled)
                    self._update_enabled_body_visible()
                    self._settings_dirty = self.read_settings_from_widgets() != self._settings_snapshot
                    self._sync_dirty_state()
                self._set_status(tr('Failed to save "{name}": {error}', name=path.name, error=e))
                QMessageBox.critical(self, TITLE, tr('Failed to save database "{name}":\n{error}', name=path.name, error=e))
                return
            self._last_seen_build_version = UserIPDatabases.build_version
            if is_current:
                self._disk_snapshot = serialized
                self._capture_settings_snapshot()
            self._rebuild_fs_watch()
        self._refresh_tree_item_visual(path, resort=not is_current)
        self._set_status(tr('Enabled database: {name}', name=path.name) if enabled else tr('Disabled database: {name}', name=path.name))

    def _show_tree_context_menu(self, position: QPoint) -> None:
        """Show a right-click context menu for the file tree."""
        index = self._tree.indexAt(position)
        if index.isValid() and (selection := self._tree.selectionModel()) and not selection.isSelected(index):
            selection.select(index, QItemSelectionModel.SelectionFlag.ClearAndSelect | QItemSelectionModel.SelectionFlag.Rows)
            self._tree.setCurrentIndex(index)
        file_path = self._tree_index_path(index)
        menu = QMenu(self)
        menu.setStyleSheet(SVG_ICON_CONTEXT_MENU_STYLESHEET)
        selected_paths = self._selected_tree_paths()
        if file_path is not None and len(selected_paths) > 1:
            populate_multi_tree_context_menu(self._tree_batch_hooks(), menu, selected_paths)
            if viewport := self._tree.viewport():
                menu.popup(viewport.mapToGlobal(position))
            return

        if file_path is not None:

            if file_path.is_dir():
                new_db_action = QAction(QIcon(str(ICONS_DIR_PATH / 'file-plus.svg')), tr('New Database Here'), self)
                new_db_action.triggered.connect(lambda: self._new_database(parent_dir=file_path))
                menu.addAction(new_db_action)

                new_folder_action = QAction(QIcon(str(ICONS_DIR_PATH / 'folder.svg')), tr('New Folder Here'), self)
                new_folder_action.triggered.connect(lambda: self._new_folder(parent_dir=file_path))
                menu.addAction(new_folder_action)

                if Settings.is_gta5_feature_set() and CaptureState.is_local_capture():
                    menu.addSeparator()
                    _dir_path = file_path
                    refresh_dir_action = QAction(QIcon(str(ICONS_DIR_PATH / 'eye.svg')), tr('Refresh Folder (Looky System)'), self)
                    refresh_dir_action.triggered.connect(lambda: self._refresh_databases_looky(list(_dir_path.rglob('*.json'))))
                    configure_looky_action(
                        refresh_dir_action,
                        tr('Scan all IPs and usernames in this folder via Looky System to confirm existing entries and discover new IPs or usernames.'),
                    )
                    menu.addAction(refresh_dir_action)

                menu.addSeparator()

            if not is_default_userip_db(file_path):
                move_action = QAction(QIcon(str(ICONS_DIR_PATH / 'box.svg')), tr('Move to...'), self)
                move_action.triggered.connect(lambda: self._move_tree_item(file_path))
                menu.addAction(move_action)
                rename_action = QAction(QIcon(str(ICONS_DIR_PATH / 'square-pen.svg')), tr('Rename'), self)
                rename_action.triggered.connect(lambda: self._rename_tree_item(file_path))
                menu.addAction(rename_action)
                menu.addSeparator()

            explorer_target = file_path
            open_explorer_action = QAction(QIcon(str(ICONS_DIR_PATH / 'folder.svg')), tr('Open in File Manager'), self)
            open_explorer_action.triggered.connect(lambda: open_file_location(explorer_target))
            menu.addAction(open_explorer_action)

            if file_path.is_file():
                open_editor_action = QAction(QIcon(str(ICONS_DIR_PATH / 'file-text.svg')), tr('Open in Text Editor'), self)
                open_editor_action.triggered.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(file_path))))
                menu.addAction(open_editor_action)
                menu.addSeparator()
                if file_path.suffix.lower() == '.json' and Settings.is_gta5_feature_set() and CaptureState.is_local_capture():
                    _file_path = file_path
                    is_searchlist = file_path.stem.casefold() == 'searchlist'
                    refresh_label = tr('Verify && Clean Searchlist (Looky)') if is_searchlist else tr('Refresh Database (Looky System)')
                    refresh_tooltip = (
                        tr('Verify candidate IPs and usernames in Searchlist via Looky System, find real IPs, and remove wrong candidate IPs.')
                        if is_searchlist
                        else tr('Scan all IPs and usernames in this database via Looky System to confirm existing entries and discover new IPs or usernames.')
                    )
                    refresh_action = QAction(QIcon(str(ICONS_DIR_PATH / 'eye.svg')), refresh_label, self)
                    refresh_action.triggered.connect(lambda: self._refresh_databases_looky([_file_path]))
                    configure_looky_action(refresh_action, refresh_tooltip)
                    menu.addAction(refresh_action)
                    menu.addSeparator()
                export_action = QAction(QIcon(str(ICONS_DIR_PATH / 'upload.svg')), tr('Export Database\u2026'), self)
                export_action.triggered.connect(lambda: self._export_database_file(file_path))
                menu.addAction(export_action)

            menu.addSeparator()
            if is_default_userip_db(file_path):
                reset_default_action = QAction(QIcon(str(ICONS_DIR_PATH / 'refresh-cw.svg')), tr('Reset'), self)
                reset_default_action.triggered.connect(lambda: reset_selected_default_databases(self._tree_batch_hooks(), [file_path]))
                menu.addAction(reset_default_action)
            else:
                delete_action = QAction(QIcon(str(ICONS_DIR_PATH / 'remove.svg')), tr('Delete'), self)
                delete_action.triggered.connect(lambda: delete_single_tree_path(self._tree_batch_hooks(), file_path))
                menu.addAction(delete_action)
        else:
            new_db_action = QAction(QIcon(str(ICONS_DIR_PATH / 'file-plus.svg')), tr('New Database'), self)
            new_db_action.triggered.connect(self._new_database)
            menu.addAction(new_db_action)
            new_folder_action = QAction(QIcon(str(ICONS_DIR_PATH / 'folder.svg')), tr('New Folder'), self)
            new_folder_action.triggered.connect(self._new_folder)
            menu.addAction(new_folder_action)
            if Settings.is_gta5_feature_set() and CaptureState.is_local_capture():
                menu.addSeparator()
                refresh_all_action = QAction(QIcon(str(ICONS_DIR_PATH / 'eye.svg')), tr('Refresh All Databases (Looky)'), self)
                refresh_all_action.triggered.connect(lambda: self._refresh_databases_looky(list(USERIP_DATABASES_DIR_PATH.rglob('*.json'))))
                configure_looky_action(
                    refresh_all_action,
                    tr('Scan all IPs and usernames across all UserIP databases via Looky System to confirm existing entries and discover new IPs or usernames.'),
                )
                menu.addAction(refresh_all_action)
            menu.addSeparator()
            import_action = QAction(QIcon(str(ICONS_DIR_PATH / 'import.svg')), tr('Import Database Files\u2026'), self)
            import_action.triggered.connect(self._import_database_files)
            menu.addAction(import_action)
            menu.addSeparator()
            backup_now_action = QAction(QIcon(str(ICONS_DIR_PATH / 'upload.svg')), tr('Backup Databases Now'), self)
            backup_now_action.triggered.connect(self._backup_databases_now)
            menu.addAction(backup_now_action)
            open_backups_action = QAction(QIcon(str(ICONS_DIR_PATH / 'folder.svg')), tr('Open Backups Folder'), self)
            open_backups_action.triggered.connect(self._open_backups_folder)
            menu.addAction(open_backups_action)

        viewport = self._tree.viewport()
        if viewport:
            menu.popup(viewport.mapToGlobal(position))

    # ------------------------------------------------------------------
    # Tree operations
    # ------------------------------------------------------------------

    def _get_selected_tree_directory(self) -> Path:
        """Return the directory of the currently selected tree item, or the root."""
        indexes = self._tree.selectedIndexes()
        if indexes and (item_path := self._tree_index_path(indexes[0])) is not None:
            return item_path if item_path.is_dir() else item_path.parent
        return USERIP_DATABASES_DIR_PATH

    def _new_database(self, *, parent_dir: Path | None = None) -> None:
        """Create a new UserIP database .json file."""
        target_dir = parent_dir or self._get_selected_tree_directory()

        name, success = QInputDialog.getText(self, TITLE, tr('New database name:'))
        if not success or not name.strip():
            return

        name = name.strip()
        if name.lower().endswith('.json'):
            name = name[:-5]
        if not name or not validate_tree_item_name(self, name, suffix='.json'):
            return
        name += '.json'

        new_path = target_dir / name
        if new_path.exists():
            QMessageBox.warning(self, TITLE, tr('"{name}" already exists in that location.', name=name))
            return

        try:
            with userip_databases_lock():
                save_userip_database_model(new_path, UserIPDatabaseFile(settings=NEW_DATABASE_SETTINGS))
                refresh_userip_and_wake_renderer()
        except OSError as e:
            logger.warning('Failed to create UserIP database "%s": %s', new_path, e)
            QMessageBox.critical(self, TITLE, tr('Failed to create database "{name}":\n{error}', name=name, error=e))
            return
        self._rebuild_fs_watch()

        self._set_status(tr('Created new database: {name}', name=name))
        self._refresh_stats()

    def _new_folder(self, *, parent_dir: Path | None = None) -> None:
        """Create a new folder inside the databases directory."""
        target_dir = parent_dir or self._get_selected_tree_directory()

        name, success = QInputDialog.getText(self, TITLE, tr('New folder name:'))
        if not success or not name.strip():
            return

        folder_name = name.strip()
        if not validate_tree_item_name(self, folder_name):
            return
        new_path = target_dir / folder_name
        if is_reserved_default_userip_db_path(new_path):
            QMessageBox.warning(self, TITLE, tr('"{name}" is reserved for a factory-default database in the root folder.', name=folder_name))
            return
        if new_path.exists():
            QMessageBox.warning(self, TITLE, tr('"{name}" already exists in that location.', name=folder_name))
            return

        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            new_path.mkdir()
        except OSError as e:
            logger.warning('Failed to create UserIP folder "%s": %s', new_path, e)
            QMessageBox.critical(self, TITLE, tr('Failed to create folder "{name}":\n{error}', name=folder_name, error=e))
            return

        self._set_status(tr('Created new folder: {name}', name=folder_name))

    def _delete_tree_item(self) -> None:
        """Delete the currently selected item(s) in the file tree."""
        selected_paths = self._selected_tree_paths()
        if not selected_paths:
            QMessageBox.information(self, TITLE, tr('No item selected in the tree.'))
            return
        if len(selected_paths) > 1:
            delete_selected_tree_items(self._tree_batch_hooks(), selected_paths)
            return
        delete_single_tree_path(self._tree_batch_hooks(), selected_paths[0])

    def _reset_tree_item(self) -> None:
        """Reset the currently selected default database(s) to factory content."""
        selected_paths = self._selected_tree_paths()
        if selected_paths:
            reset_selected_default_databases(self._tree_batch_hooks(), selected_paths)

    def _clear_open_database_view(self) -> None:
        """Clear the currently open single-database view and disable its editing controls."""
        self._current_path = None
        self._clear_dirty_state()
        self._model.removeRows(0, self._model.rowCount())
        self._update_file_info(None)
        self._settings_container.setVisible(False)
        self._add_button.setEnabled(False)
        self._edit_ip_button.setEnabled(False)
        self._delete_button.setEnabled(False)
        self._open_db_button.setEnabled(False)
        if self._export_selected_action is not None:
            self._export_selected_action.setEnabled(False)
        self._update_entry_counts()

    def _rebind_current_path_and_refresh(self, old_path: Path, new_path: Path) -> None:
        """Update `_current_path` when *old_path* (or an ancestor) was renamed/moved to *new_path*, then refresh."""
        if self._current_path is not None:
            if self._current_path == old_path:
                self._current_path = new_path
                if not self._global_search_active:
                    self._update_file_info(self._current_path)
            elif old_path in self._current_path.parents:
                self._current_path = new_path / self._current_path.relative_to(old_path)
                if not self._global_search_active:
                    self._update_file_info(self._current_path)
        self._refresh_after_tree_mutation()
        if self._global_search_active:
            self._load_all_databases()

    def _rename_tree_item(self, path: Path) -> None:
        """Rename a file or folder via an input dialog."""
        if is_default_userip_db(path):
            return
        old_name = path.stem if path.is_file() else path.name
        label = tr('New name:') if path.is_file() else tr('New folder name:')

        new_name, success = QInputDialog.getText(self, TITLE, label, QLineEdit.EchoMode.Normal, old_name)
        if not success or not new_name.strip():
            return

        new_name = new_name.strip()
        if path.is_file():
            if new_name.lower().endswith('.json'):
                new_name = new_name[:-5]
            if not new_name or not validate_tree_item_name(self, new_name, suffix='.json'):
                return
            new_name += '.json'
        elif not validate_tree_item_name(self, new_name):
            return

        new_path = path.parent / new_name
        conflict_warning = (
            tr('"{name}" is reserved for a factory-default database in the root folder.', name=new_name)
            if path.is_dir() and is_reserved_default_userip_db_path(new_path)
            else (tr('"{name}" already exists.', name=new_name) if new_path.exists() else None)
        )
        if conflict_warning is not None:
            QMessageBox.warning(self, TITLE, conflict_warning)
            return

        # Use the model's rename to avoid file-watcher handle conflicts on Windows
        index = self._fs_model.index(str(path))
        with userip_databases_lock():
            renamed = index.isValid() and self._fs_model.setData(index, new_name, Qt.ItemDataRole.EditRole)
            if renamed:
                rebind_in_app_userip_db_path(path, new_path)
                self._rebind_current_path_and_refresh(path, new_path)
        if not renamed:
            QMessageBox.critical(self, TITLE, tr('Failed to rename "{name}".', name=path.name))
            return
        self._set_status(tr('Renamed "{old}" \u2192 "{new}"', old=path.name, new=new_name))

    def _move_tree_item(self, path: Path) -> None:
        """Move a file or folder to a different directory via a folder picker."""
        move_single_tree_item(self._tree_batch_hooks(), path)
