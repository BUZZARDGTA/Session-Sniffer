"""UserIP Conflict Resolver dialog for reviewing and fixing conflicting IPs/ranges and split account groups."""

import html
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, cast, override

from PySide6.QtCore import QPoint, QSignalBlocker, Qt, QTimer
from PySide6.QtGui import QCloseEvent, QIcon, QShowEvent
from PySide6.QtWidgets import QAbstractItemView, QApplication, QDialog, QHBoxLayout, QLabel, QMenu, QMessageBox, QPushButton, QTabWidget, QTreeWidgetItem, QVBoxLayout, QWidget
from shiboken6 import isValid

from session_sniffer.constants.local import USERIP_DATABASES_DIR_PATH
from session_sniffer.constants.standalone import TITLE
from session_sniffer.guis._crashing_qthread import AsyncCallableWorker
from session_sniffer.guis._userip_split_groups_tab import (
    NO_USERNAME_TEXT,
    NOTES_COLUMN,
    USERNAMES_COLUMN,
    ResolverTreeCallbacks,
    SplitGroupsResolverTab,
    SplitGroupsSnapshot,
    add_resolver_group_header,
    aggregate_matching_entries,
    apply_resolver_tree_headers,
    build_split_groups_snapshot,
    create_configured_resolver_tree,
    finish_resolver_tree_refresh,
    parse_deduped_usernames_cell,
    populate_resolver_side_item,
    popup_resolver_context_menu,
    prompt_selected_resolver_ip,
    resolver_edited_side_details,
    rewrite_matching_entry_notes,
    selected_resolver_side_row,
    selected_resolver_side_rows,
)
from session_sniffer.guis._userip_tree_batch_ops import (
    SIDE_ROLE,
    SideDetails,
    copy_resolver_selected_row,
    create_resolver_tail_buttons,
    populate_resolver_common_menu_prefix,
    populate_resolver_ip_tools_menu,
    populate_userip_databases_menu,
    retranslate_resolver_tail_buttons,
)
from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.select_usernames_dialog import prompt_usernames_and_notes_input
from session_sniffer.guis.stylesheets import DIALOG_BUTTON_STYLESHEET
from session_sniffer.guis.theming import ICONS_DIR_PATH, get_themed_icon
from session_sniffer.guis.userip_manager_helpers import (
    dedup_userip_entries,
    format_userip_db_display_name,
    load_userip_database_model,
    refresh_userip_and_wake_renderer,
    rewrite_db_edit_entry_ip,
    save_userip_database_model,
)
from session_sniffer.guis.utils import (
    ActiveDialogRegistry,
    add_icon_menu_action,
    create_styled_context_menu,
    find_main_window,
    scale_by_ui,
    set_dialog_window_flags,
)
from session_sniffer.guis.window_layout import apply_maximize_on_show, restore_window_layout, save_table_layout, save_window_layout, should_save_window_layout
from session_sniffer.i18n import tr, tr_plural
from session_sniffer.models import GUIState
from session_sniffer.models.userip_settings_model import (
    UserIPEntryModel,
    get_current_iso_timestamp,
)
from session_sniffer.networking.ip_range import entry_ip_covers_ip, parse_ip_range
from session_sniffer.player.userip import UserIPDatabases
from session_sniffer.player.userip_loader import (
    append_userip_entries,
    collect_split_account_groups,
    find_userip_insert_index,
    get_userip_database_snapshot,
    move_userip_entries_to_database,
    userip_databases_lock,
)
from session_sniffer.player.userip_log_history import enrich_userip_entry_from_logs

if TYPE_CHECKING:
    from collections.abc import Sequence

    from session_sniffer.player.userip import UserIPConflict
    from session_sniffer.player.userip_loader import UserIPDatabaseSnapshot

_REFRESH_INTERVAL_MS = 1000
_CONFLICTS_TAB_INDEX = 0
_SPLIT_GROUPS_TAB_INDEX = 1


class _ConflictSide(NamedTuple):
    """One IP or range entry string in a specific UserIP database that takes part in a conflict."""

    db_path: Path
    entry: str


class _ConflictGroup(NamedTuple):
    """A connected set of conflicting entries."""

    sides: list[_ConflictSide]


def _build_conflict_groups(conflicts: Sequence[UserIPConflict]) -> list[_ConflictGroup]:
    """Group conflicts into connected sets of entries so each set can be resolved together."""
    parents: dict[_ConflictSide, _ConflictSide] = {}

    def _find(side: _ConflictSide) -> _ConflictSide:
        while parents[side] != side:
            parents[side] = parents[parents[side]]
            side = parents[side]
        return side

    for conflict in conflicts:
        side_a = _ConflictSide(conflict.existing_userip.db_path, conflict.existing_userip.ip)
        side_b = _ConflictSide(conflict.conflicting_database_path, conflict.conflicting_ip)
        for side in (side_a, side_b):
            parents.setdefault(side, side)
        root_a, root_b = _find(side_a), _find(side_b)
        if root_a != root_b:
            parents[root_b] = root_a

    sides_by_root: dict[_ConflictSide, list[_ConflictSide]] = {}
    for side in parents:
        sides_by_root.setdefault(_find(side), []).append(side)
    return [_ConflictGroup(sides=sides) for sides in sides_by_root.values()]


def _find_sides_conflicting_with(group: _ConflictGroup, kept_side: _ConflictSide) -> list[_ConflictSide]:
    """Return every entry from another database in `group` whose IP or range overlaps `kept_side`.

    Conflicts are only reported against the first claiming database, so the same IP in three databases yields
    two pairs; using overlap instead of reported pairs ensures keeping an entry resolves all of its conflicts at once.
    """
    kept_range = parse_ip_range(kept_side.entry)
    return [side for side in group.sides if side.db_path != kept_side.db_path and parse_ip_range(side.entry).overlaps(kept_range)]


def _aggregate_side_entries(entries: Sequence[UserIPEntryModel], target_entry: str) -> SideDetails:
    """Aggregate all `UserIPEntryModel` records matching `target_entry` into a `SideDetails` snapshot."""
    return aggregate_matching_entries(entries, lambda entry: entry.ip.strip() == target_entry)


def _collect_side_details(sides: Sequence[_ConflictSide], *, snapshot: UserIPDatabaseSnapshot | None = None) -> dict[_ConflictSide, SideDetails]:
    """Read the aggregated entry metadata for each conflicting side from *snapshot* or disk."""
    entries_by_db: dict[Path, Sequence[UserIPEntryModel]] = {}
    details_by_side: dict[_ConflictSide, SideDetails] = {}
    for side in sides:
        if side.db_path not in entries_by_db:
            cached = snapshot.entries_for(side.db_path) if snapshot is not None else None
            entries_by_db[side.db_path] = cached if cached is not None else load_userip_database_model(side.db_path).entries
        details_by_side[side] = _aggregate_side_entries(entries_by_db[side.db_path], side.entry)
    return details_by_side


def _rewrite_side_usernames(side: _ConflictSide, new_usernames: Sequence[str]) -> SideDetails | None:
    """Update the username(s) for `side` in its UserIP database file on disk and return updated `SideDetails`."""
    if not side.db_path.is_file() or not new_usernames:
        return None
    with userip_databases_lock():
        if not side.db_path.is_file():
            return None
        db_model = load_userip_database_model(side.db_path)
        matching_indices = [i for i, entry in enumerate(db_model.entries) if entry.ip.strip() == side.entry]
        if not matching_indices:
            return None

        old_entries = [db_model.entries[i] for i in matching_indices]
        existing_by_cf: dict[str, UserIPEntryModel] = {}
        for entry in old_entries:
            existing_by_cf.setdefault(entry.username.casefold(), entry)

        new_cf_set = {name.casefold() for name in new_usernames}
        reusable_old = [entry for entry in old_entries if entry.username.casefold() not in new_cf_set]
        now_iso = get_current_iso_timestamp()

        replacement_entries: list[UserIPEntryModel] = []
        for name in new_usernames:
            kept = existing_by_cf.get(name.casefold())
            if kept is not None:
                if kept.username == name:
                    replacement_entries.append(kept)
                else:
                    new_source = 'Manual' if kept.source == 'Looky' else kept.source
                    updated = kept.model_copy(update={'username': name, 'is_looky': False, 'source': new_source, 'updated_at': now_iso})
                    replacement_entries.append(enrich_userip_entry_from_logs(updated)[0])
            elif reusable_old:
                reused = reusable_old.pop(0)
                new_source = 'Manual' if reused.source == 'Looky' else reused.source
                updated = reused.model_copy(update={'username': name, 'is_looky': False, 'source': new_source, 'updated_at': now_iso})
                replacement_entries.append(enrich_userip_entry_from_logs(updated)[0])
            else:
                replacement_entries.append(enrich_userip_entry_from_logs(UserIPEntryModel(username=name, ip=side.entry))[0])

        updated_entries: list[UserIPEntryModel] = []
        last_match_index = matching_indices[-1]
        matching_index_set = set(matching_indices)
        rep_iter = iter(replacement_entries)

        for i, entry in enumerate(db_model.entries):
            if i in matching_index_set:
                if (next_rep := next(rep_iter, None)) is not None:
                    updated_entries.append(next_rep)
                if i == last_match_index:
                    updated_entries.extend(rep_iter)
            else:
                updated_entries.append(entry)

        db_model.entries = dedup_userip_entries(updated_entries)
        save_userip_database_model(side.db_path, db_model)
        return _aggregate_side_entries(db_model.entries, side.entry)


def _rewrite_side_notes(side: _ConflictSide, new_note: str) -> SideDetails | None:
    """Update the `notes` field for all entries of `side` in its UserIP database file on disk."""
    return rewrite_matching_entry_notes(side.db_path, lambda entry: entry.ip.strip() == side.entry, new_note)


def _merge_and_delete_sides(kept_side: _ConflictSide, sides_to_delete: Sequence[_ConflictSide]) -> None:
    """Merge usernames, notes, and metadata from `sides_to_delete` into `kept_side`, then delete `sides_to_delete`."""
    with userip_databases_lock():
        entries_to_delete_by_db: dict[Path, set[str]] = {}
        for side in sides_to_delete:
            entries_to_delete_by_db.setdefault(side.db_path, set()).add(side.entry)

        incoming_entries: list[UserIPEntryModel] = []
        for db_path, entries_to_delete in entries_to_delete_by_db.items():
            if not db_path.is_file():
                continue
            db_model = load_userip_database_model(db_path)
            incoming_entries.extend(
                entry.model_copy(update={'ip': kept_side.entry})
                for entry in db_model.entries
                if entry.ip.strip() in entries_to_delete
            )

        if incoming_entries and kept_side.db_path.is_file():
            kept_db_model = load_userip_database_model(kept_side.db_path)
            existing_index_by_cf: dict[str, int] = {
                entry.username.casefold(): idx
                for idx, entry in enumerate(kept_db_model.entries)
                if entry.ip.strip() == kept_side.entry
            }
            anchor_username = next(
                (entry.username for entry in reversed(kept_db_model.entries) if entry.ip.strip() == kept_side.entry),
                '',
            )
            modified = False
            for incoming in incoming_entries:
                cf_name = incoming.username.casefold()
                existing_idx = existing_index_by_cf.get(cf_name)
                if existing_idx is not None:
                    merged = kept_db_model.entries[existing_idx].merge_duplicate(incoming)
                    if merged != kept_db_model.entries[existing_idx]:
                        kept_db_model.entries[existing_idx] = merged
                        modified = True
                else:
                    insert_idx = find_userip_insert_index(
                        kept_db_model.entries,
                        incoming.username,
                        kept_side.entry,
                        anchor_username=anchor_username,
                    )
                    enriched, _ = enrich_userip_entry_from_logs(incoming)
                    kept_db_model.entries.insert(insert_idx, enriched)
                    anchor_username = enriched.username
                    existing_index_by_cf = {
                        entry.username.casefold(): idx
                        for idx, entry in enumerate(kept_db_model.entries)
                        if entry.ip.strip() == kept_side.entry
                    }
                    modified = True

            if modified:
                kept_db_model.entries = dedup_userip_entries(kept_db_model.entries)
                save_userip_database_model(kept_side.db_path, kept_db_model)

        _delete_sides(sides_to_delete)


def _move_sides_to_database(sides: Sequence[_ConflictSide], target_db_path: Path) -> bool:
    """Move all entries of *sides* from their current databases into *target_db_path*."""
    with userip_databases_lock():
        keys: set[tuple[Path, str, str]] = set()
        extra_ips: list[str] = []
        for side in sides:
            if not side.db_path.is_file() or side.db_path == target_db_path:
                continue
            extra_ips.append(side.entry)
            keys.update(
                (side.db_path, entry.username.strip().casefold(), entry.ip.strip())
                for entry in load_userip_database_model(side.db_path).entries
                if entry.ip.strip() == side.entry
            )
        return bool(keys and move_userip_entries_to_database(target_db_path, entry_keys=keys, extra_conflict_check_ips=extra_ips).moved_by_db)


def _delete_sides(sides: Sequence[_ConflictSide]) -> None:
    """Delete every entry of the given IP or range strings from their UserIP databases, then rebuild."""
    entries_to_delete_by_db: dict[Path, set[str]] = {}
    for side in sides:
        entries_to_delete_by_db.setdefault(side.db_path, set()).add(side.entry)

    with userip_databases_lock():
        for db_path, entries_to_delete in entries_to_delete_by_db.items():
            if not db_path.is_file():
                continue
            db_model = load_userip_database_model(db_path)
            kept_entries = [entry for entry in db_model.entries if entry.ip.strip() not in entries_to_delete]
            if len(kept_entries) != len(db_model.entries):
                db_model.entries = kept_entries
                save_userip_database_model(db_path, db_model)

        refresh_userip_and_wake_renderer()


def _format_side_html(side: _ConflictSide, usernames: Sequence[str]) -> str:
    """Return an HTML list item describing one conflicting entry."""
    usernames_text = ', '.join(usernames) if usernames else tr(NO_USERNAME_TEXT)
    return f'<li>"{html.escape(format_userip_db_display_name(side.db_path))}": {html.escape(usernames_text)} = {html.escape(side.entry)}</li>'


class _ResolverSnapshot(NamedTuple):
    """Unified IP-conflicts and split-groups snapshot computed off the GUI thread."""

    build_version: int
    conflict_pair_count: int
    groups: list[_ConflictGroup]
    details_by_side: dict[_ConflictSide, SideDetails]
    split_snapshot: SplitGroupsSnapshot


def _build_resolver_snapshot(*, include_disabled: bool, split_only: bool = False) -> _ResolverSnapshot:
    """Compute resolver tab data snapshots off the GUI thread in one pass."""
    snapshot = get_userip_database_snapshot(allow_refresh=True)
    split_snapshot = build_split_groups_snapshot(include_disabled=include_disabled, allow_refresh=False, snapshot=snapshot)
    if split_only:
        return _ResolverSnapshot(snapshot.build_version, 0, [], {}, split_snapshot)
    groups = _build_conflict_groups(snapshot.conflicts)
    details_by_side = _collect_side_details([side for group in groups for side in group.sides], snapshot=snapshot)
    return _ResolverSnapshot(snapshot.build_version, len(snapshot.conflicts), groups, details_by_side, split_snapshot)


class UserIPConflictResolverDialog(QDialog):
    """Non-modal window listing UserIP IP conflicts and split account groups across databases."""

    def __init__(self, parent: QWidget | None = None, *, initial_refresh: bool = True) -> None:
        """Build the UserIP Conflict Resolver dialog."""
        super().__init__(parent)
        self.setWindowTitle(tr('UserIP Conflict Resolver - {title}', title=TITLE))
        set_dialog_window_flags(self)
        self.setMinimumSize(scale_by_ui(780), scale_by_ui(450))

        self._groups: list[_ConflictGroup] = []
        self._side_rows: list[tuple[_ConflictGroup, _ConflictSide]] = []
        self._details_by_side: dict[_ConflictSide, SideDetails] = {}
        self._pending_focus_entry: str | None = None
        self._last_build_version = -1
        self._refresh_generation: int = 0
        self._refresh_worker: AsyncCallableWorker | None = None
        self._auto_select_relevant_tab: bool = True
        self._closed: bool = False
        self._refreshing: bool = False
        self._pending_full_refresh: bool = False

        root_layout = QVBoxLayout(self)
        self._tabs = QTabWidget()
        root_layout.addWidget(self._tabs)

        conflicts_tab = QWidget()
        layout = QVBoxLayout(conflicts_tab)

        self._summary_label = QLabel(tr('Loading...'))
        self._summary_label.setWordWrap(True)
        layout.addWidget(self._summary_label)

        self._tree, self._column_layout, self._edit_selected_usernames, self._edit_selected_note = create_configured_resolver_tree(
            layout,
            ResolverTreeCallbacks(
                self._show_context_menu, self._update_buttons, self._on_item_changed, self._edit_selected, self._delete_selected, lambda: self._refreshing,
            ),
            table_key='userip_conflicts',
        )

        buttons_layout = QHBoxLayout()

        self._keep_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'check.svg')), f" {tr('Keep This Entry\u2026')}")
        self._keep_button.setAutoDefault(False)
        self._keep_button.setToolTip(tr('Keep the selected entry and delete the entries that conflict with it (you will be asked to confirm)'))
        self._keep_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        self._keep_button.clicked.connect(self._keep_selected)
        buttons_layout.addWidget(self._keep_button)

        self._keep_merge_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'user-round-check.svg')), f" {tr('Keep && Merge\u2026')}")
        self._keep_merge_button.setAutoDefault(False)
        self._keep_merge_button.setToolTip(
            tr(
                'Keep the selected entry, merge usernames, notes, and metadata from the conflicting entries into it, '
                'and delete the conflicting entries (you will be asked to confirm)',
            ),
        )
        self._keep_merge_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        self._keep_merge_button.clicked.connect(self._keep_and_merge_selected)
        buttons_layout.addWidget(self._keep_merge_button)

        self._edit_button, self._delete_button, self._close_button = create_resolver_tail_buttons(
            buttons_layout,
            on_edit=self._edit_selected,
            on_delete=self._delete_selected,
            on_close=self.close,
        )

        layout.addLayout(buttons_layout)

        self._split_groups_tab = SplitGroupsResolverTab(
            self,
            on_count_changed=self._update_split_groups_tab_title,
            on_request_refresh=self._refresh,
            on_close=self.close,
        )

        self._tabs.addTab(conflicts_tab, QIcon(str(ICONS_DIR_PATH / 'scale.svg')), tr('IP Conflicts'))
        self._tabs.addTab(self._split_groups_tab, QIcon(str(ICONS_DIR_PATH / 'link.svg')), tr('Split Groups'))
        self._tabs.currentChanged.connect(self._on_tab_changed)

        # Follow rebuilds triggered elsewhere (UserIP Manager edits, external file changes, ...)
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(_REFRESH_INTERVAL_MS)
        self._refresh_timer.timeout.connect(self._refresh_if_rebuilt)
        self._refresh_timer.start()

        restore_window_layout(self, 'userip_conflict_resolver', fallback_resize=lambda: self.resize(scale_by_ui(1120), scale_by_ui(540)))
        self._update_buttons()
        if initial_refresh:
            self._refresh()
        register_language_refresh(self, self._retranslate)

    def _on_tab_changed(self, _index: int) -> None:
        """Stop overriding the active tab once the user manually chooses a tab."""
        self._auto_select_relevant_tab = False

    def _cancel_refresh_workers(self) -> None:
        """Invalidate and non-blockingly cancel any in-flight resolver refresh worker."""
        self._refresh_generation += 1
        self._refreshing = False
        self._pending_full_refresh = False
        if self._refresh_worker is not None and self._refresh_worker.isRunning():
            self._refresh_worker.cancel(0)
        self._refresh_worker = None
        if isValid(self._split_groups_tab):
            self._split_groups_tab.set_refreshing(refreshing=False)

    def request_relevant_tab_selection(self) -> None:
        """Select the most relevant tab immediately, or defer until the active refresh completes."""
        if self._refreshing:
            self._auto_select_relevant_tab = True
        else:
            self.select_most_relevant_tab()

    def _stop_and_save_layout(self) -> None:
        if not self._closed and isValid(self) and should_save_window_layout(self):
            gui_state = GUIState.load()
            if save_window_layout(self, 'userip_conflict_resolver', gui_state=gui_state) is not None:
                save_table_layout('userip_conflicts', self._column_layout, gui_state=gui_state)
                self._split_groups_tab.save_column_layout(gui_state)
                gui_state.save()
        self._closed = True
        if isValid(self._refresh_timer):
            self._refresh_timer.stop()
        self._cancel_refresh_workers()
        if isValid(self) and self.testAttribute(Qt.WidgetAttribute.WA_DeleteOnClose):
            _active_resolver_dialogs.discard('userip_conflict_resolver', self)

    @override
    def showEvent(self, event: QShowEvent) -> None:
        """Apply deferred maximization and resume polling when the resolver dialog is shown."""
        super().showEvent(event)
        apply_maximize_on_show(self)
        if self._closed:
            self._closed, self._auto_select_relevant_tab = False, True
            self._refresh_timer.start()
            self._refresh()

    @override
    def done(self, result: int) -> None:
        """Persist layouts, stop polling/workers, and schedule deletion when dismissed (e.g. via Escape)."""
        self._stop_and_save_layout()
        super().done(result)
        if isValid(self) and self.testAttribute(Qt.WidgetAttribute.WA_DeleteOnClose):
            self.deleteLater()

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop auto-refresh and persist window geometry and tree column layouts on close."""
        self._stop_and_save_layout()
        if isValid(self):
            super().closeEvent(event)

    def _retranslate(self) -> None:
        """Refresh dialog title, tab titles, tree headers, buttons, and dynamic summaries on language change."""
        self.setWindowTitle(tr('UserIP Conflict Resolver - {title}', title=TITLE))
        apply_resolver_tree_headers(self._tree)
        retranslate_resolver_tail_buttons(self._edit_button, self._delete_button, self._close_button)
        self._update_buttons()
        self._split_groups_tab.retranslate(refresh_tree=False)
        if self._tree.state() != QAbstractItemView.State.EditingState and not self._split_groups_tab.is_editing:
            self._refresh()

    def _update_split_groups_tab_title(self, count: int) -> None:
        self._tabs.setTabText(_SPLIT_GROUPS_TAB_INDEX, tr('Split Groups ({count})', count=count))

    def _populate_side_item(self, item: QTreeWidgetItem, side: _ConflictSide, details: SideDetails) -> None:
        populate_resolver_side_item(item, format_userip_db_display_name(side.db_path), side.entry, details, get_themed_icon('eye.svg'))

    def select_most_relevant_tab(self) -> None:
        """Select IP Conflicts when conflicts exist, otherwise Split Groups when split groups exist."""
        if self._groups:
            self._tabs.setCurrentIndex(_CONFLICTS_TAB_INDEX)
        elif self._split_groups_tab.group_count > 0:
            self._tabs.setCurrentIndex(_SPLIT_GROUPS_TAB_INDEX)

    def focus_on_entry(self, entry: str | None) -> None:
        """Switch to IP Conflicts and select the first conflicting entry covering `entry`, if any."""
        self._auto_select_relevant_tab = False
        self._pending_focus_entry = entry
        self._tabs.setCurrentIndex(_CONFLICTS_TAB_INDEX)
        self._refresh()

    def focus_on_split_username(self, username: str) -> None:
        """Switch to Split Groups and select the split account group containing `username`, if any."""
        self._auto_select_relevant_tab = False
        self._tabs.setCurrentIndex(_SPLIT_GROUPS_TAB_INDEX)
        self._split_groups_tab.focus_on_username(username)

    def _refresh_if_rebuilt(self) -> None:
        is_editing = self._tree.state() == QAbstractItemView.State.EditingState or self._split_groups_tab.is_editing
        has_popup = QApplication.activeModalWidget() is not None or QApplication.activePopupWidget() is not None
        if self._refresh_worker is None and UserIPDatabases.build_version != self._last_build_version and not is_editing and not has_popup:
            self._refresh()

    def _selected_side(self) -> tuple[_ConflictGroup, _ConflictSide] | None:
        return selected_resolver_side_row(self._tree, self._side_rows)

    def _selected_sides(self) -> list[tuple[_ConflictGroup, _ConflictSide]]:
        return selected_resolver_side_rows(self._tree, self._side_rows)

    @staticmethod
    def _can_keep_selections(selections: Sequence[tuple[_ConflictGroup, _ConflictSide]]) -> bool:
        """Return `True` when 1+ entries are selected with at most one entry per conflict group."""
        return bool(selections) and len({id(group) for group, _ in selections}) == len(selections)

    def _refresh(self, *, split_only: bool = False) -> None:
        """Asynchronously rebuild resolver tabs off the GUI thread."""
        if self._closed or not isValid(self):
            return
        effective_split_only = split_only and not self._pending_full_refresh
        self._pending_full_refresh = not effective_split_only
        self._refresh_generation += 1
        generation = self._refresh_generation
        include_disabled = self._split_groups_tab.include_disabled
        if not effective_split_only:
            self._refreshing = True
            self._update_buttons()
        self._split_groups_tab.set_refreshing(refreshing=True)
        if self._refresh_worker is not None and self._refresh_worker.isRunning():
            self._refresh_worker.requestInterruption()
        worker = AsyncCallableWorker(
            lambda: _build_resolver_snapshot(include_disabled=include_disabled, split_only=effective_split_only),
            name='UserIPConflictResolverRefresh',
        )

        def _on_loaded(raw_snapshot: object) -> None:
            if self._closed or not isValid(self) or generation != self._refresh_generation:
                return
            self._refresh_worker = None
            self._refreshing = False
            self._split_groups_tab.set_refreshing(refreshing=False)
            if (not effective_split_only and self._tree.state() == QAbstractItemView.State.EditingState) or self._split_groups_tab.is_editing:
                self._last_build_version = -1
                self._update_buttons()
                return
            self._pending_full_refresh = False
            self._apply_resolver_snapshot(cast('_ResolverSnapshot', raw_snapshot), split_only=effective_split_only)

        worker.result_ready.connect(_on_loaded)
        self._refresh_worker = worker
        worker.start()

    def _apply_resolver_snapshot(self, snapshot: _ResolverSnapshot, *, split_only: bool = False) -> None:
        """Apply a precomputed `_ResolverSnapshot` to resolver tabs on the GUI thread."""
        if split_only:
            self._split_groups_tab.apply_snapshot(snapshot.split_snapshot)
            return
        self._last_build_version = snapshot.build_version
        previous_selection = self._selected_side()
        previous_side = previous_selection[1] if previous_selection is not None else None

        self._groups = snapshot.groups
        self._side_rows = [(group, side) for group in self._groups for side in group.sides]
        self._details_by_side = snapshot.details_by_side

        item_to_select: QTreeWidgetItem | None = None
        focus_entry = self._pending_focus_entry
        self._pending_focus_entry = None
        scroll_value = self._tree.verticalScrollBar().value() if focus_entry is None else None
        looky_icon = get_themed_icon('eye.svg')

        with QSignalBlocker(self._tree):
            self._tree.clear()
            for group_index, group in enumerate(self._groups, start=1):
                group_entries = list(dict.fromkeys(side.entry for side in group.sides))
                group_item = add_resolver_group_header(
                    self._tree,
                    tr('Conflict {index}: {entries}', index=group_index, entries=f" {tr('vs')} ".join(group_entries)),
                )

                for side in group.sides:
                    details = self._details_by_side.get(side) or SideDetails()
                    side_item = QTreeWidgetItem()
                    populate_resolver_side_item(side_item, format_userip_db_display_name(side.db_path), side.entry, details, looky_icon)
                    side_item.setFlags(side_item.flags() | Qt.ItemFlag.ItemIsEditable)
                    side_item.setData(0, SIDE_ROLE, self._side_rows.index((group, side)))
                    group_item.addChild(side_item)
                    if item_to_select is None and (
                        (focus_entry is not None and entry_ip_covers_ip(side.entry, focus_entry)) or (focus_entry is None and side == previous_side)
                    ):
                        item_to_select = side_item

        finish_resolver_tree_refresh(self._tree, item_to_select, scroll_value=scroll_value)

        conflict_group_count = len(self._groups)
        self._tabs.setTabText(_CONFLICTS_TAB_INDEX, tr('IP Conflicts ({count})', count=conflict_group_count))
        if conflict_group_count:
            groups_part = tr_plural('{count} UserIP conflict group', '{count} UserIP conflict groups', conflict_group_count)
            pairs_part = tr_plural('{count} conflicting pair', '{count} conflicting pairs', snapshot.conflict_pair_count)
            self._summary_label.setText(
                tr(
                    '{groups} ({pairs}) found. '
                    'An IP or range claimed by several databases is ignored until only one database claims it.\n'
                    'Select an entry, then keep it (or keep & merge), edit its IP or range, or delete it.',
                    groups=groups_part,
                    pairs=pairs_part,
                ),
            )
        else:
            self._summary_label.setText(tr('No UserIP conflicts. Every IP and range belongs to a single database.'))
        self._update_buttons()
        self._split_groups_tab.apply_snapshot(snapshot.split_snapshot)
        if self._auto_select_relevant_tab:
            self._auto_select_relevant_tab = False
            self.select_most_relevant_tab()

    def _add_username_to_side(self, side: _ConflictSide) -> None:
        if self._refreshing or not side.db_path.is_file():
            return
        db_name = format_userip_db_display_name(side.db_path)
        new_usernames, entered_notes, accepted = prompt_usernames_and_notes_input(
            self,
            tr('Add Username(s)'),
            lambda count: tr_plural(
                'Enter the username to add for {entry} in "{db}":',
                'Enter the usernames to add for {entry} in "{db}":',
                count,
                entry=side.entry,
                db=db_name,
            ),
        )
        if not accepted or not new_usernames:
            return
        new_entry_models = [
            enrich_userip_entry_from_logs(UserIPEntryModel(username=name, ip=side.entry, notes=entered_notes.get(name, '')))[0]
            for name in new_usernames
        ]
        added_pairs = append_userip_entries(side.db_path, new_entry_models)
        if not added_pairs:
            QMessageBox.information(
                self,
                TITLE,
                tr_plural(
                    'The specified username already exists for {entry} in "{db}".',
                    'All specified usernames already exist for {entry} in "{db}".',
                    len(new_usernames),
                    entry=side.entry,
                    db=db_name,
                ),
            )
            return
        refresh_userip_and_wake_renderer()
        self._refresh()

    def _move_sides(self, sides: Sequence[_ConflictSide], target_db_path: Path) -> None:
        if not self._refreshing and _move_sides_to_database(sides, target_db_path):
            self._refresh()

    def _show_context_menu(self, position: QPoint) -> None:
        if self._refreshing:
            return

        def _single(menu: QMenu, row: tuple[_ConflictGroup, _ConflictSide]) -> None:
            _, side = row
            details = self._details_by_side.get(side) or SideDetails()
            single_ip = populate_resolver_common_menu_prefix(
                menu,
                self._tree,
                db_path=side.db_path,
                entry_ip=side.entry,
                details=details,
            )
            self._populate_resolution_menu_actions(menu, side, details, is_single_ip=single_ip)

        popup_resolver_context_menu(
            self._tree,
            position,
            self._side_rows,
            populate_single=_single,
            populate_multi=self._populate_multi_resolution_menu,
        )

    def _populate_multi_resolution_menu(self, menu: QMenu, selections: Sequence[tuple[_ConflictGroup, _ConflictSide]]) -> None:
        sides = [side for _, side in selections]
        count = len(sides)
        can_keep = self._can_keep_selections(selections)
        copy_act = add_icon_menu_action(menu, 'copy.svg', tr('Copy Rows ({count})', count=count), lambda: copy_resolver_selected_row(self._tree))
        copy_act.setShortcut('Ctrl+C')
        menu.addSeparator()

        keep_act = add_icon_menu_action(menu, 'check.svg', tr('Keep Selected ({count})\u2026', count=count), self._keep_selected)
        keep_act.setEnabled(can_keep)
        keep_merge_act = add_icon_menu_action(menu, 'user-round-check.svg', tr('Keep && Merge ({count})\u2026', count=count), self._keep_and_merge_selected)
        keep_merge_act.setEnabled(can_keep)
        if not can_keep:
            conflict_tip = tr('Cannot keep multiple entries from the same conflict group \u2014 select at most one winner per group.')
            keep_act.setToolTip(conflict_tip)
            keep_merge_act.setToolTip(conflict_tip)
        menu.addSeparator()

        move_db_menu = create_styled_context_menu(menu, title=tr('Move Selected ({count}) to Database', count=count), icon_name='box.svg')
        all_db_paths = [json_path for json_path in USERIP_DATABASES_DIR_PATH.rglob('*.json') if json_path.is_file()]
        only_db = sides[0].db_path if len({s.db_path for s in sides}) == 1 else None
        if not populate_userip_databases_menu(
            move_db_menu,
            all_db_paths,
            tooltip=tr('Move the selected entries to this database.'),
            handler_factory=lambda target_path: lambda: self._move_sides(sides, target_path),
            disabled_path=only_db,
        ):
            move_db_menu.setEnabled(False)
        menu.addMenu(move_db_menu)

        menu.addSeparator()
        del_act = add_icon_menu_action(menu, 'remove.svg', tr('Delete Selected ({count})\u2026', count=count), self._delete_selected)
        del_act.setShortcut('Delete')

    def _populate_resolution_menu_actions(self, menu: QMenu, side: _ConflictSide, details: SideDetails, *, is_single_ip: bool) -> None:
        add_icon_menu_action(menu, 'check.svg', tr('Keep This Entry\u2026'), self._keep_selected)
        add_icon_menu_action(menu, 'user-round-check.svg', tr('Keep && Merge\u2026'), self._keep_and_merge_selected)
        menu.addSeparator()

        rename_action = add_icon_menu_action(menu, 'square-pen.svg', tr('Rename'), self._edit_selected_usernames)
        rename_action.setShortcut('F2')
        add_icon_menu_action(menu, 'square-pen.svg', tr('Edit IP\u2026') if is_single_ip else tr('Edit Range\u2026'), self._edit_selected)
        add_icon_menu_action(menu, 'notepad-text.svg', tr('Edit Note\u2026') if details.notes else tr('Add Note\u2026'), self._edit_selected_note)

        move_db_menu = create_styled_context_menu(menu, title=tr('Move to Database'), icon_name='box.svg')
        all_db_paths = [json_path for json_path in USERIP_DATABASES_DIR_PATH.rglob('*.json') if json_path.is_file()]
        enabled_targets = populate_userip_databases_menu(
            move_db_menu,
            all_db_paths,
            tooltip=tr('Move this entry to this database.'),
            handler_factory=lambda target_path: lambda: self._move_sides([side], target_path),
            disabled_path=side.db_path,
        )
        if not enabled_targets:
            move_db_menu.setEnabled(False)
        menu.addMenu(move_db_menu)

        populate_resolver_ip_tools_menu(self, menu, side.entry, single_ip=is_single_ip)

        menu.addSeparator()
        add_icon_menu_action(menu, 'plus.svg', tr('Add Username\u2026'), lambda: self._add_username_to_side(side))

        menu.addSeparator()
        delete_action = add_icon_menu_action(menu, 'remove.svg', tr('Delete This Entry\u2026'), self._delete_selected)
        delete_action.setShortcut('Delete')

    def _on_item_changed(self, item: QTreeWidgetItem, column: int) -> None:
        edited = resolver_edited_side_details(item, column, self._side_rows, self._details_by_side)
        if edited is None:
            return
        side, details = edited

        if column == USERNAMES_COLUMN:
            new_usernames = parse_deduped_usernames_cell(item.text(USERNAMES_COLUMN))
            if not new_usernames or new_usernames == details.usernames:
                with QSignalBlocker(self._tree):
                    self._populate_side_item(item, side, details)
                return
            updated_details = _rewrite_side_usernames(side, new_usernames)
        else:
            new_note = item.text(NOTES_COLUMN).strip()
            if new_note == ', '.join(details.notes):
                with QSignalBlocker(self._tree):
                    self._populate_side_item(item, side, details)
                return
            updated_details = _rewrite_side_notes(side, new_note)

        if updated_details is None:
            QMessageBox.warning(self, TITLE, tr('The selected entry no longer exists in its database, nothing was changed.'))
            QTimer.singleShot(0, self, self._refresh)
            return

        self._details_by_side[side] = updated_details
        with QSignalBlocker(self._tree):
            self._populate_side_item(item, side, updated_details)
        prev_build_version = UserIPDatabases.build_version
        needs_full_refresh = self._pending_full_refresh or self._last_build_version != prev_build_version
        refresh_userip_and_wake_renderer()
        if not needs_full_refresh:
            self._last_build_version = UserIPDatabases.build_version
        self._refresh(split_only=not needs_full_refresh)

    def _update_buttons(self) -> None:
        selections = self._selected_sides()
        count = len(selections)
        can_keep = self._can_keep_selections(selections)
        interactive = not self._refreshing
        self._keep_button.setEnabled(interactive and can_keep)
        self._keep_button.setText(f" {tr('Keep Selected ({count})\u2026', count=count)}" if can_keep and count > 1 else f" {tr('Keep This Entry\u2026')}")
        self._keep_button.setToolTip(
            tr('Keep the selected entry(ies) and delete conflicting entries (you will be asked to confirm)')
            if can_keep or not selections
            else tr('Cannot keep multiple entries from the same conflict group \u2014 select at most one winner per group'),
        )
        self._keep_merge_button.setEnabled(interactive and can_keep)
        self._keep_merge_button.setText(f" {tr('Keep && Merge ({count})\u2026', count=count)}" if can_keep and count > 1 else f" {tr('Keep && Merge\u2026')}")
        self._keep_merge_button.setToolTip(
            tr('Keep the selected entry(ies), merge usernames, notes, and metadata from conflicting entries, and delete conflicting entries')
            if can_keep or not selections
            else tr('Cannot keep & merge multiple entries from the same conflict group \u2014 select at most one winner per group'),
        )
        self._edit_button.setEnabled(interactive and count == 1)
        self._delete_button.setEnabled(interactive and count >= 1)
        self._delete_button.setText(f" {tr('Delete Selected ({count})\u2026', count=count)}" if count > 1 else f" {tr('Delete This Entry\u2026')}")

    def _confirm_deletion(self, header: str, sides: Sequence[_ConflictSide]) -> bool:
        items_html = ''.join(
            _format_side_html(side, self._details_by_side[side].usernames if side in self._details_by_side else [])
            for side in sides
        )
        message_box = QMessageBox(QMessageBox.Icon.Warning, TITLE, tr('{header}<ul>{items}</ul>Continue?', header=header, items=items_html), parent=self)
        message_box.setTextFormat(Qt.TextFormat.RichText)
        message_box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        message_box.setDefaultButton(QMessageBox.StandardButton.No)
        return message_box.exec() == QMessageBox.StandardButton.Yes

    def _keep_selected(self) -> None:
        if self._refreshing:
            return
        selections = self._selected_sides()
        if not self._can_keep_selections(selections):
            return
        sides_to_delete = [s for group, kept_side in selections for s in _find_sides_conflicting_with(group, kept_side)]
        if not sides_to_delete:
            return
        if len(selections) == 1:
            kept_side = selections[0][1]
            kept_html = html.escape(f'{kept_side.entry} in "{format_userip_db_display_name(kept_side.db_path)}"')
            prompt = tr_plural(
                'Keep <b>{kept}</b> and delete the following conflicting entry?',
                'Keep <b>{kept}</b> and delete the following {count} conflicting entries?',
                len(sides_to_delete),
                kept=kept_html,
            )
        else:
            prompt = tr_plural(
                'Keep the <b>{selected_count} selected entries</b> and delete the following {count} conflicting entry?',
                'Keep the <b>{selected_count} selected entries</b> and delete the following {count} conflicting entries?',
                len(sides_to_delete),
                selected_count=len(selections),
            )
        if not self._confirm_deletion(prompt, sides_to_delete):
            return
        _delete_sides(sides_to_delete)
        self._refresh()

    def _keep_and_merge_selected(self) -> None:
        if self._refreshing:
            return
        selections = self._selected_sides()
        if not self._can_keep_selections(selections):
            return
        pairs = [(kept_side, _find_sides_conflicting_with(group, kept_side)) for group, kept_side in selections]
        sides_to_delete = [s for _, group_losers in pairs for s in group_losers]
        if not sides_to_delete:
            return
        if len(selections) == 1:
            kept_side = selections[0][1]
            kept_html = html.escape(f'{kept_side.entry} in "{format_userip_db_display_name(kept_side.db_path)}"')
            prompt = tr_plural(
                'Keep <b>{kept}</b>, merge usernames and metadata from the following conflicting entry into it, and delete the conflicting entry?',
                'Keep <b>{kept}</b>, merge usernames and metadata from the following {count} conflicting entries into it, and delete the conflicting entries?',
                len(sides_to_delete),
                kept=kept_html,
            )
        else:
            prompt = tr_plural(
                'Keep the <b>{selected_count} selected entries</b>, merge usernames and metadata from their conflicting entries, '
                'and delete the following {count} conflicting entry?',
                'Keep the <b>{selected_count} selected entries</b>, merge usernames and metadata from their conflicting entries, '
                'and delete the following {count} conflicting entries?',
                len(sides_to_delete),
                selected_count=len(selections),
            )
        if not self._confirm_deletion(prompt, sides_to_delete):
            return
        for kept_side, group_losers in pairs:
            if group_losers:
                _merge_and_delete_sides(kept_side, group_losers)
        self._refresh()

    def _edit_selected(self) -> None:
        if self._refreshing:
            return
        prompted = prompt_selected_resolver_ip(self, self._selected_side(), lambda s: s.entry)
        if prompted is None:
            return
        side, new_entry = prompted
        if not rewrite_db_edit_entry_ip(side.db_path, side.entry, new_entry):
            QMessageBox.warning(self, TITLE, tr('The selected entry no longer exists in its database, nothing was changed.'))
            self._refresh()
            return
        refresh_userip_and_wake_renderer()
        self._refresh()

    def _delete_selected(self) -> None:
        if self._refreshing:
            return
        selections = self._selected_sides()
        if not selections:
            return
        sides = [side for _, side in selections]
        header = tr_plural('Delete the following entry?', 'Delete the following {count} entries?', len(sides))
        if not self._confirm_deletion(header, sides):
            return
        _delete_sides(sides)
        self._refresh()


_active_resolver_dialogs: ActiveDialogRegistry[str, UserIPConflictResolverDialog] = ActiveDialogRegistry()


def count_userip_resolver_issues(*, snapshot: UserIPDatabaseSnapshot | None = None) -> tuple[int, int]:
    """Return `(ip_conflict_group_count, split_account_group_count)` across enabled UserIP databases."""
    snap = snapshot if snapshot is not None else get_userip_database_snapshot(allow_refresh=True)
    conflict_groups = _build_conflict_groups(snap.conflicts)
    split_groups, _ = collect_split_account_groups(include_disabled=False, allow_refresh=False, snapshot=snap)
    return len(conflict_groups), len(split_groups)


def apply_resolve_conflicts_button_state(button: QPushButton, conflicts_n: int, split_n: int) -> None:
    """Apply precomputed conflict and split-group counts to a 'Resolve Conflicts…' button on the GUI thread."""
    total = conflicts_n + split_n
    button.setText(f" {tr('Resolve Conflicts ({count})\u2026', count=total)}" if total else f" {tr('Resolve Conflicts\u2026')}")
    if total:
        conflicts_part = tr_plural('{count} IP conflict group', '{count} IP conflict groups', conflicts_n)
        split_part = tr_plural('{count} split account group', '{count} split account groups', split_n)
        button.setToolTip(
            tr('{conflicts}, {splits} \u2014 click to review and resolve', conflicts=conflicts_part, splits=split_part),
        )
    else:
        button.setToolTip(tr('Open the UserIP Conflict Resolver to review IP/range conflicts or account groups split across databases'))


def close_userip_conflict_resolver() -> None:
    """Close the active UserIP Conflict Resolver dialog if open."""
    _active_resolver_dialogs.close_all()


def open_userip_conflict_resolver(focus_entry: str | None = None, *, focus_split_username: str | None = None) -> None:
    """Open (or focus) the UserIP Conflict Resolver on the IP Conflicts or Split Groups tab."""
    created = False

    def _create() -> UserIPConflictResolverDialog:
        nonlocal created
        created = True
        return UserIPConflictResolverDialog(find_main_window(), initial_refresh=focus_entry is None and focus_split_username is None)

    dialog = _active_resolver_dialogs.show_or_focus('userip_conflict_resolver', _create)
    if focus_split_username is not None:
        dialog.focus_on_split_username(focus_split_username)
    elif focus_entry is not None:
        dialog.focus_on_entry(focus_entry)
    elif not created:
        dialog.request_relevant_tab_selection()
