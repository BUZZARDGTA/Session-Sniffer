"""UserIP database loading, file monitoring, and default file initialization."""

import contextlib
import hashlib
import json
import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass
from threading import RLock
from typing import TYPE_CHECKING, cast

from PySide6.QtGui import QColor

from session_sniffer.constants.local import USERIP_DATABASES_DIR_PATH
from session_sniffer.models.userip_settings_model import (
    DEFAULT_USERIP_FILES_SETTINGS,
    MAX_DETECTIONS_COUNT,
    UserIPDatabaseFile,
    UserIPEntryModel,
    UserIPSettingsModel,
    get_current_iso_timestamp,
    pick_earliest_iso,
    pick_latest_iso,
)
from session_sniffer.networking.ip_range import entry_ip_covers_ip, is_valid_ip_range_entry
from session_sniffer.player.userip import ProtectionSettings, UserIPDatabases, UserIPSettings
from session_sniffer.player.userip_groups import (
    MIN_GROUP_USERNAMES,
    UserIPAccountGroup,
    build_userip_account_groups,
    find_split_account_groups,
    get_groups_state_token,
    remove_usernames_from_groups,
    rename_username_in_groups,
    sync_canonical_names_in_groups,
)
from session_sniffer.player.userip_log_history import enrich_userip_entry_from_logs, warm_userip_log_history_cache_async
from session_sniffer.rendering_core.events import wake_rendering_core
from session_sniffer.rendering_core.modmenu_logs_parser import ModMenuLogsParser
from session_sniffer.settings import Settings
from session_sniffer.utils import FileSignature, atomic_write_text, dedup_preserve_order, get_file_signature, validate_file

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping, Sequence
    from collections.abc import Set as AbstractSet
    from datetime import datetime
    from pathlib import Path
    from typing import Any

    from session_sniffer.player.userip import UserIP, UserIPConflict

logger = logging.getLogger(__name__)

type _PublishedCacheEntry = tuple[FileSignature, UserIPSettingsModel, bool, tuple[UserIPEntryModel, ...]]


@dataclass(frozen=True, slots=True)
class UserIPDatabaseSnapshot:
    """Immutable point-in-time snapshot of parsed UserIP databases, enabled paths, and conflicts."""

    build_version: int
    databases: dict[Path, _PublishedCacheEntry]
    enabled_paths: tuple[Path, ...]
    conflicts: tuple[UserIPConflict, ...]

    def entries_for(self, db_path: Path) -> tuple[UserIPEntryModel, ...] | None:
        """Return cached entries for *db_path* from this snapshot, or `None` if absent."""
        return cached[3] if (cached := self.databases.get(_normalize_db_key(db_path))) is not None else None

    def iter_databases(self) -> list[tuple[Path, tuple[UserIPEntryModel, ...]]]:
        """Return sorted `(db_path, entries)` pairs from this snapshot."""
        return [(path, entry[3]) for path, entry in sorted(self.databases.items())]


_update_userip_databases_lock = RLock()
_last_userip_db_mod_times: dict[Path, FileSignature] = {}
_last_in_app_db_digests: dict[Path, bytes] = {}
_last_userip_groups_token: list[tuple[int, FileSignature | None]] = []
_parsed_userip_databases: dict[Path, tuple[UserIPSettings, list[UserIPEntryModel]]] = {}
_parsed_userip_settings_models: dict[Path, UserIPSettingsModel] = {}
_published_userip_snapshot: list[UserIPDatabaseSnapshot] = [UserIPDatabaseSnapshot(0, {}, (), ())]
_pending_in_app_prev_entries: dict[Path, list[UserIPEntryModel] | None] = {}
_in_app_rebuild_pending: list[bool] = [False]
_db_username_variants_cache: list[dict[str, set[str]] | None] = [None]
_warned_default_db_dir_collisions: set[Path] = set()


def _evict_cached_userip_paths(*paths: Path) -> None:
    """Drop cached signature, parsed entries, and settings for *paths* (caller must hold `_update_userip_databases_lock`)."""
    for path in paths:
        _last_userip_db_mod_times.pop(path, None)
        _parsed_userip_databases.pop(path, None)
        _parsed_userip_settings_models.pop(path, None)


def _build_userip_cache_snapshot_locked() -> UserIPDatabaseSnapshot:
    """Build an immutable read snapshot of all parsed databases (caller must hold `_update_userip_databases_lock`)."""
    databases = {
        path: (sig, settings_model, settings.enabled, tuple(entries))
        for path, (settings, entries) in _parsed_userip_databases.items()
        if (settings_model := _parsed_userip_settings_models.get(path)) is not None and (sig := _last_userip_db_mod_times.get(path)) is not None
    }
    return UserIPDatabaseSnapshot(
        UserIPDatabases.build_version, databases, tuple(UserIPDatabases.get_userip_database_filepaths()), tuple(UserIPDatabases.get_conflicts()),
    )


def _publish_userip_cache_snapshot() -> None:
    """Atomically publish a lock-free read snapshot of all parsed databases (caller must hold `_update_userip_databases_lock`)."""
    _published_userip_snapshot[0] = _build_userip_cache_snapshot_locked()


def _invalidate_db_username_variants_cache() -> None:
    """Clear the cached casefolded-username variant index (caller must hold `_update_userip_databases_lock`)."""
    _db_username_variants_cache[0] = None


def _get_db_username_variants_locked() -> dict[str, set[str]]:
    """Return `{username_cf: {stored_username, ...}}` across all parsed databases (caller must hold `_update_userip_databases_lock`)."""
    if (cached := _db_username_variants_cache[0]) is not None:
        return cached
    variants: dict[str, set[str]] = {}
    for _, entries in _parsed_userip_databases.values():
        for entry in entries:
            if cleaned := entry.username.strip():
                variants.setdefault(cleaned.casefold(), set()).add(entry.username)
    _db_username_variants_cache[0] = variants
    return variants


DEFAULT_USERIP_FILES_SETTINGS_BY_PATH: dict[Path, UserIPSettingsModel] = {
    USERIP_DATABASES_DIR_PATH / json_name: settings for json_name, settings in DEFAULT_USERIP_FILES_SETTINGS.items()
}


def _to_runtime_settings(validated_settings: UserIPSettingsModel) -> UserIPSettings:
    """Convert a persisted `UserIPSettingsModel` into a runtime `UserIPSettings` tuple."""
    protection = ProtectionSettings(enabled=validated_settings.PROTECTION, suspend_process_mode=validated_settings.PROTECTION_SUSPEND_PROCESS_MODE)
    color = QColor(validated_settings.COLOR) if validated_settings.COLOR else QColor('WHITE')
    return UserIPSettings(
        enabled=validated_settings.ENABLED, color=color, log=validated_settings.LOG,
        notifications=validated_settings.NOTIFICATIONS, voice_notifications=validated_settings.VOICE_NOTIFICATIONS, protection=protection,
    )


def _compute_db_digest(content: str | bytes) -> bytes:
    """Return a 16-byte BLAKE2b digest for UserIP database *content* normalized across line endings."""
    raw_bytes = content.encode('utf-8') if isinstance(content, str) else content
    return hashlib.blake2b(raw_bytes.replace(b'\r\n', b'\n'), digest_size=16).digest()


def _normalize_db_key(db_path: Path) -> Path:
    """Normalize *db_path* under `USERIP_DATABASES_DIR_PATH` when it resolves inside that root."""
    with contextlib.suppress(OSError, ValueError):
        resolved_root = USERIP_DATABASES_DIR_PATH.resolve()
        resolved_path = db_path.resolve()
        if resolved_path.is_relative_to(resolved_root):
            return USERIP_DATABASES_DIR_PATH / resolved_path.relative_to(resolved_root)
    return db_path


def _record_in_app_db_write(db_path: Path, content: str | bytes | None = None) -> None:
    """Record the payload digest of an in-app write to *db_path* (caller must hold `_update_userip_databases_lock`)."""
    key = _normalize_db_key(db_path)
    if content is not None:
        _last_in_app_db_digests[key] = _compute_db_digest(content)
        return
    try:
        raw_bytes = db_path.read_bytes()
    except OSError:
        _last_in_app_db_digests.pop(key, None)
        return
    _last_in_app_db_digests[key] = _compute_db_digest(raw_bytes)


def is_in_app_userip_db_content(db_path: Path, content: str | bytes) -> bool:
    """Return whether *content* matches the last payload written in-app to *db_path*."""
    with _update_userip_databases_lock:
        expected = _last_in_app_db_digests.get(_normalize_db_key(db_path))
    return expected is not None and expected == _compute_db_digest(content)


def rebind_in_app_userip_db_path(old_path: Path, new_path: Path) -> None:
    """Update tracked in-app database state after an in-app file or directory rename/move."""
    old_key = _normalize_db_key(old_path)
    with _update_userip_databases_lock:
        for tracked_path in [path for path in _last_userip_db_mod_times if path == old_key or old_key in path.parents]:
            _evict_cached_userip_paths(tracked_path)
            _pending_in_app_prev_entries.pop(tracked_path, None)
        _invalidate_db_username_variants_cache()
        for tracked_key in [path for path in _last_in_app_db_digests if path == old_key or old_key in path.parents]:
            _last_in_app_db_digests.pop(tracked_key, None)
        if new_path.is_file() and new_path.suffix.lower() == '.json':
            _record_in_app_db_write(new_path)
        elif new_path.is_dir():
            for json_file in new_path.rglob('*.json'):
                if json_file.is_file():
                    _record_in_app_db_write(json_file)


def _ensure_default_userip_files() -> None:
    """Ensure the UserIP databases directory and default `.json` files exist."""
    USERIP_DATABASES_DIR_PATH.mkdir(parents=True, exist_ok=True)
    for json_path, default_settings in DEFAULT_USERIP_FILES_SETTINGS_BY_PATH.items():
        if json_path.is_file():
            _warned_default_db_dir_collisions.discard(json_path)
            continue
        if json_path.is_dir():
            if json_path not in _warned_default_db_dir_collisions:
                _warned_default_db_dir_collisions.add(json_path)
                logger.warning('Cannot create default UserIP database "%s" because a directory with the same name exists.', json_path)
            continue
        _warned_default_db_dir_collisions.discard(json_path)
        serialized = UserIPDatabaseFile(settings=default_settings, entries=[]).serialize_to_json()
        atomic_write_text(json_path, serialized)
        _record_in_app_db_write(json_path, serialized)


def _parse_and_repair_single_raw_entry(
    raw_entry: object, json_name: str, repaired_entries: list[UserIPEntryModel], seen_pairs: dict[tuple[str, str], int],
) -> tuple[bool, bool]:
    """Validate and repair one raw entry dict; return `(required_repair, updated_from_logs)`."""
    parsed = UserIPEntryModel.parse_raw_entry(raw_entry)
    if parsed is None:
        return True, False

    base_entry, entry_clean = parsed
    ip = base_entry.ip
    if not is_valid_ip_range_entry(ip):
        logger.info('Auto-removed invalid IP entry "%s=%s" from "%s".', base_entry.username, ip, json_name)
        return True, False

    base_entry, log_enriched = enrich_userip_entry_from_logs(base_entry)

    pair_key = (base_entry.username.casefold(), ip)
    if pair_key in seen_pairs:
        existing_idx = seen_pairs[pair_key]
        repaired_entries[existing_idx] = repaired_entries[existing_idx].merge_duplicate(base_entry)
        logger.info('Auto-removed duplicate IP entry "%s=%s" from "%s".', base_entry.username, ip, json_name)
        return True, log_enriched

    seen_pairs[pair_key] = len(repaired_entries)
    repaired_entries.append(base_entry)
    return not entry_clean, log_enriched


def parse_userip_json_file(
    json_path: Path,
    *,
    raw_text: str | None = None,
    record_in_app_rewrite: bool = True,
) -> tuple[UserIPSettingsModel | None, UserIPSettings | None, list[UserIPEntryModel] | None]:
    """Parse, validate, and auto-repair a UserIP `.json` database file."""
    if raw_text is None:
        validate_file(json_path)
        try:
            raw_text = json_path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError) as e:
            logger.warning('Failed to read UserIP database "%s": %s; skipping file.', json_path.name, e)
            return None, None, None
    try:
        raw_data: object = json.loads(raw_text)
    except (ValueError, RecursionError) as e:
        logger.warning('Failed to parse UserIP database "%s": %s; skipping file.', json_path.name, e)
        return None, None, None

    if not isinstance(raw_data, dict):
        logger.warning('UserIP database "%s" root is not a JSON object; skipping file.', json_path.name)
        return None, None, None

    typed_data = cast('dict[str, Any]', raw_data)
    # `need_repair` tracks genuine auto-repairs; `need_log_sync` tracks entries only refreshed from log history.
    need_repair = list(typed_data.keys()) != ['settings', 'entries']
    need_log_sync = False

    if isinstance(raw_settings_obj := typed_data.get('settings'), dict):
        raw_settings = cast('dict[str, Any]', raw_settings_obj)
    else:
        need_repair = True
        raw_settings = DEFAULT_USERIP_FILES_SETTINGS_BY_PATH.get(json_path, UserIPSettingsModel()).model_dump()

    validated_settings, settings_rewritten = UserIPSettingsModel.validate_settings(raw_settings)
    need_repair = need_repair or settings_rewritten

    if isinstance(raw_entries_obj := typed_data.get('entries'), list):
        raw_entries = cast('list[object]', raw_entries_obj)
    else:
        need_repair, raw_entries = True, []

    repaired_entries: list[UserIPEntryModel] = []
    seen_pairs: dict[tuple[str, str], int] = {}

    for raw_entry in raw_entries:
        entry_repaired, entry_log_synced = _parse_and_repair_single_raw_entry(raw_entry, json_path.name, repaired_entries, seen_pairs)
        need_repair = need_repair or entry_repaired
        need_log_sync = need_log_sync or entry_log_synced

    if need_repair or need_log_sync:
        serialized = UserIPDatabaseFile(settings=validated_settings, entries=repaired_entries).serialize_to_json()
        atomic_write_text(json_path, serialized)
        if record_in_app_rewrite:
            _record_in_app_db_write(json_path, serialized)
        if need_repair:
            logger.info('Rewrote "%s" after auto-repairs.', json_path.name)

    return validated_settings, _to_runtime_settings(validated_settings), repaired_entries


@contextmanager
def userip_databases_lock() -> Generator[None]:
    """Serialize multi-step UserIP database read-modify-write operations against background polling."""
    with _update_userip_databases_lock:
        yield


@contextmanager
def userip_database_write(db_path: Path, *, content: str | bytes | None = None) -> Generator[None]:
    """Guard an in-app write to a UserIP database file, invalidate its cached signature, and record its payload."""
    key = _normalize_db_key(db_path)
    with _update_userip_databases_lock:
        try:
            yield
        finally:
            _evict_cached_userip_paths(key, db_path)
            _pending_in_app_prev_entries.pop(key, None)
            _invalidate_db_username_variants_cache()
            if db_path.is_file():
                _record_in_app_db_write(key, content)
            else:
                _last_in_app_db_digests.pop(key, None)


def write_userip_database_file(db_path: Path, db_model: UserIPDatabaseFile) -> str:
    """Atomically write *db_model* to *db_path*, updating in-memory UserIP caches in-place without disk re-parsing."""
    serialized = db_model.serialize_to_json()
    key = _normalize_db_key(db_path)
    with _update_userip_databases_lock:
        atomic_write_text(db_path, serialized)
        _record_in_app_db_write(key, serialized)
        new_sig = get_file_signature(key) if key.is_file() else get_file_signature(db_path)
        if new_sig is not None and key.is_relative_to(USERIP_DATABASES_DIR_PATH) and (_parsed_userip_databases or _last_userip_db_mod_times):
            if key not in _pending_in_app_prev_entries:
                _pending_in_app_prev_entries[key] = list(_parsed_userip_databases[key][1]) if key in _parsed_userip_databases else None
            _parsed_userip_databases[key] = (_to_runtime_settings(db_model.settings), list(db_model.entries))
            _parsed_userip_settings_models[key] = db_model.settings.model_copy()
            _last_userip_db_mod_times[key] = new_sig
            _in_app_rebuild_pending[0] = True
        else:
            _evict_cached_userip_paths(key, db_path)
        _invalidate_db_username_variants_cache()
    return serialized


def _snapshot_db_mod_times() -> dict[Path, FileSignature]:
    """Return a fresh `{path: FileSignature}` snapshot for every `.json` file under the databases directory."""
    if not USERIP_DATABASES_DIR_PATH.exists():
        return {}
    return {
        path: sig
        for path in USERIP_DATABASES_DIR_PATH.rglob('*.json')
        if path.is_file() and (sig := get_file_signature(path)) is not None
    }


def _sync_groups_with_db_changes(
    prev_by_db: Mapping[Path, Sequence[UserIPEntryModel]],
    new_databases: Sequence[tuple[Path, UserIPSettings, list[UserIPEntryModel]]],
) -> bool:
    """Propagate username renames and deletions from database changes into `userip_groups.json`."""
    if not prev_by_db:
        return False
    prev_exact = {cleaned for entries in prev_by_db.values() for e in entries if (cleaned := e.username.strip())}
    curr_exact = {cleaned for _, _, entries in new_databases for e in entries if (cleaned := e.username.strip())}
    if prev_exact == curr_exact:
        return False
    prev_cfs = {u.casefold() for u in prev_exact}
    curr_cfs = {u.casefold() for u in curr_exact}
    removed_cfs = prev_cfs - curr_cfs

    changed = False
    for new_u in curr_exact - prev_exact:
        if new_u.casefold() in prev_cfs and rename_username_in_groups(new_u, new_u):
            changed = True
    if not removed_cfs:
        return changed
    for db_path, _, new_entries in new_databases:
        if not (old_entries := prev_by_db.get(db_path, ())):
            continue
        old_cfs_by_ip: dict[str, set[str]] = {}
        for old_e in old_entries:
            if old_u := old_e.username.strip():
                old_cfs_by_ip.setdefault(old_e.ip, set()).add(old_u.casefold())
        unmatched_new = [
            new_e for new_e in new_entries if (new_u := new_e.username.strip()) and new_u.casefold() not in old_cfs_by_ip.get(new_e.ip, set())
        ]
        for old_e in old_entries:
            old_u = old_e.username.strip()
            if not old_u or old_u.casefold() not in removed_cfs:
                continue
            match_e = next(
                (e for e in unmatched_new if e.ip == old_e.ip and e.added_at == old_e.added_at),
                next(
                    (e for e in unmatched_new if e.username.strip().casefold() not in prev_cfs and (e.ip == old_e.ip or (old_e.added_at and e.added_at == old_e.added_at))),
                    None,
                ),
            )
            if match_e is not None:
                unmatched_new.remove(match_e)
                changed = rename_username_in_groups(old_u, match_e.username.strip()) or changed
                removed_cfs.discard(old_u.casefold())

    return bool(removed_cfs and remove_usernames_from_groups(removed_cfs)) or changed


def _reparse_changed_userip_db(
    userip_path: Path,
    last_sig: FileSignature | None,
    file_sig: FileSignature,
) -> tuple[UserIPSettingsModel | None, UserIPSettings | None, list[UserIPEntryModel] | None]:
    """Read, classify (in-app vs external), and re-parse a modified UserIP `.json` file."""
    validate_file(userip_path)
    try:
        raw_bytes = userip_path.read_bytes()
    except OSError as e:
        logger.warning('Failed to read UserIP database "%s": %s; skipping file.', userip_path.name, e)
        return None, None, None
    db_key = _normalize_db_key(userip_path)
    was_in_app = _last_in_app_db_digests.get(db_key) == _compute_db_digest(raw_bytes)
    is_external = last_sig is not None and last_sig != file_sig and not was_in_app
    if is_external:
        _last_in_app_db_digests.pop(db_key, None)
        logger.info('Detected external changes to UserIP database "%s"; re-parsed it.', userip_path.name)
    try:
        raw_text = raw_bytes.decode('utf-8')
    except UnicodeDecodeError as e:
        logger.warning('Failed to decode UserIP database "%s": %s; skipping file.', userip_path.name, e)
        return None, None, None
    return parse_userip_json_file(userip_path, raw_text=raw_text, record_in_app_rewrite=not is_external)


def _update_userip_databases_locked() -> tuple[float, bool]:
    """Run database change detection and rebuild while `_update_userip_databases_lock` is held."""
    warm_userip_log_history_cache_async()
    _ensure_default_userip_files()

    current_userip_db_mod_times = _snapshot_db_mod_times()
    current_groups_token = get_groups_state_token()
    rebuild_pending = _in_app_rebuild_pending[0]
    if not rebuild_pending and current_userip_db_mod_times == _last_userip_db_mod_times and _last_userip_groups_token == [current_groups_token]:
        return time.monotonic(), False

    if _last_userip_db_mod_times and not rebuild_pending:
        logger.debug('Detected changes in UserIP databases, re-parsing...')

    prev_by_db = {path: list(entries) for path, (_, entries) in _parsed_userip_databases.items()}
    for pending_path, pending_entries in _pending_in_app_prev_entries.items():
        if pending_entries is None:
            prev_by_db.pop(pending_path, None)
        else:
            prev_by_db[pending_path] = pending_entries
    _pending_in_app_prev_entries.clear()
    _in_app_rebuild_pending[0] = False

    for removed_path in set(_parsed_userip_databases) - set(current_userip_db_mod_times):
        _parsed_userip_databases.pop(removed_path, None)
        _parsed_userip_settings_models.pop(removed_path, None)
        _last_in_app_db_digests.pop(_normalize_db_key(removed_path), None)

    new_databases: list[tuple[Path, UserIPSettings, list[UserIPEntryModel]]] = []
    parsed_mod_times: dict[Path, FileSignature] = {}
    for userip_path, file_sig in current_userip_db_mod_times.items():
        cached = _parsed_userip_databases.get(userip_path)
        last_sig = _last_userip_db_mod_times.get(userip_path)
        if cached is None or last_sig != file_sig:
            settings_model, parsed_settings, parsed_entries = _reparse_changed_userip_db(userip_path, last_sig, file_sig)
            if settings_model is None or parsed_settings is None or parsed_entries is None:
                _parsed_userip_databases.pop(userip_path, None)
                _parsed_userip_settings_models.pop(userip_path, None)
                prev_by_db.pop(userip_path, None)
                post_parse_sig = get_file_signature(userip_path)
                if post_parse_sig is not None:
                    parsed_mod_times[userip_path] = post_parse_sig
                continue
            cached = (parsed_settings, parsed_entries)
            _parsed_userip_databases[userip_path] = cached
            _parsed_userip_settings_models[userip_path] = settings_model
            # Re-snapshot mod time *after* parsing this file because parse_userip_json_file()
            # may rewrite the file during auto-repair, advancing its mtime beyond file_sig.
            parsed_mod_times[userip_path] = get_file_signature(userip_path) or file_sig
        else:
            parsed_mod_times[userip_path] = file_sig

        new_databases.append((userip_path, *cached))

    _invalidate_db_username_variants_cache()

    if _sync_groups_with_db_changes(prev_by_db, new_databases):
        current_groups_token = get_groups_state_token()

    UserIPDatabases.populate(new_databases)
    UserIPDatabases.build()

    _last_userip_db_mod_times.clear()
    _last_userip_db_mod_times.update(parsed_mod_times)
    _last_userip_groups_token[:] = [current_groups_token]
    _publish_userip_cache_snapshot()

    return time.monotonic(), True


@contextmanager
def _try_userip_databases_lock(*, blocking: bool) -> Generator[bool]:
    """Acquire `_update_userip_databases_lock` with `blocking`, yielding whether it was acquired."""
    acquired = _update_userip_databases_lock.acquire(blocking=blocking)
    try:
        yield acquired
    finally:
        if acquired:
            _update_userip_databases_lock.release()


def update_userip_databases(*, blocking: bool = True) -> tuple[float, bool]:
    """Check for changes in UserIP database files, returning `(monotonic_ts_or_0, rebuilt)`."""
    with _try_userip_databases_lock(blocking=blocking) as acquired:
        if not acquired:
            return 0.0, False
        return _update_userip_databases_locked()


def rebuild_userip_databases() -> None:
    """Rebuild in-memory UserIP lookup indexes under lock and republish the lock-free snapshot."""
    with _update_userip_databases_lock:
        if not _update_userip_databases_locked()[1]:
            UserIPDatabases.build()
            _publish_userip_cache_snapshot()


def get_userip_database_snapshot(*, allow_refresh: bool = True) -> UserIPDatabaseSnapshot:
    """Return an atomic immutable snapshot of parsed UserIP databases, optionally refreshing under lock first."""
    if allow_refresh:
        with _update_userip_databases_lock:
            update_userip_databases()
            snap = _published_userip_snapshot[0]
            return snap if snap.databases or not _parsed_userip_databases else _build_userip_cache_snapshot_locked()
    snap = _published_userip_snapshot[0]
    if snap.databases or not UserIPDatabases.userip_databases:
        return snap
    databases = {
        _normalize_db_key(db.db_path): ((0, 0, 0, 0), UserIPSettingsModel(ENABLED=db.settings.enabled), db.settings.enabled, (*db.single_entries, *db.range_entries))
        for db in UserIPDatabases.userip_databases
    }
    return UserIPDatabaseSnapshot(
        UserIPDatabases.build_version, databases, tuple(UserIPDatabases.get_userip_database_filepaths()), tuple(UserIPDatabases.get_conflicts()),
    )


def get_cached_userip_usernames() -> list[str]:
    """Return all non-empty usernames currently cached across parsed UserIP databases without blocking."""
    if snapshot := _published_userip_snapshot[0].databases:
        return [cleaned for _sig, _model, _enabled, entries in snapshot.values() for entry in entries if (cleaned := entry.username.strip())]
    return [cleaned for db in UserIPDatabases.userip_databases for entry in (*db.single_entries, *db.range_entries) if (cleaned := entry.username.strip())]


def get_cached_userip_databases(*, allow_refresh: bool = True, enabled_only: bool = False) -> list[tuple[Path, list[UserIPEntryModel]]]:
    """Return `(database_path, entries)` pairs from cached UserIP databases."""
    snap = get_userip_database_snapshot(allow_refresh=allow_refresh)
    if enabled_only:
        return [(p, list(entries)) for p in snap.enabled_paths if (entries := snap.entries_for(p)) is not None]
    return [(p, list(entries)) for p, entries in snap.iter_databases()]


def _get_cached_userip_pair_nonblocking(db_path: Path) -> tuple[UserIPSettingsModel, tuple[UserIPEntryModel, ...]] | None:
    key = _normalize_db_key(db_path)
    with _try_userip_databases_lock(blocking=False) as acquired:
        if acquired:
            parsed, settings_model, cached_sig = _parsed_userip_databases.get(key), _parsed_userip_settings_models.get(key), _last_userip_db_mod_times.get(key)
            if parsed is not None and settings_model is not None and cached_sig is not None and cached_sig == get_file_signature(key):
                return settings_model.model_copy(), tuple(parsed[1])
            return None
    if (cached := _published_userip_snapshot[0].databases.get(key)) is not None and (sig := get_file_signature(key)) is not None and cached[0] == sig:
        return cached[1].model_copy(), cached[3]
    return None


def get_cached_userip_database_model(db_path: Path) -> UserIPDatabaseFile | None:
    """Return a cached `UserIPDatabaseFile` copy for *db_path* without stalling behind a background rebuild."""
    return UserIPDatabaseFile(settings=pair[0], entries=list(pair[1])) if (pair := _get_cached_userip_pair_nonblocking(db_path)) is not None else None


def get_cached_userip_database_settings(db_path: Path) -> UserIPSettingsModel | None:
    """Return a cached `UserIPSettingsModel` copy for *db_path* without blocking or copying entries."""
    return pair[0] if (pair := _get_cached_userip_pair_nonblocking(db_path)) is not None else None


def _load_raw_userip_db(db_path: Path, *, action_label: str) -> tuple[UserIPSettingsModel, list[UserIPEntryModel]] | None:
    """Read and validate the settings and existing entries list from a UserIP database file, preferring in-memory cache."""
    if (cached_model := get_cached_userip_database_model(db_path)) is not None:
        return cached_model.settings, cached_model.entries
    try:
        raw_data: object = json.loads(db_path.read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError) as e:
        logger.warning('Failed to read UserIP database "%s" for %s: %s', db_path, action_label, e)
        return None

    if not isinstance(raw_data, dict):
        return None

    typed_data = cast('dict[str, Any]', raw_data)
    raw_settings_obj: object = typed_data.get('settings')
    raw_settings = cast('dict[str, Any]', raw_settings_obj) if isinstance(raw_settings_obj, dict) else {}
    validated_settings, _ = UserIPSettingsModel.validate_settings(raw_settings)

    raw_entries_obj: object = typed_data.get('entries')
    raw_entries = cast('list[object]', raw_entries_obj) if isinstance(raw_entries_obj, list) else []
    entries = [parsed[0] for item in raw_entries if (parsed := UserIPEntryModel.parse_raw_entry(item)) is not None]
    return validated_settings, entries


def _write_userip_db(
    db_path: Path, settings: UserIPSettingsModel, entries: list[UserIPEntryModel], *, action_label: str, sync_groups: bool = True,
) -> bool:
    """Serialize and write a UserIP database file, updating in-memory caches in-place when available."""
    serialized = UserIPDatabaseFile(settings=settings, entries=entries).serialize_to_json()
    key = _normalize_db_key(db_path)
    try:
        with _update_userip_databases_lock:
            atomic_write_text(db_path, serialized)
            _record_in_app_db_write(key, serialized)
            new_sig = get_file_signature(key) if key.is_file() else get_file_signature(db_path)
            if (
                _parsed_userip_databases and new_sig is not None and key in _last_userip_db_mod_times
                and _last_userip_db_mod_times.keys() == _parsed_userip_databases.keys() and not _in_app_rebuild_pending[0]
            ):
                prev_by_db = {path: list(db_entries) for path, (_, db_entries) in _parsed_userip_databases.items()} if sync_groups else {}
                _parsed_userip_databases[key] = (_to_runtime_settings(settings), list(entries))
                _parsed_userip_settings_models[key] = settings.model_copy()
                _last_userip_db_mod_times[key] = new_sig
                _invalidate_db_username_variants_cache()
                new_databases = [(path, db_settings, db_entries) for path, (db_settings, db_entries) in _parsed_userip_databases.items()]
                if sync_groups and _sync_groups_with_db_changes(prev_by_db, new_databases):
                    _last_userip_groups_token[:] = [get_groups_state_token()]
                UserIPDatabases.populate(new_databases)
                UserIPDatabases.build()
                _publish_userip_cache_snapshot()
            else:
                _evict_cached_userip_paths(key, db_path)
                _invalidate_db_username_variants_cache()
    except OSError as e:
        logger.warning('Failed to write UserIP database "%s" for %s: %s', db_path, action_label, e)
        return False
    return True


def find_userip_insert_index(entries: Sequence[UserIPEntryModel], username: str, ip_or_range: str, *, anchor_username: str = '') -> int:
    """Return the index in *entries* immediately after the last matching IP, username, grouped cluster member, or covering range."""
    username_cf, anchor_cf = username.casefold(), anchor_username.casefold()
    cluster_cfs = {member.casefold() for member in UserIPDatabases.get_cluster_for_username(username)}
    if anchor_username:
        cluster_cfs.update(member.casefold() for member in UserIPDatabases.get_cluster_for_username(anchor_username))
    rev_indices = range(len(entries) - 1, -1, -1)
    for match_idx in (
        next((i for i in rev_indices if anchor_cf and entries[i].username.casefold() == anchor_cf and entries[i].ip == ip_or_range), None),
        next((i for i in rev_indices if entries[i].ip == ip_or_range), None),
        next((i for i in rev_indices if entries[i].username.casefold() in {username_cf, anchor_cf} - {''}), None),
        next((i for i in rev_indices if cluster_cfs and entries[i].username.casefold() in cluster_cfs), None),
        next((i for i in rev_indices if entry_ip_covers_ip(entries[i].ip, ip_or_range)), None),
    ):
        if match_idx is not None:
            return match_idx + 1
    return len(entries)


def append_userip_entry_if_missing(db_path: Path, username: str, ip: str, *, is_looky: bool = False) -> bool:
    """Append a `{username, ip}` entry to the UserIP `.json` database file if not already covered."""
    cleaned_username, cleaned_ip = username.strip(), ip.strip()
    if not cleaned_username or not cleaned_ip or not db_path.is_file():
        return False

    with _update_userip_databases_lock:
        if (loaded := _load_raw_userip_db(db_path, action_label='auto-feed')) is None:
            return False
        validated_settings, entries = loaded
        username_cf = cleaned_username.casefold()
        if any(entry.username.casefold() == username_cf and entry_ip_covers_ip(entry.ip, cleaned_ip) for entry in entries):
            return False
        new_entry, _ = enrich_userip_entry_from_logs(UserIPEntryModel(username=cleaned_username, ip=cleaned_ip, is_looky=is_looky, notes='', source='Auto-IP'))
        entries.insert(find_userip_insert_index(entries, cleaned_username, cleaned_ip), new_entry)
        return _write_userip_db(db_path, validated_settings, entries, action_label='auto-feed')


def _update_matching_userip_entries(db_path: Path, ip_address: str, apply_update: Callable[[UserIPEntryModel], UserIPEntryModel]) -> UserIP | None:
    """Rewrite every entry in `db_path` whose IP or range covers `ip_address` through `apply_update`."""
    cleaned_ip = ip_address.strip()
    if not cleaned_ip or not db_path.is_file():
        return None

    modified = False
    key = _normalize_db_key(db_path)
    with _update_userip_databases_lock:
        if (loaded := _load_raw_userip_db(db_path, action_label='player activity')) is None:
            return None
        validated_settings, entries = loaded
        for idx, entry in enumerate(entries):
            if entry_ip_covers_ip(entry.ip, cleaned_ip):
                updated_entry = apply_update(entry)
                if updated_entry != entry:
                    entries[idx] = updated_entry
                    modified = True
        if modified and not _write_userip_db(db_path, validated_settings, entries, action_label='player activity', sync_groups=False):
            return None

    if modified and key not in _last_userip_db_mod_times:
        update_userip_databases()
    return UserIPDatabases.resolve_userip(cleaned_ip)


def _apply_detection_to_entry(entry: UserIPEntryModel, timestamp: str) -> UserIPEntryModel:
    """Apply a live player join detection to `entry` while merging historical log statistics."""
    already_counted = entry.detections_count > 0 and entry.last_seen_at is not None and pick_latest_iso(entry.last_seen_at, timestamp) == entry.last_seen_at
    if already_counted and entry.first_seen_at is not None:
        return entry
    incremented_count = entry.detections_count if already_counted else min(MAX_DETECTIONS_COUNT, entry.detections_count + 1)
    enriched_entry, _ = enrich_userip_entry_from_logs(entry)
    first_seen_at = pick_earliest_iso(enriched_entry.first_seen_at, timestamp)
    last_seen_at = pick_latest_iso(enriched_entry.last_seen_at, timestamp)
    earliest_seen = pick_earliest_iso(first_seen_at, last_seen_at)
    added_at = pick_earliest_iso(enriched_entry.added_at, earliest_seen) if earliest_seen is not None else enriched_entry.added_at
    return enriched_entry.model_copy(
        update={'detections_count': min(MAX_DETECTIONS_COUNT, max(incremented_count, enriched_entry.detections_count)),
                'first_seen_at': first_seen_at, 'last_seen_at': last_seen_at, 'added_at': added_at},
    )


def record_userip_detection(db_path: Path, ip_address: str, joined_at: datetime) -> UserIP | None:
    """Increment `detections_count` and merge `joined_at` into `first_seen_at` / `last_seen_at` for entries matching `ip_address`."""
    timestamp = joined_at.isoformat(timespec='seconds')
    return _update_matching_userip_entries(db_path, ip_address, lambda entry: _apply_detection_to_entry(entry, timestamp))


def record_userip_last_seen(db_path: Path, ip_address: str, last_seen: datetime) -> UserIP | None:
    """Merge the player's last activity time into `last_seen_at` for entries matching `ip_address`."""
    timestamp = last_seen.isoformat(timespec='seconds')
    return _update_matching_userip_entries(
        db_path, ip_address, lambda entry: enrich_userip_entry_from_logs(entry.model_copy(update={'last_seen_at': pick_latest_iso(entry.last_seen_at, timestamp)}))[0],
    )


_FALLBACK_DB_SETTINGS = UserIPSettingsModel(LOG=True, NOTIFICATIONS=True)


def _load_or_init_userip_db_model(db_path: Path) -> UserIPDatabaseFile:
    """Load *db_path* from cache or disk (enriching from logs), or initialize a default empty model when absent."""
    if db_path.is_file():
        if (cached_model := get_cached_userip_database_model(db_path)) is not None:
            return cached_model
        if (loaded := _load_raw_userip_db(db_path, action_label='database load')) is not None:
            settings, raw_entries = loaded
            return UserIPDatabaseFile(settings=settings, entries=[enrich_userip_entry_from_logs(e)[0] for e in raw_entries])
    default_settings = DEFAULT_USERIP_FILES_SETTINGS_BY_PATH.get(_normalize_db_key(db_path))
    return UserIPDatabaseFile(settings=(default_settings or _FALLBACK_DB_SETTINGS).model_copy(), entries=[])


def sync_userip_username_casing(canonical_by_cf: Mapping[str, str], *, rebuild_immediately: bool = False) -> bool:
    """Rewrite UserIP database entries and group canonical names whose casing differs from *canonical_by_cf*."""
    if not canonical_by_cf:
        return False
    modmenu_canonical = ModMenuLogsParser.get_canonical_usernames_by_cf() if Settings.is_gta5_feature_set() else {}
    normalized_canonical = {
        folded: modmenu_canonical.get(folded, clean_name)
        for raw_cf, raw_name in canonical_by_cf.items()
        if (clean_name := raw_name.strip()) and (folded := raw_cf.strip().casefold() or clean_name.casefold())
    }
    if not normalized_canonical:
        return False
    modified_dbs = 0
    with _update_userip_databases_lock:
        if not _parsed_userip_databases and USERIP_DATABASES_DIR_PATH.exists():
            _update_userip_databases_locked()
        variants_by_cf = _get_db_username_variants_locked()
        mismatched_cfs = {
            cf for cf, canonical_name in normalized_canonical.items()
            if (existing_variants := variants_by_cf.get(cf)) is not None and (len(existing_variants) > 1 or canonical_name not in existing_variants)
        }
        if mismatched_cfs:
            now_iso = get_current_iso_timestamp()
            for db_path, (_, entries) in list(_parsed_userip_databases.items()):
                if not db_path.is_file() or not any(
                    (entry_cf := entry.username.strip().casefold()) in mismatched_cfs and entry.username != normalized_canonical[entry_cf] for entry in entries
                ):
                    continue
                db_model = _load_or_init_userip_db_model(db_path)
                updated_entries = [
                    entry.model_copy(update={'username': target_name, 'updated_at': now_iso})
                    if (target_name := normalized_canonical.get(entry.username.strip().casefold())) is not None and entry.username != target_name
                    else entry
                    for entry in db_model.entries
                ]
                if rewritten_count := sum(1 for old_e, new_e in zip(db_model.entries, updated_entries, strict=True) if old_e is not new_e):
                    db_model.entries = updated_entries
                    write_userip_database_file(db_path, db_model)
                    modified_dbs += 1
                    logger.info('Rewrote %d UserIP entr%s in "%s" to match canonical casing.', rewritten_count, 'y' if rewritten_count == 1 else 'ies', db_path.name)
        changed = bool(modified_dbs or sync_canonical_names_in_groups(normalized_canonical))
        if changed and rebuild_immediately:
            _update_userip_databases_locked()
        return changed


def append_userip_entries(db_path: Path, entries: Sequence[UserIPEntryModel], *, anchor_usernames_by_ip: Mapping[str, str] | None = None) -> set[tuple[str, str]]:
    """Add entries to a UserIP `.json` database file, inserting next to matching IPs or usernames and avoiding duplicates."""
    modmenu_canonical = ModMenuLogsParser.get_canonical_usernames_by_cf() if Settings.is_gta5_feature_set() else {}
    with _update_userip_databases_lock:
        db_model = _load_or_init_userip_db_model(db_path)
        existing_by_pair: dict[tuple[str, str], UserIPEntryModel] = {(entry.username.casefold(), entry.ip): entry for entry in db_model.entries}
        added_pairs, modified, now_iso = set[tuple[str, str]](), False, get_current_iso_timestamp()

        for entry in entries:
            username, ip_or_range = entry.username.strip(), entry.ip.strip()
            if not username or not ip_or_range:
                continue
            username_cf = username.casefold()
            effective_username = modmenu_canonical.get(username_cf, username) if entry.is_looky else username
            cf_pair = (username_cf, ip_or_range)
            existing_entry = existing_by_pair.get(cf_pair)
            if existing_entry is None:
                new_entry, _ = enrich_userip_entry_from_logs(entry.model_copy(update={'username': effective_username, 'ip': ip_or_range, 'notes': entry.notes.strip()}))
                existing_by_pair[cf_pair] = new_entry
                added_pairs.add((effective_username, ip_or_range))
                anchor_user = anchor_usernames_by_ip.get(ip_or_range, '') if anchor_usernames_by_ip is not None else ''
                db_model.entries.insert(find_userip_insert_index(db_model.entries, effective_username, ip_or_range, anchor_username=anchor_user), new_entry)
                modified = True
            elif (entry.is_looky and (not existing_entry.is_looky or existing_entry.username != effective_username)) or (entry.notes.strip() and not existing_entry.notes):
                existing_index = db_model.entries.index(existing_entry)
                upgraded_looky = existing_entry.is_looky or entry.is_looky
                new_username = effective_username if entry.is_looky else existing_entry.username
                upd = {
                    'username': new_username, 'is_looky': upgraded_looky, 'source': 'Looky' if upgraded_looky else existing_entry.source,
                    'notes': existing_entry.notes or entry.notes.strip(), 'updated_at': now_iso,
                }
                updated_entry, _ = enrich_userip_entry_from_logs(existing_entry.model_copy(update=upd))
                db_model.entries[existing_index] = updated_entry
                existing_by_pair[cf_pair] = updated_entry
                added_pairs.add((new_username, ip_or_range))
                modified = True

        if modified:
            write_userip_database_file(db_path, db_model)
    return added_pairs


@dataclass(frozen=True, slots=True)
class UserIPMoveResult:
    """Summary of entries moved across UserIP databases by `move_userip_entries_to_database`."""

    moved_by_db: dict[Path, list[UserIPEntryModel]]
    added_pairs: set[tuple[str, str]]
    updated_at: str

    @property
    def total_moved(self) -> int:
        """Return total number of entry records moved out of source databases."""
        return sum(len(items) for items in self.moved_by_db.values())

    @property
    def moved_ips(self) -> list[str]:
        """Return deduplicated IP/range strings across all moved entries."""
        return dedup_preserve_order(entry.ip for items in self.moved_by_db.values() for entry in items)


def move_userip_entries_to_database(
    target_db_path: Path,
    *,
    entry_keys: AbstractSet[tuple[Path, str, str]] | None = None,
    covering_ips: Sequence[str] | None = None,
    extra_conflict_check_ips: Sequence[str] = (),
) -> UserIPMoveResult:
    """Atomically move matching entries from source UserIP databases into *target_db_path*, rebuild caches, and wake renderer."""
    now_iso = get_current_iso_timestamp()
    moved_by_db: dict[Path, list[UserIPEntryModel]] = {}
    added_pairs: set[tuple[str, str]] = set()
    candidate_dbs = (
        sorted({db_path for db_path, _, _ in entry_keys if db_path != target_db_path})
        if entry_keys is not None
        else [p for p in UserIPDatabases.get_userip_database_filepaths() if p != target_db_path]
    )
    if not candidate_dbs or (entry_keys is None and (covering_ips is None or not covering_ips)):
        return UserIPMoveResult(moved_by_db=moved_by_db, added_pairs=added_pairs, updated_at=now_iso)

    target_ips: Sequence[str] = covering_ips if covering_ips is not None else ()
    with _update_userip_databases_lock:
        pending_writes: list[tuple[Path, UserIPSettingsModel, list[UserIPEntryModel], list[UserIPEntryModel]]] = []
        for src_db in candidate_dbs:
            if not src_db.is_file():
                continue
            db_model = _load_or_init_userip_db_model(src_db)
            if not db_model.entries:
                continue
            kept_entries, moved_entries = list[UserIPEntryModel](), list[UserIPEntryModel]()
            for entry in db_model.entries:
                matched = (src_db, entry.username.strip().casefold(), entry.ip.strip()) in entry_keys if entry_keys is not None else any(
                    entry_ip_covers_ip(entry.ip, sel_ip) for sel_ip in target_ips
                )
                if matched:
                    moved_entries.append(entry.model_copy(update={'updated_at': now_iso}))
                else:
                    kept_entries.append(entry)
            if moved_entries:
                pending_writes.append((src_db, db_model.settings, kept_entries, moved_entries))

        if pending_writes:
            added_pairs = append_userip_entries(target_db_path, [entry for _, _, _, moved_entries in pending_writes for entry in moved_entries])
            for src_db, settings, kept_entries, moved_entries in pending_writes:
                write_userip_database_file(src_db, UserIPDatabaseFile(settings=settings, entries=kept_entries))
                moved_by_db[src_db] = moved_entries
            update_userip_databases()
            wake_rendering_core()

    result = UserIPMoveResult(moved_by_db=moved_by_db, added_pairs=added_pairs, updated_at=now_iso)
    if moved_by_db:
        UserIPDatabases.renotify_if_conflicting(dedup_preserve_order(extra_conflict_check_ips, result.moved_ips))
    return result


def _read_db_entry_pairs(
    db_path: Path, cached_by_key: Mapping[Path, tuple[bool, Sequence[UserIPEntryModel]]], *, allow_disk_fallback: bool = True,
) -> tuple[bool, list[tuple[str, str]]]:
    """Return `(is_enabled, [(username, ip), ...])` for *db_path* from cache or disk."""
    if (cached := cached_by_key.get(_normalize_db_key(db_path))) is not None:
        return cached[0], [(entry.username, entry.ip) for entry in cached[1]]
    if allow_disk_fallback and (loaded := _load_raw_userip_db(db_path, action_label='group scan')) is not None:
        return loaded[0].ENABLED, [(entry.username, entry.ip) for entry in loaded[1]]
    return True, []


def _collect_database_entry_pairs(
    *, include_disabled: bool = False, override_entries_by_db: Mapping[Path, Sequence[tuple[str, str]]] | None = None,
    allow_refresh: bool = True, snapshot: UserIPDatabaseSnapshot | None = None,
) -> tuple[list[tuple[Path, Sequence[tuple[str, str]]]], frozenset[Path], tuple[UserIPConflict, ...]]:
    """Collect `(databases_entries, disabled_db_paths, conflicts)` across enabled (and optionally disabled) UserIP databases."""
    snap = snapshot if snapshot is not None else get_userip_database_snapshot(allow_refresh=allow_refresh)
    from_snapshot = bool(snap.databases)
    cached_by_key: dict[Path, tuple[bool, Sequence[UserIPEntryModel]]] = {p: (en, es) for p, (_, _, en, es) in snap.databases.items()} if from_snapshot else {}
    overrides_by_key = {_normalize_db_key(p): (p, pairs) for p, pairs in override_entries_by_db.items()} if override_entries_by_db is not None else {}
    seen_keys: set[Path] = set()
    disabled_paths: set[Path] = set()
    databases_entries: list[tuple[Path, Sequence[tuple[str, str]]]] = []
    for db_path in (snap.enabled_paths if from_snapshot else (p for p in snap.enabled_paths if p.is_file())):
        norm_key = _normalize_db_key(db_path)
        seen_keys.add(norm_key)
        _, pairs = _read_db_entry_pairs(db_path, cached_by_key, allow_disk_fallback=allow_refresh)
        databases_entries.append((db_path, overrides_by_key[norm_key][1] if norm_key in overrides_by_key else pairs))
    if include_disabled:
        disabled_candidates = sorted(cached_by_key) if from_snapshot else (
            sorted(p for p in USERIP_DATABASES_DIR_PATH.rglob('*.json') if p.is_file()) if USERIP_DATABASES_DIR_PATH.exists() else []
        )
        for json_path in disabled_candidates:
            if (norm_key := _normalize_db_key(json_path)) in seen_keys:
                continue
            seen_keys.add(norm_key)
            is_enabled, pairs = _read_db_entry_pairs(json_path, cached_by_key, allow_disk_fallback=allow_refresh)
            if not is_enabled:
                disabled_paths.add(json_path)
            databases_entries.append((json_path, overrides_by_key[norm_key][1] if norm_key in overrides_by_key else pairs))
    for norm_key, (orig_path, override_pairs) in overrides_by_key.items():
        if norm_key not in seen_keys:
            if not _read_db_entry_pairs(orig_path, cached_by_key, allow_disk_fallback=allow_refresh)[0]:
                disabled_paths.add(orig_path)
            databases_entries.append((orig_path, override_pairs))
    return databases_entries, frozenset(disabled_paths), snap.conflicts


def collect_userip_account_groups(
    *, include_disabled: bool = False, excluded_cfs: AbstractSet[str] = frozenset(), extra_seed_usernames: Sequence[str] = (),
    override_entries_by_db: Mapping[Path, Sequence[tuple[str, str]]] | None = None, allow_refresh: bool = True,
) -> list[UserIPAccountGroup]:
    """Return all connected `UserIPAccountGroup`s across enabled (and optionally disabled) UserIP databases."""
    databases_entries, _, _ = _collect_database_entry_pairs(include_disabled=include_disabled, override_entries_by_db=override_entries_by_db, allow_refresh=allow_refresh)
    return build_userip_account_groups(databases_entries, excluded_cfs=excluded_cfs, extra_seed_usernames=extra_seed_usernames)


def collect_split_account_groups(
    *, include_disabled: bool = False, allow_refresh: bool = True, snapshot: UserIPDatabaseSnapshot | None = None,
) -> tuple[list[UserIPAccountGroup], frozenset[Path]]:
    """Scan enabled (and optionally disabled) UserIP databases and return `(split_groups, disabled_db_paths)`."""
    databases_entries, disabled_paths, conflicts = _collect_database_entry_pairs(include_disabled=include_disabled, allow_refresh=allow_refresh, snapshot=snapshot)
    conflicting = {
        side
        for conflict in conflicts
        for side in ((conflict.existing_userip.db_path, conflict.existing_userip.ip), (conflict.conflicting_database_path, conflict.conflicting_ip))
    }
    return find_split_account_groups(databases_entries, conflicting_entries=conflicting), disabled_paths


def get_account_group_clusters_map(
    *, include_disabled: bool = False, override_entries_by_db: Mapping[Path, Sequence[tuple[str, str]]] | None = None, allow_refresh: bool = True,
) -> dict[str, list[str]]:
    """Return `{username_cf: [canonical_member, ...]}` across all multi-member `UserIPAccountGroup`s."""
    groups = collect_userip_account_groups(include_disabled=include_disabled, override_entries_by_db=override_entries_by_db, allow_refresh=allow_refresh)
    return {cf: list(group.usernames) for group in groups if len(group.usernames) >= MIN_GROUP_USERNAMES for cf in group.usernames_cf}
