"""Parse mod menu logs to update the mapping of IPs to usernames and session host state."""

import logging
import re
from collections import defaultdict
from dataclasses import dataclass
from operator import itemgetter
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, ClassVar

from session_sniffer.error_messages import format_type_error
from session_sniffer.networking.third_party_servers import is_gta5_relay_ip
from session_sniffer.utils import FileSignature, get_documents_dir, get_file_signature

if TYPE_CHECKING:
    from collections.abc import Iterable

logger = logging.getLogger(__name__)

FileModTimes = dict[Path, FileSignature]
UsernamesByIP = defaultdict[str, list[str]]

RE_MODMENU_LOGS_USER_PATTERN = re.compile(
    r'^user:(?P<username>[\w._-]{1,16}), '
    r'scid:\d{1,9}, '
    r'ip:(?P<ip>(?:\d{1,3}\.){3}\d{1,3}), '
    r'timestamp:(?P<timestamp>\d{10})$',
)

STAND__PLUGIN__LOG_PATH = Path.home() / 'AppData' / 'Roaming' / 'Stand' / 'Lua Scripts' / 'Session_Sniffer-plugin' / 'log.txt'
CHERAX__PLUGIN__LOG_PATH = get_documents_dir() / 'Cherax' / 'Lua' / 'Session_Sniffer-plugin' / 'log.txt'
LEXIS__PLUGIN__LOG_PATH = Path.home() / 'Lexis' / 'Grand Theft Auto V' / 'scripts' / 'Session_Sniffer-plugin' / 'log.txt'

STAND__PLUGIN__HOST_PATH = STAND__PLUGIN__LOG_PATH.with_name('session_host.txt')
CHERAX__PLUGIN__HOST_PATH = CHERAX__PLUGIN__LOG_PATH.with_name('session_host.txt')
LEXIS__PLUGIN__HOST_PATH = LEXIS__PLUGIN__LOG_PATH.with_name('session_host.txt')

CHERAX__PLUGIN__RELAYS_PATH = CHERAX__PLUGIN__LOG_PATH.with_name('session_relays.txt')

LOGS_PATHS = (
    STAND__PLUGIN__LOG_PATH,
    CHERAX__PLUGIN__LOG_PATH,
    LEXIS__PLUGIN__LOG_PATH,
)

SESSION_HOST_PATHS: tuple[tuple[str, Path], ...] = (
    ('Stand', STAND__PLUGIN__HOST_PATH),
    ('Cherax', CHERAX__PLUGIN__HOST_PATH),
    ('Lexis', LEXIS__PLUGIN__HOST_PATH),
)

SESSION_RELAYS_PATHS = (
    CHERAX__PLUGIN__RELAYS_PATH,
)


@dataclass(frozen=True, slots=True)
class ModMenuSessionHostEntry:
    """Resolved session host entry reported by a mod menu Lua plugin."""

    menu_name: str
    username: str
    ip: str


@dataclass(frozen=True, slots=True)
class _RelayUsernamesCache:
    """Cached filtered relay IP-to-usernames snapshot for a specific timestamp cutoff."""

    valid: bool
    min_timestamp: int | None
    usernames_by_ip: dict[str, list[str]]


_EMPTY_RELAY_CACHE = _RelayUsernamesCache(valid=False, min_timestamp=None, usernames_by_ip={})


class ModMenuLogsParser:
    """Thread-safe parser to extract and track IP-to-username mappings and session host state from mod menu logs."""

    _lock: ClassVar[Lock] = Lock()
    _last_mod_times: ClassVar[FileModTimes] = {}
    _last_host_mod_times: ClassVar[FileModTimes] = {}
    _last_relays_mod_times: ClassVar[FileModTimes] = {}
    _ip_to_usernames_map: ClassVar[dict[str, list[str]]] = {}
    _host_ip_to_usernames_map: ClassVar[UsernamesByIP] = defaultdict(list)
    _relay_ip_to_entries_map: ClassVar[dict[str, tuple[tuple[str, int], ...]]] = {}
    _cached_relay_usernames: ClassVar[_RelayUsernamesCache] = _EMPTY_RELAY_CACHE
    _session_host_entry: ClassVar[ModMenuSessionHostEntry | None] = None
    _active_host_menu_name: ClassVar[str | None] = None
    _canonical_usernames_by_cf: ClassVar[dict[str, str]] = {}
    version: ClassVar[int] = 0

    @staticmethod
    def _snapshot_paths_mod_times(paths: Iterable[Path]) -> FileModTimes:
        """Return current file signatures for all existing files in *paths*."""
        return {path: sig for path in paths if path.is_file() and (sig := get_file_signature(path)) is not None}

    @classmethod
    def _snapshot_file_mod_times(cls) -> FileModTimes:
        """Return current file signatures of all existing log files."""
        return cls._snapshot_paths_mod_times(LOGS_PATHS)

    @classmethod
    def _snapshot_host_file_mod_times(cls) -> FileModTimes:
        """Return current file signatures of all existing session host files."""
        return cls._snapshot_paths_mod_times(path for _, path in SESSION_HOST_PATHS)

    @classmethod
    def _snapshot_relays_file_mod_times(cls) -> FileModTimes:
        """Return current file signatures of all existing session relays files."""
        return cls._snapshot_paths_mod_times(SESSION_RELAYS_PATHS)

    @staticmethod
    def _parse_session_host_files(host_mod_times: FileModTimes) -> tuple[str | None, ModMenuSessionHostEntry | None, set[Path]]:
        """Parse the most recently modified session_host.txt file."""
        if not host_mod_times:
            return None, None, set()

        menu_by_path = {path: menu_name for menu_name, path in SESSION_HOST_PATHS}
        newest_path = max(host_mod_times.items(), key=itemgetter(1))[0]
        newest_menu_name = menu_by_path.get(newest_path)
        failed_paths: set[Path] = set()

        if not newest_path.is_file():
            failed_paths.add(newest_path)
            return newest_menu_name, None, failed_paths

        matched_entry: ModMenuSessionHostEntry | None = None
        try:
            with newest_path.open(encoding='utf-8') as file:
                for line in file:
                    match = RE_MODMENU_LOGS_USER_PATTERN.fullmatch(line.rstrip())
                    if not match:
                        continue

                    username, ip = match.group('username', 'ip')
                    if not isinstance(username, str):
                        raise TypeError(format_type_error(username, str))
                    if not isinstance(ip, str):
                        raise TypeError(format_type_error(ip, str))

                    matched_entry = ModMenuSessionHostEntry(
                        menu_name=menu_by_path[newest_path],
                        username=username,
                        ip=ip,
                    )
        except (OSError, UnicodeDecodeError) as e:
            logger.debug('Failed to read mod menu session host file "%s": %s', newest_path, e)
            failed_paths.add(newest_path)
        else:
            return newest_menu_name, matched_entry, failed_paths

        return newest_menu_name, None, failed_paths

    @staticmethod
    def _upsert_username_ci(usernames: list[str], username: str, *, overwrite_casing: bool = True) -> bool:
        """Insert *username* into *usernames* deduplicating case-insensitively, optionally updating existing casing."""
        target_cf = username.casefold()
        for index, existing in enumerate(usernames):
            if existing.casefold() == target_cf:
                if overwrite_casing and existing != username:
                    usernames[index] = username
                    return True
                return False
        usernames.append(username)
        return True

    @staticmethod
    def _parse_ip_usernames_files(
        paths: Iterable[Path],
        expected_mod_times: FileModTimes,
        file_kind: str,
        *,
        skip_relay_ips: bool = False,
    ) -> tuple[dict[str, list[str]], set[Path]]:
        """Parse mod menu line-based log files into an ordered IP-to-usernames map."""
        temp_map: UsernamesByIP = defaultdict(list)
        seen_idx_by_ip: defaultdict[str, dict[str, int]] = defaultdict(dict)
        failed_paths: set[Path] = set()

        for path in paths:
            if not path.is_file():
                if path in expected_mod_times:
                    failed_paths.add(path)
                continue

            try:
                with path.open(encoding='utf-8') as file:
                    for line in file:
                        match = RE_MODMENU_LOGS_USER_PATTERN.fullmatch(line.rstrip())
                        if not match:
                            continue

                        username, ip = match.group('username', 'ip')
                        if not isinstance(username, str):
                            raise TypeError(format_type_error(username, str))
                        if not isinstance(ip, str):
                            raise TypeError(format_type_error(ip, str))
                        if skip_relay_ips and is_gta5_relay_ip(ip):
                            continue

                        user_cf = username.casefold()
                        ip_seen = seen_idx_by_ip[ip]
                        if (existing_idx := ip_seen.get(user_cf)) is not None:
                            temp_map[ip][existing_idx] = username
                        else:
                            ip_seen[user_cf] = len(temp_map[ip])
                            temp_map[ip].append(username)
            except (OSError, UnicodeDecodeError) as e:
                logger.debug('Failed to read mod menu %s file "%s": %s', file_kind, path, e)
                failed_paths.add(path)

        return dict(temp_map), failed_paths

    @staticmethod
    def _parse_session_relays_files(
        paths: Iterable[Path],
        expected_mod_times: FileModTimes,
    ) -> tuple[dict[str, tuple[tuple[str, int], ...]], set[Path]]:
        """Parse session relay files into an ordered relay-IP-to-(username, timestamp) map."""
        entries_by_ip: defaultdict[str, dict[str, tuple[str, int]]] = defaultdict(dict)
        failed_paths: set[Path] = set()

        for path in paths:
            if not path.is_file():
                if path in expected_mod_times:
                    failed_paths.add(path)
                continue

            try:
                with path.open(encoding='utf-8') as file:
                    for line in file:
                        match = RE_MODMENU_LOGS_USER_PATTERN.fullmatch(line.rstrip())
                        if not match:
                            continue

                        username, ip, timestamp_str = match.group('username', 'ip', 'timestamp')
                        if not isinstance(username, str):
                            raise TypeError(format_type_error(username, str))
                        if not isinstance(ip, str):
                            raise TypeError(format_type_error(ip, str))
                        if not isinstance(timestamp_str, str):
                            raise TypeError(format_type_error(timestamp_str, str))
                        if not is_gta5_relay_ip(ip):
                            continue

                        entries_by_ip[ip][username.casefold()] = (username, int(timestamp_str))
            except (OSError, UnicodeDecodeError) as e:
                logger.debug('Failed to read mod menu session relays file "%s": %s', path, e)
                failed_paths.add(path)

        return {ip: tuple(user_timestamps.values()) for ip, user_timestamps in entries_by_ip.items()}, failed_paths

    @classmethod
    def refresh(cls, *, include_relays: bool = True) -> None:
        """Re-parse logs, session host, and session relays files only if any file changed."""
        current_mod_times = cls._snapshot_file_mod_times()
        current_host_mod_times = cls._snapshot_host_file_mod_times()
        current_relays_mod_times = cls._snapshot_relays_file_mod_times() if include_relays else None

        # Step 1: skip parsing if nothing changed
        with cls._lock:
            if current_relays_mod_times is None:
                current_relays_mod_times = cls._last_relays_mod_times
            logs_changed = current_mod_times != cls._last_mod_times
            host_changed = current_host_mod_times != cls._last_host_mod_times
            relays_changed = current_relays_mod_times != cls._last_relays_mod_times
            if not logs_changed and not host_changed and not relays_changed:
                return  # nothing changed

            if logs_changed and cls._last_mod_times:  # skip logging on first run
                logger.debug('Detected changes in log files, re-parsing...')

        active_host_menu_name: str | None = None
        parsed_host_entry: ModMenuSessionHostEntry | None = None
        failed_host_paths: set[Path] = set()
        if host_changed:
            active_host_menu_name, parsed_host_entry, failed_host_paths = cls._parse_session_host_files(current_host_mod_times)

        parsed_relays_map: dict[str, tuple[tuple[str, int], ...]] | None = None
        failed_relay_paths: set[Path] = set()
        if relays_changed:
            parsed_relays_map, failed_relay_paths = cls._parse_session_relays_files(SESSION_RELAYS_PATHS, current_relays_mod_times)

        # Step 2: parse logs into a temporary map outside the lock when logs changed
        frozen_map: dict[str, list[str]] | None = None
        failed_log_paths: set[Path] = set()
        if logs_changed:
            frozen_map, failed_log_paths = cls._parse_ip_usernames_files(LOGS_PATHS, current_mod_times, 'log', skip_relay_ips=True)

        # Step 3: atomically update class variables under the lock
        with cls._lock:
            if host_changed:
                if not failed_host_paths:
                    cls._active_host_menu_name = active_host_menu_name
                    cls._session_host_entry = parsed_host_entry
                cls._last_host_mod_times = {p: (-1, -1, -1, -1) if p in failed_host_paths else sig for p, sig in current_host_mod_times.items()}
                if parsed_host_entry is not None and not is_gta5_relay_ip(parsed_host_entry.ip):
                    cls._upsert_username_ci(cls._host_ip_to_usernames_map[parsed_host_entry.ip], parsed_host_entry.username)
            if relays_changed and parsed_relays_map is not None:
                if not failed_relay_paths:
                    cls._relay_ip_to_entries_map = parsed_relays_map
                    cls._cached_relay_usernames = _EMPTY_RELAY_CACHE
                cls._last_relays_mod_times = {p: (-1, -1, -1, -1) if p in failed_relay_paths else sig for p, sig in current_relays_mod_times.items()}
            if frozen_map is not None:
                if failed_log_paths and cls._ip_to_usernames_map:
                    for prev_ip, prev_users in cls._ip_to_usernames_map.items():
                        merged_users = frozen_map.setdefault(prev_ip, [])
                        for prev_username in prev_users:
                            cls._upsert_username_ci(merged_users, prev_username, overwrite_casing=False)
                cls._ip_to_usernames_map = frozen_map
                cls._last_mod_times = {p: (-1, -1, -1, -1) if p in failed_log_paths else sig for p, sig in current_mod_times.items()}
            if cls._host_ip_to_usernames_map:
                merged_map: dict[str, list[str]] | None = None
                for host_ip, host_usernames in cls._host_ip_to_usernames_map.items():
                    existing_usernames = (merged_map or cls._ip_to_usernames_map).get(host_ip)
                    if existing_usernames is None:
                        if merged_map is None:
                            merged_map = dict(cls._ip_to_usernames_map)
                        merged_map[host_ip] = list(host_usernames)
                    else:
                        updated_usernames = list(existing_usernames)
                        host_merged = False
                        for host_username in host_usernames:
                            if cls._upsert_username_ci(updated_usernames, host_username):
                                host_merged = True
                        if host_merged:
                            if merged_map is None:
                                merged_map = dict(cls._ip_to_usernames_map)
                            merged_map[host_ip] = updated_usernames
                if merged_map is not None:
                    cls._ip_to_usernames_map = merged_map
            canonical_by_cf: dict[str, str] = {}
            for ip_usernames in cls._ip_to_usernames_map.values():
                for username in ip_usernames:
                    canonical_by_cf[username.casefold()] = username
            for relay_entries in cls._relay_ip_to_entries_map.values():
                for username, _ in relay_entries:
                    canonical_by_cf[username.casefold()] = username
            if cls._session_host_entry is not None:
                canonical_by_cf[cls._session_host_entry.username.casefold()] = cls._session_host_entry.username
            cls._canonical_usernames_by_cf = canonical_by_cf
            cls.version += 1

    @classmethod
    def get_canonical_usernames_by_cf(cls) -> dict[str, str]:
        """Return the cached `{casefold: username}` snapshot of authoritative mod menu username casings."""
        return cls._canonical_usernames_by_cf

    @classmethod
    def get_all_ip_to_usernames_map(cls) -> dict[str, list[str]]:
        """Snapshot mapping of all IPs to lists of usernames."""
        return cls._ip_to_usernames_map

    @classmethod
    def get_relay_ip_to_usernames_map(cls, *, min_timestamp: int | None = None) -> dict[str, list[str]]:
        """Snapshot mapping of active session relay IPs to lists of usernames."""
        cached = cls._cached_relay_usernames
        if cached.valid and cached.min_timestamp == min_timestamp:
            return cached.usernames_by_ip
        with cls._lock:
            cached = cls._cached_relay_usernames
            if cached.valid and cached.min_timestamp == min_timestamp:
                return cached.usernames_by_ip
            entries_map = cls._relay_ip_to_entries_map
            if not entries_map:
                result: dict[str, list[str]] = {}
            elif min_timestamp is None:
                result = {ip: [username for username, _ in entries] for ip, entries in entries_map.items()}
            else:
                result = {}
                for ip, entries in entries_map.items():
                    valid_usernames = [username for username, ts in entries if ts >= min_timestamp]
                    if valid_usernames:
                        result[ip] = valid_usernames
            cls._cached_relay_usernames = _RelayUsernamesCache(
                valid=True,
                min_timestamp=min_timestamp,
                usernames_by_ip=result,
            )
            return result

    @classmethod
    def get_session_host_entry(cls) -> ModMenuSessionHostEntry | None:
        """Return the current session host entry parsed from mod menu Lua files, if any."""
        return cls._session_host_entry

    @classmethod
    def get_active_host_menu_name(cls) -> str | None:
        """Return the name of the mod menu whose session_host.txt file is most recently active, if any."""
        return cls._active_host_menu_name
