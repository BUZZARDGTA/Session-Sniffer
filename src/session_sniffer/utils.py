"""Utility Module.

This module contains a variety of helper functions and custom exceptions used across the project.
"""

import json
import logging
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from packaging.version import Version

if sys.platform == 'win32':
    import winreg

if sys.platform != 'win32':
    import pwd

from session_sniffer.constants.standalone import TITLE
from session_sniffer.ctypes_windows import (
    get_system32_dir,
    is_admin,
    iter_win32_toolhelp_processes,
    resolve_lnk_win32,
    shell_execute_runas,
    terminate_win32_process,
)
from session_sniffer.error_messages import format_type_error
from session_sniffer.utils_exceptions import (
    InvalidBooleanValueError,
    InvalidFileError,
    InvalidNoneTypeValueError,
    NoMatchFoundError,
    ParenthesisMismatchError,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

logger = logging.getLogger(__name__)

USER_SHELL_FOLDERS__REG_KEY = R'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders'


def get_repo_root_from_package_path() -> Path:
    """Return the repository root (parent of the src/ directory)."""
    return Path(__file__).resolve().parent.parent.parent


def is_pyinstaller_compiled() -> bool:
    """Check if the script is running as a PyInstaller compiled executable."""
    return bool(getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'))  # https://pyinstaller.org/en/stable/runtime-information.html


def get_working_directory_to_script_location() -> Path:
    """Get the working directory to the script or executable location."""
    if is_pyinstaller_compiled():
        return Path(sys.executable).parent
    return get_repo_root_from_package_path()


def resource_path(relative_path: Path) -> Path:
    """Get absolute path to resource, works for dev and for PyInstaller."""
    base_path = getattr(sys, '_MEIPASS', get_repo_root_from_package_path())
    return Path(base_path) / relative_path


def get_documents_dir() -> Path:
    """Retrieve the Path object to the current user's "Documents" directory.

    On Windows, this queries the Windows registry shell folders key.
    On non-Windows platforms, this defaults to `Path.home() / 'Documents'`.

    Returns:
        A `Path` object pointing to the user's "Documents" folder.

    Raises:
        TypeError: If the retrieved path is not a string.
    """
    if sys.platform == 'win32':
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, USER_SHELL_FOLDERS__REG_KEY) as key:
            documents_path, _ = winreg.QueryValueEx(key, 'Personal')
            if not isinstance(documents_path, str):
                raise TypeError(format_type_error(documents_path, str))
        return Path(documents_path)

    return _get_user_home() / 'Documents'


def _get_target_user_identity() -> tuple[int, int, Path] | None:
    """Return the (uid, gid, home_path) of the invoking user when running via sudo on POSIX."""
    if sys.platform != 'win32':
        if bool(os.geteuid()):
            return None
        sudo_user = os.environ.get('SUDO_USER')
        if sudo_user is None or not sudo_user:
            return None
        try:
            pw_record = pwd.getpwnam(sudo_user)
            return (pw_record.pw_uid, pw_record.pw_gid, Path(pw_record.pw_dir))
        except (KeyError, OSError):
            return None
    return None


def _get_user_home() -> Path:
    """Return the user's home directory, respecting sudo invocation on POSIX."""
    user_identity = _get_target_user_identity()
    if user_identity is not None:
        return user_identity[2]
    return Path.home()


def _repair_path_ownership(target_path: Path, target_uid: int, target_gid: int) -> bool:
    """Repair path ownership to target_uid and target_gid if needed.

    Returns:
        True if ownership matches or was successfully repaired, False if stat or chown failed.
    """
    if sys.platform != 'win32':
        try:
            stat_info = target_path.stat()
            if stat_info.st_uid != target_uid or stat_info.st_gid != target_gid:
                os.chown(target_path, target_uid, target_gid)
        except OSError:
            return False
        return True
    return False


def _ensure_path_ownership(target_path: Path) -> None:
    """Ensure a directory or file is owned by the original user when running under sudo on POSIX."""
    if sys.platform == 'win32':
        return
    user_identity = _get_target_user_identity()
    if user_identity is not None:
        target_uid, target_gid, _ = user_identity
        _repair_path_ownership(target_path, target_uid, target_gid)


def ensure_app_dir_ownership(app_dir: Path) -> None:
    """Recursively repair app_dir ownership to the original user when running under sudo on POSIX."""
    if sys.platform == 'win32':
        return
    user_identity = _get_target_user_identity()
    if user_identity is not None:
        target_uid, target_gid, _ = user_identity
        if not _repair_path_ownership(app_dir, target_uid, target_gid):
            return

        for root_dir, dir_names, file_names in os.walk(app_dir):
            for dir_name in dir_names:
                _repair_path_ownership(Path(root_dir) / dir_name, target_uid, target_gid)
            for file_name in file_names:
                _repair_path_ownership(Path(root_dir) / file_name, target_uid, target_gid)


def repair_sudo_file_ownership(target_path: Path, *, original_owner: tuple[int, int] | None = None) -> None:
    """Restore *target_path* ownership after replacing a file under sudo on POSIX.

    Preserves *original_owner* when non-root; otherwise repairs ownership to the invoking
    `SUDO_USER` only when *target_path*'s parent directory is owned by that user (so binaries
    in root-owned system directories such as `/usr/local/bin` remain owned by root).
    """
    if sys.platform == 'win32':
        return
    if original_owner is not None and original_owner[0]:
        _repair_path_ownership(target_path, original_owner[0], original_owner[1])
        return
    user_identity = _get_target_user_identity()
    if user_identity is not None:
        target_uid, target_gid, _ = user_identity
        try:
            parent_stat = target_path.parent.stat()
        except OSError:
            parent_stat = None
        if parent_stat is not None and parent_stat.st_uid == target_uid:
            _repair_path_ownership(target_path, target_uid, target_gid)


def spawn_detached_relaunch(command: list[str], *, cwd: Path | None = None) -> subprocess.Popen[bytes]:
    """Spawn a detached child process with a fresh PyInstaller runtime environment."""
    env = {**os.environ, 'PYINSTALLER_RESET_ENVIRONMENT': '1'}
    cwd_str = str(cwd) if cwd is not None else None
    if sys.platform != 'win32':
        return subprocess.Popen(
            command,
            cwd=cwd_str,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
    return subprocess.Popen(
        command,
        cwd=cwd_str,
        env=env,
        close_fds=True,
    )


def get_app_dir(*, scope: Literal['roaming', 'local']) -> Path:
    """Return the per-user application data directory.

    Use `scope='roaming'` for user-owned, syncable data that should follow the user profile
    between machines (when applicable), such as:
    - Configuration (e.g., `settings.json`)
    - User-managed databases/tags (e.g., UserIP databases)
    - User scripts

    Use `scope='local'` for machine-specific and/or potentially large, non-syncable data,
    such as:
    - Logs (e.g., `debug.log`, `crash.log`, session logs)
    - Large databases/caches (e.g., GeoLite2 databases)

    On Windows, this uses `APPDATA` and `LOCALAPPDATA`.
    On Linux, this adheres to the XDG Base Directory Specification:
    `XDG_CONFIG_HOME` for roaming (defaults to `~/.config`) and `XDG_DATA_HOME` for local
    (defaults to `~/.local/share`).

    Args:
        scope: Which application directory base to use: `roaming` or `local`.
    """
    if sys.platform == 'win32':
        if scope == 'roaming':
            base = Path(os.getenv('APPDATA') or str(Path.home() / 'AppData' / 'Roaming'))
        else:
            base = Path(os.getenv('LOCALAPPDATA') or str(Path.home() / 'AppData' / 'Local'))
    elif sys.platform == 'darwin':
        base = _get_user_home() / 'Library' / 'Application Support'
    elif scope == 'roaming':
        base = Path(os.getenv('XDG_CONFIG_HOME') or str(_get_user_home() / '.config'))
    else:
        base = Path(os.getenv('XDG_DATA_HOME') or str(_get_user_home() / '.local' / 'share'))

    app_dir = base / TITLE
    app_dir.mkdir(parents=True, exist_ok=True)
    ensure_app_dir_ownership(app_dir)
    return app_dir


def get_session_log_path(base_dir: Path, tz: tzinfo) -> Path:
    """Generate a timestamped session JSON log path in a year/month/day folder structure.

    Args:
        base_dir: Root directory for session logs.
        tz: Timezone to use for timestamps.

    Returns:
        Full path to the timestamped session `.json` file (without creating directories on disk).
    """
    now = datetime.now(tz=tz)
    date_dir = base_dir / now.strftime('%Y') / now.strftime('%m') / now.strftime('%d')
    return date_dir / f'{now.strftime("%Y-%m-%d_%H-%M-%S")}.json'


def validate_file(file_path: Path) -> None:
    """Validate if the given file path exists and is a file.

    Raises:
        FileNotFoundError: If the file does not exist.
        InvalidFileError: If the path is not a file.
    """
    if not file_path.exists():
        message = f'File not found: {file_path.absolute()}'
        raise FileNotFoundError(message)
    if not file_path.is_file():
        raise InvalidFileError(file_path)


# On Windows, replacing a file fails with `PermissionError` (WinError 5) while any other handle has it
# open without `FILE_SHARE_DELETE` (e.g. a concurrent reader or antivirus scan). Such handles are brief,
# so the replace is retried for a short while before the error is propagated.
_ATOMIC_REPLACE_ATTEMPTS = 10
_ATOMIC_REPLACE_RETRY_DELAY_SECONDS = 0.02


def _atomic_write_payload(file_path: Path, content: str | bytes) -> None:
    """Atomically write *content* to *file_path* via a short sibling temporary file."""
    missing_parents: list[Path] = []
    if sys.platform != 'win32':
        parent_dir = file_path.parent
        while parent_dir != parent_dir.parent and not parent_dir.exists():
            missing_parents.append(parent_dir)
            parent_dir = parent_dir.parent
    file_path.parent.mkdir(parents=True, exist_ok=True)
    for created_dir in reversed(missing_parents):
        _ensure_path_ownership(created_dir)
    temp_path: Path | None = None
    try:
        if isinstance(content, str):
            with tempfile.NamedTemporaryFile(
                mode='w',
                encoding='utf-8',
                dir=file_path.parent,
                prefix='.',
                suffix='.tmp',
                delete=False,
            ) as text_temp_file:
                temp_path = Path(text_temp_file.name)
                text_temp_file.write(content)
        else:
            with tempfile.NamedTemporaryFile(
                mode='wb',
                dir=file_path.parent,
                prefix='.',
                suffix='.tmp',
                delete=False,
            ) as binary_temp_file:
                temp_path = Path(binary_temp_file.name)
                binary_temp_file.write(content)
        if sys.platform != 'win32':
            temp_path.chmod(0o644)
        for attempt in range(1, _ATOMIC_REPLACE_ATTEMPTS + 1):
            try:
                temp_path.replace(file_path)
            except PermissionError:
                if attempt == _ATOMIC_REPLACE_ATTEMPTS:
                    raise
                time.sleep(_ATOMIC_REPLACE_RETRY_DELAY_SECONDS)
            else:
                _ensure_path_ownership(file_path)
                return
    except OSError:
        if temp_path is not None:
            with suppress(OSError):
                temp_path.unlink(missing_ok=True)
        raise


def atomic_write_text(file_path: Path, content: str) -> None:
    """Write UTF-8 text atomically to *file_path* via a sibling temporary file."""
    _atomic_write_payload(file_path, content)


def atomic_write_bytes(file_path: Path, content: bytes) -> None:
    """Write raw bytes atomically to *file_path* via a sibling temporary file."""
    _atomic_write_payload(file_path, content)


type FileSignature = tuple[int, int, int, int]


def get_file_signature(file_path: Path) -> FileSignature | None:
    """Return `(st_mtime_ns, st_ctime_ns, st_size, st_ino)` for *file_path*, or `None` if unavailable."""
    try:
        stat = file_path.stat()
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_ino


def parse_version(version_str: str) -> Version | None:
    """Parse *version_str* as a PEP 440 `Version`, returning `None` if invalid or exceeding integer-digit limits."""
    try:
        return Version(version_str)
    except ValueError:
        return None


def format_project_version_date(version: Version, *, local_time: bool = False) -> str:
    """Format the build timestamp component of a project version, or return an empty string."""
    if version.local is None:
        return ''
    date_part, sep, time_part = version.local.partition('.')
    normalized_local = f'{date_part}.{time_part.zfill(4)}' if sep else version.local
    parsed_dt = datetime.strptime(normalized_local, '%Y%m%d.%H%M').replace(tzinfo=UTC)
    if local_time:
        parsed_dt = parsed_dt.astimezone()
    return parsed_dt.strftime('%Y/%m/%d (%H:%M)')


def format_project_version(version: Version, *, local_time: bool = False) -> str:
    """Format the project version for display."""
    if date_time := format_project_version_date(version, local_time=local_time):
        return f'v{version.public} - {date_time}'

    return f'v{version.public}'


def dedup_preserve_order[T](*iterables: Iterable[T]) -> list[T]:
    """Concatenate one or more iterables while removing duplicates and preserving order."""
    seen: set[T] = set()
    unique: list[T] = []

    for iterable in iterables:
        for item in iterable:
            if item not in seen:
                seen.add(item)
                unique.append(item)

    return unique


def build_canonical_username_map(*iterables: Iterable[str]) -> dict[str, str]:
    """Build a `{casefold: username}` map from username iterables ordered from highest to lowest authority."""
    canonical_by_cf: dict[str, str] = {}
    for iterable in iterables:
        for raw_name in iterable:
            cleaned = raw_name.strip()
            if cleaned:
                canonical_by_cf.setdefault(cleaned.casefold(), cleaned)
    return canonical_by_cf


def dedup_usernames_preserve_order(
    *iterables: Iterable[str],
    canonical_by_cf: Mapping[str, str] | None = None,
) -> list[str]:
    """Concatenate username iterables while deduplicating case-insensitively and preserving order.

    When *canonical_by_cf* maps a username's casefolded key to an authoritative casing,
    that canonical casing is emitted in place of any differently cased variant while
    preserving the username's first-seen position.
    """
    seen_cf: set[str] = set()
    unique: list[str] = []

    for iterable in iterables:
        for raw_name in iterable:
            cleaned = raw_name.strip()
            if not cleaned:
                continue
            folded = cleaned.casefold()
            if folded not in seen_cf:
                seen_cf.add(folded)
                canonical = canonical_by_cf.get(folded, '') if canonical_by_cf is not None else ''
                unique.append(canonical or cleaned)

    return unique


def _collect_children_by_parent() -> dict[int, list[int]]:
    """Return a mapping of parent PID to child PIDs for all currently running processes."""
    children_by_parent: dict[int, list[int]] = {}
    if sys.platform == 'win32':
        for child_pid, parent_pid, _name in iter_win32_toolhelp_processes():
            children_by_parent.setdefault(parent_pid, []).append(child_pid)
        return children_by_parent

    proc_path = Path('/proc')
    if proc_path.is_dir():
        for proc_entry in proc_path.iterdir():
            if proc_entry.name.isdigit():
                try:
                    _, _, stat_after_comm = (proc_entry / 'stat').read_text().rpartition(')')
                    parent_process_id = int(stat_after_comm.split()[1])
                    child_pid = int(proc_entry.name)
                    children_by_parent.setdefault(parent_process_id, []).append(child_pid)
                except (OSError, ValueError, IndexError):
                    continue
    elif sys.platform == 'darwin':
        try:
            ps_executable = shutil.which('ps') or '/bin/ps'
            ps_process = subprocess.run(
                [ps_executable, '-A', '-o', 'pid=,ppid='],
                capture_output=True,
                text=True,
                check=False,
                timeout=2.0,
            )
            min_ps_output_parts = 2
            for line in ps_process.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= min_ps_output_parts and parts[0].isdigit() and parts[1].isdigit():
                    children_by_parent.setdefault(int(parts[1]), []).append(int(parts[0]))
        except (subprocess.TimeoutExpired, OSError):
            pass
    return children_by_parent


def _kill_single_process(pid: int) -> None:
    """Forcefully terminate a single process by *pid*."""
    if sys.platform != 'win32':
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError) as e:
            logger.debug('Failed to kill PID %d: %s', pid, e)
        return
    terminate_win32_process(pid)


def terminate_process_tree() -> None:
    """Terminates the current process and all its child processes."""
    target_pid = os.getpid()
    if target_pid <= 0:
        return

    children_by_parent = _collect_children_by_parent()
    descendant_pids: list[int] = []
    queue: list[int] = [target_pid]
    while queue:
        parent_pid = queue.pop(0)
        for child_pid in children_by_parent.get(parent_pid, []):
            descendant_pids.append(child_pid)
            queue.append(child_pid)

    for child_pid in reversed(descendant_pids):
        _kill_single_process(child_pid)
    _kill_single_process(target_pid)


def check_case_insensitive_and_exact_match(input_value: str, custom_values_tuple: tuple[str, ...]) -> tuple[bool, str]:
    """Check if the input value matches any string in the tuple case-insensitively, and whether it also matches exactly (case-sensitive).

    It also returns the correctly capitalized version of the matched value from the tuple if a case-insensitive match is found.
    If no match is found, raises a NoMatchFoundError.

    Returns a tuple of two values:
    - The first boolean is True if the exact case-sensitive match is found.
    - The second value is the correctly capitalized version of the matched string, never None.
    """
    case_sensitive_match = False
    normalized_match = None

    lowered_input_value = input_value.lower()
    for value in custom_values_tuple:
        if value.lower() == lowered_input_value:
            normalized_match = value
            if normalized_match == input_value:
                case_sensitive_match = True

            return case_sensitive_match, normalized_match

    raise NoMatchFoundError(input_value)


def custom_str_to_bool(string: str) -> tuple[bool, bool]:
    """Return the boolean value represented by the string, regardless of case.

    Raise:
        InvalidBooleanValueError: if the string does not match a boolean value.

    Args:
        string: The boolean string to be checked.
    """
    need_rewrite_current_setting = False
    resolved_value = None

    string_lower = string.lower()

    if string_lower == 'true':
        resolved_value = True
    elif string_lower == 'false':
        resolved_value = False

    if resolved_value is None:
        raise InvalidBooleanValueError

    if string != str(resolved_value):
        need_rewrite_current_setting = True

    return resolved_value, need_rewrite_current_setting


def custom_str_to_nonetype(string: str) -> tuple[None, bool]:
    """Return the NoneType value represented by the string for lowercase or any case variation.

    Raise:
        InvalidNoneTypeValueError: If the string is not a valid NoneType value.

    Args:
        string: The NoneType string to be checked.

    Returns:
        A tuple containing the resolved NoneType value and a boolean indicating if the string was exactly matching "None".
    """
    if not string.lower() == 'none':
        raise InvalidNoneTypeValueError

    need_rewrite_current_setting = string != 'None'
    return None, need_rewrite_current_setting


def validate_and_strip_balanced_outer_parens(expr: str) -> str:
    """Validate and strip balanced outer parentheses from a string.

    This function checks for balanced parentheses in the input string and removes
    the outermost parentheses if they are balanced.<br>
    If the parentheses are not  balanced, it raises a `ParenthesisMismatchError`
    with the positions of the unmatched parentheses.
    """

    def strip_n_times(string: str, *, times: int) -> str:
        """Strip outer parentheses from a string n times."""
        for _ in range(times):
            string = string.removeprefix('(').removesuffix(')')
        return string

    if not (expr := expr.strip()):
        return ''

    unmatched_opening: list[int] = []
    unmatched_closing: list[int] = []
    strip_outer_depth = 0

    for i, char in enumerate(expr):
        if char == '(':
            unmatched_opening.append(i)
        elif char == ')':
            if unmatched_opening:
                opening_index = unmatched_opening.pop()

                before_opening = expr[:opening_index]
                remaining_expr = expr[i + 1 :]

                if all(char == '(' for char in before_opening) and all(char == ')' for char in remaining_expr):
                    strip_outer_depth += 1

            else:
                unmatched_closing.append(i)

    if unmatched_opening or unmatched_closing:
        raise ParenthesisMismatchError(expr, unmatched_opening, unmatched_closing)

    if strip_outer_depth:
        expr = strip_n_times(expr, times=strip_outer_depth)

    return expr


def resolve_lnk(shortcut_path: Path) -> Path:
    """Resolves a Windows shortcut (.lnk) to its target path."""
    return resolve_lnk_win32(shortcut_path)


def _launch_detached_command(command: list[str] | str, *, creationflags: int = 0) -> subprocess.Popen[bytes]:
    """Launch a command asynchronously in a detached child process."""
    if creationflags:
        return subprocess.Popen(command, creationflags=creationflags)
    return subprocess.Popen(command)


def _resolve_windows_python_executable() -> str:
    """Return the preferred console Python executable for launching .py scripts on Windows."""
    if not is_pyinstaller_compiled():
        executable = Path(sys.executable)
        if executable.name.casefold() == 'pythonw.exe':
            console_executable = executable.with_name('python.exe')
            if console_executable.is_file():
                return str(console_executable)
        return str(executable)
    return shutil.which('py') or shutil.which('python') or shutil.which('python3') or 'py'


def run_cmd_script(script: Path, args: list[str] | None = None) -> None:
    """Executes a script with the given arguments in a new terminal window."""
    if sys.platform == 'win32' and script.suffix.casefold() == '.lnk':
        script = resolve_lnk(script)

    if sys.platform != 'win32':
        suffix = script.suffix.casefold()
        if suffix == '.py':
            python_executable = (shutil.which('python3') or shutil.which('python') or 'python3') if is_pyinstaller_compiled() else sys.executable
            command = [python_executable, str(script)]
        elif suffix in {'.sh', '.command'} and not os.access(script, os.X_OK):
            command = [shutil.which('sh') or '/bin/sh', str(script)]
        else:
            command = [str(script)]
        if args is not None:
            command.extend(args)
        if sys.platform == 'darwin':
            osascript_executable = shutil.which('osascript') or '/usr/bin/osascript'
            applescript = 'on run argv\ntell application "Terminal"\nactivate\ndo script (item 1 of argv)\nend tell\nend run'
            subprocess.run([osascript_executable, '-e', applescript, shlex.join(command)], check=False)
            return
        shell_executable = shutil.which('bash') or shutil.which('sh') or '/bin/sh'
        shell_command = f'{shlex.join(command)}; exec {shlex.quote(shell_executable)}'
        terminal_candidates = (
            ('x-terminal-emulator', '-e'),
            ('ptyxis', '--'),
            ('gnome-terminal', '--'),
            ('konsole', '-e'),
            ('xfce4-terminal', '-x'),
            ('xterm', '-e'),
        )
        for terminal_name, exec_flag in terminal_candidates:
            terminal_path = shutil.which(terminal_name)
            if terminal_path is not None and terminal_path:
                _launch_detached_command([terminal_path, exec_flag, shell_executable, '-c', shell_command])
                return
        _launch_detached_command(command)
        return

    cmd_exe = str(get_system32_dir() / 'cmd.exe')
    script_command: list[str] = []
    if script.suffix.casefold() == '.py':
        script_command.append(_resolve_windows_python_executable())
    script_command.append(str(script))
    if args is not None:
        script_command.extend(args)

    inner_command = subprocess.list2cmdline(script_command)
    _launch_detached_command(f'"{cmd_exe}" /S /K "{inner_command}"', creationflags=subprocess.CREATE_NEW_CONSOLE)


def run_elevated_powershell_command(ps_command: str, *, timeout_ms: int = 15_000) -> bool:
    """Execute a PowerShell command with administrative privileges, requesting UAC elevation if needed."""
    if sys.platform != 'win32':
        return False
    ps_exe = get_system32_dir() / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
    if not ps_exe.is_file():
        return False

    if is_admin():
        try:
            subprocess.run(
                [
                    str(ps_exe),
                    '-NoProfile',
                    '-NonInteractive',
                    '-ExecutionPolicy',
                    'Bypass',
                    '-WindowStyle',
                    'Hidden',
                    '-Command',
                    ps_command,
                ],
                check=False,
                capture_output=True,
                timeout=max(1.0, timeout_ms / 1000.0),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.SubprocessError):
            logger.debug('Failed to execute elevated PowerShell subprocess', exc_info=True)
            return False
        return True

    params = f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command "{ps_command}"'
    if not shell_execute_runas(str(ps_exe), params, timeout_ms=timeout_ms):
        logger.debug('User declined or failed UAC elevation for PowerShell command')
        return False
    return True


_MAX_EMPTY_SESSION_LOG_SIZE_BYTES: int = 512


def is_session_file_empty(file_path: Path) -> bool:
    """Check if the given session log file has no players found or is invalid.

    Args:
        file_path: Absolute path to the session JSON file.

    Returns:
        True if the file has no players (empty 'connected' and 'disconnected' sections) or is unreadable.
    """
    try:
        with file_path.open('rb') as file:
            chunk = file.read(_MAX_EMPTY_SESSION_LOG_SIZE_BYTES + 1)
    except OSError as e:
        logger.warning('Failed to read session log file %s: %s', file_path, e)
        return True

    if not chunk:
        return True

    if b'\x00' in chunk or not chunk.removeprefix(b'\xef\xbb\xbf').lstrip().startswith(b'{'):
        logger.warning('Corrupted session log file detected at %s', file_path)
        return True

    # Empty session JSON files produced by Session Sniffer contain '{"connected":{},"disconnected":{}}' (~34 bytes).
    # Valid files with actual players include player records and easily exceed 512 bytes.
    if len(chunk) > _MAX_EMPTY_SESSION_LOG_SIZE_BYTES:
        return False

    try:
        data = json.loads(chunk.decode('utf-8', errors='replace'))
    except ValueError as e:
        logger.warning('Failed to parse session log file %s: %s', file_path, e)
        return True

    return not isinstance(data, dict) or not (data.get('connected') or data.get('disconnected'))


def cleanup_session_logs(
    sessions_dir: Path,
    *,
    delete_empty_files: bool,
    delete_empty_folders: bool,
    gui_sessions_logging: bool,
    active_session_path: Path | None = None,
) -> tuple[int, int]:
    """Automatically clean up empty session log files and empty directories in the sessions directory.

    Args:
        sessions_dir: Root directory for session log files.
        delete_empty_files: If True, delete session files that have no players found.
        delete_empty_folders: If True, delete empty year, month, or day folders.
        gui_sessions_logging: If True, prevent scanning the currently running session file.
        active_session_path: Path to the active session file.

    Returns:
        A tuple of (files_deleted_count, folders_deleted_count).
    """
    files_deleted_count = 0
    deleted_folders_set: set[Path] = set()

    if not delete_empty_files and not delete_empty_folders:
        return files_deleted_count, len(deleted_folders_set)

    if not sessions_dir.exists():
        return files_deleted_count, len(deleted_folders_set)

    try:
        sessions_dir_resolved = sessions_dir.resolve()
    except OSError as e:
        logger.debug('Failed to resolve sessions directory %s: %s', sessions_dir, e)
        sessions_dir_resolved = sessions_dir

    active_session_normalized: str | None = None
    active_session_ancestors_normalized: set[str] = set()
    if gui_sessions_logging and active_session_path is not None:
        try:
            active_session_resolved = active_session_path.resolve()
        except OSError as e:
            logger.debug('Failed to resolve active session path %s: %s', active_session_path, e)
            active_session_resolved = active_session_path
        active_session_normalized = os.path.normcase(os.path.normpath(str(active_session_resolved)))
        for parent_dir in active_session_resolved.parents:
            active_session_ancestors_normalized.add(os.path.normcase(os.path.normpath(str(parent_dir))))

    for root, _dirs, files in os.walk(sessions_dir_resolved, topdown=False):
        current_dir = Path(root)

        if delete_empty_files:
            for file_name in files:
                if not file_name.endswith('.json'):
                    continue
                file_path = current_dir / file_name
                if active_session_normalized is not None and os.path.normcase(os.path.normpath(str(file_path))) == active_session_normalized:
                    continue
                if is_session_file_empty(file_path):
                    try:
                        file_path.unlink()
                        files_deleted_count += 1
                    except OSError as e:
                        logger.warning('Failed to delete empty session file %s: %s', file_path, e)

        if delete_empty_folders and current_dir != sessions_dir_resolved:
            if active_session_ancestors_normalized and os.path.normcase(os.path.normpath(str(current_dir))) in active_session_ancestors_normalized:
                continue
            try:
                with os.scandir(root) as iterator:
                    is_empty = next(iterator, None) is None
            except OSError as e:
                logger.warning('Failed to scan directory %s: %s', current_dir, e)
                continue

            if is_empty:
                try:
                    current_dir.rmdir()
                    deleted_folders_set.add(current_dir)
                except OSError as e:
                    logger.warning('Failed to remove empty folder %s: %s', current_dir, e)

    return files_deleted_count, len(deleted_folders_set)
