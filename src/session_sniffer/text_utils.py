"""Lightweight text helpers.

Keep this module dependency-free and safe to import from anywhere.
"""

import re
import textwrap
import unicodedata
from datetime import timedelta
from typing import TYPE_CHECKING, Final, Literal

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

DEFAULT_MANUAL_SUSPEND_DURATION_SECONDS = 8
_MAX_SUSPEND_DURATION_SECONDS = 3600
_ONE_MS = timedelta(milliseconds=1)
_STANDALONE_GLOBAL_HOTKEY_KEYS: Final[frozenset[str]] = frozenset({
    'pause', 'print', 'scrolllock', 'ins', 'del', 'home', 'end',
    'pgup', 'pgdown', 'up', 'down', 'left', 'right', 'clear',
})
_MAX_FUNCTION_KEY_NUMBER: Final[int] = 24
_LONE_SURROGATE_RE: Final[re.Pattern[str]] = re.compile(r'[\ud800-\udfff]')


def strip_lone_surrogates(value: str) -> str:
    """Remove lone UTF-16 surrogate code points that cannot be encoded as UTF-8."""
    return _LONE_SURROGATE_RE.sub('', value)


def is_bare_typing_hotkey(chord: str) -> bool:
    """Return `True` when *chord* is a bare typing key without Ctrl/Alt/Meta (unsuitable as a standalone global hotkey)."""
    portable = chord.split(', ', 1)[0].strip().lower()
    if not portable:
        return False

    has_primary_modifier = False
    is_numpad = False
    for _ in range(5):
        if portable.startswith('num+'):
            is_numpad = True
            portable = portable[4:]
            continue
        matched_modifier = False
        for prefix, is_primary in (('ctrl+', True), ('alt+', True), ('meta+', True), ('shift+', False)):
            if portable.startswith(prefix):
                if is_primary:
                    has_primary_modifier = True
                portable = portable[len(prefix) :]
                matched_modifier = True
                break
        if not matched_modifier:
            break

    if has_primary_modifier or is_numpad or not portable:
        return False
    if portable.startswith('f') and portable[1:].isascii() and portable[1:].isdigit() and 1 <= int(portable[1:]) <= _MAX_FUNCTION_KEY_NUMBER:
        return False
    return portable not in _STANDALONE_GLOBAL_HOTKEY_KEYS


def format_elapsed_time(duration: timedelta) -> str:
    """Format a timedelta duration into a compact human-readable string."""
    total_ms = duration // _ONE_MS
    hours, remainder = divmod(total_ms, 3_600_000)
    minutes, remainder = divmod(remainder, 60_000)
    seconds, milliseconds = divmod(remainder, 1_000)

    if hours:
        return f'{hours:02}h {minutes:02}m {seconds:02}s'
    if minutes:
        return f'{minutes:02}m {seconds:02}s'
    if seconds:
        return f'{seconds:02}s'
    if milliseconds:
        return f'{milliseconds:03}ms'
    return '000ms'


def pluralize(count: int, singular: str = '', plural: str = 's') -> str:
    """Return the singular/plural suffix based on a count.

    Args:
        count: The count to decide plurality.
        singular: Suffix to use when count is exactly 1.
        plural: Suffix to use otherwise.

    Returns:
        The chosen suffix.
    """
    return singular if count == 1 else plural


def format_triple_quoted_text(text: str, /) -> str:
    """Format a triple-quoted string by removing leading whitespace.

    Args:
        text: The text to format.

    Returns:
        The formatted text.
    """
    return textwrap.dedent(text).strip()


def parse_voice_notifications(value: str) -> Literal['Male', 'Female'] | bool:
    """Parse a voice notification setting string to its typed value."""
    upper = value.upper()
    if upper == 'MALE':
        return 'Male'
    if upper == 'FEMALE':
        return 'Female'
    return False


def parse_suspend_duration_setting(raw: str) -> int | Literal['Auto']:
    """Parse a protection suspend-duration setting string to its typed value."""
    try:
        parsed_duration = int(raw)
    except ValueError:
        if raw == 'Manual':
            return DEFAULT_MANUAL_SUSPEND_DURATION_SECONDS
        if raw.startswith('Manual(') and raw.endswith(')'):
            try:
                parsed_duration = int(raw.removeprefix('Manual(').removesuffix(')'))
            except ValueError:
                return DEFAULT_MANUAL_SUSPEND_DURATION_SECONDS
            return min(parsed_duration, _MAX_SUSPEND_DURATION_SECONDS) if parsed_duration > 0 else 'Auto'
        return 'Auto'
    return min(parsed_duration, _MAX_SUSPEND_DURATION_SECONDS) if parsed_duration > 0 else 'Auto'


def format_suspend_duration_setting(value: int | Literal['Auto']) -> str:
    """Format a protection suspend-duration value for persistence."""
    if isinstance(value, int):
        return f'Manual({value})'
    return value


def monospace_display_width(text: str) -> int:
    """Return the visual terminal column width of *text*, counting wide East Asian characters as 2 columns."""
    return sum(2 if unicodedata.east_asian_width(char) in ('W', 'F') else 1 for char in text)


def _pad_right_display(text: str, width: int) -> str:
    padding = max(0, width - monospace_display_width(text))
    return f'{text}{" " * padding}'


def _center_display(text: str, width: int) -> str:
    total_padding = max(0, width - monospace_display_width(text))
    left_padding = total_padding // 2
    right_padding = total_padding - left_padding
    return f'{" " * left_padding}{text}{" " * right_padding}'


def format_single_border_table(
    columns: Sequence[str],
    rows: Iterable[Sequence[str]],
    *,
    title: str | None = None,
) -> str:
    """Render a text table with single-line box-drawing characters and left-aligned columns.

    Args:
        columns: Column header names.
        rows: Rows of string cell values.
        title: Optional title displayed centered across the top of the table.

    Returns:
        The formatted single-border table string, or an empty string if columns is empty.
    """
    if not columns:
        return ''

    column_widths = [monospace_display_width(column) for column in columns]
    rows_list = [list(row) for row in rows]
    for row in rows_list:
        for i, cell in enumerate(row):
            if i < len(column_widths):
                column_widths[i] = max(column_widths[i], monospace_display_width(cell))

    total_inner_width = sum(width + 2 for width in column_widths) + (len(column_widths) - 1)

    if title is not None and title:
        min_inner_width = monospace_display_width(title) + 2
        if min_inner_width > total_inner_width:
            extra_content_width = min_inner_width - total_inner_width
            current_content_width = sum(column_widths) or 1
            scale = (current_content_width + extra_content_width) / current_content_width
            column_widths = [int(width * scale) for width in column_widths]
            remaining = (current_content_width + extra_content_width) - sum(column_widths)
            if remaining > 0:
                column_widths[-1] += remaining
            total_inner_width = sum(width + 2 for width in column_widths) + (len(column_widths) - 1)

    lines: list[str] = []
    if title is not None and title:
        lines.append(f'┌{"─" * total_inner_width}┐')
        lines.append(f'│{_center_display(title, total_inner_width)}│')
        lines.append(f'├{"┬".join("─" * (width + 2) for width in column_widths)}┤')
    else:
        lines.append(f'┌{"┬".join("─" * (width + 2) for width in column_widths)}┐')

    lines.append(f'│ {" │ ".join(_pad_right_display(column, width) for column, width in zip(columns, column_widths, strict=True))} │')
    lines.append(f'├{"┼".join("─" * (width + 2) for width in column_widths)}┤')

    for row in rows_list:
        row_cells = [_pad_right_display(row[i] if i < len(row) else '', width) for i, width in enumerate(column_widths)]
        lines.append(f'│ {" │ ".join(row_cells)} │')

    lines.append(f'└{"┴".join("─" * (width + 2) for width in column_widths)}┘')

    return '\n'.join(lines)


def split_usernames(text: str) -> list[str]:
    """Split a comma-separated username string, respecting commas inside parentheses or brackets.

    Commas within enclosing parentheses `(...)` or brackets `[...]` (such as notes or tags)
    are preserved rather than treated as separators between usernames.

    Args:
        text: Comma-separated usernames text.

    Returns:
        List of non-empty stripped usernames.
    """
    if not text:
        return []

    tokens: list[str] = []
    current_token: list[str] = []
    paren_depth = 0
    bracket_depth = 0

    for char in text:
        if char == '(':
            paren_depth += 1
            current_token.append(char)
        elif char == ')' and paren_depth > 0:
            paren_depth -= 1
            current_token.append(char)
        elif char == '[':
            bracket_depth += 1
            current_token.append(char)
        elif char == ']' and bracket_depth > 0:
            bracket_depth -= 1
            current_token.append(char)
        elif char == ',' and not paren_depth and not bracket_depth:
            cleaned = ''.join(current_token).strip()
            if cleaned:
                tokens.append(cleaned)
            current_token.clear()
        else:
            current_token.append(char)

    cleaned = ''.join(current_token).strip()
    if cleaned:
        tokens.append(cleaned)

    return tokens
