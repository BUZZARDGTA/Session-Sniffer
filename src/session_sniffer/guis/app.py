"""Central QApplication instance for the entire application.

This module ensures there's only one QApplication instance throughout the application.
"""

import logging
import os
import sys
import types
import weakref
from typing import TYPE_CHECKING, override

from PySide6.QtCore import QCoreApplication, QEvent, QMessageLogContext, QObject, Qt, QtMsgType, qInstallMessageHandler
from PySide6.QtGui import QIcon, QWheelEvent
from PySide6.QtWidgets import (
    QAbstractScrollArea,
    QAbstractSpinBox,
    QApplication,
    QComboBox,
    QDial,
    QDialog,
    QMainWindow,
    QSlider,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.ctypes_windows import focus_win32_window
from session_sniffer.guis.theme import get_palette
from session_sniffer.guis.theming import ICONS_DIR_PATH
from session_sniffer.logging_setup import dump_crash_diagnostics, setup_logging

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)


class WeakDialogBoolProvider:
    """Weakly reference a dialog widget and a bound bool getter method for live OS-change listeners."""

    __slots__ = ('_getter_ref', '_owner_ref')

    def __init__(self) -> None:
        """Initialize an unbound provider."""
        self._owner_ref: weakref.ref[QWidget] | None = None
        self._getter_ref: weakref.WeakMethod[Callable[[], bool]] | None = None

    def bind(self, owner: QWidget | None, getter: Callable[[], bool] | None = None) -> None:
        """Bind *owner* and bound method *getter*, or clear the binding when either is `None`."""
        if owner is None or getter is None:
            self._owner_ref = None
            self._getter_ref = None
            return
        self._owner_ref = weakref.ref(owner)
        self._getter_ref = weakref.WeakMethod(getter)

    def resolve(self, *, fallback: bool) -> bool:
        """Return the bound dialog's live boolean state when visible, otherwise *fallback*."""
        owner = self._owner_ref() if self._owner_ref is not None else None
        getter = self._getter_ref() if self._getter_ref is not None else None
        return getter() if owner is not None and getter is not None and isValid(owner) and owner.isVisible() else fallback


class WeakRefreshHooks[T: QObject]:
    """Registry of owner-scoped refresh callbacks that stores bound methods weakly to prevent dialog retention."""

    __slots__ = ('_entries',)

    def __init__(self) -> None:
        """Initialize an empty hook registry."""
        self._entries: list[
            tuple[weakref.ref[T], weakref.WeakMethod[Callable[[], None]] | None, Callable[[], None] | None]
        ] = []

    def register(self, owner: T, callback: Callable[[], None]) -> None:
        """Register *callback* to run while *owner* remains alive, pruning any dead entries."""
        self._entries = [entry for entry in self._entries if (alive := entry[0]()) is not None and isValid(alive)]
        if isinstance(callback, types.MethodType) and callback.__self__ is owner:
            self._entries.append((weakref.ref(owner), weakref.WeakMethod(callback), None))
        else:
            self._entries.append((weakref.ref(owner), None, callback))

    def invoke_all(self, *, after_each: Callable[[], None] | None = None) -> None:
        """Invoke every registered callback whose owner is still valid and prune dead entries."""
        snapshot = list(self._entries)
        dead_ids: set[int] = set()
        try:
            for entry in snapshot:
                owner_ref, weak_method, strong_callback = entry
                owner = owner_ref()
                if owner is None or not isValid(owner):
                    dead_ids.add(id(entry))
                    continue
                callback = weak_method() if weak_method is not None else strong_callback
                if callback is None:
                    dead_ids.add(id(entry))
                    continue
                callback()
                if after_each is not None:
                    after_each()
        finally:
            if dead_ids:
                self._entries[:] = [entry for entry in self._entries if id(entry) not in dead_ids]


_SUPPRESSED_QT_MESSAGE_SUBSTRINGS = (
    'Portal operation not allowed',
    'QFileSystemWatcher: FindNextChangeNotification failed',
    'QThreadStorage: entry',
    'QWaitCondition: Destroyed while threads are still waiting',
    'Populating font family aliases took',
)


def _qt_message_handler(message_type: QtMsgType, context: QMessageLogContext, message: str) -> None:
    if message_type != QtMsgType.QtFatalMsg and any(substring in message for substring in _SUPPRESSED_QT_MESSAGE_SUBSTRINGS):
        return
    type_name = {
        QtMsgType.QtDebugMsg: 'DEBUG',
        QtMsgType.QtInfoMsg: 'INFO',
        QtMsgType.QtWarningMsg: 'WARNING',
        QtMsgType.QtCriticalMsg: 'CRITICAL',
        QtMsgType.QtFatalMsg: 'FATAL',
    }.get(message_type, 'UNKNOWN')
    ctx_info = f' ({context.file}:{context.line}, {context.function})' if context.file else ''
    full_message = f'Qt {type_name}: {message}{ctx_info}'
    if message_type == QtMsgType.QtFatalMsg:
        dump_crash_diagnostics(full_message)
        return
    if message_type == QtMsgType.QtCriticalMsg:
        logger.error('%s', full_message)
    elif message_type == QtMsgType.QtWarningMsg:
        logger.warning('%s', full_message)
    if message_type in (QtMsgType.QtWarningMsg, QtMsgType.QtCriticalMsg):
        if sys.stderr is not None:
            sys.stderr.write(f'{full_message}\n')
            sys.stderr.flush()
    elif sys.stdout is not None:
        sys.stdout.write(f'{full_message}\n')
        sys.stdout.flush()


def _configure_platform_qt_environment() -> None:
    if sys.platform != 'win32':
        existing_logging_rules: str = os.environ.get('QT_LOGGING_RULES', '')
        suppression_rule: str = 'qt.qpa.theme.gnome=false'
        os.environ['QT_LOGGING_RULES'] = f'{existing_logging_rules};{suppression_rule}' if existing_logging_rules else suppression_rule
        # On Wayland, use bradient decorations so window controls (minimize, maximize, close)
        # and dark title bars render reliably without relying on desktop portal D-Bus queries.
        os.environ.setdefault('QT_WAYLAND_DECORATION', 'bradient')

    qInstallMessageHandler(_qt_message_handler)


_FOCUS_POLICY_CHECK_EVENT_TYPES: frozenset[QEvent.Type] = frozenset({
    QEvent.Type.Show,
    QEvent.Type.Enter,
    QEvent.Type.Wheel,
})

_ALLOW_WHEEL_SCROLL_PROPERTY = '_ss_allow_wheel_scroll'


def enable_wheel_scroll(widget: QWidget) -> None:
    """Opt *widget* out of the global wheel-scroll blocker so mouse-wheel scrolling adjusts its value."""
    widget.setProperty(_ALLOW_WHEEL_SCROLL_PROPERTY, 1)


class _DisableScrollValueChangeFilter(QObject):
    """Filter out mouse wheel events on input widgets so scrolling does not change values or focus."""

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        event_type = event.type()
        if event_type not in _FOCUS_POLICY_CHECK_EVENT_TYPES:
            return False

        if isinstance(watched, QWidget):
            if watched.focusPolicy() == Qt.FocusPolicy.WheelFocus:
                watched.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
            if (parent := watched.parentWidget()) is not None and parent.focusPolicy() == Qt.FocusPolicy.WheelFocus:
                parent.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        if event_type == QEvent.Type.Wheel and isinstance(event, QWheelEvent):
            is_target, target = self._is_scroll_value_change_widget(watched)
            if is_target and target is not None:
                if target.focusPolicy() == Qt.FocusPolicy.WheelFocus:
                    target.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
                # Allow explicitly opted-in controls (such as live volume sliders) to handle mouse-wheel scrolling.
                if target.property(_ALLOW_WHEEL_SCROLL_PROPERTY):
                    return False
                # If a combo box popup view is open and active, let the user scroll through the popup list
                if isinstance(target, QComboBox) and target.view().isVisible():
                    return False

                event.ignore()
                ancestor = target.parentWidget()
                while ancestor is not None:
                    if isinstance(ancestor, QAbstractScrollArea):
                        QCoreApplication.sendEvent(ancestor.viewport(), event)
                        return True
                    ancestor = ancestor.parentWidget()
                return True
        return False

    @staticmethod
    def _is_scroll_value_change_widget(watched: QObject) -> tuple[bool, QWidget | None]:
        if not isinstance(watched, QWidget):
            return False, None
        current_widget: QWidget | None = watched
        while current_widget is not None:
            if isinstance(current_widget, QAbstractScrollArea):
                return False, None
            if isinstance(current_widget, (QComboBox, QAbstractSpinBox, QSlider, QDial)):
                return True, current_widget
            current_widget = current_widget.parentWidget()
        return False, None


# Initialize logging and Python's faulthandler alternate signal stack before QApplication
# initializes Qt/Cocoa. On Apple Silicon macOS, Qt/Cocoa startup can leave the main thread
# with SS_ONSTACK set, causing later sigaltstack() calls in faulthandler.enable() to raise
# PermissionError (EPERM).
setup_logging()
_configure_platform_qt_environment()

# Create the single QApplication instance for the entire application.
# The stylesheet is applied later in main() after the screen size and UI scale
# factor are resolved, so fonts and sizes are correct for every display tier.
app = QApplication([])  # Passing an empty list for application arguments
app.setPalette(get_palette())

_icon_path = (ICONS_DIR_PATH / 'ico' / 'app_icon.ico') if sys.platform == 'win32' else (ICONS_DIR_PATH / 'app_icon.svg')
if not _icon_path.is_file():
    _icon_path = ICONS_DIR_PATH / 'app_icon.svg'
app.setWindowIcon(QIcon(str(_icon_path)))

_wheel_filter = _DisableScrollValueChangeFilter(app)
app.installEventFilter(_wheel_filter)


def activate_window(widget: QWidget) -> None:
    """Restore if minimized (preserving maximized state), raise, and activate *widget*."""
    if not isValid(widget):
        return
    if widget.isMinimized():
        if widget.windowState() & Qt.WindowState.WindowMaximized:
            widget.showMaximized()
        else:
            widget.showNormal()
    else:
        widget.show()
    widget.raise_()
    widget.activateWindow()


def _focus_widget(widget: QWidget) -> None:
    """Restore, raise, activate, and bring *widget* to the OS foreground."""
    activate_window(widget)
    if isValid(widget):
        focus_win32_window(widget.winId())


def focus_active_application_window() -> None:
    """Restore, raise, and focus the active Session Sniffer window (modal dialog, main window, or startup window)."""
    modal_widget = QApplication.activeModalWidget()
    main_window = next(
        (
            widget
            for widget in QApplication.topLevelWidgets()
            if isinstance(widget, QMainWindow) and isValid(widget) and (widget.isVisible() or widget.isMinimized())
        ),
        None,
    )
    if modal_widget is not None and isValid(modal_widget):
        if main_window is not None and main_window.isMinimized():
            _focus_widget(main_window)
        _focus_widget(modal_widget)
        return

    if main_window is not None:
        _focus_widget(main_window)
        return

    visible_top_levels = [
        widget
        for widget in QApplication.topLevelWidgets()
        if isValid(widget)
        and widget.isWindow()
        and (widget.isVisible() or widget.isMinimized())
        and not (widget.windowFlags() & Qt.WindowType.Popup)
    ]
    target_widget = next((widget for widget in visible_top_levels if isinstance(widget, QDialog)), None) or (
        visible_top_levels[0] if visible_top_levels else None
    )
    if target_widget is not None:
        _focus_widget(target_widget)
