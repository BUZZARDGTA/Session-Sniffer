"""Shared dialog mixins and helpers for unsaved-changes close handling, draggable frameless dialogs, and tabbed button rows."""

from typing import TYPE_CHECKING, override

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QDialog, QHBoxLayout, QMessageBox, QPushButton, QWidget
from shiboken6 import isValid

from session_sniffer.constants.standalone import TITLE
from session_sniffer.guis.stylesheets import DIALOG_DANGER_BUTTON_STYLESHEET, DIALOG_PRIMARY_BUTTON_STYLESHEET
from session_sniffer.guis.theming import themed_text_qcolor
from session_sniffer.guis.utils import render_svg_icon_from_resource, scale_by_ui
from session_sniffer.i18n import tr

if TYPE_CHECKING:
    from collections.abc import Callable

    from PySide6.QtGui import QCloseEvent, QMouseEvent

_ACTIVE_CLOSE_PROMPTS: set[int] = set()


class DraggableDialogMixin(QDialog):
    """Mixin providing mouse drag support for frameless dialogs."""

    def __init__(self, parent: QWidget | None = None) -> None:
        """Initialize mouse drag state."""
        super().__init__(parent)
        self._drag_offset: tuple[int, int] | None = None

    @override
    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Begin dragging the frameless dialog."""
        if event and event.button() == Qt.MouseButton.LeftButton:
            pos = event.position().toPoint()
            self._drag_offset = (pos.x(), pos.y())
        super().mousePressEvent(event)

    @override
    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Drag the frameless dialog."""
        if event and self._drag_offset and event.buttons() & Qt.MouseButton.LeftButton:
            global_pos = event.globalPosition().toPoint()
            self.move(global_pos.x() - self._drag_offset[0], global_pos.y() - self._drag_offset[1])
        super().mouseMoveEvent(event)

    @override
    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Stop dragging the frameless dialog."""
        self._drag_offset = None
        super().mouseReleaseEvent(event)


def prompt_unsaved_changes_close(
    dialog: QWidget,
    has_unsaved_changes: Callable[[], bool],
    save_on_close: Callable[[], bool],
    event: QCloseEvent,
) -> bool:
    """Prompt the user to save unsaved changes before closing.

    Returns True if the dialog should proceed with closing (changes saved, discarded,
    or no unsaved changes). Returns False if close was canceled or save failed.
    """
    dialog_id = id(dialog)
    if dialog_id in _ACTIVE_CLOSE_PROMPTS:
        event.ignore()
        return False

    if not has_unsaved_changes():
        event.accept()
        return True

    _ACTIVE_CLOSE_PROMPTS.add(dialog_id)
    try:
        result = QMessageBox.warning(
            dialog,
            TITLE,
            tr('You have unsaved changes. Save before closing?'),
            QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Save,
        )
        if not isValid(dialog):
            event.ignore()
            return False

        if result == QMessageBox.StandardButton.Save:
            if not save_on_close() or not isValid(dialog):
                event.ignore()
                return False
        elif result == QMessageBox.StandardButton.Cancel:
            event.ignore()
            return False
    finally:
        _ACTIVE_CLOSE_PROMPTS.discard(dialog_id)

    event.accept()
    return True


class UnsavedChangesMixin(QDialog):
    """Mixin providing a `closeEvent` that prompts to save unsaved changes.

    Concrete subclasses must implement `_has_unsaved_changes_for_close` and `_save_on_close`.
    """

    def _has_unsaved_changes_for_close(self) -> bool:
        """Return `True` if there are unsaved changes that should be saved before closing."""
        raise NotImplementedError

    def _save_on_close(self) -> bool:
        """Perform the save action on close. Return `True` if save succeeded and the dialog may close."""
        raise NotImplementedError

    @override
    def done(self, result: int) -> None:
        """Finish the dialog and schedule deletion when `WA_DeleteOnClose` is set."""
        super().done(result)
        if isValid(self) and self.testAttribute(Qt.WidgetAttribute.WA_DeleteOnClose):
            self.deleteLater()

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        """Prompt to save if there are unsaved changes before closing."""
        prompt_unsaved_changes_close(
            self,
            self._has_unsaved_changes_for_close,
            self._save_on_close,
            event,
        )


def setup_tab_reset_buttons(
    button_row: QHBoxLayout,
    reset_button: QPushButton,
    reset_to_defaults: Callable[[], None],
    reset_current_tab: Callable[[], None],
    *,
    reset_tab_tooltip: str | None = None,
) -> None:
    """Finalize *reset_button*, add a stretch, and add the per-tab reset button to *button_row*."""
    button_row.addStretch()

    danger_icon_color = themed_text_qcolor('#ffffff', '#c0392b').name(QColor.NameFormat.HexArgb)
    reset_button.setIcon(render_svg_icon_from_resource('rotate-ccw.svg', scale_by_ui(16), scale_by_ui(16), danger_icon_color))
    reset_button.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET)
    reset_button.clicked.connect(reset_to_defaults)
    button_row.addWidget(reset_button)

    reset_tab_icon = render_svg_icon_from_resource('refresh-cw.svg', scale_by_ui(16), scale_by_ui(16), danger_icon_color)
    reset_tab_button = QPushButton(reset_tab_icon, f" {tr('Reset')}")
    reset_tab_button.setToolTip(reset_tab_tooltip if reset_tab_tooltip is not None else tr('Reset current tab settings to their default values'))
    reset_tab_button.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET)
    reset_tab_button.clicked.connect(reset_current_tab)
    button_row.addWidget(reset_tab_button)


def setup_tab_dialog_buttons(
    button_row: QHBoxLayout,
    reset_button: QPushButton,
    reset_to_defaults: Callable[[], None],
    reset_current_tab: Callable[[], None],
) -> QPushButton:
    """Finalize *reset_button*, add a stretch, add the per-tab reset button, and return a new Save button.

    The caller is responsible for setting the Save button's tooltip, connecting its clicked signal,
    and adding it (plus any Cancel button) to *button_row*.
    """
    setup_tab_reset_buttons(
        button_row,
        reset_button,
        reset_to_defaults,
        reset_current_tab,
        reset_tab_tooltip=tr('Reset current tab settings to their default values (review before saving)'),
    )

    primary_icon_color = themed_text_qcolor('#ffffff', '#3d8ec9').name(QColor.NameFormat.HexArgb)
    save_icon = render_svg_icon_from_resource('save.svg', scale_by_ui(16), scale_by_ui(16), primary_icon_color)
    save_button = QPushButton(save_icon, f" {tr('Save')}")
    save_button.setStyleSheet(DIALOG_PRIMARY_BUTTON_STYLESHEET)
    save_button.setDefault(True)
    return save_button


def equalize_button_sizes(button_row: QHBoxLayout) -> None:
    """Ensure all QPushButton widgets in *button_row* share the same minimum width and height based on the largest button."""
    buttons: list[QPushButton] = []
    for index in range(button_row.count()):
        item = button_row.itemAt(index)
        widget = item.widget() if item is not None else None
        if isinstance(widget, QPushButton):
            buttons.append(widget)
    if not buttons:
        return
    for button in buttons:
        button.setMinimumWidth(0)
        button.setMinimumHeight(0)
    max_width = max(button.sizeHint().width() for button in buttons)
    max_height = max(button.sizeHint().height() for button in buttons)
    for button in buttons:
        button.setMinimumWidth(max_width)
        button.setMinimumHeight(max_height)
