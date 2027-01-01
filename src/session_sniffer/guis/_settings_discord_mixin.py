"""Discord tab UI mixin for `SettingsDialog`."""

from functools import partial
from typing import TYPE_CHECKING, cast

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from session_sniffer.constants.standalone import DISCORD_INVITE_URL, TITLE
from session_sniffer.guis._settings_widget_builders import (
    create_boolean_widget,
    create_setting_label,
    create_standard_form_layout,
    create_text_widget,
)
from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.loading_overlay import run_async_with_loading
from session_sniffer.guis.stylesheets import (
    DIALOG_DANGER_BUTTON_STYLESHEET,
    DISCORD_INFO_LABEL_STYLESHEET,
    WEBHOOK_NOTE_LABEL_STYLESHEET,
)
from session_sniffer.guis.theming import ICONS_DIR_PATH, themed_qss
from session_sniffer.i18n import tr
from session_sniffer.settings.settings import Settings
lazy from session_sniffer.discord.webhook import send_test_message

if TYPE_CHECKING:
    from collections.abc import Callable

    from PySide6.QtWidgets import QCheckBox

    from session_sniffer.settings import SettingMeta


def build_discord_info_group() -> QGroupBox:
    """Build a Discord server invite header for the Discord settings tab."""
    group_box = QGroupBox()
    layout = QVBoxLayout(group_box)

    info_label = QLabel()
    info_label.setWordWrap(True)
    info_label.setTextFormat(Qt.TextFormat.RichText)
    info_label.setOpenExternalLinks(True)
    info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
    info_label.setStyleSheet(DISCORD_INFO_LABEL_STYLESHEET)
    info_label.linkHovered.connect(info_label.setToolTip)
    layout.addWidget(info_label)

    def _apply_texts() -> None:
        group_box.setTitle(tr('Session Sniffer Community').replace('&', '&&'))
        intro_text = tr('Join the Session Sniffer Discord server for support, announcements, and community discussion.')
        info_label.setText(
            themed_qss(
                f'{intro_text}<br><br>'
                f'<a href="{DISCORD_INVITE_URL}" title="{DISCORD_INVITE_URL}" style="color: #61afef; text-decoration: underline;">{DISCORD_INVITE_URL}</a>',
            ),
        )

    _apply_texts()
    register_language_refresh(group_box, _apply_texts)
    return group_box


class SettingsDialogDiscordMixin(QDialog):
    """Discord tab helpers — server webhook group and related actions.

    Expects these attributes on the concrete class:
        `_widgets`, `_labels`, `_old_values`, `_pending_webhook_message_ids_reset`, `_cancel_discord_test`
    """

    _widgets: dict[str, QWidget]
    _labels: dict[str, QLabel]
    _old_values: dict[str, bool | str | int | float | tuple[str, ...] | None]
    _pending_webhook_message_ids_reset: bool
    _cancel_discord_test: Callable[[], None] | None

    def _build_discord_webhook_group(
        self,
        items: list[tuple[str, SettingMeta]],
        add_setting_row: Callable[[QFormLayout, str, SettingMeta], None],
    ) -> QGroupBox:
        """Build the custom Discord Webhook group with masked URL and enable cascade."""
        group_box = QGroupBox(tr('Webhook'))
        outer = QVBoxLayout(group_box)
        outer.setSpacing(8)

        meta_by_key = dict(items)

        # Top form: Enabled + Webhook URL row.
        top_form = create_standard_form_layout()

        # Enabled checkbox
        enabled_meta = meta_by_key.get('discord_webhook_enabled')
        if enabled_meta is not None:
            enabled_widget = create_boolean_widget(enabled_meta)
            self._widgets['discord_webhook_enabled'] = enabled_widget
            enabled_label = create_setting_label(enabled_meta)
            self._labels['discord_webhook_enabled'] = enabled_label
            top_form.addRow(enabled_label, enabled_widget)

        # Use the standard text-field widget directly in the form row so its label
        # aligns the same way as other settings, such as Presence Title.
        url_meta = meta_by_key.get('discord_webhook_url')
        url_line: QLineEdit | None = None
        test_button: QPushButton | None = None
        if url_meta is not None:
            url_line = create_text_widget(url_meta)
            url_line.setPlaceholderText('https://discord.com/api/webhooks/<id>/<token>')
            self._widgets['discord_webhook_url'] = url_line

            url_row = QWidget()
            url_row_layout = QHBoxLayout(url_row)
            url_row_layout.setContentsMargins(0, 0, 0, 0)
            url_row_layout.setSpacing(6)
            url_row_layout.addWidget(url_line, 1)

            test_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'settings.svg')), f" {tr('Test')}")
            test_button.setFixedHeight(url_line.sizeHint().height())
            test_button.setToolTip(tr('Send a one-time test message to this webhook URL'))
            test_button.clicked.connect(partial(self._test_webhook, url_line))
            url_row_layout.addWidget(test_button)

            url_label = create_setting_label(url_meta)
            self._labels['discord_webhook_url'] = url_label
            top_form.addRow(url_label, url_row)

        outer.addLayout(top_form)

        # Remaining settings (refresh interval, include flags, max rows) in a
        # separate form so we can disable them all when 'Enabled' is unchecked.
        details_widget = QWidget()
        details_form = create_standard_form_layout(details_widget)
        details_form.setContentsMargins(0, 0, 0, 0)

        for key, meta in items:
            if key in ('discord_webhook_enabled', 'discord_webhook_url'):
                continue
            add_setting_row(details_form, key, meta)

        form_labels: list[QLabel] = []
        for form in (top_form, details_form):
            for row in range(form.rowCount()):
                label_item = form.itemAt(row, QFormLayout.ItemRole.LabelRole)
                label = label_item.widget() if label_item is not None else None
                if isinstance(label, QLabel):
                    form_labels.append(label)
        if form_labels:

            def _sync_form_label_widths() -> None:
                for label in form_labels:
                    label.setMinimumWidth(0)
                label_width = max(label.sizeHint().width() for label in form_labels)
                for label in form_labels:
                    label.setMinimumWidth(label_width)
                    label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            _sync_form_label_widths()
            register_language_refresh(group_box, _sync_form_label_widths)

        outer.addWidget(details_widget)

        # Reset Stored Messages button (separate row, also gated on enabled).
        reset_messages_row = QHBoxLayout()
        reset_messages_row.addStretch()
        reset_messages_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'refresh-cw.svg')), f" {tr('Reset Stored Messages')}")
        reset_messages_button.setToolTip(
            tr(
                'Forget the IDs of the two posted messages so the next refresh creates fresh ones.\n'
                'Use this after changing channels or after Wick/automod deletes the old messages.',
            ),
        )
        reset_messages_button.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET)
        reset_messages_button.clicked.connect(self._reset_stored_messages)
        reset_messages_row.addWidget(reset_messages_button)
        outer.addLayout(reset_messages_row)

        # Footer note about automod / Wick.
        note = QLabel(
            tr(
                'If your server runs Wick or another automod with a "wall of text" filter, '
                'whitelist this webhook (or its channel) to prevent the messages — and the webhook itself — from being deleted.',
            ),
        )
        note.setWordWrap(True)
        note.setStyleSheet(WEBHOOK_NOTE_LABEL_STYLESHEET)
        outer.addWidget(note)

        # Wire enable cascade.
        if enabled_meta is not None:
            enabled_checkbox = cast('QCheckBox', self._widgets['discord_webhook_enabled'])

            def _on_enable_toggled() -> None:
                self._on_webhook_enabled_toggled(
                    details_widget,
                    url_line,
                    test_button,
                    reset_messages_button,
                )

            enabled_checkbox.toggled.connect(_on_enable_toggled)

        return group_box

    def _on_webhook_enabled_toggled(
        self,
        details_widget: QWidget,
        url_line: QLineEdit | None,
        test_button: QPushButton | None = None,
        reset_messages_button: QPushButton | None = None,
    ) -> None:
        """Enable/disable child webhook fields based on the master checkbox."""
        enabled_checkbox = cast('QCheckBox', self._widgets['discord_webhook_enabled'])
        checked = enabled_checkbox.isChecked()
        details_widget.setEnabled(checked)
        if url_line is not None:
            url_line.setEnabled(checked)
        if test_button is not None:
            test_button.setEnabled(checked)
        if reset_messages_button is not None:
            reset_messages_button.setEnabled(checked)

    def _reset_stored_messages(self) -> None:
        """Stage clearing persisted Discord webhook message IDs when Settings are saved."""
        if Settings.discord_webhook_message_ids in (None, '') or self._pending_webhook_message_ids_reset:
            QMessageBox.information(self, TITLE, tr('No stored Discord messages to reset.'))
            return
        confirm = QMessageBox.question(
            self,
            TITLE,
            tr(
                'Forget the IDs of the two posted Discord messages?\n\n'
                'The next refresh after saving Settings will create two fresh messages instead of editing the old ones.',
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        self._pending_webhook_message_ids_reset = True
        QMessageBox.information(self, TITLE, tr('Stored Discord message IDs will be cleared when you click Save.'))

    def _cancel_discord_test_worker(self) -> None:
        """Cancel any in-flight Discord webhook test and dismiss its loading overlay."""
        cancel_fn = self._cancel_discord_test
        self._cancel_discord_test = None
        if cancel_fn is not None:
            cancel_fn()

    def _test_webhook(self, url_widget: QLineEdit) -> None:
        """Send a test message asynchronously to the URL currently in the URL widget."""
        if self._cancel_discord_test is not None:
            return
        url = url_widget.text().strip()
        if not url:
            QMessageBox.warning(self, TITLE, tr('Please enter a Discord webhook URL first.'))
            return

        def _on_done(result: tuple[bool, str]) -> None:
            self._cancel_discord_test = None
            success, message = result
            if success:
                QMessageBox.information(self, TITLE, message)
            else:
                QMessageBox.critical(self, TITLE, message)

        self._cancel_discord_test = run_async_with_loading(
            self,
            tr('Testing Discord Webhook…'),
            tr('Sending test message to Discord…'),
            lambda: send_test_message(url),
            _on_done,
        )
