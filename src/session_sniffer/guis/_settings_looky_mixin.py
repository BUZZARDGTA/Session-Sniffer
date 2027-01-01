"""Looky System UI mixin and verify worker for `SettingsDialog`."""

import html as html_lib
from contextlib import nullcontext
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast, override

import pydantic
from PySide6.QtCore import QEvent, QObject, QSignalBlocker, Qt, QTimer, Signal
from PySide6.QtGui import QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid
lazy import requests

from session_sniffer.constants.standalone import LOOKY_BASE_HOST
from session_sniffer.guis._crashing_qthread import CrashingQThread
from session_sniffer.guis._settings_widget_builders import (
    combo_canonical_value,
    create_setting_label,
    create_standard_form_layout,
    create_standard_vbox_layout,
    create_text_widget,
)
from session_sniffer.guis.live_language import set_i18n_colon_label
from session_sniffer.guis.loading_overlay import loading_overlay_scope, run_with_active_loading
from session_sniffer.guis.sensitive_value_widget import SensitiveValueWidget
from session_sniffer.guis.stylesheets import (
    LOOKY_ACCOUNT_CARD_STYLESHEET,
    LOOKY_CARD_LABEL_STYLESHEET,
    LOOKY_CARD_VALUE_STYLESHEET,
    LOOKY_INFO_LABEL_STYLESHEET,
)
from session_sniffer.guis.theming import themed_qss
from session_sniffer.i18n import get_active_language, is_rtl_language, tr
from session_sniffer.networking.looky_system import LookyState, is_looky_auth_error, verify_token

if TYPE_CHECKING:
    from collections.abc import Callable

    from PySide6.QtGui import QKeyEvent
    from PySide6.QtWidgets import QFormLayout

    from session_sniffer.guis._settings_runtime import SettingValue
    from session_sniffer.models.looky_system import LookyWhoAmI
    from session_sniffer.settings import SettingMeta


@dataclass(frozen=True, slots=True)
class _LookyVerifyResult:
    """Successful `/api/whoami` verification payload tied to the key that was checked."""

    api_key: str
    user_data: LookyWhoAmI


@dataclass(frozen=True, slots=True)
class _LookyVerifyFailure:
    """Failed `/api/whoami` verification payload tied to the key that was checked."""

    api_key: str
    error: str
    is_auth_error: bool


def _format_looky_verify_error(exc: Exception) -> tuple[str, bool]:
    """Return `(localized_error_message, is_auth_error)` for a `verify_token()` exception."""
    if isinstance(exc, requests.HTTPError):
        status = exc.response.status_code if exc.response is not None else tr('unknown')
        if is_looky_auth_error(exc):
            return tr('Invalid API key (HTTP {status}).', status=status), True
        return tr('Looky System API error: HTTP {status_code}', status_code=status), False
    if isinstance(exc, requests.RequestException):
        return tr('Connection error: {error}', error=exc), False
    return tr('Unexpected response format: {error}', error=exc), False


def _bool_badge(*, value: bool, true_text: str, false_text: str) -> str:
    """Return an HTML-coloured badge string: green for `True`, red for `False`."""
    if value:
        return themed_qss(f'<span style="color:#4ade80; font-size:10.5pt; font-weight:600;">{true_text}</span>')
    return themed_qss(f'<span style="color:#f87171; font-size:10.5pt; font-weight:600;">{false_text}</span>')


class _LookyVerifyWorker(CrashingQThread):
    """Background thread that verifies a Looky System API key via `/api/whoami`."""

    verified: Signal = Signal(object)  # _LookyVerifyResult
    failed: Signal = Signal(object)  # _LookyVerifyFailure

    def __init__(self, api_key: str) -> None:
        super().__init__()
        self._api_key = api_key

    @property
    def api_key(self) -> str:
        """Return the Looky API key being verified by this worker."""
        return self._api_key

    @override
    def _run(self) -> None:
        """Call `verify_token` and emit the result or error signal."""
        try:
            result = verify_token(self._api_key)
            if self.isInterruptionRequested():
                return
            self.verified.emit(_LookyVerifyResult(api_key=self._api_key, user_data=result))
        except (requests.HTTPError, requests.RequestException, pydantic.ValidationError) as e:
            if self.isInterruptionRequested():
                return
            error_message, is_auth_error = _format_looky_verify_error(e)
            self.failed.emit(_LookyVerifyFailure(api_key=self._api_key, error=error_message, is_auth_error=is_auth_error))


class SettingsDialogLookyMixin(QDialog):
    """Looky System UI helpers — settings group, account info card, verify worker, and related slots.

    Expects these attributes on the concrete class (set in `__init__`):
        `_widgets`, `_labels`, `_last_verified_key`, `_verify_worker`, `_verify_debounce`
    """

    # -- Attribute stubs (Looky System widgets, set when the GTA V tab is built) --
    _looky_group_box: QGroupBox | None = None
    _looky_info_label: QLabel
    _looky_account_card: QFrame
    _looky_account_info_group: QGroupBox
    _looky_card_grid: QGridLayout
    _looky_verify_status_label: QLabel
    _looky_card_forms_container: QWidget
    _looky_account_sensitive_widgets: list[SensitiveValueWidget]
    _looky_verified_data: LookyWhoAmI | None = None
    _looky_verifying: bool = False
    _verify_generation: int = 0
    _last_rejected_key: str = ''
    _last_rejected_error: str = ''

    def _current_feature_set(self) -> str:
        """Return the effective capture feature set, even before the Capture tab is built."""
        preset_widget = self._widgets.get('capture_feature_set')
        if isinstance(preset_widget, QComboBox):
            return combo_canonical_value(preset_widget)
        raw_value = self._pending_values.get('capture_feature_set', self._old_values.get('capture_feature_set'))
        return raw_value if isinstance(raw_value, str) and raw_value else 'None'

    def _apply_looky_info_text(self) -> None:
        """Apply localized RichText content to the Looky System info banner."""
        discord_link = (
            '<a href="https://discord.gg/umZ4yXRVfE" '
            'title="https://discord.gg/umZ4yXRVfE" '
            'style="color: @lock[#a78bfa]; text-decoration: underline;">'
            f"{html_lib.escape(tr('Discord server'))}</a>"
        )
        site_link = (
            f'<a href="{LOOKY_BASE_HOST}" title="{LOOKY_BASE_HOST}" '
            f'style="color: @lock[#a78bfa]; text-decoration: underline;">{LOOKY_BASE_HOST}</a>'
        )
        field_html = f"<b>{html_lib.escape(tr('API Key'))}</b>"
        column_html = f"<b>{html_lib.escape(tr('Usernames'))}</b>"
        setting_html = f"<b>{html_lib.escape(tr('Feature Set'))}</b>"
        section_arrow = '←' if is_rtl_language(get_active_language()) else '→'
        section_html = f"<b>{html_lib.escape(tr('Capture'))} {section_arrow} {html_lib.escape(tr('General'))}</b>"
        preset_html = f"<b>{html_lib.escape(tr('GTA V'))}</b>"
        self._looky_info_label.setText(
            themed_qss(
                f"<b>{html_lib.escape(tr('Looky System is a paid API for GTA Online PC username resolution.'))}</b><br><br>"
                + tr(
                    'To obtain an API key, purchase access through their official {discord_link} or visit {site_link}.',
                    discord_link=discord_link,
                    site_link=site_link,
                )
                + '<br><br>'
                + tr('Once you have your key, paste it in the {field} field below.', field=field_html)
                + '<br><br>'
                + tr('Player names will be resolved automatically in the background and shown in the {column} column.', column=column_html)
                + '<br><br>'
                + '<i>'
                + tr(
                    'Note: Looky System features are only active when the {setting} under {section} is set to {preset}.',
                    setting=setting_html,
                    section=section_html,
                    preset=preset_html,
                )
                + '</i>',
            ),
        )

    def _refresh_looky_language(self) -> None:
        """Refresh RichText banner and account card texts after a live language change."""
        if hasattr(self, '_looky_info_label'):
            self._apply_looky_info_text()
        if self._looky_verifying and hasattr(self, '_looky_verify_status_label'):
            self._looky_verify_status_label.setText(tr('⟳ Verifying...'))
        if self._looky_verified_data is not None and hasattr(self, '_looky_card_forms_container') and not self._looky_card_forms_container.isHidden():
            self._populate_looky_account_card(self._looky_verified_data)

    # -- Attribute stubs (set in SettingsDialog.__init__) --
    _widgets: dict[str, QWidget]
    _labels: dict[str, QLabel]
    _old_values: dict[str, SettingValue]
    _pending_values: dict[str, SettingValue]
    _last_verified_key: str
    _verify_worker: _LookyVerifyWorker | None
    _verify_debounce: QTimer

    def _build_looky_group(
        self,
        items: list[tuple[str, SettingMeta]],
        add_setting_row: Callable[[QFormLayout, str, SettingMeta], None],
    ) -> QGroupBox:
        """Build the custom Looky System group with info banner, settings, API key, and account info card."""
        group_box = QGroupBox(tr('Looky System'))
        self._looky_group_box = group_box
        outer = create_standard_vbox_layout(group_box)

        info_label = QLabel()
        self._looky_info_label = info_label
        self._apply_looky_info_text()
        info_label.setWordWrap(True)
        info_label.setTextFormat(Qt.TextFormat.RichText)
        info_label.setOpenExternalLinks(True)
        info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
        info_label.setStyleSheet(LOOKY_INFO_LABEL_STYLESHEET)
        info_label.linkHovered.connect(info_label.setToolTip)
        outer.addWidget(info_label)

        general_items = [(key, meta) for key, meta in items if key != 'looky_api_key']
        if general_items:
            form = create_standard_form_layout()
            for key, meta in general_items:
                add_setting_row(form, key, meta)
            outer.addLayout(form)

        api_key_item = next(((key, meta) for key, meta in items if key == 'looky_api_key'), None)
        if api_key_item is not None:
            key, meta = api_key_item
            widget = create_text_widget(meta)
            self._widgets[key] = widget

            label = create_setting_label(meta)
            self._labels[key] = label

            auth_row = QHBoxLayout()
            auth_row.setContentsMargins(0, 0, 0, 0)
            auth_row.setSpacing(10)
            auth_row.addStretch(1)
            auth_row.addWidget(label, 0, Qt.AlignmentFlag.AlignVCenter)
            auth_row.addWidget(widget, 0, Qt.AlignmentFlag.AlignVCenter)
            auth_row.addStretch(1)
            outer.addLayout(auth_row)

            self._looky_account_info_group = self._build_looky_account_info_group()
            outer.addWidget(self._looky_account_info_group)

        return group_box

    def _build_looky_account_info_group(self) -> QGroupBox:
        """Build the Account Information panel for the Looky System tab."""
        self._looky_account_sensitive_widgets = []
        group_box = QGroupBox(tr('Account Information'))
        outer = QVBoxLayout(group_box)
        outer.setSpacing(8)

        self._looky_account_card = QFrame()
        self._looky_account_card.setObjectName('lookyAccountCard')
        self._looky_account_card.setStyleSheet(LOOKY_ACCOUNT_CARD_STYLESHEET)
        card_layout = QVBoxLayout(self._looky_account_card)
        card_layout.setContentsMargins(14, 10, 14, 10)
        card_layout.setSpacing(6)

        self._looky_verify_status_label = QLabel()
        self._looky_verify_status_label.setStyleSheet(LOOKY_CARD_LABEL_STYLESHEET)
        self._looky_verify_status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._looky_verify_status_label.setVisible(False)
        card_layout.addWidget(self._looky_verify_status_label)

        self._looky_card_forms_container = QWidget()
        self._looky_card_forms_container.setStyleSheet('background: transparent;')
        self._looky_card_grid = QGridLayout(self._looky_card_forms_container)
        self._looky_card_grid.setContentsMargins(0, 0, 0, 0)
        self._looky_card_grid.setHorizontalSpacing(16)
        self._looky_card_grid.setVerticalSpacing(10)
        self._looky_card_grid.setColumnMinimumWidth(2, 32)
        self._looky_card_forms_container.setVisible(False)
        card_layout.addWidget(self._looky_card_forms_container)

        outer.addWidget(self._looky_account_card, alignment=Qt.AlignmentFlag.AlignHCenter)

        raw_pending = self._pending_values.get('looky_api_key')
        pending_key = raw_pending.strip() if isinstance(raw_pending, str) else ''
        if pending_key and pending_key == self._last_verified_key and self._looky_verified_data is not None:
            self._populate_looky_account_card(self._looky_verified_data)

        return group_box

    def _make_card_label(self, text: str) -> QLabel:
        """Return a right-aligned label styled for the account card."""
        lbl = QLabel()
        set_i18n_colon_label(lbl, text)
        lbl.setStyleSheet(LOOKY_CARD_LABEL_STYLESHEET)
        return lbl

    def _make_card_value(self, html: str) -> QLabel:
        """Return a value label with rich-text support for the account card."""
        lbl = QLabel(html)
        lbl.setTextFormat(Qt.TextFormat.RichText)
        lbl.setStyleSheet(LOOKY_CARD_VALUE_STYLESHEET)
        lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        return lbl

    def _populate_looky_account_card(self, data: LookyWhoAmI) -> None:
        """Fill the account info card with `data` and make it visible."""
        self._looky_verified_data = data
        # Clear previous items from grid
        while self._looky_card_grid.count() > 0:
            item = self._looky_card_grid.takeAt(0)
            if item is not None:
                widget = item.widget()
                if widget is not None:
                    widget.deleteLater()

        self._looky_account_sensitive_widgets.clear()
        username_widget = SensitiveValueWidget(data.username)
        rid_widget = SensitiveValueWidget(str(data.rid))
        self._looky_account_sensitive_widgets.extend([username_widget, rid_widget])

        # Row 0: Username & API Access (aligned on the exact same horizontal line)
        self._looky_card_grid.addWidget(self._make_card_label('Username'), 0, 0, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._looky_card_grid.addWidget(username_widget, 0, 1, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self._looky_card_grid.addWidget(self._make_card_label('API Access'), 0, 3, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._looky_card_grid.addWidget(
            self._make_card_value(_bool_badge(value=data.api_access, true_text=tr('Enabled'), false_text=tr('Disabled'))),
            0,
            4,
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
        )

        # Row 1: Rockstar ID & Status (aligned on the exact same horizontal line)
        self._looky_card_grid.addWidget(self._make_card_label('Rockstar ID'), 1, 0, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._looky_card_grid.addWidget(rid_widget, 1, 1, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self._looky_card_grid.addWidget(self._make_card_label('Status'), 1, 3, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self._looky_card_grid.addWidget(
            self._make_card_value(_bool_badge(value=data.status, true_text=tr('Active'), false_text=tr('Inactive'))),
            1,
            4,
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
        )

        self._looky_card_forms_container.setVisible(True)

    def _hide_looky_account_sensitive_values(self) -> None:
        """Re-blur any revealed sensitive values in the account info card."""
        if not hasattr(self, '_looky_account_sensitive_widgets'):
            return
        for widget in self._looky_account_sensitive_widgets:
            widget.set_revealed(revealed=False)

    def _cancel_looky_verify_worker(self) -> None:
        """Stop Looky verification debounce and non-blockingly cancel any in-flight verify worker."""
        self._verify_generation += 1
        self._looky_verifying = False
        if isValid(self._verify_debounce):
            self._verify_debounce.stop()
        if self._verify_worker is not None and self._verify_worker.isRunning():
            self._verify_worker.cancel(0)
        self._verify_worker = None

    def _reset_looky_verification_cache(self) -> None:
        """Reconcile cached Looky verification state after bulk repopulation while the GTA V tab is unbuilt."""
        self._cancel_looky_verify_worker()
        self._looky_verifying = False
        self._last_rejected_key = ''
        self._last_rejected_error = ''
        raw_pending = self._pending_values.get('looky_api_key')
        pending_key = raw_pending.strip() if isinstance(raw_pending, str) else ''
        if pending_key and pending_key == self._last_verified_key and self._looky_verified_data is not None:
            return
        live_looky_data = LookyState.get_verified_user_data(pending_key)
        if live_looky_data is not None:
            self._last_verified_key = pending_key
            self._looky_verified_data = live_looky_data
        else:
            self._last_verified_key = ''
            self._looky_verified_data = None

    def _show_looky_verify_error(self, error_message: str) -> None:
        """Display a Looky verification error and cancel any debounced re-verification triggered by lazy tab build."""
        self._cancel_looky_verify_worker()
        self._looky_verifying = False
        if hasattr(self, '_looky_verify_status_label'):
            self._looky_verify_status_label.setText(error_message)
            self._looky_verify_status_label.setVisible(True)
            self._looky_card_forms_container.setVisible(False)

    def _on_looky_api_key_changed(self, text: str) -> None:
        """Show/hide Account Information and schedule a debounced verify when the key changes."""
        is_gta5 = self._current_feature_set() == 'GTA V'
        api_key_widget = self._widgets.get('looky_api_key')
        effective_text = api_key_widget.text() if isinstance(api_key_widget, QLineEdit) else text
        stripped = effective_text.strip()
        self._looky_account_info_group.setVisible(bool(stripped) and is_gta5)
        if not stripped:
            self._looky_verifying = False
            self._looky_verified_data = None
            self._last_verified_key = ''
            self._last_rejected_key = ''
            self._last_rejected_error = ''
            self._cancel_looky_verify_worker()
            self._looky_verify_status_label.setVisible(False)
            self._looky_card_forms_container.setVisible(False)
            return
        if not is_gta5:
            self._looky_verifying = False
            self._cancel_looky_verify_worker()
            return
        if stripped == self._last_verified_key and self._looky_verified_data is not None:
            self._looky_verifying = False
            self._cancel_looky_verify_worker()
            self._looky_verify_status_label.setVisible(False)
            if not self._looky_card_grid.count():
                self._populate_looky_account_card(self._looky_verified_data)
            else:
                self._looky_card_forms_container.setVisible(True)
            return
        if stripped == self._last_rejected_key:
            self._looky_verifying = False
            self._cancel_looky_verify_worker()
            self._looky_verify_status_label.setText(self._last_rejected_error)
            self._looky_verify_status_label.setVisible(True)
            self._looky_card_forms_container.setVisible(False)
            return
        if self._verify_worker is not None and self._verify_worker.isRunning() and self._verify_worker.api_key == stripped:
            self._verify_debounce.stop()
            self._looky_verifying = True
            self._looky_verify_status_label.setText(tr('⟳ Verifying...'))
            self._looky_verify_status_label.setVisible(True)
            self._looky_card_forms_container.setVisible(False)
            return
        self._cancel_looky_verify_worker()
        self._last_rejected_key = ''
        self._last_rejected_error = ''
        self._looky_verifying = True
        self._looky_verify_status_label.setText(tr('⟳ Verifying...'))
        self._looky_verify_status_label.setVisible(True)
        self._looky_card_forms_container.setVisible(False)
        self._verify_debounce.start(1500)

    def _trigger_looky_verify(self) -> None:
        """Start a background `/api/whoami` verify for the current API key value."""
        if self._current_feature_set() != 'GTA V':
            return
        api_key_widget = self._widgets.get('looky_api_key')
        if not isinstance(api_key_widget, QLineEdit):
            return
        api_key = api_key_widget.text().strip()
        if not api_key or api_key == self._last_rejected_key or (api_key == self._last_verified_key and self._looky_verified_data is not None):
            return
        if self._verify_worker is not None and self._verify_worker.isRunning() and self._verify_worker.api_key == api_key:
            return
        self._cancel_looky_verify_worker()
        self._looky_verifying = True
        generation = self._verify_generation
        worker = _LookyVerifyWorker(api_key)

        def _handle_verified(raw_result: object) -> None:
            if isValid(self) and generation == self._verify_generation:
                self._verify_worker = None
                self._on_verify_success(cast('_LookyVerifyResult', raw_result))

        def _handle_failed(raw_failure: object) -> None:
            if isValid(self) and generation == self._verify_generation:
                self._verify_worker = None
                self._on_verify_failed(cast('_LookyVerifyFailure', raw_failure))

        worker.verified.connect(_handle_verified)
        worker.failed.connect(_handle_failed)
        self._verify_worker = worker
        worker.start()

    def _on_verify_success(self, result: _LookyVerifyResult) -> None:
        """Handle a successful whoami response — populate the account card."""
        if not isValid(self):
            return
        api_key_widget = self._widgets.get('looky_api_key')
        if isinstance(api_key_widget, QLineEdit) and api_key_widget.text().strip() != result.api_key:
            return
        self._verify_debounce.stop()
        self._looky_verifying = False
        self._last_verified_key = result.api_key
        self._last_rejected_key = ''
        self._last_rejected_error = ''
        if hasattr(self, '_looky_verify_status_label'):
            self._looky_verify_status_label.setVisible(False)
            self._populate_looky_account_card(result.user_data)
        else:
            self._looky_verified_data = result.user_data

    def _on_verify_failed(self, failure: _LookyVerifyFailure) -> None:
        """Handle a failed whoami response — show the error in the status label."""
        if not isValid(self):
            return
        api_key_widget = self._widgets.get('looky_api_key')
        if isinstance(api_key_widget, QLineEdit) and api_key_widget.text().strip() != failure.api_key:
            return
        self._verify_debounce.stop()
        self._looky_verifying = False
        self._looky_verified_data = None
        self._last_verified_key = ''
        if failure.is_auth_error:
            self._last_rejected_key = failure.api_key
            self._last_rejected_error = failure.error
        else:
            self._last_rejected_key = ''
            self._last_rejected_error = ''
        if hasattr(self, '_looky_verify_status_label'):
            self._looky_verify_status_label.setText(failure.error)
            self._looky_verify_status_label.setVisible(True)
            self._looky_card_forms_container.setVisible(False)

    def _clear_hidden_invalid_looky_key(self, new_values: dict[str, SettingValue]) -> None:
        """Suppress an invalid Looky API key from *new_values* and the hidden widget when GTA V is inactive."""
        new_values['looky_api_key'] = None
        self._last_rejected_key = ''
        self._last_rejected_error = ''
        api_key_widget = self._widgets.get('looky_api_key')
        if isinstance(api_key_widget, QLineEdit):
            with QSignalBlocker(api_key_widget):
                api_key_widget.clear()

    def _handle_rejected_looky_key_for_save(self, new_values: dict[str, SettingValue], error_message: str, *, is_gta5: bool) -> tuple[str, str] | None:
        """Clear a hidden rejected key when GTA V is inactive, or return `(dialog_error, status_error)`."""
        if not is_gta5:
            self._clear_hidden_invalid_looky_key(new_values)
            return None
        return tr('Looky System API Key: {error}\n\nEnter a valid API key or clear the field before saving.', error=error_message), error_message

    def _handle_verify_exception_for_save(
        self,
        api_key: str,
        exc: Exception,
        new_values: dict[str, SettingValue],
        *,
        is_gta5: bool,
        key_changed: bool,
    ) -> tuple[str, str] | None:
        """Record a verification failure during Save and return `(dialog_error, status_error)` when save should be blocked."""
        error_message, is_auth_error = _format_looky_verify_error(exc)
        self._on_verify_failed(_LookyVerifyFailure(api_key=api_key, error=error_message, is_auth_error=is_auth_error))
        if is_auth_error:
            return self._handle_rejected_looky_key_for_save(new_values, error_message, is_gta5=is_gta5)
        if is_gta5 and key_changed:
            return (
                tr('Looky System API Key could not be verified ({error}).\n\nPlease try again or clear the field before saving.', error=error_message),
                error_message,
            )
        return None

    def _verify_looky_api_key_for_save(self, new_values: dict[str, SettingValue]) -> tuple[str, str] | None:
        """Ensure any non-empty Looky API key is verified before saving; return `(dialog_error, status_error)` to block Save."""
        raw_key = new_values.get('looky_api_key')
        api_key = raw_key.strip() if isinstance(raw_key, str) else ''
        if not api_key or (api_key == self._last_verified_key and self._looky_verified_data is not None):
            return None

        is_gta5 = new_values.get('capture_feature_set') == 'GTA V'
        key_changed = api_key != (self._old_values.get('looky_api_key') or '')

        if api_key == self._last_rejected_key:
            return self._handle_rejected_looky_key_for_save(new_values, self._last_rejected_error, is_gta5=is_gta5)
        if not is_gta5 and not key_changed:
            return None

        self._cancel_looky_verify_worker()

        overlay_ctx = (
            loading_overlay_scope(self, tr('Verifying Looky System API key\u2026'), tr('Validating your API key with Looky System\u2026'))
            if self.isVisible()
            else nullcontext()
        )
        try:
            with overlay_ctx:
                verified_data = run_with_active_loading(verify_token, api_key)
        except (requests.HTTPError, requests.RequestException, pydantic.ValidationError) as exc:
            return self._handle_verify_exception_for_save(api_key, exc, new_values, is_gta5=is_gta5, key_changed=key_changed) if isValid(self) else None

        if isValid(self):
            self._on_verify_success(_LookyVerifyResult(api_key=api_key, user_data=verified_data))
        return None

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Detect Ctrl+V on the API key field and trigger immediate verification."""
        api_key_widget = self._widgets.get('looky_api_key')
        if watched is api_key_widget and event and event.type() == QEvent.Type.KeyPress and cast('QKeyEvent', event).matches(QKeySequence.StandardKey.Paste):
            clipboard = QGuiApplication.clipboard()
            clipboard_text = clipboard.text() if clipboard else ''
            if any(char.isspace() for char in clipboard_text.strip()):
                return True
            QTimer.singleShot(0, self, self._on_looky_api_key_pasted)
        return super().eventFilter(watched, event)

    def _on_looky_api_key_pasted(self) -> None:
        """Trigger immediate verification after the pasted text has been inserted."""
        if not isValid(self):
            return
        api_key_widget = self._widgets.get('looky_api_key')
        if not isinstance(api_key_widget, QLineEdit) or not isValid(api_key_widget):
            return
        stripped = api_key_widget.text().strip()
        if stripped and (stripped != self._last_verified_key or self._looky_verified_data is None):
            self._verify_debounce.stop()
            self._trigger_looky_verify()
