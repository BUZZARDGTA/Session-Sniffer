"""Shared Spike Sound quick-controls widget and preview button state helper."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto
from typing import Final, override

from PySide6.QtCore import QEvent, QObject, QSignalBlocker, QSize, Qt
from PySide6.QtGui import QIcon, QWheelEvent
from PySide6.QtWidgets import QAbstractButton, QCheckBox, QComboBox, QHBoxLayout, QLabel, QSlider, QToolButton, QWidget

from session_sniffer.constants.standalone import SPIKE_SOUND_MODES
from session_sniffer.guis.app import enable_wheel_scroll
from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.theming import themed_qss, themed_text_qcolor
from session_sniffer.guis.utils import render_svg_icon_from_resource, render_svg_pixmap_with_pair, scale_by_ui
from session_sniffer.i18n import tr

SPIKE_VOLUME_MIN: Final[int] = 0
SPIKE_VOLUME_MAX: Final[int] = 100

_VOLUME_MUTE_BUTTON_QSS = (
    'QToolButton {'
    ' background-color: transparent;'
    ' border: none;'
    ' border-radius: 4px;'
    ' padding: 2px;'
    '}\n'
    'QToolButton:hover {'
    ' background-color: @control[rgba(255, 255, 255, 0.08)];'
    '}\n'
    'QToolButton:pressed {'
    ' background-color: @control[rgba(255, 255, 255, 0.14)];'
    '}'
)


class SpikeVolumePersistMode(Enum):
    """Persistence strategy when updating Spike Sound volume from live UI controls."""

    DEBOUNCED = auto()
    IMMEDIATE = auto()


type SpikeVolumeChangedCallback = Callable[[int, SpikeVolumePersistMode], None]


@dataclass(frozen=True, slots=True)
class SpikeSoundQuickBarState:
    """Current Spike Sound values displayed by `SpikeSoundQuickBar`."""

    enabled: bool = True
    mode: str = 'Repeating'
    volume: int = SPIKE_VOLUME_MAX


@dataclass(frozen=True, slots=True)
class SpikeSoundQuickBarCallbacks:
    """Change callbacks wired into `SpikeSoundQuickBar`."""

    on_enabled_changed: Callable[[bool], None] | None = None
    on_mode_changed: Callable[[str], None] | None = None
    on_volume_changed: SpikeVolumeChangedCallback | None = None


def refresh_spike_preview_button(
    button: QAbstractButton,
    *,
    sound_active: bool,
    volume: int,
    sound_disabled_note: str,
) -> None:
    """Update a Spike Sound Preview button's enabled state, volume/mute icon, and contextual tooltip."""
    preview_enabled = sound_active and volume > 0
    tint_hex = themed_text_qcolor('@text[#e5e7eb]', '@surface[#1f2937]').name()
    button.setEnabled(preview_enabled)
    icon_px = scale_by_ui(14)
    button.setIcon(
        render_svg_icon_from_resource('volume-2.svg' if preview_enabled else 'volume-x.svg', icon_px, icon_px, tint_hex),
    )
    preview_tip = tr('Play a preview of the selected spike sound preset.')
    if not sound_active:
        preview_tip = f'{preview_tip}\n\n{sound_disabled_note}'
    elif volume <= 0:
        preview_tip = f"{preview_tip}\n\n{tr('Disabled when Spike Sound Volume is set to 0%.')}"
    button.setToolTip(preview_tip)


class SpikeSoundQuickBar(QWidget):
    """Inline quick-controls bar for Spike Sound toggle, behavior, and volume."""

    def __init__(
        self,
        state: SpikeSoundQuickBarState,
        callbacks: SpikeSoundQuickBarCallbacks | None = None,
        parent: QWidget | None = None,
    ) -> None:
        """Initialize the Spike Sound quick-controls bar."""
        super().__init__(parent)
        cbs = callbacks or SpikeSoundQuickBarCallbacks()
        self._enabled = state.enabled
        self._mode = state.mode
        self._volume = min(SPIKE_VOLUME_MAX, max(SPIKE_VOLUME_MIN, state.volume))
        self._last_nonzero_volume = self._volume if self._volume > 0 else SPIKE_VOLUME_MAX
        self._on_enabled_changed = cbs.on_enabled_changed
        self._on_mode_changed = cbs.on_mode_changed
        self._on_volume_changed = cbs.on_volume_changed

        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(scale_by_ui(6))

        self._enabled_checkbox = QCheckBox()
        self._enabled_checkbox.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._enabled_checkbox.setChecked(self._enabled)
        self._enabled_checkbox.toggled.connect(self._handle_enabled_changed)
        row.addWidget(self._enabled_checkbox)

        self._mode_combo = QComboBox()
        self._mode_combo.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        for mode_opt in SPIKE_SOUND_MODES:
            self._mode_combo.addItem(tr(mode_opt), mode_opt)
        if (mode_idx := self._mode_combo.findData(self._mode)) >= 0:
            self._mode_combo.setCurrentIndex(mode_idx)
        self._mode_combo.currentIndexChanged.connect(self._handle_mode_changed)
        row.addWidget(self._mode_combo)

        row.addSpacing(scale_by_ui(4))

        icon_px = scale_by_ui(15)
        btn_px = icon_px + scale_by_ui(6)
        self._volume_mute_button = QToolButton()
        self._volume_mute_button.setAutoRaise(True)
        self._volume_mute_button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._volume_mute_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._volume_mute_button.setIconSize(QSize(icon_px, icon_px))
        self._volume_mute_button.setFixedSize(btn_px, btn_px)
        self._volume_mute_button.setStyleSheet(themed_qss(_VOLUME_MUTE_BUTTON_QSS))
        self._volume_mute_button.clicked.connect(self._handle_mute_toggled)
        row.addWidget(self._volume_mute_button)

        self._volume_slider = QSlider(Qt.Orientation.Horizontal)
        self._volume_slider.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        enable_wheel_scroll(self._volume_slider)
        self._volume_slider.setRange(SPIKE_VOLUME_MIN, SPIKE_VOLUME_MAX)
        self._volume_slider.setSingleStep(1)
        self._volume_slider.setPageStep(5)
        self._volume_slider.setFixedWidth(scale_by_ui(72))
        self._volume_slider.setValue(self._volume)
        self._volume_slider.valueChanged.connect(self._handle_volume_changed)
        self._volume_slider.sliderReleased.connect(self._handle_volume_released)
        row.addWidget(self._volume_slider)

        self._volume_value_label = QLabel()
        self._volume_value_label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        row.addWidget(self._volume_value_label)

        for volume_widget in (self._volume_mute_button, self._volume_slider, self._volume_value_label):
            volume_widget.installEventFilter(self)

        self._adjusting_via_wheel = False

        self.refresh_translations_and_state()
        register_language_refresh(self, self.refresh_translations_and_state)

    @property
    def volume(self) -> int:
        """Return the current volume percentage (`0..100`)."""
        return self._volume

    def sync_state(self, state: SpikeSoundQuickBarState) -> None:
        """Synchronize displayed controls with *state* without emitting change callbacks."""
        self._enabled = state.enabled
        self._mode = state.mode
        self._volume = min(SPIKE_VOLUME_MAX, max(SPIKE_VOLUME_MIN, state.volume))
        if self._volume > 0:
            self._last_nonzero_volume = self._volume

        with QSignalBlocker(self._enabled_checkbox):
            self._enabled_checkbox.setChecked(self._enabled)
        with QSignalBlocker(self._mode_combo):
            if (mode_idx := self._mode_combo.findData(self._mode)) >= 0:
                self._mode_combo.setCurrentIndex(mode_idx)
        if not self._volume_slider.isSliderDown() and self._volume_slider.value() != self._volume:
            with QSignalBlocker(self._volume_slider):
                self._volume_slider.setValue(self._volume)
        self.refresh_state()

    def _update_volume_label_width(self) -> None:
        """Lock the percentage readout width to fit `100%` so toggling mute or scrolling never shifts the bar."""
        percent_symbol = tr('%')
        target_width = max(
            scale_by_ui(32),
            self._volume_value_label.fontMetrics().horizontalAdvance(f'100{percent_symbol}') + scale_by_ui(4),
        )
        if self._volume_value_label.minimumWidth() != target_width or self._volume_value_label.maximumWidth() != target_width:
            self._volume_value_label.setFixedWidth(target_width)

    def refresh_translations_and_state(self) -> None:
        """Refresh translated combo items, static tooltips, and dependent control states."""
        self._enabled_checkbox.setText(tr('Spike Sound'))
        self._enabled_checkbox.setToolTip(
            tr('Play spike alert sounds for players with an open Player Rate Graph window when their traffic exceeds the threshold.'),
        )
        for i, canonical_mode in enumerate(SPIKE_SOUND_MODES):
            if i < self._mode_combo.count():
                self._mode_combo.setItemText(i, tr(canonical_mode))
        self._update_volume_label_width()
        self.refresh_state()

    def refresh_state(self) -> None:
        """Update enabled state, mute/unmute speaker button, percentage readout, and contextual tooltips."""
        sound_active = self._enabled
        is_audible = sound_active and self._volume > 0
        sound_disabled_note = tr('Disabled when Spike Sound Alerts is disabled.')

        self._mode_combo.setEnabled(sound_active)
        mode_tip = tr('Choose how spike alert sounds behave when traffic crosses above the threshold.')
        self._mode_combo.setToolTip(mode_tip if sound_active else f'{mode_tip}\n\n{sound_disabled_note}')

        icon_px = scale_by_ui(15)
        fg_token = '@text[#e5e7eb]' if is_audible else '@text_muted[#888888]'
        self._volume_mute_button.setIcon(
            QIcon(
                render_svg_pixmap_with_pair(
                    'volume-2.svg' if is_audible else 'volume-x.svg',
                    icon_px,
                    icon_px,
                    (fg_token, '@surface[#1f2937]'),
                ),
            ),
        )
        self._volume_mute_button.setEnabled(sound_active)

        percent_symbol = tr('%')
        self._volume_value_label.setText(f'{self._volume}{percent_symbol}')
        self._volume_slider.setEnabled(sound_active)
        self._volume_value_label.setEnabled(sound_active)

        volume_base_tip = tr(
            'Spike Sound Volume: {volume}%\n\nAdjust playback volume for traffic spike alert sounds.',
            volume=self._volume,
        )
        volume_tip = volume_base_tip if sound_active else f'{volume_base_tip}\n\n{sound_disabled_note}'
        mute_hint = tr('Click to mute spike alert sounds.') if self._volume > 0 else tr('Click to unmute spike alert sounds.')
        mute_tip = f'{volume_base_tip}\n{mute_hint}' if sound_active else volume_tip
        self._volume_mute_button.setToolTip(mute_tip)
        self._volume_slider.setToolTip(volume_tip)
        self._volume_value_label.setToolTip(volume_tip)

    def _handle_enabled_changed(self) -> None:
        self._enabled = self._enabled_checkbox.isChecked()
        self.refresh_state()
        if self._on_enabled_changed is not None:
            self._on_enabled_changed(self._enabled)

    def _handle_mode_changed(self, index: int) -> None:
        self._mode = str(self._mode_combo.itemData(index))
        self.refresh_state()
        if self._on_mode_changed is not None:
            self._on_mode_changed(self._mode)

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Handle mouse-wheel volume scrolling and keep the percentage width synced after style/font polish."""
        if (
            watched is self._volume_value_label
            and event.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange, QEvent.Type.Polish)
        ):
            self._update_volume_label_width()
            return super().eventFilter(watched, event)
        if (
            event.type() == QEvent.Type.Wheel
            and isinstance(event, QWheelEvent)
            and watched in (self._volume_mute_button, self._volume_slider, self._volume_value_label)
        ):
            if not self._enabled:
                event.accept()
                return True
            angle = event.angleDelta()
            delta = angle.y() or angle.x()
            if delta:
                step = self._volume_slider.pageStep()
                notches = max(1, round(abs(delta) / 120))
                signed_step = step * notches if delta > 0 else -(step * notches)
                new_volume = min(SPIKE_VOLUME_MAX, max(SPIKE_VOLUME_MIN, self._volume + signed_step))
                if new_volume != self._volume:
                    self._adjusting_via_wheel = True
                    try:
                        self._volume_slider.setValue(new_volume)
                    finally:
                        self._adjusting_via_wheel = False
            event.accept()
            return True
        return super().eventFilter(watched, event)

    def _handle_mute_toggled(self) -> None:
        if not self._enabled:
            return
        if self._volume > 0:
            self._last_nonzero_volume = self._volume
            self._volume_slider.setValue(SPIKE_VOLUME_MIN)
        else:
            restore_volume = self._last_nonzero_volume if self._last_nonzero_volume > 0 else SPIKE_VOLUME_MAX
            self._volume_slider.setValue(restore_volume)

    def _handle_volume_changed(self, value: int) -> None:
        self._volume = value
        if value > 0:
            self._last_nonzero_volume = value
        self.refresh_state()
        if self._on_volume_changed is not None:
            mode = (
                SpikeVolumePersistMode.DEBOUNCED
                if self._volume_slider.isSliderDown() or self._adjusting_via_wheel
                else SpikeVolumePersistMode.IMMEDIATE
            )
            self._on_volume_changed(value, mode)

    def _handle_volume_released(self) -> None:
        if self._on_volume_changed is not None:
            self._on_volume_changed(self._volume, SpikeVolumePersistMode.IMMEDIATE)
