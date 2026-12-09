"""Top-bar Christmas snowfall animation powered by the Illegal Services snowfall GIF."""

import logging
import weakref
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol, override

from PySide6.QtCore import QEvent, QObject, QRect
from PySide6.QtGui import QColor, QImage, QMovie, QPainter, QPaintEvent, qRgba
from PySide6.QtWidgets import QMenuBar, QStyle, QStyleOption, QWidget
from shiboken6 import isValid

from session_sniffer.constants.local import CHRISTMAS_SNOWFALL_GIF_PATH
from session_sniffer.guis.theming import themed_qcolor
from session_sniffer.guis.theming._color_math import relative_luminance
from session_sniffer.settings import Settings

logger = logging.getLogger(__name__)

_DECEMBER_MONTH: Final = 12
_GIF_BACKGROUND_LEVEL: Final = 51  # `#333333` backdrop in `pure-css-snow-animation.gif`
_GIF_MAX_FLAKE_LEVEL: Final = 200  # Brightest snowflake pixel across all 75 GIF frames
_LIGHT_SURFACE_LUMINANCE_THRESHOLD: Final = 0.35
_DARK_SURFACE_FLAKE_RGB: Final[tuple[int, int, int]] = (255, 255, 255)
_DARK_SURFACE_ALPHA_SCALE: Final = 0.88
_LIGHT_SURFACE_FLAKE_RGB: Final[tuple[int, int, int]] = (74, 126, 174)
_LIGHT_SURFACE_ALPHA_SCALE: Final = 0.72
_HEADER_BOTTOM_PADDING_PX: Final = 4
_MINIMUM_CROP_HEIGHT_PX: Final = 128


@dataclass(slots=True)
class _SnowfallRuntimeState:
    """Process-wide runtime preview override for Christmas snowfall."""

    preview_mode: str | None = None


_RUNTIME_STATE = _SnowfallRuntimeState()


def is_christmas_snowfall_active(mode: str | None = None) -> bool:
    """Return `True` when Christmas snowfall should render for *mode* (or the active runtime/persisted mode)."""
    effective_mode = mode if mode is not None else (_RUNTIME_STATE.preview_mode if _RUNTIME_STATE.preview_mode is not None else Settings.gui_christmas_snowfall)
    if effective_mode == 'Always On':
        return True
    if effective_mode == 'Disabled':
        return False
    return datetime.now().astimezone().month == _DECEMBER_MONTH


def _is_light_color(color: QColor) -> bool:
    return relative_luminance((color.red() / 255.0, color.green() / 255.0, color.blue() / 255.0)) >= _LIGHT_SURFACE_LUMINANCE_THRESHOLD


def _build_flake_color_table(*, light_surface: bool) -> list[int]:
    """Build a 256-entry ARGB palette keying out `#333333` to transparent and tinting snowflakes for the active theme."""
    red, green, blue = _LIGHT_SURFACE_FLAKE_RGB if light_surface else _DARK_SURFACE_FLAKE_RGB
    alpha_scale = _LIGHT_SURFACE_ALPHA_SCALE if light_surface else _DARK_SURFACE_ALPHA_SCALE
    level_span = _GIF_MAX_FLAKE_LEVEL - _GIF_BACKGROUND_LEVEL
    table: list[int] = []
    for level in range(256):
        if level <= _GIF_BACKGROUND_LEVEL:
            table.append(qRgba(red, green, blue, 0))
            continue
        intensity = min(1.0, (level - _GIF_BACKGROUND_LEVEL) / level_span)
        alpha = min(255, round(intensity * 255.0 * alpha_scale))
        table.append(qRgba(red, green, blue, alpha))
    return table


_DARK_FLAKE_COLOR_TABLE: Final[list[int]] = _build_flake_color_table(light_surface=False)
_LIGHT_FLAKE_COLOR_TABLE: Final[list[int]] = _build_flake_color_table(light_surface=True)


class _SnowfallRenderer(Protocol):
    """Protocol implemented by `ChristmasSnowfallController` for top-bar painting widgets."""

    @property
    def is_active(self) -> bool:
        """Return `True` while the snowfall effect is active."""
        raise NotImplementedError

    def paint_band(self, painter: QPainter, target_rect: QRect, *, y_offset: int, use_menubar_palette: bool) -> None:
        """Paint the tiled snowfall frame across *target_rect*."""


class SnowMenuBar(QMenuBar):
    """Main window menu bar that renders the synchronized Christmas snowfall behind its menu items."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._controller: _SnowfallRenderer | None = None

    def set_snowfall_controller(self, controller: _SnowfallRenderer) -> None:
        """Bind *controller* as the snowfall animation source for this menu bar."""
        self._controller = controller

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        """Paint the snowfall layer over the menu bar background and behind menu items and bottom border."""
        if self._controller is not None and self._controller.is_active:
            snow_rect = self.rect().adjusted(0, 0, 0, -1)
            if snow_rect.isValid() and event.rect().intersects(snow_rect):
                painter = QPainter(self)
                self._controller.paint_band(painter, snow_rect, y_offset=0, use_menubar_palette=True)
                painter.end()
        super().paintEvent(event)


class SnowCentralWidget(QWidget):
    """Main window central widget that continues the top-bar snowfall cleanly behind `SessionHeader`."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._controller: _SnowfallRenderer | None = None
        self._menu_bar: SnowMenuBar | None = None
        self._header: QWidget | None = None

    def configure_snowfall(self, controller: _SnowfallRenderer, menu_bar: SnowMenuBar, header: QWidget) -> None:
        """Attach *controller*, *menu_bar*, and *header* to coordinate seamless top-bar snowfall painting."""
        self._controller = controller
        self._menu_bar = menu_bar
        self._header = header

    def snowfall_band_height(self) -> int:
        """Return the pixel height of the central-widget strip extending from the top edge through *header*."""
        if self._header is None or not self._header.isVisible():
            return 0
        header_bottom = self._header.geometry().bottom()
        if header_bottom < 0:
            return 0
        return min(self.height(), header_bottom + _HEADER_BOTTOM_PADDING_PX)

    @override
    def paintEvent(self, event: QPaintEvent) -> None:
        """Paint the styled widget background and the continuous snowfall band behind `SessionHeader`."""
        option = QStyleOption()
        option.initFrom(self)
        painter = QPainter(self)
        self.style().drawPrimitive(QStyle.PrimitiveElement.PE_Widget, option, painter, self)
        if self._controller is not None and self._controller.is_active:
            band_height = self.snowfall_band_height()
            if band_height > 0:
                band_rect = QRect(0, 0, self.width(), band_height)
                if event.rect().intersects(band_rect):
                    y_offset = self._menu_bar.height() if self._menu_bar is not None and self._menu_bar.isVisible() and not self._menu_bar.isNativeMenuBar() else 0
                    self._controller.paint_band(painter, band_rect, y_offset=y_offset, use_menubar_palette=False)
        painter.end()


class ChristmasSnowfallController(QObject):
    """Drive the shared `pure-css-snow-animation.gif` playback and theme-aware frame rendering for the top bar."""

    def __init__(
        self,
        window: QWidget,
        menu_bar: SnowMenuBar,
        central_widget: SnowCentralWidget,
        header: QWidget,
    ) -> None:
        super().__init__(window)
        self._window = window
        self._menu_bar = menu_bar
        self._central_widget = central_widget
        self._header = header
        self._movie: QMovie | None = None
        self._asset_unavailable = False
        self._active = False
        self._menubar_lut = _DARK_FLAKE_COLOR_TABLE
        self._header_lut = _DARK_FLAKE_COLOR_TABLE
        self._current_menubar_frame: QImage | None = None
        self._current_header_frame: QImage | None = None

        self._menu_bar.set_snowfall_controller(self)
        self._central_widget.configure_snowfall(self, self._menu_bar, self._header)
        self._window.installEventFilter(self)
        _ACTIVE_CONTROLLERS.append(weakref.ref(self))

        self.refresh_theme()
        self.sync_state()

    @property
    def is_active(self) -> bool:
        """Return `True` while the snowfall effect is enabled and loaded."""
        return self._active

    def refresh_theme(self) -> None:
        """Recompute theme-aware snowflake tint tables after a theme change."""
        menubar_bg = themed_qcolor('@menubar[#252526]')
        header_bg = themed_qcolor('@background[#121212]')
        self._menubar_lut = _LIGHT_FLAKE_COLOR_TABLE if _is_light_color(menubar_bg) else _DARK_FLAKE_COLOR_TABLE
        self._header_lut = _LIGHT_FLAKE_COLOR_TABLE if _is_light_color(header_bg) else _DARK_FLAKE_COLOR_TABLE
        if self._current_menubar_frame is not None:
            self._current_menubar_frame.setColorTable(self._menubar_lut)
        if self._current_header_frame is not None and self._current_header_frame is not self._current_menubar_frame:
            self._current_header_frame.setColorTable(self._header_lut)
        if self._active:
            self._request_top_bar_repaint()

    def sync_state(self) -> None:
        """Start, pause, or stop snowfall playback to match the active setting and window visibility."""
        should_enable = is_christmas_snowfall_active()
        if not should_enable:
            was_active = self._active
            self._active = False
            if self._movie is not None:
                self._movie.stop()
            self._current_menubar_frame = None
            self._current_header_frame = None
            if was_active:
                self._request_top_bar_repaint()
            return

        if not self._ensure_movie_loaded():
            self._active = False
            return

        self._active = True
        self._sync_playback_for_visibility()
        self._refresh_current_frame()
        self._request_top_bar_repaint()

    def stop(self) -> None:
        """Stop animation playback cleanly when the owning window closes."""
        self._active = False
        if self._movie is not None:
            self._movie.stop()
        self._current_menubar_frame = None
        self._current_header_frame = None

    def paint_band(self, painter: QPainter, target_rect: QRect, *, y_offset: int, use_menubar_palette: bool) -> None:
        """Tile the current transparent snowfall frame across *target_rect* shifted vertically by *y_offset*."""
        frame = self._current_menubar_frame if use_menubar_palette else self._current_header_frame
        if frame is None or frame.isNull():
            return
        tile_width = frame.width()
        tile_height = frame.height()
        if tile_width <= 0 or tile_height <= 0:
            return

        painter.save()
        painter.setClipRect(target_rect)
        start_y = target_rect.top() - (y_offset % tile_height)
        draw_y = start_y
        while draw_y <= target_rect.bottom():
            draw_x = target_rect.left()
            while draw_x <= target_rect.right():
                painter.drawImage(draw_x, draw_y, frame)
                draw_x += tile_width
            draw_y += tile_height
        painter.restore()

    @override
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Pause GIF decoding while hidden or minimized and refresh calendar state when shown."""
        if watched is self._window:
            event_type = event.type()
            if event_type == QEvent.Type.Show:
                self.sync_state()
            elif event_type in (QEvent.Type.Hide, QEvent.Type.WindowStateChange) and self._active:
                self._sync_playback_for_visibility()
        return super().eventFilter(watched, event)

    def _ensure_movie_loaded(self) -> bool:
        if self._movie is not None:
            return True
        if self._asset_unavailable:
            return False
        if not CHRISTMAS_SNOWFALL_GIF_PATH.is_file():
            logger.warning('Christmas snowfall GIF asset is missing: %s', CHRISTMAS_SNOWFALL_GIF_PATH)
            self._asset_unavailable = True
            return False

        movie = QMovie(str(CHRISTMAS_SNOWFALL_GIF_PATH), parent=self)
        movie.setCacheMode(QMovie.CacheMode.CacheNone)
        if not movie.isValid():
            logger.warning('Failed to load Christmas snowfall GIF (missing Qt GIF imageformat plugin?): %s', CHRISTMAS_SNOWFALL_GIF_PATH)
            movie.deleteLater()
            self._asset_unavailable = True
            return False

        movie.frameChanged.connect(self._on_frame_changed)
        self._movie = movie
        return True

    def _sync_playback_for_visibility(self) -> None:
        if self._movie is None or not self._active:
            return
        should_run = self._window.isVisible() and not self._window.isMinimized()
        state = self._movie.state()
        if should_run:
            if state == QMovie.MovieState.Paused:
                self._movie.setPaused(False)
            elif state != QMovie.MovieState.Running:
                self._movie.start()
        elif state == QMovie.MovieState.Running:
            self._movie.setPaused(True)

    def _needed_strip_height(self, full_height: int) -> int:
        menu_height = self._menu_bar.height() if self._menu_bar.isVisible() and not self._menu_bar.isNativeMenuBar() else 0
        header_band = self._central_widget.snowfall_band_height()
        requested = max(_MINIMUM_CROP_HEIGHT_PX, menu_height + header_band + _HEADER_BOTTOM_PADDING_PX)
        return min(full_height, requested)

    def _refresh_current_frame(self) -> None:
        if self._movie is None or not self._active:
            return
        source_image = self._movie.currentImage()
        if source_image.isNull():
            if not self._movie.jumpToFrame(0):
                return
            source_image = self._movie.currentImage()
            if source_image.isNull():
                return

        crop_height = self._needed_strip_height(source_image.height())
        cropped = source_image.copy(0, 0, source_image.width(), crop_height) if crop_height < source_image.height() else source_image
        menubar_frame = cropped.convertToFormat(QImage.Format.Format_Grayscale8)
        menubar_frame.reinterpretAsFormat(QImage.Format.Format_Indexed8)
        menubar_frame.setColorTable(self._menubar_lut)
        self._current_menubar_frame = menubar_frame

        if self._header_lut is self._menubar_lut:
            self._current_header_frame = menubar_frame
        else:
            header_frame = menubar_frame.copy()
            header_frame.setColorTable(self._header_lut)
            self._current_header_frame = header_frame

    def _on_frame_changed(self, _frame_number: int) -> None:
        if not self._active or not isValid(self._window):
            return
        if not self._window.isVisible() or self._window.isMinimized():
            self._sync_playback_for_visibility()
            return
        self._refresh_current_frame()
        self._request_top_bar_repaint()

    def _request_top_bar_repaint(self) -> None:
        if isValid(self._menu_bar) and self._menu_bar.isVisible():
            self._menu_bar.update()
        if isValid(self._central_widget) and self._central_widget.isVisible():
            band_height = self._central_widget.snowfall_band_height()
            if band_height > 0:
                self._central_widget.update(QRect(0, 0, self._central_widget.width(), band_height))


_ACTIVE_CONTROLLERS: list[weakref.ref[ChristmasSnowfallController]] = []


def apply_runtime_christmas_snowfall(mode: str | None = None) -> None:
    """Apply a live preview *mode* (or clear the override when `None`) across all registered top-bar controllers."""
    _RUNTIME_STATE.preview_mode = mode
    alive_controllers: list[weakref.ref[ChristmasSnowfallController]] = []
    for controller_ref in _ACTIVE_CONTROLLERS:
        controller = controller_ref()
        if controller is not None and isValid(controller):
            alive_controllers.append(controller_ref)
            controller.sync_state()
    _ACTIVE_CONTROLLERS[:] = alive_controllers
