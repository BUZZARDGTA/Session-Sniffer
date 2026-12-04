"""Theme-aware bottom control dock and responsive single-bar layout for rate graph windows."""

from typing import override

from PySide6.QtCore import QRect, QSize, Qt
from PySide6.QtWidgets import QFrame, QLayout, QLayoutItem, QSizePolicy, QStyle, QVBoxLayout, QWidget, QWidgetItem

from session_sniffer.guis.live_language import register_language_refresh
from session_sniffer.guis.theming import themed_qss
from session_sniffer.guis.utils import RateGraphWindowMixin, scale_by_ui

RATE_GRAPH_CONTROLS_DOCK_QSS = (
    'QFrame#rateGraphControlsDock {'
    ' background-color: @surface[#1e1e1e];'
    ' border-top: 1px solid @border[#3e3e42];'
    '}\n'
    'QFrame#rateGraphControlsDock QWidget#rateGraphControlsRow,'
    ' QFrame#rateGraphControlsDock QWidget#rateGraphSoundRow,'
    ' QFrame#rateGraphControlsDock QLabel,'
    ' QFrame#rateGraphControlsDock QCheckBox {'
    ' background-color: transparent;'
    '}\n'
    'QFrame#rateGraphControlsDock QFrame#rateGraphRowDivider {'
    ' background-color: @border[#3e3e42];'
    ' max-height: 1px;'
    ' min-height: 1px;'
    ' border: none;'
    '}\n'
    'QFrame#rateGraphControlsDock QFrame#rateGraphGroupDivider {'
    ' background-color: @border[#3e3e42];'
    ' max-width: 1px;'
    ' min-width: 1px;'
    ' border: none;'
    '}'
)


def _create_vdivider() -> QFrame:
    """Create a subtle vertical divider line for rate graph control rows."""
    divider = QFrame()
    divider.setObjectName('rateGraphGroupDivider')
    divider.setFrameShape(QFrame.Shape.VLine)
    divider.setFixedSize(1, scale_by_ui(18))
    return divider


def _create_hdivider() -> QFrame:
    """Create a subtle horizontal divider line shown only when the dock wraps to two rows."""
    divider = QFrame()
    divider.setObjectName('rateGraphRowDivider')
    divider.setFrameShape(QFrame.Shape.HLine)
    divider.setFixedHeight(1)
    return divider


class ResponsiveRateGraphDockLayout(QLayout):
    """Single-bar dock layout that gracefully wraps to two rows on narrower windows."""

    def __init__(
        self,
        *,
        aot_widget: QWidget,
        thresholds_widget: QWidget,
        sound_widget: QWidget,
        parent: QWidget,
    ) -> None:
        """Initialize the responsive dock layout with its three control groups."""
        super().__init__(parent)
        self._aot_item = QWidgetItem(aot_widget)
        self._thresholds_item = QWidgetItem(thresholds_widget)
        self._sound_item = QWidgetItem(sound_widget)
        self._vdiv = _create_vdivider()
        self._hdiv = _create_hdivider()
        self._vdiv_item = QWidgetItem(self._vdiv)
        self._hdiv_item = QWidgetItem(self._hdiv)
        self._items: list[QLayoutItem] = [
            self._aot_item,
            self._thresholds_item,
            self._sound_item,
            self._vdiv_item,
            self._hdiv_item,
        ]
        for child_widget in (aot_widget, thresholds_widget, sound_widget, self._vdiv, self._hdiv):
            child_widget.setParent(parent)

        self._h_gap = scale_by_ui(8)
        self._group_gap = scale_by_ui(16)
        self._v_gap = scale_by_ui(6)
        pad_x = scale_by_ui(12)
        pad_y = scale_by_ui(7)
        self.setContentsMargins(pad_x, pad_y, pad_x, pad_y)

    @override
    def addItem(self, arg__1: QLayoutItem) -> None:
        self._items.append(arg__1)

    @override
    def count(self) -> int:
        return len(self._items)

    @override
    def itemAt(self, index: int) -> QLayoutItem | None:
        return self._items[index] if 0 <= index < len(self._items) else None

    @override
    def takeAt(self, index: int) -> QLayoutItem | None:
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    @override
    def expandingDirections(self) -> Qt.Orientation:
        return Qt.Orientation(0)

    @override
    def hasHeightForWidth(self) -> bool:
        return True

    def _group_sizes(self) -> tuple[QSize, QSize, QSize]:
        return (
            self._aot_item.sizeHint(),
            self._thresholds_item.sizeHint(),
            self._sound_item.sizeHint(),
        )

    def _single_row_content_width(self, aot_s: QSize, thresh_s: QSize, sound_s: QSize) -> int:
        return aot_s.width() + (self._h_gap * 2) + 1 + thresh_s.width() + self._group_gap + sound_s.width()

    def _wrapped_row_min_width(self, aot_s: QSize, thresh_s: QSize, sound_s: QSize) -> int:
        row2_width = aot_s.width() + self._group_gap + sound_s.width()
        return max(thresh_s.width(), row2_width)

    @override
    def heightForWidth(self, width: int) -> int:
        margins = self.contentsMargins()
        avail_w = width - margins.left() - margins.right()
        aot_s, thresh_s, sound_s = self._group_sizes()
        if avail_w >= self._single_row_content_width(aot_s, thresh_s, sound_s):
            row_h = max(aot_s.height(), thresh_s.height(), sound_s.height())
            return row_h + margins.top() + margins.bottom()
        row1_h = thresh_s.height()
        row2_h = max(aot_s.height(), sound_s.height())
        return row1_h + (self._v_gap * 2) + 1 + row2_h + margins.top() + margins.bottom()

    @override
    def sizeHint(self) -> QSize:
        margins = self.contentsMargins()
        aot_s, thresh_s, sound_s = self._group_sizes()
        width = self._single_row_content_width(aot_s, thresh_s, sound_s) + margins.left() + margins.right()
        height = max(aot_s.height(), thresh_s.height(), sound_s.height()) + margins.top() + margins.bottom()
        return QSize(width, height)

    @override
    def minimumSize(self) -> QSize:
        margins = self.contentsMargins()
        aot_s, thresh_s, sound_s = self._group_sizes()
        width = self._wrapped_row_min_width(aot_s, thresh_s, sound_s) + margins.left() + margins.right()
        height = max(aot_s.height(), thresh_s.height(), sound_s.height()) + margins.top() + margins.bottom()
        return QSize(width, height)

    @override
    def setGeometry(self, rect: QRect) -> None:
        super().setGeometry(rect)
        margins = self.contentsMargins()
        content = rect.adjusted(margins.left(), margins.top(), -margins.right(), -margins.bottom())
        aot_s, thresh_s, sound_s = self._group_sizes()
        parent = self.parentWidget()
        direction = parent.layoutDirection() if parent is not None else Qt.LayoutDirection.LeftToRight
        vdiv_h = self._vdiv.height()

        def _place(item: QLayoutItem, x_pos: int, y_pos: int, width: int, height: int) -> None:
            logical = QRect(x_pos, y_pos, width, height)
            item.setGeometry(QStyle.visualRect(direction, content, logical))

        if content.width() >= self._single_row_content_width(aot_s, thresh_s, sound_s):
            row_h = max(aot_s.height(), thresh_s.height(), sound_s.height())
            y_top = content.y()
            x_cur = content.x()

            _place(self._aot_item, x_cur, y_top + (row_h - aot_s.height()) // 2, aot_s.width(), aot_s.height())
            x_cur += aot_s.width() + self._h_gap

            self._vdiv.setVisible(True)
            _place(self._vdiv_item, x_cur, y_top + (row_h - vdiv_h) // 2, 1, vdiv_h)
            x_cur += 1 + self._h_gap

            _place(self._thresholds_item, x_cur, y_top + (row_h - thresh_s.height()) // 2, thresh_s.width(), thresh_s.height())

            x_sound = content.x() + content.width() - sound_s.width()
            _place(self._sound_item, x_sound, y_top + (row_h - sound_s.height()) // 2, sound_s.width(), sound_s.height())
            if self._hdiv.isVisible():
                self._hdiv.setVisible(False)
            return

        row1_h = thresh_s.height()
        row2_h = max(aot_s.height(), sound_s.height())
        y_row1 = content.y()
        _place(self._thresholds_item, content.x(), y_row1, thresh_s.width(), row1_h)

        y_hdiv = y_row1 + row1_h + self._v_gap
        self._hdiv.setVisible(True)
        _place(self._hdiv_item, content.x(), y_hdiv, content.width(), 1)
        if self._vdiv.isVisible():
            self._vdiv.setVisible(False)

        y_row2 = y_hdiv + 1 + self._v_gap
        _place(self._aot_item, content.x(), y_row2 + (row2_h - aot_s.height()) // 2, aot_s.width(), aot_s.height())

        x_sound = content.x() + content.width() - sound_s.width()
        _place(self._sound_item, x_sound, y_row2 + (row2_h - sound_s.height()) // 2, sound_s.width(), sound_s.height())


def attach_controls_dock(window: RateGraphWindowMixin, layout: QVBoxLayout) -> None:
    """Attach a simple bottom theme-aware control dock (Always on Top) to *layout*."""
    dock = QFrame()
    dock.setObjectName('rateGraphControlsDock')
    dock.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
    dock.setStyleSheet(themed_qss(RATE_GRAPH_CONTROLS_DOCK_QSS))
    dock_layout = QVBoxLayout(dock)
    pad_x = scale_by_ui(12)
    pad_y = scale_by_ui(8)
    dock_layout.setContentsMargins(pad_x, pad_y, pad_x, pad_y)
    dock_layout.setSpacing(scale_by_ui(7))

    window.add_rate_graph_controls(dock_layout, margins=(0, 0, 0, 0))
    layout.addWidget(dock, 0)


def attach_responsive_controls_dock(
    layout: QVBoxLayout,
    *,
    aot_widget: QWidget,
    thresholds_widget: QWidget,
    sound_widget: QWidget,
) -> None:
    """Attach the combined responsive single-bar control dock to *layout*."""
    dock = QFrame()
    dock.setObjectName('rateGraphControlsDock')
    dock.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
    dock.setStyleSheet(themed_qss(RATE_GRAPH_CONTROLS_DOCK_QSS))

    dock_layout = ResponsiveRateGraphDockLayout(
        aot_widget=aot_widget,
        thresholds_widget=thresholds_widget,
        sound_widget=sound_widget,
        parent=dock,
    )
    dock.setLayout(dock_layout)

    def _relayout_dock() -> None:
        dock_layout.invalidate()
        dock.updateGeometry()

    register_language_refresh(dock, _relayout_dock)
    layout.addWidget(dock, 0)
