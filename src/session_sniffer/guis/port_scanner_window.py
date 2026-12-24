"""Native PySide6 window for high-performance TCP and UDP port scanning."""

import contextlib
import csv
import webbrowser
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from pathlib import Path
from threading import Event
from typing import Final, override

from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtGui import QCloseEvent, QColor, QIcon, QResizeEvent, QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from session_sniffer.constants.standalone import TITLE
from session_sniffer.constants.tables import PORT_SCANNER_TABLE_MIN_COLUMN_WIDTHS
from session_sniffer.error_messages import ensure_instance
from session_sniffer.guis._crashing_qthread import CrashingQThread
from session_sniffer.guis.app import activate_window
from session_sniffer.guis.fonts import get_monospace_font
from session_sniffer.guis.live_language import register_language_refresh, set_i18n_colon_label, set_table_headers
from session_sniffer.guis.ping_window import PingWindow
from session_sniffer.guis.stylesheets import (
    DIALOG_BUTTON_STYLESHEET,
    DIALOG_DANGER_BUTTON_STYLESHEET,
    DIALOG_PRIMARY_BUTTON_STYLESHEET,
    SVG_ICON_CONTEXT_MENU_STYLESHEET,
)
from session_sniffer.guis.table_column_resizing import TableColumnLayoutController, setup_table_header_context_menu
from session_sniffer.guis.theming import ICONS_DIR_PATH, themed_qss, themed_text_qcolor
from session_sniffer.guis.utils import (
    animate_button_feedback,
    render_svg_icon_from_resource,
    scale_by_ui,
    set_clipboard_text,
)
from session_sniffer.guis.window_layout import (
    apply_maximize_on_show,
    make_table_reset_callbacks,
    restore_table_layout,
    restore_window_layout,
    save_table_layout,
    save_window_layout,
    should_save_window_layout,
)
from session_sniffer.i18n import tr, tr_plural
from session_sniffer.models import GUIState
from session_sniffer.networking.ping import PingMode, resolve_ipv4_host
from session_sniffer.networking.port_scanner import (
    DEFAULT_SCAN_THREADS,
    DEFAULT_SCAN_TIMEOUT_SECONDS,
    MAX_SCAN_THREADS,
    PORT_PRESETS,
    PortScanConfiguration,
    PortScanProtocol,
    PortScanResult,
    PortScanState,
    PortScanStatistics,
    parse_port_specification,
    port_scan_execution,
    probe_single_target,
)

_DEFAULT_TARGET: Final[str] = '127.0.0.1'
_COLUMN_PORT: Final[int] = 0
_COLUMN_PROTOCOL: Final[int] = 1
_COLUMN_STATE: Final[int] = 2
_COLUMN_SERVICE: Final[int] = 3
_COLUMN_LATENCY: Final[int] = 4
_COLUMN_BANNER: Final[int] = 5
_TOTAL_COLUMNS: Final[int] = 6


class PortScannerWorkerThread(CrashingQThread):
    """Background worker thread executing concurrent port scan probes."""

    target_resolved = Signal(str)
    scan_failed = Signal(str)
    scan_progress = Signal(int, int, int, float, float)
    result_found = Signal(object)
    scan_complete = Signal()

    def __init__(self, scan_config: PortScanConfiguration) -> None:
        """Initialize the port scanner worker thread."""
        super().__init__()
        self._scan_config = scan_config
        self._abort_signal = Event()

    @override
    def requestInterruption(self) -> None:
        """Signal interruption and wake the abort event."""
        self._abort_signal.set()
        super().requestInterruption()

    @override
    def cancel(self, timeout_ms: int = 2000) -> bool:
        """Signal the worker thread to abort scanning."""
        self._abort_signal.set()
        return super().cancel(timeout_ms=timeout_ms)

    @override
    def _run(self) -> None:
        """Execute concurrent port scanning using a worker thread pool."""
        config = self._scan_config
        if not config.target_ip:
            try:
                resolved_ip = resolve_ipv4_host(config.target_host)
            except OSError as e:
                if not self._abort_signal.is_set() and not self.isInterruptionRequested():
                    self.scan_failed.emit(str(e))
                return
            if self._abort_signal.is_set() or self.isInterruptionRequested():
                return
            config = PortScanConfiguration(
                target_host=config.target_host, target_ip=resolved_ip, ports=config.ports, protocol=config.protocol,
                timeout_seconds=config.timeout_seconds, threads=config.threads, grab_banner=config.grab_banner,
            )
            self.target_resolved.emit(resolved_ip)

        probe_tasks: list[tuple[int, str]] = []

        if config.protocol in (PortScanProtocol.TCP, PortScanProtocol.BOTH):
            probe_tasks.extend((port, 'TCP') for port in config.ports)

        if config.protocol in (PortScanProtocol.UDP, PortScanProtocol.BOTH):
            probe_tasks.extend((port, 'UDP') for port in config.ports)

        total_probes = len(probe_tasks)
        stats = PortScanStatistics(total_probes=total_probes)

        if not total_probes:
            self.scan_complete.emit()
            return

        worker_count = min(max(1, config.threads), total_probes, MAX_SCAN_THREADS)

        with port_scan_execution(worker_count), ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix='PortScan') as executor:
            future_to_task: dict[Future[PortScanResult], tuple[int, str]] = {}
            for port, protocol in probe_tasks:
                if self._abort_signal.is_set() or self.isInterruptionRequested():
                    break
                future = executor.submit(probe_single_target, config, port, protocol)
                future_to_task[future] = (port, protocol)

            for future in as_completed(future_to_task):
                if self._abort_signal.is_set() or self.isInterruptionRequested():
                    executor.shutdown(wait=False, cancel_futures=True)
                    break

                probe_result = future.result()
                stats.completed_probes += 1

                if probe_result.state == PortScanState.OPEN:
                    stats.open_count += 1

                self.result_found.emit(probe_result)
                self.scan_progress.emit(stats.completed_probes, stats.total_probes, stats.open_count, stats.elapsed_seconds, stats.scan_speed_ports_per_second)

        self.scan_complete.emit()


class PortScannerTabWidget(QWidget):
    """Tab page managing port scanning against a specific host or IP address."""

    def __init__(self, target: str | None = None, *, tab_widget: QTabWidget | None = None, parent: QWidget | None = None) -> None:
        """Initialize the port scanner tab widget."""
        super().__init__(parent)
        self._tab_widget = tab_widget
        self._worker_thread: PortScannerWorkerThread | None = None
        self._retiring_workers: set[PortScannerWorkerThread] = set()
        self._results: list[PortScanResult] = []
        self._scanned_target: str = ''
        self._metrics_state: str = 'ready'
        self._metrics_target_host: str = ''
        self._metrics_port_count: int = 0
        self._metrics_resolved_ip: str = ''
        self._metrics_progress: tuple[int, int, int, float, float] = (0, 0, 0, 0.0, 0.0)

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(8, 8, 8, 8)
        main_layout.setSpacing(6)

        target_text = '' if target is None or target.strip() == _DEFAULT_TARGET else target.strip()
        self._controls_box = self._create_controls_box(target_text)
        main_layout.addWidget(self._controls_box)

        # --- Progress Bar & Real-time Metrics ---
        progress_layout = QHBoxLayout()
        progress_layout.setSpacing(10)

        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_bar.setTextVisible(True)
        self._progress_bar.setFixedHeight(scale_by_ui(18))

        self._metrics_label = QLabel()
        self._metrics_label.setStyleSheet(themed_qss('color: #a5b4c4; font-size: 8.5pt;'))

        progress_layout.addWidget(self._progress_bar, stretch=1)
        progress_layout.addWidget(self._metrics_label)
        main_layout.addLayout(progress_layout)

        # --- Results Table ---
        self._results_table = QTableWidget(0, _TOTAL_COLUMNS)
        set_table_headers(self._results_table, ['Port', 'Protocol', 'State', 'Service', 'Latency (ms)', 'Banner / Details'])
        self._results_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._results_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._results_table.setAlternatingRowColors(True)
        self._results_table.verticalHeader().setVisible(False)
        self._results_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._results_table.customContextMenuRequested.connect(self._show_table_context_menu)

        self._column_resizer: TableColumnLayoutController = TableColumnLayoutController(
            self._results_table,
            min_column_widths=PORT_SCANNER_TABLE_MIN_COLUMN_WIDTHS,
            on_after_move=self._setup_column_resizing,
        )
        self._column_resizer.bind_header()
        setup_table_header_context_menu(self._results_table, callbacks=make_table_reset_callbacks('port_scanner', self._column_resizer))
        restore_table_layout('port_scanner', self._column_resizer)
        self._setup_column_resizing()

        table_font = get_monospace_font(9)
        self._results_table.setFont(table_font)
        self._results_table.setStyleSheet(
            themed_qss(
                'QTableWidget { background-color: #141414; alternate-background-color: #1b1b1b; '
                'color: #e0e0e0; gridline-color: #2d3640; border: 1px solid #2d3640; border-radius: 4px; } '
                'QHeaderView::section { background-color: #202020; color: #a5b4c4; padding: 4px; border: 1px solid #2d3640; }',
            ),
        )
        main_layout.addWidget(self._results_table, stretch=1)

        # --- Footer Toolbar ---
        toolbar_layout = QHBoxLayout()
        toolbar_layout.setSpacing(8)

        self._show_open_only_checkbox = QCheckBox()
        self._show_open_only_checkbox.setChecked(True)
        self._show_open_only_checkbox.toggled.connect(self._apply_table_filter)

        primary_tint = themed_text_qcolor('#ffffff', '#007acc').name(QColor.NameFormat.HexArgb)
        self._start_stop_button = QPushButton(render_svg_icon_from_resource('circle-play.svg', scale_by_ui(16), scale_by_ui(16), primary_tint), '')
        self._start_stop_button.setStyleSheet(DIALOG_PRIMARY_BUTTON_STYLESHEET)
        self._start_stop_button.clicked.connect(self._toggle_start_stop)

        copy_selected_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), '')
        copy_selected_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        copy_selected_button.clicked.connect(self._copy_selected_rows)
        self._copy_selected_button = copy_selected_button

        copy_all_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), '')
        copy_all_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        copy_all_button.clicked.connect(self._copy_all_open)
        self._copy_all_button = copy_all_button

        export_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'save.svg')), '')
        export_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        export_button.clicked.connect(self._export_results)
        self._export_button = export_button

        clear_button = QPushButton(QIcon(str(ICONS_DIR_PATH / 'trash.svg')), '')
        clear_button.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        clear_button.setEnabled(False)
        clear_button.clicked.connect(self._clear_results)
        self._clear_results_button = clear_button

        toolbar_layout.addWidget(self._show_open_only_checkbox)
        toolbar_layout.addStretch()
        toolbar_layout.addWidget(self._start_stop_button)
        toolbar_layout.addWidget(copy_selected_button)
        toolbar_layout.addWidget(copy_all_button)
        toolbar_layout.addWidget(export_button)
        toolbar_layout.addWidget(clear_button)

        main_layout.addLayout(toolbar_layout)

        self._apply_translations()
        register_language_refresh(self, self._apply_translations)

    @property
    def target(self) -> str:
        """Return the target configured for this tab."""
        return self._target_input.text().strip() or self._target_input.placeholderText().strip()

    @property
    def is_running(self) -> bool:
        """Return True if a port scan worker thread is active."""
        return self._worker_thread is not None and self._worker_thread.isRunning()

    def _apply_translations(self) -> None:
        """Apply current translations to controls, headers, table rows, and metrics."""
        self._controls_box.setTitle(tr('Scan Configuration'))
        self._ports_input.setPlaceholderText(tr('e.g. 80, 443, 1-1024'))

        for i in range(self._preset_combo.count()):
            preset_key = self._preset_combo.itemData(i)
            if isinstance(preset_key, str):
                self._preset_combo.setItemText(i, tr(preset_key))

        protocol_labels = {PortScanProtocol.TCP: 'TCP', PortScanProtocol.UDP: 'UDP', PortScanProtocol.BOTH: 'TCP + UDP'}
        for i in range(self._protocol_combo.count()):
            proto_data = self._protocol_combo.itemData(i)
            if isinstance(proto_data, PortScanProtocol) and proto_data in protocol_labels:
                self._protocol_combo.setItemText(i, tr(protocol_labels[proto_data]))

        self._threads_spinbox.setSuffix(f" {tr('threads')}")
        self._timeout_spinbox.setSuffix(f" {tr('ms')}")
        self._banner_checkbox.setText(tr('Grab Service Banners'))
        self._show_open_only_checkbox.setText(tr('Show Open Ports Only'))

        self._start_stop_button.setText(f" {tr('Stop Scan')}" if self.is_running else f" {tr('Start Scan')}")
        self._copy_selected_button.setText(f" {tr('Copy Selected')}")
        self._copy_all_button.setText(f" {tr('Copy All Open')}")
        self._export_button.setText(f" {tr('Export…')}")
        self._clear_results_button.setText(f" {tr('Clear')}")

        set_table_headers(self._results_table, ['Port', 'Protocol', 'State', 'Service', 'Latency (ms)', 'Banner / Details'])
        for row in range(self._results_table.rowCount()):
            protocol_item = self._results_table.item(row, _COLUMN_PROTOCOL)
            if protocol_item is not None:
                proto_key = protocol_item.data(Qt.ItemDataRole.UserRole)
                if isinstance(proto_key, str):
                    protocol_item.setText(tr(proto_key))
            state_item = self._results_table.item(row, _COLUMN_STATE)
            if state_item is not None:
                state_value = state_item.data(Qt.ItemDataRole.UserRole)
                if isinstance(state_value, PortScanState):
                    state_item.setText(tr(state_value.value))

        self._update_metrics_label()

    def _update_metrics_label(self) -> None:
        """Render the current status or live progress text in the active language."""
        if self._metrics_state == 'ready':
            self._metrics_label.setText(tr('Ready. Press Start Scan to begin.'))
            return
        if self._metrics_state == 'resolving':
            self._metrics_label.setText(tr('Resolving {target_host}…', target_host=self._metrics_target_host))
            return
        if self._metrics_state == 'resolved':
            self._metrics_label.setText(
                tr_plural(
                    'Starting scan of {count} port on {target_host} ({resolved_ip})…',
                    'Starting scan of {count} ports on {target_host} ({resolved_ip})…',
                    self._metrics_port_count, target_host=self._metrics_target_host, resolved_ip=self._metrics_resolved_ip,
                ),
            )
            return
        if self._metrics_state == 'dns_failed':
            self._metrics_label.setText(tr('DNS resolution failed.'))
            return
        if self._metrics_state == 'cleared':
            self._metrics_label.setText(tr('Results cleared.'))
            return

        completed_probes, total_probes, open_count, elapsed_seconds, speed_ports_per_sec = self._metrics_progress
        percentage = int((completed_probes / total_probes) * 100) if total_probes > 0 else 0
        duration_minutes = int(elapsed_seconds) // 60
        duration_remainder_seconds = int(elapsed_seconds) % 60
        duration_string = f'{duration_minutes:02d}:{duration_remainder_seconds:02d}'
        self._metrics_label.setText(
            themed_qss(
                tr(
                    'Scanned: {completed_probes} / {total_probes} ({percentage}%) | '
                    'Open: <b style="color: #2ecc71;">{open_count}</b> | '
                    'Speed: {speed} ports/s | '
                    'Elapsed: {duration_string}',
                    completed_probes=completed_probes, total_probes=total_probes, percentage=percentage,
                    open_count=open_count, speed=f'{speed_ports_per_sec:.0f}', duration_string=duration_string,
                ),
            ),
        )

    def _on_preset_changed(self, _index: int) -> None:
        """Update ports input when preset selection changes."""
        preset_name = self._preset_combo.currentData()
        if isinstance(preset_name, str) and preset_name in PORT_PRESETS:
            self._ports_input.setText(PORT_PRESETS[preset_name])

    def _on_ports_text_edited(self) -> None:
        """Switch preset dropdown to Custom when user edits ports field directly."""
        custom_index = self._preset_combo.findData('Custom')
        if custom_index >= 0 and self._preset_combo.currentIndex() != custom_index:
            self._preset_combo.setCurrentIndex(custom_index)

    def _create_controls_box(self, initial_target: str) -> QGroupBox:
        """Construct the configuration controls panel for the tab."""
        box = QGroupBox()
        box_layout = QVBoxLayout(box)
        box_layout.setContentsMargins(8, 8, 8, 8)
        box_layout.setSpacing(6)

        target_row = QHBoxLayout()
        target_row.setSpacing(8)

        target_label = QLabel()
        set_i18n_colon_label(target_label, 'Target')
        self._target_input = QLineEdit(initial_target)
        self._target_input.setPlaceholderText(_DEFAULT_TARGET)
        self._target_input.setMinimumWidth(scale_by_ui(160))
        self._target_input.textChanged.connect(self._on_target_text_changed)

        preset_label = QLabel()
        set_i18n_colon_label(preset_label, 'Preset')
        self._preset_combo = QComboBox()
        self._preset_combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        for preset_name in PORT_PRESETS:
            self._preset_combo.addItem(tr(preset_name), preset_name)
        self._preset_combo.addItem(tr('Custom'), 'Custom')
        preset_index = self._preset_combo.findData('Top 100 Common')
        if preset_index >= 0:
            self._preset_combo.setCurrentIndex(preset_index)
        self._preset_combo.currentIndexChanged.connect(self._on_preset_changed)

        ports_label = QLabel()
        set_i18n_colon_label(ports_label, 'Ports')
        initial_ports = PORT_PRESETS.get('Top 100 Common', '1-1024')
        self._ports_input = QLineEdit(initial_ports)
        self._ports_input.textEdited.connect(self._on_ports_text_edited)

        target_row.addWidget(target_label)
        target_row.addWidget(self._target_input, stretch=2)
        target_row.addWidget(preset_label)
        target_row.addWidget(self._preset_combo, stretch=1)
        target_row.addWidget(ports_label)
        target_row.addWidget(self._ports_input, stretch=2)

        options_row = QHBoxLayout()
        options_row.setSpacing(8)

        proto_label = QLabel()
        set_i18n_colon_label(proto_label, 'Protocol')
        self._protocol_combo = QComboBox()
        self._protocol_combo.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._protocol_combo.addItem(tr('TCP'), PortScanProtocol.TCP)
        self._protocol_combo.addItem(tr('UDP'), PortScanProtocol.UDP)
        self._protocol_combo.addItem(tr('TCP + UDP'), PortScanProtocol.BOTH)

        threads_label = QLabel()
        set_i18n_colon_label(threads_label, 'Threads')
        self._threads_spinbox = QSpinBox()
        self._threads_spinbox.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._threads_spinbox.setRange(1, MAX_SCAN_THREADS)
        self._threads_spinbox.setSingleStep(32)
        self._threads_spinbox.setValue(DEFAULT_SCAN_THREADS)

        timeout_label = QLabel()
        set_i18n_colon_label(timeout_label, 'Timeout')
        self._timeout_spinbox = QSpinBox()
        self._timeout_spinbox.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._timeout_spinbox.setRange(100, 10000)
        self._timeout_spinbox.setSingleStep(100)
        self._timeout_spinbox.setValue(int(DEFAULT_SCAN_TIMEOUT_SECONDS * 1000))

        self._banner_checkbox = QCheckBox()
        self._banner_checkbox.setChecked(True)

        options_row.addWidget(proto_label)
        options_row.addWidget(self._protocol_combo)
        options_row.addWidget(threads_label)
        options_row.addWidget(self._threads_spinbox)
        options_row.addWidget(timeout_label)
        options_row.addWidget(self._timeout_spinbox)
        options_row.addWidget(self._banner_checkbox)
        options_row.addStretch()

        box_layout.addLayout(target_row)
        box_layout.addLayout(options_row)
        return box

    def _on_target_text_changed(self) -> None:
        """Update tab text in parent tab widget when target changes."""
        if self._tab_widget is not None:
            tab_index = self._tab_widget.indexOf(self)
            if tab_index >= 0:
                self._tab_widget.setTabText(tab_index, self.target)

    def start_scan(self) -> None:
        """Validate configuration and initiate concurrent port scanning."""
        if self.is_running:
            return

        target_host = self.target
        if not target_host:
            QMessageBox.warning(self, tr('Input Error'), tr('Please specify a target IP address or hostname.'))
            return

        try:
            parsed_ports = parse_port_specification(self._ports_input.text())
        except ValueError as error:
            QMessageBox.warning(self, tr('Port Format Error'), str(error))
            return

        proto_data = self._protocol_combo.currentData()
        protocol = PortScanProtocol(str(proto_data))
        threads_count = self._threads_spinbox.value()
        timeout_seconds = self._timeout_spinbox.value() / 1000.0
        grab_banners = self._banner_checkbox.isChecked()

        configuration = PortScanConfiguration(
            target_host=target_host, target_ip='', ports=parsed_ports, protocol=protocol,
            timeout_seconds=timeout_seconds, threads=threads_count, grab_banner=grab_banners,
        )

        self._clear_results()
        self._scanned_target = target_host
        self._progress_bar.setValue(0)
        self._metrics_state = 'resolving'
        self._metrics_target_host = target_host
        self._update_metrics_label()
        self._set_scanning_ui(scanning=True)

        port_count = len(parsed_ports)
        worker = PortScannerWorkerThread(configuration)
        self._worker_thread = worker

        def _on_target_resolved(resolved_ip: str) -> None:
            if not isValid(self) or worker is not self._worker_thread:
                return
            self._metrics_state = 'resolved'
            self._metrics_target_host = target_host
            self._metrics_port_count = port_count
            self._metrics_resolved_ip = resolved_ip
            self._update_metrics_label()

        worker.target_resolved.connect(_on_target_resolved)
        worker.scan_failed.connect(self._on_scan_failed)
        worker.result_found.connect(self._on_result_received)
        worker.scan_progress.connect(self._on_progress_updated)
        worker.scan_complete.connect(self._on_worker_finished)
        worker.start()

    def _on_scan_failed(self, error_message: str) -> None:
        """Restore controls and report a DNS resolution failure on the GUI thread."""
        self._on_worker_finished()
        self._metrics_state = 'dns_failed'
        self._update_metrics_label()
        QMessageBox.warning(self, tr('DNS Resolution Error'), tr('Failed to resolve target host:\n{error_message}', error_message=error_message))

    def stop_scan(self) -> None:
        """Abort the active port scan."""
        active_worker = self._worker_thread
        if active_worker is not None:
            with contextlib.suppress(RuntimeError, TypeError):
                active_worker.target_resolved.disconnect()
                active_worker.scan_failed.disconnect(self._on_scan_failed)
                active_worker.result_found.disconnect(self._on_result_received)
                active_worker.scan_progress.disconnect(self._on_progress_updated)
                active_worker.scan_complete.disconnect(self._on_worker_finished)
            if active_worker.isRunning():
                active_worker.cancel()
                self._retiring_workers.add(active_worker)
                active_worker.finished.connect(lambda thread=active_worker: self._retiring_workers.discard(thread))
        self._on_worker_finished()

    def _toggle_start_stop(self) -> None:
        """Toggle between starting and stopping the scan."""
        if not self.is_running:
            self.start_scan()
            return
        self.stop_scan()

    def _set_scanning_ui(self, *, scanning: bool) -> None:
        """Toggle scan button appearance and configuration input enabled state."""
        tint = themed_text_qcolor('#ffffff', '#b91c1c' if scanning else '#007acc').name(QColor.NameFormat.HexArgb)
        self._start_stop_button.setText(f" {tr('Stop Scan')}" if scanning else f" {tr('Start Scan')}")
        icon_name = 'circle-stop.svg' if scanning else 'circle-play.svg'
        self._start_stop_button.setIcon(render_svg_icon_from_resource(icon_name, scale_by_ui(16), scale_by_ui(16), tint))
        self._start_stop_button.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET if scanning else DIALOG_PRIMARY_BUTTON_STYLESHEET)
        for widget in (self._target_input, self._preset_combo, self._ports_input, self._protocol_combo, self._threads_spinbox, self._timeout_spinbox, self._banner_checkbox):
            widget.setEnabled(not scanning)

    def _on_worker_finished(self) -> None:
        """Restore control states upon worker thread completion."""
        self._worker_thread = None
        self._set_scanning_ui(scanning=False)
        if self._column_resizer.custom_widths is None:
            self._setup_column_resizing()

    def _on_progress_updated(self, completed_probes: int, total_probes: int, open_count: int, elapsed_seconds: float, speed_ports_per_sec: float) -> None:
        """Update live progress bar and scan rate metrics."""
        percentage = int((completed_probes / total_probes) * 100) if total_probes > 0 else 0
        self._progress_bar.setValue(percentage)
        self._metrics_state = 'progress'
        self._metrics_progress = (completed_probes, total_probes, open_count, elapsed_seconds, speed_ports_per_sec)
        self._update_metrics_label()

    def _on_result_received(self, result_object: object) -> None:
        """Append a newly discovered port probe result to the table."""
        result = ensure_instance(result_object, PortScanResult)
        self._results.append(result)
        self._clear_results_button.setEnabled(True)

        if self._show_open_only_checkbox.isChecked() and result.state != PortScanState.OPEN:
            return

        self._add_row_for_result(result)

    def _add_row_for_result(self, result: PortScanResult) -> None:
        """Construct and insert a table row for a probe result."""
        row = self._results_table.rowCount()
        self._results_table.insertRow(row)

        port_item = QTableWidgetItem(str(result.port))
        port_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        protocol_item = QTableWidgetItem(tr(result.protocol))
        protocol_item.setData(Qt.ItemDataRole.UserRole, result.protocol)
        protocol_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

        state_item = QTableWidgetItem(tr(result.state.value))
        state_item.setData(Qt.ItemDataRole.UserRole, result.state)
        state_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        if result.state == PortScanState.OPEN:
            state_item.setForeground(themed_text_qcolor('#2ecc71', '#141414'))
        elif result.state == PortScanState.CLOSED:
            state_item.setForeground(themed_text_qcolor('#e74c3c', '#141414'))
        else:
            state_item.setForeground(themed_text_qcolor('#f1c40f', '#141414'))

        service_item = QTableWidgetItem(result.service_name)
        latency_text = f'{result.latency_ms:.1f}' if result.latency_ms is not None else '-'
        latency_item = QTableWidgetItem(latency_text)
        latency_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        banner_text = result.banner or ''
        banner_item = QTableWidgetItem(banner_text)

        self._results_table.setItem(row, _COLUMN_PORT, port_item)
        self._results_table.setItem(row, _COLUMN_PROTOCOL, protocol_item)
        self._results_table.setItem(row, _COLUMN_STATE, state_item)
        self._results_table.setItem(row, _COLUMN_SERVICE, service_item)
        self._results_table.setItem(row, _COLUMN_LATENCY, latency_item)
        self._results_table.setItem(row, _COLUMN_BANNER, banner_item)

    def _apply_table_filter(self) -> None:
        """Re-render the table according to the current open-only filter."""
        self._results_table.setRowCount(0)
        show_open_only = self._show_open_only_checkbox.isChecked()
        for result in self._results:
            if show_open_only and result.state != PortScanState.OPEN:
                continue
            self._add_row_for_result(result)
        if self._column_resizer.custom_widths is None:
            self._setup_column_resizing()

    def _copy_selected_rows(self) -> None:
        """Copy selected table rows to the clipboard as tab-separated values."""
        selected_ranges = self._results_table.selectedRanges()
        if not selected_ranges:
            return

        lines: list[str] = []
        for selection_range in selected_ranges:
            for row in range(selection_range.topRow(), selection_range.bottomRow() + 1):
                row_values: list[str] = []
                for col in range(_TOTAL_COLUMNS):
                    item = self._results_table.item(row, col)
                    row_values.append(item.text() if item else '')
                lines.append('\t'.join(row_values))

        if lines:
            set_clipboard_text('\n'.join(lines))
            animate_button_feedback(self._copy_selected_button)

    def _copy_all_open(self) -> None:
        """Copy all open ports to the clipboard as a comma-separated list."""
        open_ports = [str(r.port) for r in self._results if r.state == PortScanState.OPEN]
        if open_ports:
            set_clipboard_text(', '.join(open_ports))
            animate_button_feedback(self._copy_all_button)

    def _export_results(self) -> None:
        """Export current scan results to a CSV or text file."""
        if not self._results:
            QMessageBox.information(self, tr('No Results'), tr('There are no scan results to export.'))
            return

        target_host = self._scanned_target or self.target
        export_filter = tr('CSV Files (*.csv);;Text Files (*.txt)')
        file_path, _ = QFileDialog.getSaveFileName(self, tr('Export Scan Results'), f'port_scan_{target_host}.csv', export_filter)
        if not file_path:
            return

        is_csv = file_path.lower().endswith('.csv')
        try:
            with Path(file_path).open('w', newline='', encoding='utf-8') as file:
                if is_csv:
                    writer = csv.writer(file)
                    writer.writerow([tr('Port'), tr('Protocol'), tr('State'), tr('Service'), tr('Latency (ms)'), tr('Banner')])
                    for result in self._results:
                        latency = f'{result.latency_ms:.1f}' if result.latency_ms is not None else ''
                        writer.writerow([result.port, result.protocol, result.state.value, result.service_name, latency, result.banner or ''])
                else:
                    file.write(f"{tr('Port Scan Results for {target_host}', target_host=target_host)}\n")
                    file.write('=' * 60 + '\n')
                    for result in self._results:
                        latency_str = f' ({result.latency_ms:.1f}ms)' if result.latency_ms is not None else ''
                        banner_str = f' - {result.banner}' if bool(result.banner) else ''
                        file.write(f'{result.port}/{result.protocol}: {result.state.value} [{result.service_name}]{latency_str}{banner_str}\n')
            QMessageBox.information(
                self, tr('Export Complete'),
                tr_plural('Saved {count} port scan record to:\n{file_path}', 'Saved {count} port scan records to:\n{file_path}', len(self._results), file_path=file_path),
            )
        except OSError as error:
            QMessageBox.warning(self, tr('Export Failed'), tr('Failed to write scan results file:\n{error}', error=error))

    def _clear_results(self) -> None:
        """Clear all stored scan results and empty the table."""
        self._results.clear()
        self._results_table.setRowCount(0)
        self._progress_bar.setValue(0)
        self._metrics_state = 'cleared'
        self._update_metrics_label()
        self._clear_results_button.setEnabled(False)

    @override
    def resizeEvent(self, a0: QResizeEvent) -> None:
        """Adjust column widths when the tab widget is resized."""
        super().resizeEvent(a0)
        self._setup_column_resizing()

    @override
    def showEvent(self, a0: QShowEvent) -> None:
        """Adjust column widths when the tab widget is shown."""
        super().showEvent(a0)
        self._setup_column_resizing()

    def _setup_column_resizing(self) -> None:
        """Apply smart column resizing to the results table."""
        self._column_resizer.setup_column_resizing()

    def get_column_layout(self) -> tuple[dict[str, int] | None, list[str] | None]:
        """Return this tab's current persisted column widths and visual column order."""
        return self._column_resizer.get_persisted_widths(), self._column_resizer.get_persisted_order()

    def apply_column_layout(self, widths: dict[str, int] | None, order: list[str] | None) -> None:
        """Apply *widths* and *order* onto this tab's results table."""
        if order is not None and order:
            self._column_resizer.apply_column_order(order)
        if widths is not None and widths:
            self._column_resizer.apply_column_widths(widths)
        self._setup_column_resizing()

    def save_column_layout(self, gui_state: GUIState) -> None:
        """Persist this tab's table column widths and order into *gui_state*."""
        save_table_layout('port_scanner', self._column_resizer, gui_state=gui_state)

    def _show_table_context_menu(self, position: QPoint) -> None:
        """Display right-click context menu on table items."""
        selected_items = self._results_table.selectedItems()
        if not selected_items:
            return

        current_row = self._results_table.currentRow()
        if current_row < 0:
            return

        port_item = self._results_table.item(current_row, _COLUMN_PORT)
        proto_item = self._results_table.item(current_row, _COLUMN_PROTOCOL)
        if not port_item:
            return

        port_str = port_item.text()
        canonical_proto = proto_item.data(Qt.ItemDataRole.UserRole) if proto_item else 'TCP'
        if not isinstance(canonical_proto, str):
            canonical_proto = 'TCP'
        proto_display = proto_item.text() if proto_item else tr('TCP')
        port_num = int(port_str) if port_str.isascii() and port_str.isdigit() else 0

        menu = QMenu(self)
        menu.setStyleSheet(SVG_ICON_CONTEXT_MENU_STYLESHEET)

        copy_port_action = menu.addAction(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), tr('Copy Port ({port})', port=port_str))
        copy_port_action.triggered.connect(lambda: set_clipboard_text(port_str))

        target_host = self._scanned_target or self.target
        copy_target_port_action = menu.addAction(QIcon(str(ICONS_DIR_PATH / 'copy.svg')), tr('Copy {target}:{port}', target=target_host, port=port_str))
        copy_target_port_action.triggered.connect(lambda: set_clipboard_text(f'{target_host}:{port_str}'))

        menu.addSeparator()

        ping_action = menu.addAction(
            QIcon(str(ICONS_DIR_PATH / 'circle-play.svg')),
            tr('Ping {target}:{port} ({protocol})', target=target_host, port=port_str, protocol=proto_display),
        )

        def _do_ping_port() -> None:
            mode = PingMode.UDP if canonical_proto == 'UDP' else PingMode.TCP
            PingWindow.open_window(target_host, mode=mode, port=int(port_str))

        ping_action.triggered.connect(_do_ping_port)

        if port_num in (80, 443, 8000, 8080, 8443, 8888, 3000, 5000, 9090):
            url_scheme = 'https' if port_num in (443, 8443) else 'http'
            browser_url = f'{url_scheme}://{target_host}:{port_num}'
            open_browser_action = menu.addAction(QIcon(str(ICONS_DIR_PATH / 'globe.svg')), tr('Open in Browser ({url})', url=browser_url))
            open_browser_action.triggered.connect(lambda: webbrowser.open(browser_url))

        global_position = self._results_table.viewport().mapToGlobal(position)
        menu.exec(global_position)


class PortScannerWindow(QWidget):
    """Modeless multi-target window providing concurrent TCP and UDP port scanning."""

    _instance: PortScannerWindow | None = None

    def __init__(self, targets: str | list[str] | None = None) -> None:
        """Initialize the Port Scanner window."""
        super().__init__(None, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.destroyed.connect(lambda: setattr(PortScannerWindow, '_instance', None) if PortScannerWindow._instance is self else None)
        self.setWindowIcon(QIcon(str(ICONS_DIR_PATH / 'radar.svg')))
        restore_window_layout(self, 'port_scanner', fallback_resize=lambda: self.resize(scale_by_ui(920), scale_by_ui(640)))

        window_layout = QVBoxLayout(self)
        window_layout.setContentsMargins(10, 10, 10, 10)
        window_layout.setSpacing(8)

        self._tab_widget = QTabWidget()
        self._tab_widget.setTabsClosable(True)
        self._tab_widget.tabCloseRequested.connect(self._close_tab)
        window_layout.addWidget(self._tab_widget, stretch=1)

        window_layout.addLayout(self._build_footer_action_bar())
        self._apply_translations()
        register_language_refresh(self, self._apply_translations)

        if targets is None:
            target_items: list[str | None] = [None]
        elif isinstance(targets, str):
            target_items = [targets]
        else:
            target_items = list(targets)

        for target_name in target_items:
            self.add_target_tab(target_name)

    def _apply_translations(self) -> None:
        """Apply current translations to the window title and footer buttons."""
        scanner_title = tr('Port Scanner')
        self.setWindowTitle(f'{TITLE} - {scanner_title}')
        self._scan_all_button.setText(f" {tr('Scan All')}")
        self._stop_all_button.setText(f" {tr('Stop All')}")
        self._add_target_button.setText(f" {tr('Add Target…')}")
        self._close_button.setText(f" {tr('Close')}")

    def _build_footer_action_bar(self) -> QHBoxLayout:
        bar_layout = QHBoxLayout()
        bar_layout.setContentsMargins(4, 4, 4, 4)
        bar_layout.setSpacing(8)

        scan_all_btn = QPushButton(QIcon(str(ICONS_DIR_PATH / 'circle-play.svg')), '')
        scan_all_btn.setStyleSheet(DIALOG_PRIMARY_BUTTON_STYLESHEET)
        scan_all_btn.clicked.connect(self.start_all_tabs)
        self._scan_all_button = scan_all_btn

        stop_all_btn = QPushButton(QIcon(str(ICONS_DIR_PATH / 'circle-stop.svg')), '')
        stop_all_btn.setStyleSheet(DIALOG_DANGER_BUTTON_STYLESHEET)
        stop_all_btn.clicked.connect(self.stop_all_tabs)
        self._stop_all_button = stop_all_btn

        add_target_btn = QPushButton(QIcon(str(ICONS_DIR_PATH / 'plus.svg')), '')
        add_target_btn.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        add_target_btn.clicked.connect(self._prompt_add_target)
        self._add_target_button = add_target_btn

        close_btn = QPushButton(QIcon(str(ICONS_DIR_PATH / 'x.svg')), '')
        close_btn.setStyleSheet(DIALOG_BUTTON_STYLESHEET)
        close_btn.clicked.connect(self.close)
        self._close_button = close_btn

        bar_layout.addWidget(scan_all_btn)
        bar_layout.addWidget(stop_all_btn)
        bar_layout.addWidget(add_target_btn)
        bar_layout.addStretch()
        bar_layout.addWidget(close_btn)
        return bar_layout

    @classmethod
    def open_window(cls, targets: str | list[str] | None = None) -> None:
        """Open or reuse the active PortScannerWindow and bring it to foreground."""
        active_window = cls._instance
        if active_window is None:
            active_window = cls(targets)
            cls._instance = active_window
        elif targets is not None:
            targets_list = [targets] if isinstance(targets, str) else list(targets)
            for target_host in targets_list:
                active_window.add_target_tab(target_host)

        activate_window(active_window)

    @classmethod
    def close_window(cls) -> None:
        """Close the active PortScannerWindow if one is open."""
        active_window = cls._instance
        if active_window is not None:
            active_window.close()

    def add_target_tab(self, target: str | None = None) -> None:
        """Add a new target scanning tab or focus existing tab for this target."""
        normalized_target = target.strip() if target is not None else ''
        effective_target = normalized_target if normalized_target and normalized_target != _DEFAULT_TARGET else _DEFAULT_TARGET

        for i in range(self._tab_widget.count()):
            tab = self._tab_widget.widget(i)
            if isinstance(tab, PortScannerTabWidget) and tab.target == effective_target:
                self._tab_widget.setCurrentIndex(i)
                return

        source_tab = self._tab_widget.currentWidget()
        source_layout = source_tab.get_column_layout() if isinstance(source_tab, PortScannerTabWidget) else None

        tab_page = PortScannerTabWidget(normalized_target or None, tab_widget=self._tab_widget, parent=self._tab_widget)
        if source_layout is not None:
            tab_page.apply_column_layout(*source_layout)
        new_index = self._tab_widget.addTab(tab_page, tab_page.target)
        self._tab_widget.setCurrentIndex(new_index)

    def start_all_tabs(self) -> None:
        """Trigger scan on all open tabs."""
        for i in range(self._tab_widget.count()):
            tab = self._tab_widget.widget(i)
            if isinstance(tab, PortScannerTabWidget):
                tab.start_scan()

    def stop_all_tabs(self) -> None:
        """Stop scanning on all open tabs."""
        for i in range(self._tab_widget.count()):
            tab = self._tab_widget.widget(i)
            if isinstance(tab, PortScannerTabWidget):
                tab.stop_scan()

    def _close_tab(self, index: int) -> None:
        """Stop scan on a tab and close it."""
        if self._tab_widget.count() <= 1:
            self.close()
            return
        target_tab = self._tab_widget.widget(index)
        if isinstance(target_tab, PortScannerTabWidget):
            target_tab.stop_scan()
        self._tab_widget.removeTab(index)

    def _prompt_add_target(self) -> None:
        """Prompt user for a new IP address or hostname to scan."""
        dialog_title = tr('Add Port Scan Target')
        dialog_prompt = tr('Enter target IPv4 address or hostname to scan:')
        new_target, success = QInputDialog.getText(self, dialog_title, dialog_prompt)
        if success and new_target.strip():
            self.add_target_tab(new_target.strip())

    @override
    def showEvent(self, event: QShowEvent) -> None:
        """Apply deferred maximization when the window is shown."""
        super().showEvent(event)
        apply_maximize_on_show(self)

    @override
    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop all workers and persist window and table layouts before closing."""
        self.stop_all_tabs()
        if should_save_window_layout(self):
            gui_state = GUIState.load()
            if save_window_layout(self, 'port_scanner', gui_state=gui_state) is not None:
                active_tab = self._tab_widget.currentWidget()
                if isinstance(active_tab, PortScannerTabWidget):
                    active_tab.save_column_layout(gui_state)
                else:
                    for idx in range(self._tab_widget.count()):
                        tab = self._tab_widget.widget(idx)
                        if isinstance(tab, PortScannerTabWidget):
                            tab.save_column_layout(gui_state)
                            break
                gui_state.save()
        super().closeEvent(event)
