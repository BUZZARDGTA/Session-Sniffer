---
trigger: glob
globs: src/session_sniffer/guis/**/*.py
---

# Qt / PySide6 UI Rules

## Framework

* Use PySide6, following the project's existing Qt architecture.
* Do not introduce PyQt, Tkinter, wxPython, Electron, webviews, HTML/CSS interfaces, or another UI framework unless explicitly requested.
* Reuse existing widgets, models, views, delegates, styles, utilities, and UI patterns before creating new ones.

## Threading

* Never directly mutate Qt GUI widgets from a background thread.
* Keep long-running, blocking, or high-latency operations off the Qt GUI thread.
* Follow the project's existing worker/thread/signal architecture.
* Generate or transform data in background work and communicate results to the GUI through the existing signal/model patterns.

## Existing Architecture

Before changing UI behavior, also inspect the relevant widget hierarchy and existing reusable components. Do not create a second architecture for functionality that already has an established project pattern.

## Session Tables

The main window owns separate connected and disconnected `SessionTableView` / `SessionTableModel` pairs.

Preserve their existing:

* signal connections,
* selection behavior,
* header count updates,
* visibility guards,
* connected/disconnected table behavior.

Do not replace the established table architecture with a parallel model or view system.

## Performance

Preserve existing UI optimization checks.

In particular, respect visibility guards and count-change checks such as `connected_count_changed` and `disconnected_count_changed`.

Avoid unnecessary widget updates, model refreshes, recalculation, or re-rendering when the relevant state has not changed.

## GUI Open Latency & Main-Thread Responsiveness

Every dialog and tool window must open instantaneously without freezing the Qt GUI thread:

* **No blocking work on open (`__init__` / `showEvent`):** Never execute synchronous OS, network, registry, WLAN, subprocess, process-enumeration, database-reparse, full log-file parsing, recursive directory counting, or SVG-fingerprinting work (`get_running_applications`, `check_windows_firewall_status`, `detect_local_ipv4_addresses`, `has_wifi_adapter`, `update_userip_databases`, `prime_current_theme_icon_tags`, full CSV/text log reads) on the GUI thread when constructing or showing a window.
* **No `if not self.isVisible():` sync fallback trap:** Calling an async refresh helper from `__init__` (when `isVisible()` is `False`) must never fall back to running blocking I/O synchronously on the GUI thread. Use `AsyncCallableWorker` / `CrashingQThread` (from `guis/_crashing_qthread.py`) with generation counters and `isValid(self)` guards, and cancel in-flight workers non-blockingly (`worker.cancel(0)`) on close/hide.
* **No GUI-thread lock contention:** Never block the GUI thread on background-worker mutexes (such as `_update_userip_databases_lock`) for opportunistic cache lookups, tree-proxy sorting, or delegate painting. Use non-blocking lock acquisition (`blocking=False`) and read only minimal metadata (e.g. `load_userip_database_settings`) instead of reparsing thousands of entries.
* **Do not reify heavy lazy subsystems for idle status:** Never touch heavy `lazy`-imported modules (`aiohttp`, `requests`, `geoip2`) merely to render an idle/disabled UI state (e.g. call `get_webserver_status()` rather than `WebServer.get_status()` when checking server status).
* **Defer inactive tabs:** For multi-tab dialogs with many controls or disk-backed tabs (`SettingsDialog`, `DetectionsManagerDialog`, `LogsManager`), construct or load only the initially visible tab on open and materialize/load other tabs on first activation — while keeping validation, save, reset, search, and live retranslation consistent across unbuilt tabs.
* **Lightweight table models for large datasets:** For large read-only tables (such as CSV logs), use a `QAbstractTableModel` backed by Python sequences (e.g. `CsvTableModel`) instead of allocating tens of thousands of `QStandardItem` instances.
* **Keep global `QApplication` event filters ultra-cheap:** Call `event.type()` at most once, return `False` immediately on irrelevant event types via a module-level `frozenset`, avoid intercepting high-frequency construction events such as `QEvent.Type.ChildAdded`, and leave global filters detached when inactive (such as `_LiveThemeStyleFilter` while theme generation is `0`).
* **Cache SVG renderers and defer off-screen icon decoding:** Never reload `.svg` files from disk inside `PaletteChange`/`StyleChange` handlers during widget construction; share cached `QSvgRenderer` / `QIcon` instances and defer rendering non-selected dropdown icons (such as non-active language flags) in small event-loop slices with a `showPopup()` flush.

## Behavior

When modifying an existing UI component, pay particular attention to preserving:

* signals and slots,
* selection behavior,
* keyboard interaction,
* sorting and filtering,
* column configuration,
* persistent settings,
* connected/disconnected table behavior,
* visibility-dependent work.

## Input Widgets and Mouse Wheel Scrolling

* To prevent accidental value changes when scrolling through views, dialogs, or forms with the mouse wheel, the central `QApplication` installs `_DisableScrollValueChangeFilter` in `src/session_sniffer/guis/app.py`.
* The filter intercepts `QEvent.Type.Wheel` on interactive input widgets (`QComboBox`, `QAbstractSpinBox`, `QSlider`, `QDial`) and their children, ignores the event on the widget so its value never changes unintentionally, and forwards the wheel event to ancestor `QAbstractScrollArea` viewports so the view scrolls smoothly.
* Interactive input widgets should also use `setFocusPolicy(Qt.FocusPolicy.StrongFocus)` to ensure they do not acquire focus or selection from wheel scrolling.
* Combobox popup views (`target.view().isVisible()`) are permitted to scroll their item lists normally.

## Styling

Follow the project's existing styling and stylesheet architecture.

Do not introduce a separate styling system or duplicate existing styles just to implement a local UI change.

## Icons and SVG Assets

* Follow the project's established icon style: Lucide 24x24 viewBox (`viewBox="0 0 24 24"`), stroke `#a5b4c4`, stroke-width `2`, stroke-linecap `round`, stroke-linejoin `round`, and `fill="none"` (except deliberate small accent dots).
* When introducing, renaming, or removing icons or UI elements, audit `resources/icons/` to ensure every SVG asset is actively used (unused assets are deleted per `core.md`).

## Localization and Live Language Switching

* Wrap all user-facing GUI text (titles, tabs, group boxes, labels, buttons, placeholders, tooltips, menus, dialogs, status messages) in `tr()` or `tr_plural()` from `session_sniffer.i18n` using literal English templates with named `{placeholder}` keyword arguments (see `i18n.md`).
* Support live runtime language switching (`src/session_sniffer/guis/live_language.py`):
  * Use `set_i18n_colon_label()`, `set_table_headers()`, `set_tree_headers()`, and `add_i18n_menu_actions()` where applicable, escape literal `&` as `&&` on `QGroupBox` titles (`.replace('&', '&&')`), and register `register_language_refresh(owner, callback)` for any widget with interpolated, compound, or state-dependent text/tooltips.
* Whenever adding, changing, renaming, or removing user-facing GUI strings, update **all 32** `resources/translations/*.json` catalogs in the same task (`i18n.md`).

## Website Live Preview Parity

* Whenever modifying any user-visible desktop GUI layout, stylesheet, theme token, built-in theme, menu/context-menu item, header/search control, section bar/spinbox, table column/alignment/empty state/rate gradient, status bar, icon, or language/flag control that appears in `website/`, mirror the change 1:1 in `website/` in the same task and run `python website/sync_assets.py` (see `website-parity.md`).

## Errors

For GUI-specific error states, use the project's existing exception and message-box patterns.

Screen resolution must be obtained through the project's `get_screen_size()` helper. If `UnsupportedScreenResolutionError` is raised, display its `msgbox_text` using the existing application pattern.
