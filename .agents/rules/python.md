---
trigger: glob
globs: "**/*.py"
---

# Python Development Rules

## Version and Tooling

* The project requires Python 3.15.
* `pyproject.toml` is authoritative for Python version, dependencies, formatting, linting, type checking, and static-analysis configuration.
* Linting, type checking, validation commands, and suppression-list rules are defined in `testing.md`.
* The project targets a line length of 176 characters.

## Python 3.15 Idioms & Tooling Notes

* **Explicit Lazy Imports (PEP 810)**: Prefer `lazy import` / `lazy from ... import ...` for optional dialogs, statistics/tool windows, package `__init__.py` re-exports, post-splash startup modules, and heavy deferred dependencies (such as `aiohttp`, `requests`, and `geoip2`) whenever the target module has no required import-time side effects. Within each import section, place `lazy` imports after eager imports (`ruff` `I001`) and never eagerly reference lazily imported names at module scope (`ruff` `TID255`, `flake8` `F851`). Never allow a `lazy` import to first reify inside `packet_callback`, inside signal/crash handlers (`core/control.py`), or to instantiate main-thread Qt objects from a worker thread. PyInstaller 6.22+ natively traces Python 3.15 `lazy import` bytecode via `IMPORT_NAME`, so do not add speculative `hiddenimports` to `.github/workflows/Session_Sniffer.spec` for them.
* **Built-in `sentinel()` (PEP 661)**: Use built-in `sentinel('NAME')` for unique identity sentinels (such as queue shutdown signals) instead of single-member `Enum` classes or `object()` placeholders. Bind sentinels as bare module-level assignments (`MISSING = sentinel('MISSING')`, without `: Final`) and reference the sentinel name directly in type unions (`int | MISSING`, not `int | sentinel`) so `mypy`, `pyright`, `pyrefly`, and `ty` all validate and narrow them cleanly.
* **Temporarily Deferred 3.15 Syntax**: Do not introduce built-in `frozendict` (PEP 814) until `pyright` fixes its bundled typeshed `__init__` bug, and do not introduce comprehension unpacking (`[*x for ...]` / `{**d for ...}`, PEP 798) until `pyright` and `pyrefly` support it. Never use `# type: ignore` to work around these.

## Project Imports

* The repository uses a `src` layout.
* Import project modules as `from session_sniffer...`.
* Never import project modules as `from src.session_sniffer...`.

## Style

* Use single quotes for strings throughout the project. Use double quotes only when the string itself contains a single quote.
* Never use `from __future__ import annotations`.
* Never use quoted forward references in type hints.
* Use precise type hints and prefer existing project types, protocols, models, and type aliases.
* Use descriptive variable names. Do not use abbreviations such as `res`, `net`, `ips`, `conn`, `msg`, or `err`.
* Single-letter variables are reserved for `i` and `j` as loop indices, and `e` for exception handling.
* Access attributes and functions directly; only use local aliases when necessary to preserve a value across changing state.

## Pluralization and Localization

* Wrap all user-facing strings in `tr()` or `tr_plural()` from `session_sniffer.i18n` with literal English templates and named `{placeholder}` keyword arguments, and update all 32 `resources/translations/*.json` catalogs in the same task (see `i18n.md`). Do not wrap developer `logger.*` messages or internal keys/identifiers.
* Never use parenthesized plural patterns such as `username(s)`, `IP(s)`, or `file(s)` in user-facing sentences, messages, dialog body text, or tooltips whenever a count is available or can be determined.
* Use `tr_plural(singular, plural, count, ...)` from `session_sniffer.i18n` for localized count-dependent user-facing text (or `pluralize(count)` from `session_sniffer.text_utils` in non-localized English logs/diagnostics).
* Exception — titles must be static: window titles, dialog titles, section/group headings, and menu action labels must never be pluralized dynamically (no `pluralize()`, no `tr_plural()`, no `f'{title}s'`, no count-based title switching). Use a fixed parenthesized plural instead (e.g. `tr('Add Username(s)')`, `tr('Delete Selected Row(s)')`, `tr('Filtered Game & Relay Server(s) ({count})', count=count)`).

## Documentation Style

* In comments and docstrings, use single backticks for inline code.
* Never use RST double backticks for inline code.

## Exceptions and Error Handling

* Do not add defensive `try/except` blocks merely to prevent crashes.
* Only catch exceptions that are documented or known to be raised by the operation being performed.
* Never broadly catch unexpected internal failures with `except Exception`.
* Prefer a clear traceback over silently swallowing unexpected errors.
* Never use `assert` for runtime validation. Raise an appropriate exception such as `ValueError` or `RuntimeError`.

## Performance and Concurrency

* Do not perform blocking or high-latency operations in packet callbacks.
* Offload expensive or blocking work using the project's existing threading architecture.
* Preserve existing concurrency, worker, queue, and synchronization patterns.
* Do not introduce unnecessary allocations, repeated parsing, or expensive work into hot paths without a demonstrated need.

## Thread Exceptions

* Preserve the project's `threading.excepthook` handling in `src/session_sniffer/core/control.py` for uncaught thread exceptions.
* Do not replace or bypass the existing thread exception handling mechanism without an explicit reason.

## Logging

* Use `import logging` and `logger = logging.getLogger(__name__)` in every module that needs a logger. Do not import or call any project-specific logger shim.
* `setup_logging()` is called once at application startup in `main.py`. Do not call it from library modules or module-level code outside `main.py`.
* Prefer the existing logger methods — `debug`, `info`, `warning`, `error`, `exception` — over `print`.
* Use terminal output only for intentional console reporting.
* Choose log severity deliberately:
  * `debug` — expected, low-value operational noise (e.g. DNS timeouts, cache misses).
  * `warning` — something went wrong and could explain a user-visible problem, but the full traceback adds no value (`logger.warning('…: %s', e)`).
  * `exception` — an unexpected failure on a critical path where the full traceback is diagnostic (`logger.exception('…')`). Use this inside `except` blocks where you want the traceback captured.

## General Python Changes

Prefer clear, explicit, maintainable Python over clever abstractions or metaprogramming.

Fix the underlying problem rather than suppressing a diagnostic or weakening type checking to make the code pass.
* **Genuine exceptions (leave as-is)**:
  * `WEBSERVER_DEFAULT_HOST: str = '0.0.0.0'  # noqa: S104` in `src/session_sniffer/constants/standalone.py` (`0.0.0.0` is the intentional default webserver host).

## File Sizing and Structural Warnings

* Do not artificially fragment cohesive files just to satisfy metric-based linter warnings like `too-many-lines`.
* Real refactoring (such as extracting mixins or helper modules) should be reserved for components with separable concerns (such as complex GUI classes or bloated controllers), not declarative datasets or unified schema models.
