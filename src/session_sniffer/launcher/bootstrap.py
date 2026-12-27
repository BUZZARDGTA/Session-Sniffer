"""Lightweight startup bootstrap that enforces single-instance before importing GUI or heavy modules."""

import sys

from session_sniffer.launcher.single_instance import acquire_single_instance
lazy from session_sniffer.main import main


def bootstrap() -> None:
    """Enforce single-instance (except in `--smoke-test` mode) and launch the main application."""
    if '--smoke-test' not in sys.argv[1:] and not acquire_single_instance():
        sys.exit(0)

    main()


if __name__ == '__main__':
    bootstrap()
