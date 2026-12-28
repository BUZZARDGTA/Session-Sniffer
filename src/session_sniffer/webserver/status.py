"""Lightweight web server status model and error formatting without importing `aiohttp`."""

from dataclasses import dataclass

from session_sniffer.i18n import tr


@dataclass(slots=True, frozen=True)
class WebServerStatus:
    """Snapshot of the embedded web server's current runtime state."""

    running: bool
    host: str | None = None
    port: int | None = None
    auth_enabled: bool = False
    error_code: str | None = None
    error_detail: str | None = None


STOPPED_WEBSERVER_STATUS = WebServerStatus(running=False)


def format_webserver_error(status: WebServerStatus) -> str:
    """Return a plain-language localized message explaining why the web server failed to start."""
    port = status.port if status.port is not None else 80
    host = status.host or ''
    if status.error_code == 'port_in_use':
        return tr(
            'Port {port} is already in use by another app. Switch to a different port (for example 8080 or 8081) and click Save.',
            port=port,
        )
    if status.error_code == 'permission_denied':
        return tr(
            'Port {port} is blocked by system permissions or reserved by the OS. Switch to a higher port (such as 8080 or 8081) and click Save.',
            port=port,
        )
    if status.error_code == 'invalid_host':
        return tr(
            'The IP address {host} is not assigned to any network adapter on this PC. Choose Local Network or pick one of your PC IP addresses.',
            host=host,
        )
    if status.error_code == 'timeout':
        return tr('The web server took too long to start. Try again or choose a different port.')
    return tr(
        'Could not start the web server on {host}:{port}: {detail}',
        host=host,
        port=port,
        detail=status.error_detail or tr('Unknown error'),
    )
