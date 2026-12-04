"""Serve `website/` locally over HTTP/1.1 with Cloudflare Pages `_redirects`, Pretty URLs, and custom `404.html`."""

from __future__ import annotations

import argparse
import posixpath
import sys
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Final, override
from urllib.parse import urlsplit, urlunsplit

if TYPE_CHECKING:
    from io import BytesIO
    from typing import BinaryIO

REPO_ROOT: Final = Path(__file__).resolve().parent.parent
WEBSITE_DIR: Final = REPO_ROOT / 'website'
REDIRECTS_FILE: Final = WEBSITE_DIR / '_redirects'
DEFAULT_HOST: Final = '127.0.0.1'
DEFAULT_PORT: Final = 8080
MIN_REDIRECT_FIELDS: Final = 2
STATUS_CODE_FIELD_INDEX: Final = 2
SUPPORTED_REDIRECT_CODES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})


def _load_static_redirects(redirects_path: Path) -> dict[str, tuple[str, HTTPStatus]]:
    """Parse exact-path redirect rules from a Cloudflare Pages `_redirects` file."""
    redirects: dict[str, tuple[str, HTTPStatus]] = {}
    if not redirects_path.is_file():
        return redirects

    for raw_line in redirects_path.read_text(encoding='utf-8').splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        parts = stripped.split()
        if len(parts) < MIN_REDIRECT_FIELDS:
            continue
        source, destination = parts[0], parts[1]
        status_code = HTTPStatus.FOUND
        if len(parts) > STATUS_CODE_FIELD_INDEX and parts[STATUS_CODE_FIELD_INDEX].isdigit():
            parsed_code = int(parts[STATUS_CODE_FIELD_INDEX])
            if parsed_code in SUPPORTED_REDIRECT_CODES:
                status_code = HTTPStatus(parsed_code)
        redirects.setdefault(source, (destination, status_code))

    return redirects


STATIC_REDIRECTS: Final[dict[str, tuple[str, HTTPStatus]]] = _load_static_redirects(REDIRECTS_FILE)


class _CloudflarePagesHandler(SimpleHTTPRequestHandler):
    """HTTP/1.1 static request handler mirroring Cloudflare Pages `_redirects`, Pretty URLs, and `404.html`."""

    protocol_version = 'HTTP/1.1'

    def _send_redirect(self, target: str, status: HTTPStatus = HTTPStatus.PERMANENT_REDIRECT) -> None:
        """Send an HTTP redirect to *target* with zero-length body."""
        self.send_response(status)
        self.send_header('Location', target)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def _resolve_redirect(self) -> tuple[str, HTTPStatus] | None:
        """Return a redirect target and status when `_redirects` or Pretty URL rules match."""
        parsed = urlsplit(self.path)
        raw_path = parsed.path or '/'
        normalized = posixpath.normpath(raw_path)
        if raw_path.endswith('/') and not normalized.endswith('/'):
            normalized += '/'
        if not normalized.startswith('/'):
            normalized = '/' + normalized

        # Apply explicit rules from `website/_redirects` first (matching Cloudflare Pages).
        static_rule = STATIC_REDIRECTS.get(normalized)
        if static_rule is not None:
            destination, status = static_rule
            if parsed.query and '?' not in destination:
                destination_parts = urlsplit(destination)
                destination = urlunsplit(
                    (destination_parts.scheme, destination_parts.netloc, destination_parts.path, parsed.query, destination_parts.fragment),
                )
            return destination, status

        # Redirect `/index.html` -> `/` and `/<page>.html` -> `/<page>`.
        if normalized == '/index.html':
            return urlunsplit(('', '', '/', parsed.query, '')), HTTPStatus.PERMANENT_REDIRECT
        if normalized.endswith('.html') and normalized != '/404.html':
            candidate = WEBSITE_DIR / normalized.lstrip('/')
            if candidate.is_file():
                clean_path = normalized.removesuffix('.html')
                return urlunsplit(('', '', clean_path, parsed.query, '')), HTTPStatus.PERMANENT_REDIRECT

        # Redirect trailing slash on extensionless HTML page (`/demo/` -> `/demo`).
        if normalized != '/' and normalized.endswith('/'):
            stem = normalized.strip('/')
            if (WEBSITE_DIR / f'{stem}.html').is_file():
                return urlunsplit(('', '', f'/{stem}', parsed.query, '')), HTTPStatus.PERMANENT_REDIRECT

        return None

    @override
    def translate_path(self, path: str) -> str:
        """Resolve extensionless Pretty URLs (e.g. `/demo` -> `demo.html`)."""
        resolved = super().translate_path(path)
        candidate = Path(resolved)
        if not candidate.exists():
            html_candidate = Path(f'{resolved}.html')
            if html_candidate.is_file():
                return str(html_candidate)
        return resolved

    @override
    def send_head(self) -> BytesIO | BinaryIO | None:
        """Apply `_redirects` and Pretty URL redirects before delegating static file serving."""
        redirect_rule = self._resolve_redirect()
        if redirect_rule is not None:
            redirect_target, status = redirect_rule
            self._send_redirect(redirect_target, status)
            return None
        return super().send_head()

    @override
    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Serve `website/404.html` with HTTP 404 status on missing paths."""
        if code == HTTPStatus.NOT_FOUND:
            not_found_path = WEBSITE_DIR / '404.html'
            if not_found_path.is_file():
                payload = not_found_path.read_bytes()
                self.send_response(HTTPStatus.NOT_FOUND)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(payload)
                return
        super().send_error(code, message, explain)


def _parse_args() -> argparse.Namespace:
    """Parse CLI arguments for host and port binding."""
    parser = argparse.ArgumentParser(description='Preview website/ locally with Cloudflare Pages routing.')
    parser.add_argument('--host', default=DEFAULT_HOST, help=f'Bind address (default: {DEFAULT_HOST}).')
    parser.add_argument('--port', type=int, default=DEFAULT_PORT, help=f'TCP port (default: {DEFAULT_PORT}).')
    return parser.parse_args()


def main() -> int:
    """Start the local HTTP/1.1 preview server until interrupted."""
    args = _parse_args()
    handler = partial(_CloudflarePagesHandler, directory=str(WEBSITE_DIR))
    with ThreadingHTTPServer((args.host, args.port), handler) as server:
        sys.stdout.write(f'Serving {WEBSITE_DIR} at http://{args.host}:{args.port}/ (HTTP/1.1, Pretty URLs + 404.html)\n')
        sys.stdout.flush()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return 0
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
