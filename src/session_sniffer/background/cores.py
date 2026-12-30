"""Background core loops for IP lookup, hostname resolution, and ping."""

import logging
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from http import HTTPStatus
from itertools import chain
from threading import Event, RLock, Thread
from threading import enumerate as enumerate_threads
from typing import TYPE_CHECKING

from pydantic import ValidationError
lazy import requests

from session_sniffer.background.events import gui_closed__event
from session_sniffer.core import ScriptControl
from session_sniffer.guis.looky_text import LOOKY_LOG_API_KEY_INVALID, LOOKY_LOG_VERIFICATION_HTTP_FAILED_TEMPLATE, get_looky_restriction
from session_sniffer.i18n import tr
from session_sniffer.networking.exceptions import AllEndpointsExhaustedError
from session_sniffer.networking.ping import ping_player
from session_sniffer.networking.reverse_dns import reverse_dns_lookup
from session_sniffer.networking.third_party_servers import is_third_party_server_ip
from session_sniffer.player.registry import PlayersRegistry, SessionTracker
from session_sniffer.player.userip import UserIPDatabases, gui_dispatcher
from session_sniffer.player.userip_groups import get_excluded_looky_usernames_cf, record_looky_db_correlation
from session_sniffer.player.userip_loader import sync_userip_username_casing, update_userip_databases
from session_sniffer.rendering_core.events import wake_rendering_core
from session_sniffer.rendering_core.types import CaptureState
from session_sniffer.settings import Settings
lazy from session_sniffer.guis.dialogs import show_ipapi_unavailable_dialog
lazy from session_sniffer.models import IPAPI_FIELDS, IPAPI_ITEM_ADAPTER, IPAPI_RAW_LIST_ADAPTER, IpApiResponse
lazy from session_sniffer.networking.http_session import session
lazy from session_sniffer.networking.looky_system import (
    LookyState,
    extract_rate_limit_wait_seconds,
    is_looky_auth_error,
    lookup_ip_batch,
    verify_token,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from session_sniffer.models.player import Player
    from session_sniffer.networking.endpoint_ping_manager import PingResult

logger = logging.getLogger(__name__)


class ResolutionQueue:
    """Thread-safe FIFO queue with fast set-based deduplication."""

    def __init__(self) -> None:
        """Initialize a ResolutionQueue instance."""
        self._deque: deque[str] = deque()
        self._queued_ip_addresses: set[str] = set()
        self._lock: RLock = RLock()
        self._has_items: Event = Event()
        self.on_empty: Callable[[], None] | None = None

    def put(self, ip_address: str) -> bool:
        """Enqueue an IP address if not already queued. Returns True if added."""
        with self._lock:
            if ip_address in self._queued_ip_addresses:
                return False
            self._queued_ip_addresses.add(ip_address)
            self._deque.append(ip_address)
            self._has_items.set()
            return True

    def requeue_front(self, ip_addresses: list[str]) -> None:
        """Re-enqueue IP addresses to the front of the queue maintaining relative order."""
        with self._lock:
            for ip_address in reversed(ip_addresses):
                if ip_address not in self._queued_ip_addresses:
                    self._queued_ip_addresses.add(ip_address)
                    self._deque.appendleft(ip_address)
            if self._deque:
                self._has_items.set()

    def get(self) -> str | None:
        """Pop an IP address without blocking, or None if empty."""
        with self._lock:
            if not self._deque:
                if self.on_empty is not None:
                    self.on_empty()
                if not self._deque:
                    return None
            ip_address = self._deque.popleft()
            self._queued_ip_addresses.discard(ip_address)
            if not self._deque:
                self._has_items.clear()
            return ip_address

    def wait(self, timeout: float) -> bool:
        """Wait until items are available or timeout expires."""
        return self._has_items.wait(timeout)

    def clear(self) -> None:
        """Clear all queued IP addresses."""
        with self._lock:
            self._deque.clear()
            self._queued_ip_addresses.clear()
            self._has_items.clear()

    def __bool__(self) -> bool:
        """Return True if the queue contains any IP addresses."""
        with self._lock:
            return bool(self._deque)


# API limits taken from https://ip-api.com/docs/api:batch the 03/04/2024.
_IPAPI_MAX_REQUESTS = 15
_IPAPI_MAX_THROTTLE_TIME = 60
_IPAPI_MAX_BATCH_IPS = 100
_IPAPI_BATCH_COALESCE_SECONDS = 0.05
# Stop ip-api.com lookups after this many consecutive connection failures (e.g. a VPN/firewall silently blocking it).
_IPAPI_MAX_CONSECUTIVE_FAILURES = 3
_IPAPI_PROBE_IP = '1.1.1.1'
_PLAYER_CORE_MAX_WORKERS = 8
_HTTP_SERVER_ERROR_MAX_STATUS = 599


def _is_http_server_error(status_code: int) -> bool:
    """Return True if `status_code` is a 5xx server error (including non-IANA codes like Cloudflare 520-530)."""
    return HTTPStatus.INTERNAL_SERVER_ERROR <= status_code <= _HTTP_SERVER_ERROR_MAX_STATUS


def _notify_ipapi_unavailable(log_reason: str, display_reason: str) -> None:
    """Log and show a one-time user-facing warning that ip-api.com geolocation is unavailable.

    `log_reason` is a canonical English sentence for the log line, and `display_reason` is its
    localized equivalent for the user-facing dialog.
    """
    logger.warning('[ip-api.com] %s IP geolocation via ip-api.com will be unavailable until connection is restored.', log_reason)
    gui_dispatcher.invoke(lambda: show_ipapi_unavailable_dialog(display_reason))


_iplookup_wakeup_event = Event()
_hostname_wakeup_event = Event()
_pinger_wakeup_event = Event()
_looky_wakeup_event = Event()

_iplookup_queue = ResolutionQueue()
_hostname_queue = ResolutionQueue()
_pinger_queue = ResolutionQueue()
_looky_queue = ResolutionQueue()
_ipapi_ready_callbacks: list[Callable[[Player], None]] = []


def register_ipapi_ready_callback(callback: Callable[[Player], None]) -> None:
    """Register a callback invoked when a player's ip-api.com lookup completes."""
    if callback not in _ipapi_ready_callbacks:
        _ipapi_ready_callbacks.append(callback)


def is_looky_eligible(player: Player) -> bool:
    """Check whether a player is eligible for Looky System resolution."""
    if not Settings.looky_enabled or not Settings.is_gta5_feature_set():
        return False
    if player.is_third_party_server:
        return False
    if not CaptureState.is_local_capture():
        return False
    return get_looky_restriction([player]) is None


def enqueue_player_for_resolution(player: Player) -> None:
    """Enqueue a player for all relevant background resolutions."""
    if not player.reverse_dns.is_initialized and _hostname_queue.put(player.ip):
        _hostname_wakeup_event.set()

    if not player.iplookup.ipapi.is_initialized and _iplookup_queue.put(player.ip):
        _iplookup_wakeup_event.set()

    if not player.ping.is_initialized and not player.left_event.is_set() and _pinger_queue.put(player.ip):
        _pinger_wakeup_event.set()

    if is_looky_eligible(player) and (not player.looky_system.is_initialized or player.looky_system.needs_refresh) and _looky_queue.put(player.ip):
        _looky_wakeup_event.set()


def clear_resolution_queues() -> None:
    """Clear all pending items from resolution queues."""
    _hostname_queue.clear()
    _iplookup_queue.clear()
    _pinger_queue.clear()
    _looky_queue.clear()


def _wait_iplookup_event(timeout: float, *, ignore_wake: bool = False) -> None:
    """Wait for _iplookup_wakeup_event or gui_closed__event up to timeout seconds."""
    deadline = time.monotonic() + timeout
    while not gui_closed__event.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        if not ignore_wake and (_iplookup_wakeup_event.wait(min(remaining, 0.5)) or _iplookup_queue.wait(min(remaining, 0.5))):
            _iplookup_wakeup_event.clear()
            return
        if ignore_wake and gui_closed__event.wait(min(remaining, 0.5)):
            return


def _collect_players_for_looky_ip(ip: str) -> list[Player]:
    """Return distinct live and past-session snapshot players matching *ip*."""
    targets: list[Player] = []
    seen_ids: set[int] = set()
    live_player = PlayersRegistry.get_player_by_ip(ip)
    if live_player is not None:
        seen_ids.add(id(live_player))
        targets.append(live_player)
    for snapshot_player in SessionTracker.get_all_snapshot_players():
        if snapshot_player.ip == ip and id(snapshot_player) not in seen_ids:
            seen_ids.add(id(snapshot_player))
            targets.append(snapshot_player)
    return targets


def _needs_looky_fetch(player: Player, current_time: float, *, is_connected: bool) -> bool:
    """Return True when *player* should be queried via Looky System now."""
    if not is_looky_eligible(player):
        return False
    with player.looky_system.lock:
        if not player.looky_system.is_initialized or player.looky_system.needs_refresh:
            return True
        if is_connected:
            return (current_time - player.looky_system.last_fetched_at) >= _LOOKY_REFRESH_INTERVAL
        return (
            not player.looky_system.raw_results
            and not player.looky_system.empty_retry_done
            and (current_time - player.looky_system.last_fetched_at) >= _LOOKY_REFRESH_INTERVAL
        )


def wake_looky_core() -> None:
    """Signal the Looky System background core to immediately check for pending player lookups."""
    _looky_wakeup_event.set()
    if Settings.is_gta5_feature_set():
        for player in chain(
            PlayersRegistry.get_connected_players(),
            PlayersRegistry.get_disconnected_players(),
            SessionTracker.get_all_snapshot_players(),
        ):
            if is_looky_eligible(player) and (not player.looky_system.is_initialized or player.looky_system.needs_refresh) and _looky_queue.put(player.ip):
                _looky_wakeup_event.set()


def trigger_looky_rescan_all_players() -> int:
    """Queue all eligible session players for immediate Looky System lookup.

    Marks all eligible players in the registry and past-session snapshots for
    immediate refresh and wakes the Looky core.

    Returns:
        The number of unique player IPs queued for rescan.
    """
    seen_ids: set[int] = set()
    queued_ips: set[str] = set()
    for player in chain(PlayersRegistry.get_default_sorted_players(), SessionTracker.get_all_snapshot_players()):
        if id(player) in seen_ids or not is_looky_eligible(player):
            continue
        seen_ids.add(id(player))
        with player.looky_system.lock:
            player.looky_system.last_fetched_at = 0.0
            player.looky_system.needs_refresh = True
            player.looky_system.empty_retry_done = False
        queued_ips.add(player.ip)
    if queued_ips:
        wake_looky_core()
    return len(queued_ips)


def wake_all_player_cores() -> None:
    """Signal all background enrichment cores to immediately check for pending player work."""
    _iplookup_wakeup_event.set()
    _hostname_wakeup_event.set()
    _pinger_wakeup_event.set()
    _looky_wakeup_event.set()

    for player in chain(PlayersRegistry.get_connected_players(), PlayersRegistry.get_disconnected_players()):
        enqueue_player_for_resolution(player)


def _drain_pending_iplookup_ips(batch: list[str]) -> None:
    """Pop pending uninitialized player IPs from `_iplookup_queue` into `batch` up to `_IPAPI_MAX_BATCH_IPS`."""
    while len(batch) < _IPAPI_MAX_BATCH_IPS:
        target_ip = _iplookup_queue.get()
        if target_ip is None:
            break
        matched_player = PlayersRegistry.get_player_by_ip(target_ip)
        if matched_player is not None and not matched_player.iplookup.ipapi.is_initialized:
            batch.append(target_ip)


def _dequeue_iplookup_batch() -> list[str]:
    """Collect up to `_IPAPI_MAX_BATCH_IPS` pending IPs, coalescing simultaneous lobby joins briefly."""
    batch: list[str] = []
    _drain_pending_iplookup_ips(batch)
    if 0 < len(batch) < _IPAPI_MAX_BATCH_IPS and not gui_closed__event.is_set():
        gui_closed__event.wait(_IPAPI_BATCH_COALESCE_SECONDS)
        _drain_pending_iplookup_ips(batch)
    return batch


def _apply_ipapi_batch_response(payload: bytes) -> None:
    """Validate and apply an `ip-api.com` batch JSON payload and notify listeners."""
    try:
        raw_items = IPAPI_RAW_LIST_ADAPTER.validate_json(payload)
    except ValidationError as e:
        logger.warning('ip-api.com returned invalid batch JSON payload: %s', e)
        return
    iplookup_results: list[IpApiResponse] = []
    updated_players: list[Player] = []

    for raw_item in raw_items:
        try:
            parsed_item = IPAPI_ITEM_ADAPTER.validate_python(raw_item)
        except ValidationError:
            logger.warning('Failed to validate ip-api response item: %r', raw_item)
            continue

        if isinstance(parsed_item, IpApiResponse):
            iplookup_results.append(parsed_item)
        else:
            # Mark IPs with a failed status as initialized so they are never retried.
            failed_player = PlayersRegistry.get_player_by_ip(parsed_item.query)
            if failed_player is not None:
                failed_player.iplookup.ipapi.is_initialized = True
                updated_players.append(failed_player)
                logger.debug(
                    'ip-api returned fail for %s (%s) — marking as initialized',
                    parsed_item.query,
                    parsed_item.message,
                )

    for iplookup in iplookup_results:
        matched_player = PlayersRegistry.get_player_by_ip(iplookup.query)
        if matched_player is None:
            continue

        matched_player.iplookup.ipapi.apply_response(iplookup)
        updated_players.append(matched_player)

    if updated_players:
        wake_rendering_core()
        for player in updated_players:
            if not player.left_event.is_set() and player.detection_checked:
                for callback in _ipapi_ready_callbacks:
                    callback(player)


def iplookup_core() -> None:
    """Populate IP lookup data in the background using batch requests."""
    requests_remaining = _IPAPI_MAX_REQUESTS
    ttl_seconds = _IPAPI_MAX_THROTTLE_TIME
    consecutive_failures = 0
    unavailability_warning_shown = False

    while not gui_closed__event.is_set():
        if ScriptControl.has_crashed():
            return

        ip_addresses_to_lookup = _dequeue_iplookup_batch()

        is_probe = False
        if not ip_addresses_to_lookup:
            if not unavailability_warning_shown:
                _iplookup_wakeup_event.clear()
                if not _iplookup_queue and not gui_closed__event.is_set():
                    _iplookup_wakeup_event.wait(1.0)
                continue

            # When ip-api.com was previously unavailable, probe using a known IP to test if connectivity is restored.
            is_probe = True
            ip_addresses_to_lookup = [_IPAPI_PROBE_IP]

        try:
            response = session.post(
                'http://ip-api.com/batch',
                params={'fields': IPAPI_FIELDS},
                headers={'Content-Type': 'application/json'},
                json=ip_addresses_to_lookup,
                timeout=3,
            )
            response.raise_for_status()
        except requests.exceptions.ConnectionError, requests.exceptions.Timeout:
            # ip-api.com is unreachable (no response at all) — commonly a VPN, proxy, or firewall silently
            # blocking the connection. Retry a few times in case it is a transient blip; after too many
            # consecutive failures surface a one-time warning, then probe every 60s so the lookup can
            # recover automatically if the network issue (e.g. a VPN) is resolved later.
            if not is_probe:
                _iplookup_queue.requeue_front(ip_addresses_to_lookup)
            if unavailability_warning_shown:
                _wait_iplookup_event(60, ignore_wake=True)
                continue
            consecutive_failures += 1
            if consecutive_failures >= _IPAPI_MAX_CONSECUTIVE_FAILURES:
                unavailability_warning_shown = True
                _notify_ipapi_unavailable(
                    f'Could not reach ip-api.com after {consecutive_failures} consecutive attempts (a VPN, proxy, or firewall may be blocking the connection).',
                    tr(
                        'Could not reach ip-api.com after {count} consecutive attempts (a VPN, proxy, or firewall may be blocking the connection).',
                        count=consecutive_failures,
                    ),
                )
                _wait_iplookup_event(60, ignore_wake=True)
            else:
                _wait_iplookup_event(1)
            continue
        except requests.exceptions.HTTPError as e:
            if isinstance(e.response, requests.Response):
                if not is_probe:
                    _iplookup_queue.requeue_front(ip_addresses_to_lookup)
                # ip-api.com's free tier is HTTP-only. Some networks (notably VPNs/proxies) force our plain-HTTP
                # request onto HTTPS, so ip-api.com answers with a 301 redirect to its HTTPS URL. `requests`
                # follows that redirect and, per the HTTP spec, downgrades our POST to a GET — but the /batch
                # endpoint only accepts POST, so the redirected request comes back as 405 Method Not Allowed.
                # That 301-then-405 chain uniquely identifies this situation, so warn and wait for the condition
                # to clear (e.g. VPN disconnected) rather than permanently killing the thread.
                if e.response.status_code == HTTPStatus.METHOD_NOT_ALLOWED and any(redirect.status_code == HTTPStatus.MOVED_PERMANENTLY for redirect in e.response.history):
                    if not unavailability_warning_shown:
                        unavailability_warning_shown = True
                        _notify_ipapi_unavailable(
                            'Requests to ip-api.com are being redirected to HTTPS (commonly caused by a VPN or proxy), which the free ip-api.com service does not support.',
                            tr(
                                'Requests to ip-api.com are being redirected to HTTPS (commonly caused by a VPN or proxy), which the free ip-api.com service does not support.',
                            ),
                        )
                    _wait_iplookup_event(60, ignore_wake=True)
                    continue

                # Handle rate limiting.
                if e.response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                    requests_remaining = int(e.response.headers.get('X-Rl') or '0')
                    ttl_seconds = int(e.response.headers.get('X-Ttl') or str(_IPAPI_MAX_THROTTLE_TIME))
                    _wait_iplookup_event(ttl_seconds)
                    requests_remaining = _IPAPI_MAX_REQUESTS
                    ttl_seconds = _IPAPI_MAX_THROTTLE_TIME
                    continue

                # Transient server-side errors — wait and retry.
                if _is_http_server_error(e.response.status_code):
                    logger.warning('ip-api.com returned %s, retrying in 5 seconds...', e.response.status_code)
                    _wait_iplookup_event(5)
                    continue

            raise  # Re-raise unexpected HTTP errors (4xx, etc.)

        # A successful response means the network path to ip-api.com is working — reset the failure counter.
        if unavailability_warning_shown:
            unavailability_warning_shown = False
            logger.info('[ip-api.com] Connection to ip-api.com has been restored. IP geolocation lookups will resume.')
        consecutive_failures = 0

        if is_probe:
            continue

        requests_remaining = int(response.headers.get('X-Rl') or str(_IPAPI_MAX_REQUESTS - 1))
        ttl_seconds = int(response.headers.get('X-Ttl') or str(_IPAPI_MAX_THROTTLE_TIME))

        _apply_ipapi_batch_response(response.content)

        if requests_remaining <= 0:
            gui_closed__event.wait(max(ttl_seconds, 1))
            requests_remaining = _IPAPI_MAX_REQUESTS
            ttl_seconds = _IPAPI_MAX_THROTTLE_TIME
            continue

        gui_closed__event.wait(min(ttl_seconds / requests_remaining, 0.5))


def _run_player_future_core[T](
    *,
    worker: Callable[[str], T],
    should_submit: Callable[[Player], bool],
    apply_result: Callable[[Player, T], None],
    queue: ResolutionQueue,
    handle_exception: Callable[[str, Exception], bool] | None = None,
) -> None:
    """Run a background player task using one future per pending IP from the resolution queue."""
    is_pinger = worker is ping_player
    thread_name_prefix = 'Pinger' if is_pinger else 'Hostname'
    with ThreadPoolExecutor(max_workers=_PLAYER_CORE_MAX_WORKERS, thread_name_prefix=thread_name_prefix) as executor:
        futures: dict[Future[T], str] = {}  # Maps futures to their corresponding IP addresses
        in_flight_ip_addresses: set[str] = set()

        while not gui_closed__event.is_set():
            if ScriptControl.has_crashed():
                return

            while len(futures) < _PLAYER_CORE_MAX_WORKERS * 2:
                if gui_closed__event.is_set():
                    return

                target_ip = queue.get()
                if target_ip is None:
                    break

                if target_ip in in_flight_ip_addresses:
                    continue

                matched_player = PlayersRegistry.get_player_by_ip(target_ip)
                if matched_player is None or not should_submit(matched_player):
                    continue

                future = executor.submit(worker, target_ip)
                futures[future] = target_ip
                in_flight_ip_addresses.add(target_ip)

            if not futures:
                queue.wait(1.0)
                continue

            done, _ = wait(futures.keys(), timeout=0.1, return_when=FIRST_COMPLETED)
            any_applied = False

            for future in done:
                target_ip = futures.pop(future)
                in_flight_ip_addresses.discard(target_ip)

                try:
                    result = future.result()
                except Exception as e:
                    if handle_exception is not None and handle_exception(target_ip, e):
                        continue

                    raise

                matched_player = PlayersRegistry.get_player_by_ip(target_ip)
                if matched_player is None:
                    continue

                apply_result(matched_player, result)
                any_applied = True

            if any_applied:
                wake_rendering_core()


def hostname_core() -> None:
    """Resolve reverse DNS hostnames for players in the background."""

    def should_submit(player: Player) -> bool:
        return not player.reverse_dns.is_initialized

    def apply_result(player: Player, hostname: str) -> None:
        player.reverse_dns.hostname = hostname
        player.reverse_dns.is_initialized = True

    _run_player_future_core(
        worker=reverse_dns_lookup,
        should_submit=should_submit,
        apply_result=apply_result,
        queue=_hostname_queue,
    )


def pinger_core() -> None:
    """Fetch and parse ping data for players in the background."""
    exhausted_ip_addresses: dict[str, float] = {}  # Maps IP addresses to their retry-after timestamp

    def should_submit(player: Player) -> bool:
        if player.left_event.is_set() or player.ping.is_initialized:
            return False

        retry_after = exhausted_ip_addresses.get(player.ip)
        return retry_after is None or time.monotonic() >= retry_after

    def apply_result(player: Player, ping_result: PingResult) -> None:
        exhausted_ip_addresses.pop(player.ip, None)
        player.ping.apply_result(ping_result)
        SessionTracker.update_session_player_snapshot(player, metadata_only=True)

    def handle_exception(ip_address: str, exception: Exception) -> bool:
        if isinstance(exception, AllEndpointsExhaustedError):
            exhausted_ip_addresses[ip_address] = time.monotonic() + 30.0
            return True

        return False

    def check_exhausted_ip_addresses() -> None:
        if not exhausted_ip_addresses:
            return
        current_time = time.monotonic()
        retry_ip_addresses = [ip_address for ip_address, retry_at in exhausted_ip_addresses.items() if current_time >= retry_at]
        for ip_address in retry_ip_addresses:
            del exhausted_ip_addresses[ip_address]
            player = PlayersRegistry.get_player_by_ip(ip_address)
            if player is not None and not player.left_event.is_set() and not player.ping.is_initialized and _pinger_queue.put(ip_address):
                _pinger_wakeup_event.set()

    _pinger_queue.on_empty = check_exhausted_ip_addresses
    _run_player_future_core(
        worker=ping_player,
        should_submit=should_submit,
        apply_result=apply_result,
        queue=_pinger_queue,
        handle_exception=handle_exception,
    )


_LOOKY_REFRESH_INTERVAL = 60.0
_LOOKY_CORE_THREAD_NAME = 'looky_core'


def _clear_invalid_looky_api_key(attempted_key: str) -> None:
    """Clear *attempted_key* from in-memory `Settings` and `settings.json` when it is still the active key."""
    if Settings.looky_api_key != attempted_key:
        return
    Settings.looky_api_key = None
    try:
        Settings.rewrite_settings_file()
    except OSError:
        logger.exception('[Looky System] Failed to persist cleared invalid API key to settings.json')


def _wait_looky_cooldown(timeout: float, attempted_key: str) -> None:
    """Wait up to *timeout* seconds, waking early if the GUI closes or `Settings.looky_api_key` changes."""
    deadline = time.monotonic() + timeout
    while not gui_closed__event.is_set() and Settings.looky_api_key == attempted_key:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        if _looky_wakeup_event.wait(min(remaining, 0.5)):
            _looky_wakeup_event.clear()
            if Settings.looky_api_key != attempted_key:
                return


def looky_core() -> None:
    """Resolve player names via the Looky System API in the background.

    Sends batched requests of up to 32 IPs at a time.  Skips all work when no
    API key is configured.
    """
    _batch_size = 32
    _verified_api_key: str | None = None
    _failed_verification_api_key: str | None = None
    server_error_consecutive_failures = 0
    last_verification_error_key: str | None = None

    while not gui_closed__event.is_set():
        if ScriptControl.has_crashed():
            return

        if Settings.looky_api_key is None or not Settings.looky_api_key or not Settings.looky_enabled or not Settings.is_gta5_feature_set():
            if _verified_api_key is not None or _failed_verification_api_key is not None or last_verification_error_key is not None or LookyState.user_data is not None:
                _verified_api_key = None
                _failed_verification_api_key = None
                server_error_consecutive_failures = 0
                last_verification_error_key = None
                LookyState.reset()
            if not Settings.is_gta5_feature_set():
                return
            _looky_wakeup_event.wait(5)
            _looky_wakeup_event.clear()
            continue

        current_api_key = Settings.looky_api_key

        if current_api_key == _failed_verification_api_key:
            LookyState.reset()
            _wait_looky_cooldown(30, current_api_key)
            continue

        if _failed_verification_api_key is not None and current_api_key != _failed_verification_api_key:
            _failed_verification_api_key = None
            server_error_consecutive_failures = 0
            last_verification_error_key = None

        if current_api_key != _verified_api_key:
            try:
                response = verify_token(current_api_key)
                if Settings.looky_api_key != current_api_key:
                    continue
                LookyState.set(response, api_key=current_api_key)
                _verified_api_key = current_api_key
                _failed_verification_api_key = None
                if last_verification_error_key is not None:
                    logger.info('[Looky System] Token verification recovered.')
                    last_verification_error_key = None
                server_error_consecutive_failures = 0
                if LookyState.api_access:
                    wake_looky_core()
            except requests.HTTPError as e:
                status = e.response.status_code if e.response is not None else '?'
                reason = e.response.reason if e.response is not None else 'Unknown'
                LookyState.reset()

                if is_looky_auth_error(e):
                    logger.warning(LOOKY_LOG_API_KEY_INVALID, status, reason)
                    _verified_api_key = None
                    _failed_verification_api_key = current_api_key
                    server_error_consecutive_failures = 0
                    last_verification_error_key = None
                    _clear_invalid_looky_api_key(current_api_key)
                    continue
                if e.response is not None and e.response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                    wait_seconds = extract_rate_limit_wait_seconds(e) or 60
                    error_key = 'http-429'
                    if error_key != last_verification_error_key:
                        logger.warning('[Looky System] Rate limited during token verification; waiting %ss.', wait_seconds)
                        last_verification_error_key = error_key
                    _wait_looky_cooldown(wait_seconds, current_api_key)
                    continue
                server_error_consecutive_failures += 1
                cooldown_duration = min(30 * (2 ** (server_error_consecutive_failures - 1)), 300)
                error_key = f'http-{status}'
                if error_key != last_verification_error_key:
                    if e.response is not None and _is_http_server_error(e.response.status_code):
                        logger.warning(
                            '[Looky System] Server error during token verification (HTTP %s %s). Entering %ss cooldown.',
                            status,
                            reason,
                            cooldown_duration,
                        )
                    else:
                        logger.warning(LOOKY_LOG_VERIFICATION_HTTP_FAILED_TEMPLATE, status, reason)
                    last_verification_error_key = error_key
                _wait_looky_cooldown(cooldown_duration, current_api_key)
                continue
            except (requests.RequestException, ValidationError) as e:
                server_error_consecutive_failures += 1
                cooldown_duration = min(30 * (2 ** (server_error_consecutive_failures - 1)), 300)
                error_key = f'exc-{type(e).__name__}'
                if error_key != last_verification_error_key:
                    logger.warning('[Looky System] Token verification failed: %s. Entering %ss cooldown.', e, cooldown_duration)
                    last_verification_error_key = error_key
                LookyState.reset()
                _wait_looky_cooldown(cooldown_duration, current_api_key)
                continue

        if not LookyState.api_access:
            _wait_looky_cooldown(30, current_api_key)
            continue

        pending_ip_addresses: list[str] = []
        current_time = time.monotonic()
        while len(pending_ip_addresses) < _batch_size:
            target_ip = _looky_queue.get()
            if target_ip is None:
                break
            if is_third_party_server_ip(target_ip) or target_ip in pending_ip_addresses:
                continue
            targets = _collect_players_for_looky_ip(target_ip)
            if any(_needs_looky_fetch(target, current_time, is_connected=PlayersRegistry.is_player_connected(target)) for target in targets):
                pending_ip_addresses.append(target_ip)

        if not pending_ip_addresses:
            # Check if any connected, disconnected, or past-session snapshot players need lookup or refresh
            for player in PlayersRegistry.get_connected_players():
                if _needs_looky_fetch(player, current_time, is_connected=True) and player.ip not in pending_ip_addresses:
                    pending_ip_addresses.append(player.ip)
                    if len(pending_ip_addresses) >= _batch_size:
                        break

            if len(pending_ip_addresses) < _batch_size:
                for player in chain(PlayersRegistry.get_disconnected_players(), SessionTracker.get_all_snapshot_players()):
                    if _needs_looky_fetch(player, current_time, is_connected=False) and player.ip not in pending_ip_addresses:
                        pending_ip_addresses.append(player.ip)
                        if len(pending_ip_addresses) >= _batch_size:
                            break

        if not pending_ip_addresses:
            _looky_wakeup_event.wait(1)
            _looky_wakeup_event.clear()
            continue

        if gui_closed__event.is_set():
            return

        batch = pending_ip_addresses

        try:
            results = lookup_ip_batch(batch, current_api_key, Settings.looky_game_version.lower())
        except requests.HTTPError as e:
            if is_looky_auth_error(e):
                status = e.response.status_code if e.response is not None else '?'
                reason = e.response.reason if e.response is not None else 'Unknown'
                LookyState.reset()
                _verified_api_key = None
                _failed_verification_api_key = current_api_key
                server_error_consecutive_failures = 0
                last_verification_error_key = None
                logger.warning(LOOKY_LOG_API_KEY_INVALID, status, reason)
                _clear_invalid_looky_api_key(current_api_key)
                continue
            if e.response is not None and e.response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                _looky_queue.requeue_front(batch)
                wait_seconds = extract_rate_limit_wait_seconds(e) or 15
                logger.warning('[Looky System] Rate limited — waiting %s seconds', wait_seconds)
                gui_closed__event.wait(wait_seconds)
                continue
            if e.response is not None and _is_http_server_error(e.response.status_code):
                _looky_queue.requeue_front(batch)
                server_error_consecutive_failures += 1
                cooldown_duration = min(30 * (2 ** (server_error_consecutive_failures - 1)), 300)
                logger.warning('[Looky System] Server error for batch %s: %s. Entering %ss cooldown.', batch, e, cooldown_duration)
                gui_closed__event.wait(cooldown_duration)
                continue
            logger.debug('[Looky System] HTTP error for batch %s: %s', batch, e)
            for ip in batch:
                for target in _collect_players_for_looky_ip(ip):
                    target.looky_system.mark_fetched()
            _looky_wakeup_event.wait(1)
            _looky_wakeup_event.clear()
        except requests.RequestException as e:
            _looky_queue.requeue_front(batch)
            server_error_consecutive_failures += 1
            cooldown_duration = min(30 * (2 ** (server_error_consecutive_failures - 1)), 300)
            logger.warning('[Looky System] Request error for batch %s: %s. Entering %ss cooldown.', batch, e, cooldown_duration)
            gui_closed__event.wait(cooldown_duration)
            continue
        except ValidationError as e:
            logger.warning('[Looky System] Validation error for batch %s: %s', batch, e)
            for ip in batch:
                for target in _collect_players_for_looky_ip(ip):
                    target.looky_system.mark_fetched()
            _looky_wakeup_event.wait(1)
            _looky_wakeup_event.clear()
        else:
            db_by_username_cf = UserIPDatabases.get_known_username_dbs_cf()
            groups_updated = False
            matched_players_with_looky: list[tuple[Player, list[str]]] = []
            authoritative_casing_by_cf: dict[str, str] = {}
            for ip in batch:
                targets = _collect_players_for_looky_ip(ip)
                if not targets:
                    continue
                excluded_cfs = get_excluded_looky_usernames_cf(ip)
                ip_results = results.get(ip, [])
                recorded_correlation = False
                for target in targets:
                    was_initialized = target.looky_system.is_initialized
                    target.looky_system.apply_results(ip_results, excluded_cfs=excluded_cfs)
                    if was_initialized and not ip_results and not PlayersRegistry.is_player_connected(target):
                        with target.looky_system.lock:
                            target.looky_system.empty_retry_done = True
                    with target.looky_system.lock:
                        looky_usernames = list(target.looky_system.usernames)

                    for cf, canonical_name in target.get_authoritative_username_casing_map(looky_usernames=looky_usernames).items():
                        authoritative_casing_by_cf.setdefault(cf, canonical_name)

                    if not recorded_correlation and record_looky_db_correlation(looky_usernames, db_by_username_cf):
                        groups_updated = True
                    recorded_correlation = True

                    matched_players_with_looky.append((target, looky_usernames))
            casing_updated = sync_userip_username_casing(authoritative_casing_by_cf)
            if groups_updated or casing_updated:
                update_userip_databases()
            for matched_player, looky_usernames in matched_players_with_looky:
                if matched_player.userip is not None:
                    matched_player.userip = UserIPDatabases.resolve_userip_for_player(matched_player)
                matched_player.rebuild_usernames(looky_usernames=looky_usernames)
                if PlayersRegistry.get_player_by_ip(matched_player.ip) is matched_player:
                    SessionTracker.update_session_player_snapshot(matched_player, metadata_only=True)
            wake_rendering_core()
            server_error_consecutive_failures = 0
            gui_closed__event.wait(0.1)


def ensure_looky_core_running() -> None:
    """Start the `looky_core` thread if the GTA5 feature set is active and it is not already running."""
    if not Settings.is_gta5_feature_set():
        return
    for thread in enumerate_threads():
        if thread.name == _LOOKY_CORE_THREAD_NAME and thread.is_alive():
            return
    Thread(target=looky_core, name=_LOOKY_CORE_THREAD_NAME, daemon=True).start()
