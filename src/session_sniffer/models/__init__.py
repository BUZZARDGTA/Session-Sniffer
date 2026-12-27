"""Pydantic models for API response validation.

This module contains pydantic models for validating JSON responses from various APIs:
- Check-Host API (distributed ping diagnostics)
- GitHub Versions API (version checking)
- GitHub Release API (GeoLite2 database updates)
- IP-API batch lookup (IP geolocation)
"""

lazy from .check_host import CheckHostPingRequestResponse, CheckHostPingResultResponse
lazy from .discord_rpc import (
    DiscordActivity,
    DiscordActivityArgs,
    DiscordActivityButton,
    DiscordActivityTimestamps,
    DiscordClosePayload,
    DiscordCommandPayload,
    DiscordHandshakePayload,
    DiscordResponsePayload,
)
lazy from .github_release import GithubReleaseResponse
lazy from .github_versions import GithubVersionsResponse, VersionInfo
lazy from .gui_state import GUIState
lazy from .ip_api import IPAPI_FIELDS, IPAPI_ITEM_ADAPTER, IPAPI_RAW_LIST_ADAPTER, IpApiFailResponse, IpApiLookupItem, IpApiResponse
lazy from .sessions_log import SessionLogFile

__all__ = [
    'IPAPI_FIELDS',
    'IPAPI_ITEM_ADAPTER',
    'IPAPI_RAW_LIST_ADAPTER',
    'CheckHostPingRequestResponse',
    'CheckHostPingResultResponse',
    'DiscordActivity',
    'DiscordActivityArgs',
    'DiscordActivityButton',
    'DiscordActivityTimestamps',
    'DiscordClosePayload',
    'DiscordCommandPayload',
    'DiscordHandshakePayload',
    'DiscordResponsePayload',
    'GUIState',
    'GithubReleaseResponse',
    'GithubVersionsResponse',
    'IpApiFailResponse',
    'IpApiLookupItem',
    'IpApiResponse',
    'SessionLogFile',
    'VersionInfo',
]
