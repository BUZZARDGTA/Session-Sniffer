"""Module for defining constants that don't require imports or functions, using only pure Python."""

MIN_PORT: int = 1
MAX_PORT: int = 65535
WEBSERVER_DEFAULT_HOST: str = '0.0.0.0'  # noqa: S104
WEBSERVER_DEFAULT_PORT: int = 80
TITLE: str = 'Session Sniffer'
WEBSITE_URL: str = 'https://sessionsniffer.com'
DISCORD_INVITE_URL: str = 'https://discord.gg/hMZ7MsPX7G'
LOOKY_BASE_HOST: str = 'https://looky-gta.cc'
LOOKY_API_KEY_CHAR_PATTERN: str = r'[A-Za-z0-9._\-]'
GITHUB_REPO_URL: str = 'https://github.com/BUZZARDGTA/Session-Sniffer'
GITHUB_ISSUES_URL: str = 'https://github.com/BUZZARDGTA/Session-Sniffer/issues'
GITHUB_RELEASES_URL: str = 'https://github.com/BUZZARDGTA/Session-Sniffer/releases'
GITHUB_VERSIONS_URL: str = 'https://api.github.com/repos/BUZZARDGTA/Session-Sniffer/contents/release_versions.json?ref=version'
GITHUB_WIKI_URL: str = 'https://github.com/BUZZARDGTA/Session-Sniffer/wiki'
GITHUB_WIKI_TIPS_URL: str = 'https://github.com/BUZZARDGTA/Session-Sniffer/wiki/Tips-and-Tricks'
GITHUB_LICENSE_URL: str = 'https://github.com/BUZZARDGTA/Session-Sniffer/blob/main/COPYING'

# Port numbers used by protocol-specific capture filters.
SSDPP_PORT: int = 1900
RAKNET_PORT: int = 19132
UAUDP_PORT: int = 4569
CLASSICSTUN_PORT: int = 3478
LLMNR_PORT: int = 5355

# Setting names for all capture filter block settings (payload + port).
CAPTURE_FILTER_BLOCK_SETTINGS: tuple[str, ...] = (
    'CAPTURE_FILTER_BLOCK_RTCP',
    'CAPTURE_FILTER_BLOCK_DTLS',
    'CAPTURE_FILTER_BLOCK_SSDP',
    'CAPTURE_FILTER_BLOCK_RAKNET',
    'CAPTURE_FILTER_BLOCK_UAUDP',
    'CAPTURE_FILTER_BLOCK_CLASSICSTUN',
    'CAPTURE_FILTER_BLOCK_LLMNR',
)

# Maximum duration in seconds for suspend rules and actions.
MAX_SUSPEND_DURATION_SECONDS: int = 3600

# Default display color for detected server table rows.
DEFAULT_DETECTED_SERVER_COLOR: str = 'purple'

# Christmas snowfall display modes for the main window top bar.
CHRISTMAS_SNOWFALL_MODES: tuple[str, ...] = (
    'Auto (December)',
    'Always On',
    'Disabled',
)
DEFAULT_CHRISTMAS_SNOWFALL_MODE: str = 'Auto (December)'

# UserIP database backup frequencies.
USERIP_BACKUP_FREQUENCIES: tuple[str, ...] = (
    'Disabled',
    'Every 6 Hours',
    'Daily',
    'Weekly',
)

# Player High Rate Monitor spike alert option tuples.
SPIKE_SOUND_MODES: tuple[str, ...] = (
    'Once on Spike',
    'Repeating',
    'Start & End',
    'Repeating + End',
    'Adaptive Geiger',
)
SPIKE_SOUND_PRESETS: tuple[str, ...] = (
    'Ding',
    'Radar Ping',
    'Double Beep',
    'Geiger Click',
    'Siren Pulse',
)
SPIKE_TRIGGER_METRICS: tuple[str, ...] = (
    'Either (PPS or BPS)',
    'Follow Monitor',
    'Both (PPS and BPS)',
    'PPS Only',
    'BPS Only',
)
