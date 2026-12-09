"""Module for defining and managing constants that require a local function to be executed first."""

import tomllib
from pathlib import Path
from typing import Any

from packaging.version import Version

from session_sniffer.constants._build_info import RELEASE_TAG
from session_sniffer.utils import format_project_version, get_app_dir, get_working_directory_to_script_location, resource_path

SCRIPT_DIR: Path = get_working_directory_to_script_location()

RESOURCES_DIR_PATH: Path = resource_path(Path('resources'))
IMAGES_DIR_PATH: Path = RESOURCES_DIR_PATH / 'images'
CHRISTMAS_SNOWFALL_GIF_PATH: Path = IMAGES_DIR_PATH / 'pure-css-snow-animation.gif'
BUILTIN_SCRIPTS_DIR_PATH: Path = resource_path(Path('scripts'))
TTS_DIR_PATH: Path = RESOURCES_DIR_PATH / 'tts'


PYPROJECT_DATA: dict[str, Any] = tomllib.loads(resource_path(Path('pyproject.toml')).read_text(encoding='utf-8'))
CURRENT_VERSION: Version = Version(str(RELEASE_TAG)) if str(RELEASE_TAG) != '-' else Version(PYPROJECT_DATA['project']['version'])
VERSION: str = format_project_version(CURRENT_VERSION)


APP_DIR_LOCAL: Path = get_app_dir(scope='local')
APP_DIR_ROAMING: Path = get_app_dir(scope='roaming')

# Local (machine-specific): logs and large databases
LOGGING_DIR_PATH: Path = APP_DIR_LOCAL / 'Logging'
DETECTION_LOGGING_PATH: Path = LOGGING_DIR_PATH / 'Detection_Logging.csv'
PROTECTION_LOGGING_PATH: Path = LOGGING_DIR_PATH / 'Protection_Logging.csv'
USERIP_LOGGING_PATH: Path = LOGGING_DIR_PATH / 'UserIP_Logging.csv'
SESSIONS_LOGGING_DIR_PATH: Path = LOGGING_DIR_PATH / 'Sessions'

DEBUG_DIR_PATH: Path = APP_DIR_LOCAL / 'Debug'
DEBUG_LOG_PATH: Path = DEBUG_DIR_PATH / 'debug.log'
CRASH_LOG_PATH: Path = DEBUG_DIR_PATH / 'crash.log'

GEOLITE2_DATABASES_DIR_PATH: Path = APP_DIR_LOCAL / 'GeoLite2 Databases'
GUI_STATE_PATH: Path = APP_DIR_LOCAL / 'gui_state.json'
THEME_CACHE_DIR_PATH: Path = APP_DIR_LOCAL / 'Theme Cache'

# Roaming (syncable): settings, user databases, user scripts
COMBO_RULES_PATH: Path = APP_DIR_ROAMING / 'combo_rules.json'
DETECTIONS_JSON_PATH: Path = APP_DIR_ROAMING / 'detections.json'
SETTINGS_PATH: Path = APP_DIR_ROAMING / 'settings.json'
THEMES_PATH: Path = APP_DIR_ROAMING / 'themes.json'
USERIP_DATABASES_DIR_PATH: Path = APP_DIR_ROAMING / 'UserIP Databases'
USERIP_DATABASES_BACKUP_DIR_PATH: Path = APP_DIR_ROAMING / 'UserIP Databases Backups'
USERIP_GROUPS_PATH: Path = APP_DIR_ROAMING / 'userip_groups.json'
USER_SCRIPTS_DIR_PATH: Path = APP_DIR_ROAMING / 'scripts'
