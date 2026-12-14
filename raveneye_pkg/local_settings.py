"""Read local preferences without loading the interactive runtime."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

from .constants import CONFIG_FILE, DEFAULT_CONFIG


def effective_uid() -> int | None:
    """For display only. Launcher names and environment variables are not identities."""
    try:
        return os.geteuid()
    except (AttributeError, OSError, NotImplementedError):
        return None


def read_settings(path: Path = Path(CONFIG_FILE)) -> dict:
    """Only a missing settings file selects the defaults automatically."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return {}
    if not stat.S_ISREG(mode):
        raise ValueError("Invalid settings file")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    return data


def diagnostic_database_path(config: dict | None = None) -> Path:
    settings = read_settings() if config is None else config
    raw = settings.get("database_path", DEFAULT_CONFIG["database_path"])
    if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
        raise ValueError("Invalid database path")
    path = Path(raw).expanduser()
    return path if path.is_absolute() else Path.cwd() / path
