"""Paths shared by startup and diagnostics, usable without optional packages."""
from __future__ import annotations

import os
from pathlib import Path

from raveneye.core import json_safety
from raveneye.core.private_files import private_open
from .constants import CONFIG_FILE, DEFAULT_CONFIG

SQLITE_SUFFIXES = ("", "-wal", "-shm", "-journal")
LOG_BACKUPS = 3


class InvalidHome(OSError):
    """The selected location needs a home directory that cannot be trusted."""

    message = "Cannot locate this profile. HOME must be an absolute path."

    def __init__(self) -> None:
        super().__init__(self.message)


class InvalidStoragePath(ValueError):
    """Keep the language hint for the warning without accepting a damaged profile."""

    def __init__(self, language: object) -> None:
        super().__init__("Invalid storage path")
        self.language = language.strip() if isinstance(language, str) else None


class StorageConflict(ValueError):
    """Two local writers would use the same file or a file as a directory."""

    message = "Choose separate paths for settings, .env, the database and logs, including their auxiliary files."

    def __init__(self) -> None:
        super().__init__(self.message)


def effective_uid() -> int | None:
    """For display only. Launcher names and environment variables are not identities."""
    try:
        return os.geteuid()
    except (AttributeError, OSError, NotImplementedError):
        return None


def installed() -> bool:
    """Source checkouts retain project-local files. The installer leaves a marker."""
    base = Path(__file__).resolve().parents[1]
    packaged = base.name in {"site-packages", "dist-packages"} or (base / ".raveneye-install").is_file()
    return packaged and os.environ.get("RAVENEYE_PORTABLE") != "1"


def home_directory() -> Path:
    """Use the account directory only when HOME is absent. An empty HOME
    expands to / on POSIX and a relative one depends on the launch directory.
    """
    raw = os.environ.get("HOME")
    try:
        home = Path.home() if raw is None else Path(raw)
    except (OSError, RuntimeError):
        raise InvalidHome from None
    if not home.is_absolute():
        raise InvalidHome
    return home


def expand_local_path(value: str | Path) -> Path:
    """Expand the current user's tilde only against an absolute home directory."""
    path = Path(value)
    if path.parts and path.parts[0] == "~":
        return home_directory().joinpath(*path.parts[1:])
    return path.expanduser()


def _base(kind: str) -> Path:
    fallback = {"CONFIG": ".config", "DATA": ".local/share", "STATE": ".local/state"}
    root = Path(os.environ.get(f"XDG_{kind}_HOME", ""))
    if not root.is_absolute():
        root = home_directory() / fallback[kind]
    return root / "raveneye"


def settings_path(filename: str = CONFIG_FILE) -> Path:
    return (_base("CONFIG") if installed() else Path.cwd()) / filename


def settings_allow_update(info: os.stat_result | None) -> bool:
    """Replacing by name only needs directory access. Respect the owner's file mode too."""
    return info is None or (info.st_mode & 0o600) == 0o600


def read_settings(path: Path | None = None) -> dict:
    """Only a missing settings file selects the defaults automatically."""
    try:
        with private_open(path or settings_path(), "rb") as stream:
            data = json_safety.loads(stream.read().decode("utf-8"))
    except FileNotFoundError:
        # Version 6 profiles without a language field retain Portuguese.
        return {"language": "en"}
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    # Only the live process can specify the file it has actually opened.
    data.pop("_active_log_path", None)
    for key in ("database_path", "log_file"):
        if key not in data or (key == "log_file" and data[key] == ""):
            continue
        if not isinstance(data[key], str) or "\0" in data[key] or not data[key].strip():
            raise InvalidStoragePath(data.get("language"))
    return data


def diagnostic_database_path(config: dict | None = None) -> Path:
    settings = read_settings() if config is None else config
    raw = settings.get("database_path", DEFAULT_CONFIG["database_path"])
    if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
        raise ValueError("Invalid database path")
    path = expand_local_path(raw)
    if path.is_absolute():
        return path
    if installed():
        return _base("DATA") / (path.name if raw == DEFAULT_CONFIG["database_path"] else path)
    return Path.cwd() / path


def log_path(config: dict) -> Path | None:
    raw = config.get("log_file", DEFAULT_CONFIG["log_file"])
    if raw == "":
        return None
    if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
        raise ValueError("Invalid log path")
    path = expand_local_path(raw)
    return _base("STATE") / path if installed() and not path.is_absolute() else path


def report_directory() -> Path:
    return (_base("DATA") if installed() else Path(".")) / "reports"


def check_storage_paths(config: dict, *, log_file: str | None = None) -> None:
    """Check names before creating anything. Ownership and link checks still
    apply independently at each open. Never use resolved names for writes.
    """
    settings = settings_path().resolve()
    database = diagnostic_database_path(config)
    database_files = [Path(str(database) + suffix).resolve() for suffix in SQLITE_SUFFIXES]

    def overlaps(path: Path, other: Path) -> bool:
        return path == other or path in other.parents or other in path.parents

    if database.name.casefold() == ".env" or any(overlaps(settings, path) for path in database_files):
        raise StorageConflict

    # A temporary CLI override must not become a saved preference. Protect
    # both the active log and the one selected for the next startup.
    if log_file is None:
        logs = {log_path(config)}
        if config.get("_active_log_path"):
            logs.add(Path(config["_active_log_path"]))
    else:
        logs = {Path(log_file)} if log_file else set()
    for log in logs:
        if log is None:
            continue
        if log.name.casefold() == ".env":
            raise StorageConflict
        for n in range(LOG_BACKUPS + 1):
            path = (Path(f"{log}.{n}") if n else log).resolve()
            if any(overlaps(path, other) for other in (settings, *database_files)):
                raise StorageConflict
