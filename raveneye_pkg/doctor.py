from __future__ import annotations

"""Local health checks for the complete RavenEye runtime. No network access."""
import importlib.util
import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

from raveneye.core.private_files import check_destination, log_files
from .constants import TOOL_VERSION
from .local_settings import (
    LOG_BACKUPS, SQLITE_SUFFIXES, InvalidHome, StorageConflict, check_storage_paths, diagnostic_database_path,
    effective_uid, expand_local_path, home_directory, installed, log_path, read_settings, report_directory,
    settings_allow_update, settings_path,
)
from raveneye.core.browser import (
    DRIVER_FAILED, DRIVER_UNAVAILABLE, INVALID_BROWSER_PATH, PAGE_FAILED,
    chromium_runtime_smoke, system_chromium_executable,
)


# Import names are mapped explicitly to distribution names because PyPI and
# Python often spell a package differently (Pillow/PIL, PyYAML/yaml,
# beautifulsoup4/bs4). The dependency manifest tests require every runtime
# dependency in pyproject.toml to appear here and in installer/install.sh.
RUNTIME_IMPORTS_BY_DISTRIBUTION: dict[str, tuple[str, ...]] = {
    "requests": ("requests",),
    "pysocks": ("socks",),
    "aiohttp": ("aiohttp",),
    "httpx": ("httpx",),
    "pydantic": ("pydantic",),
    "pydantic-settings": ("pydantic_settings",),
    "pyyaml": ("yaml",),
    "rich": ("rich",),
    "colorama": ("colorama",),
    "click": ("click",),
    "beautifulsoup4": ("bs4",),
    "lxml": ("lxml",),
    "playwright": ("playwright",),
    "python-dotenv": ("dotenv",),
    "dnspython": ("dns",),
    "python-whois": ("whois",),
    "tqdm": ("tqdm",),
    "reportlab": ("reportlab",),
    "pillow": ("PIL",),
    "shodan": ("shodan",),
    "asyncssh": ("asyncssh",),
    "aioftp": ("aioftp",),
    "aiosmtplib": ("aiosmtplib",),
    "motor": ("motor",),
    "asyncpg": ("asyncpg",),
    "aiomysql": ("aiomysql",),
    "smbprotocol": ("smbprotocol",),
    "uvloop": ("uvloop",),  # Linux only, matching pyproject's marker.
}
REQUIRED_DEPENDENCIES = tuple(
    module
    for distribution, modules in RUNTIME_IMPORTS_BY_DISTRIBUTION.items()
    if distribution != "uvloop"
    for module in modules
)
REQUIRED_PLAYWRIGHT_BROWSERS: tuple[str, ...] = ()
OPTIONAL_PLAYWRIGHT_BROWSERS = ("chromium",)


def _termux() -> bool:
    return "com.termux" in os.environ.get("PREFIX", "")


def runtime_dependencies() -> tuple[str, ...]:
    """Keep the platform-specific import list identical in startup and doctor."""
    if sys.platform == "linux" and not _termux():
        return (*REQUIRED_DEPENDENCIES, "uvloop")
    return REQUIRED_DEPENDENCIES


def _available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _browser_locations() -> list[Path]:
    """Return installer and standard Playwright cache locations."""
    configured = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    locations = []
    if configured:
        try:
            locations.append(expand_local_path(configured))
        except (OSError, RuntimeError):
            pass
    package_root = Path(__file__).resolve().parents[1]
    locations.append(package_root / ".playwright-browsers")
    try:
        locations.append(home_directory() / ".cache" / "ms-playwright")
    except InvalidHome:
        pass
    return list(dict.fromkeys(locations))


def _playwright_browser_executables() -> dict[str, Path]:
    """Ask the installed Playwright version for its exact browser binaries.

    Directory names alone are not evidence of an installed browser: an
    interrupted download can leave an empty ``chromium-*`` directory behind.
    Playwright's public ``executable_path`` property resolves the version and
    cache location used by the current runtime.
    """
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:
            return {
                engine: Path(getattr(playwright, engine).executable_path)
                for engine in ("chromium", "firefox", "webkit")
            }
    except Exception:
        # Doctor is also a bootstrap diagnostic. A broken/missing driver should
        # be reported as unavailable capability rather than crash the CLI.
        return {}


def _is_browser_executable(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        return path.is_file() and (os.name == "nt" or os.access(path, os.X_OK))
    except OSError:
        return False


def _browser_inventory() -> dict[str, bool]:
    executables = _playwright_browser_executables()
    return {
        engine: _is_browser_executable(executables.get(engine))
        for engine in ("chromium", "firefox", "webkit")
    }


def _access(path: Path, mode: int) -> bool:
    """Estimate file access for this process. Never use this to authorize actions."""
    if os.access in os.supports_effective_ids:
        return os.access(path, mode, effective_ids=True)
    return os.access(path, mode)


def _settings_ready() -> bool:
    """Estimate whether the personal settings can be saved without creating any files."""
    try:
        path = settings_path()
        info = check_destination(path)
        if info is not None and (
            not settings_allow_update(info) or not _access(path, os.R_OK | os.W_OK)
        ):
            return False
        parent = path.parent
        while parent != parent.parent:
            try:
                parent.stat()
                break
            except FileNotFoundError:
                parent = parent.parent
        return parent.is_dir() and _access(parent, os.W_OK | os.X_OK)
    except (OSError, ValueError, RuntimeError):
        return False


def _cwd_writable() -> bool:
    # On macOS even getcwd() can fail without search permission.
    try:
        return _access(Path.cwd(), os.W_OK | os.X_OK)
    except OSError:
        return False


def _rotation_status(config: dict) -> tuple[bool, bool | None]:
    """Check the backup slots and report exposure independently of writability."""
    try:
        path = log_path(config)
        if path is None:
            return True, None
        files = log_files(path, LOG_BACKUPS)
        present = [name for name, info in files.items() if info is not None]
        exposed = [name for name in present if files[name].st_mode & 0o077]
        ready = all(_access(name, os.R_OK) for name in exposed if name != path)
        return ready, not exposed if present else None
    except (OSError, ValueError, RuntimeError):
        return False, None


def _log_status(config: dict) -> bool | None:
    """Rotation needs directory access as well as write access to the log."""
    try:
        path = log_path(config)
        if path is None:
            return None
        info = check_destination(path)
        parent = path.parent
        if installed():
            while parent != parent.parent and not parent.exists():
                parent = parent.parent
        if not parent.is_dir() or not _access(parent, os.W_OK | os.X_OK):
            return False
        return info is None or _access(path, os.W_OK)
    except (OSError, ValueError, RuntimeError):
        return False


def _database_status(config: dict | None) -> tuple[bool, bool, bool | None]:
    """Estimate directory and file access without creating either of them."""
    try:
        path = diagnostic_database_path(config)
        parent = path.parent
        while True:
            try:
                parent.stat()
                break
            except FileNotFoundError:
                if parent.is_symlink() or parent == parent.parent:
                    return False, False, None
                parent = parent.parent
        writable = parent.is_dir() and _access(parent, os.W_OK | os.X_OK)
        # Keep doctor available on systems without the optional sqlite3 module.
        entries = {suffix: check_destination(Path(str(path) + suffix))
                   for suffix in SQLITE_SUFFIXES}
        ready = not any(entries.values()) or (
            entries[""] is not None and all(
                _access(Path(str(path) + suffix), os.R_OK | os.W_OK)
                for suffix, info in entries.items() if info is not None
            )
        )
        modes = [info.st_mode for info in entries.values() if info is not None]
        private = not any(mode & 0o077 for mode in modes) if modes else None
        return writable, writable and ready, private
    except (OSError, ValueError, RuntimeError):
        return False, False, None


def run_doctor(config: dict[str, Any] | None = None) -> dict[str, Any]:
    invalid_home = False
    try:
        cfg = read_settings() if config is None else config
    except InvalidHome:
        cfg = {}
        settings_ok = False
        invalid_home = True
    except (OSError, ValueError, RecursionError):
        cfg = {}
        settings_ok = False
    else:
        settings_ok = config is None or not config.get("_config_unreadable")
    parent_writable, database_ready, database_private = (
        _database_status(cfg) if settings_ok else (False, False, None)
    )
    log_ready = _log_status(cfg) if settings_ok else False
    conflict = None
    log_private = None
    if settings_ok and log_ready is not None:
        rotation_ready, log_private = _rotation_status(cfg)
        log_ready = log_ready and rotation_ready
    if settings_ok:
        try:
            check_storage_paths(cfg)
        except InvalidHome:
            invalid_home = True
        except StorageConflict:
            conflict = True
            database_ready = False
            if log_ready is not None:
                log_ready = False
        except (OSError, ValueError, RuntimeError):
            # The individual path checks above identify unavailable locations.
            pass
        else:
            conflict = False
        try:
            report_directory()
        except InvalidHome:
            invalid_home = True
    dependencies = {name: _available(name) for name in runtime_dependencies()}
    browsers = _browser_inventory()
    headless_configured = (cfg.get("headless_rendering") is True) or (
        os.environ.get("RAVENEYE_HEADLESS_RENDERING", "").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    try:
        system_chromium = system_chromium_executable()
    except (OSError, RuntimeError, ValueError):
        system_chromium = None
        headless_available, headless_diagnostic = False, INVALID_BROWSER_PATH
    else:
        if system_chromium:
            browsers["chromium"] = True
        headless_available, headless_diagnostic = chromium_runtime_smoke()
    checks: dict[str, Any] = {
        "python": {
            "version": platform.python_version(),
            "supported": (3, 11) <= sys.version_info[:2] < (3, 15),
        },
        "environment": {
            "effective_uid": effective_uid(),
            "termux": bool(os.environ.get("TERMUX_VERSION") or _termux()),
            "venv": bool(os.environ.get("VIRTUAL_ENV")),
            "executable": sys.executable,
        },
        "runtime_dependencies": dependencies,
        "playwright_browsers": browsers,
        "required_playwright_browsers": list(REQUIRED_PLAYWRIGHT_BROWSERS),
        "optional_playwright_browsers": list(OPTIONAL_PLAYWRIGHT_BROWSERS),
        "headless_rendering": {
            "configured": headless_configured,
            "available": headless_available,
            "optional": True,
            "diagnostic": headless_diagnostic,
        },
        "system_chromium": system_chromium,
        "filesystem": {
            "cwd_writable": _cwd_writable(),
            "settings_readable": settings_ok,
            "settings_path_ready": settings_ok and _settings_ready(),
            "invalid_home": invalid_home,
            "storage_paths_conflict": conflict,
            "log_files_private": log_private,
            "log_path_ready": log_ready,
            "database_parent_writable": parent_writable,
            "database_path_ready": database_ready,
            "database_files_private": database_private,
            "browser_locations": [str(path) for path in _browser_locations()],
        },
        "tools": {"python3": shutil.which("python3"), "git": shutil.which("git"), "nmap": shutil.which("nmap")},
    }
    checks["ok"] = (
        checks["python"]["supported"]
        and all(dependencies.values())
        and all(browsers.get(engine, False) for engine in REQUIRED_PLAYWRIGHT_BROWSERS)
        and (headless_available or not headless_configured)
        and checks["filesystem"]["cwd_writable"]
        and checks["filesystem"]["settings_path_ready"]
        and not invalid_home
        and conflict is False
        and log_private is not False
        and log_ready is not False
        and database_ready
        and database_private is not False
    )
    return checks


def browser_diagnostic(available: bool, detail: str, language: str) -> str:
    """Only display fixed messages, including for results from older drivers."""
    from raveneye_pkg.i18n import translate

    if available:
        key = "Chromium rendered the local test page."
    elif detail in (DRIVER_UNAVAILABLE, DRIVER_FAILED, INVALID_BROWSER_PATH):
        key = detail
    else:
        key = PAGE_FAILED
    return translate(language, key)


def render_doctor(result: dict[str, Any], language: str | None = None) -> str:
    from raveneye_pkg.i18n import current_language, translate

    # Standalone renderers historically used Portuguese without a profile.
    language = current_language(language, fallback="pt")

    def t(key: str, **fields) -> str:
        return translate(language, key).format(**fields)

    env = result["environment"]
    python = result["python"]
    lines = [
        f"RavenEye v{TOOL_VERSION} — Doctor", "=" * 32,
        t("Status: {status}", status="OK" if result["ok"] else t("INCOMPLETE")),
        f"Python: {python['version']} ({'OK' if python['supported'] else t('incompatible')})",
        t("Environment: {platform} | {mode}", platform="Termux" if env["termux"] else "Unix",
          mode="venv" if env["venv"] else t("system")),
    ]
    if "effective_uid" in env:
        uid = env["effective_uid"]
        lines.append(t("Effective UID: {uid}", uid=uid if uid is not None else t("Unknown")))
    missing = [name for name, present in result["runtime_dependencies"].items() if not present]
    lines.append(t("Missing dependencies: {names}", names=", ".join(missing)) if missing else t("Runtime dependencies: OK"))
    lines.append("Playwright: " + ", ".join(
        f"{name}={'OK' if present else t('MISSING')}" for name, present in result["playwright_browsers"].items()
    ))
    if result.get("system_chromium"):
        lines.append(t("System Chromium: {path}", path=result["system_chromium"]))
    headless = result.get("headless_rendering", {})
    if headless.get("available"):
        lines.append(browser_diagnostic(True, "", language))
    elif headless.get("configured"):
        lines.append(t("Chromium headless: NOT STARTED, but required by configuration"))
        if headless.get("diagnostic"):
            detail = browser_diagnostic(False, headless["diagnostic"], language)
            lines.append(t("Headless diagnostic: {diagnostic}", diagnostic=detail))
    else:
        lines.append(t("Chromium headless: optional and unavailable; static crawler remains available"))
    fs = result["filesystem"]
    lines.append(t("Current directory writable: {status}", status="OK" if fs["cwd_writable"] else t("NO")))
    if fs.get("invalid_home"):
        lines.append(t(InvalidHome.message))
    if fs.get("settings_readable") is False:
        lines.append(t("Cannot read settings. File paths could not be verified."))
    else:
        if fs.get("settings_path_ready") is False:
            lines.append(t("Cannot save settings at this location."))
        if fs.get("storage_paths_conflict"):
            lines.append(t(StorageConflict.message))
        if fs.get("log_files_private") is False:
            lines.append(t("The log or its backups allow access by the group or other users."))
        if "log_path_ready" in fs:
            ready = fs["log_path_ready"]
            status = t("off") if ready is None else ("OK" if ready else t("NO"))
            lines.append(t("Log path ready: {status}", status=status))
        lines.append(t("Database parent writable: {status}", status="OK" if fs["database_parent_writable"] else t("NO")))
        if "database_path_ready" in fs:
            lines.append(t("Database path ready: {status}", status="OK" if fs["database_path_ready"] else t("NO")))
        if fs.get("database_files_private") is False:
            lines.append(t("SQLite file permissions allow access by the group or other users."))
    lines.append(t("Browser cache: {paths}", paths=", ".join(fs["browser_locations"])))
    return "\n".join(lines)
