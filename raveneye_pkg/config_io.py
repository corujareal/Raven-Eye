from __future__ import annotations

"""Carregamento e persistencia da configuracao (raven_eye_config.json)."""


import base64
import json
import os
import re
import tempfile
from contextlib import suppress
import sys
from pathlib import Path
from raveneye_pkg.terminal import Fore, Style
from raveneye_pkg import state
from raveneye_pkg.i18n import current_language, normalize_language, translate
from raveneye.core.private_files import check_destination, file_version, prepare_parent, private_open
from raveneye_pkg.local_settings import (
    InvalidHome, InvalidStoragePath, StorageConflict, check_storage_paths, installed, read_settings,
    settings_allow_update, settings_path,
)
from raveneye_pkg.constants import CONFIG_FILE, DEFAULT_CONFIG


_API_KEY_SPECS = {
    "shodan": ("shodan_api_key", "_shodan_decoded", "SHODAN_API_KEY"),
    "virustotal": ("virustotal_api_key", "_vt_decoded", "VIRUSTOTAL_API_KEY"),
    "google_cse": ("google_cse_api_key", "_google_cse_decoded", "GOOGLE_CSE_API_KEY"),
    "censys": ("censys_api_key", "_censys_decoded", "CENSYS_API_KEY"),
    "netlas": ("netlas_api_key", "_netlas_decoded", "NETLAS_API_KEY"),
    "leakix": ("leakix_api_key", "_leakix_decoded", "LEAKIX_API_KEY"),
}
_ENVIRONMENT_LOADED = False


def load_environment(*, force: bool = False) -> None:
    """Load the nearest project/user ``.env`` without replacing exported vars."""
    global _ENVIRONMENT_LOADED
    if _ENVIRONMENT_LOADED and not force:
        return
    try:
        from dotenv import load_dotenv
    except ImportError:
        # Doctor reports an incomplete full runtime; explicitly exported
        # environment variables remain usable while that is repaired.
        _ENVIRONMENT_LOADED = True
        return
    directory = settings_path().parent
    for parent in ((directory,) if installed() else (directory, *directory.parents)):
        candidate = parent / ".env"
        if candidate.is_file() and not candidate.is_symlink():
            try:
                check_destination(candidate, writing=False)
            except OSError:
                continue
            load_dotenv(candidate, override=False)
            break
    _ENVIRONMENT_LOADED = True


def _decode_secret(raw: str) -> str:
    if not raw:
        return ""
    try:
        return base64.b64decode(raw, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        # Backward compatibility for configuration files that stored a key in
        # plain text before the current obfuscation format.
        return raw


def get_api_key(provider: str) -> str:
    """Return the active key, preferring an explicitly supplied environment value."""
    load_environment()
    try:
        _field, decoded_field, global_name = _API_KEY_SPECS[provider]
    except KeyError as exc:
        raise ValueError(f"Unknown API provider: {provider}") from exc
    env_key = os.environ.get(global_name, "").strip()
    if env_key:
        return env_key
    return str(state.config.get(decoded_field, "") or getattr(state, global_name, "") or "").strip()


def get_google_cse_id() -> str:
    """Return the Custom Search Engine ID with the same env-first policy."""
    load_environment()
    return os.environ.get("GOOGLE_CSE_ID", "").strip() or str(
        state.config.get("google_cse_id", "") or ""
    ).strip()


def set_api_key(provider: str, value: str) -> None:
    """Update the live and decoded config value used by API integrations."""
    try:
        _field, decoded_field, global_name = _API_KEY_SPECS[provider]
    except KeyError as exc:
        raise ValueError(f"Unknown API provider: {provider}") from exc
    key = str(value or "").strip()
    setattr(state, global_name, key)
    state.config[decoded_field] = key


def _safe_domain_filename(raw: str) -> str:
    """Sanitiza domínio/URL para uso seguro em nomes de arquivo.

    Aceita tanto 'exemplo.com' quanto 'https://exemplo.com/path'.
    Remove protocolo, path e caracteres inválidos.
    """
    # Remove protocolo
    s = re.sub(r"^https?://", "", raw.strip(), flags=re.IGNORECASE)
    # Pega só o host (antes de '/' ou '?')
    s = s.split("/")[0].split("?")[0].split("#")[0]
    # Remove porta (ex: :8080)
    s = s.split(":")[0]
    # Substitui qualquer char fora de [a-zA-Z0-9._-] por underscore
    s = re.sub(r"[^a-zA-Z0-9._\-]", "_", s)
    # Troca pontos por underscore para nome de arquivo limpo
    s = s.replace(".", "_")
    # Remove underscores consecutivos e trailing
    s = re.sub(r"_+", "_", s).strip("_")
    return s or "alvo"


def _sanitize_domain_input(raw: str) -> str:
    """Normaliza input de domínio digitado pelo usuário.

    Aceita 'https://exemplo.com', 'exemplo.com', etc.
    Retorna apenas o hostname limpo (ex: 'exemplo.com').
    """
    s = re.sub(r"^https?://", "", raw.strip(), flags=re.IGNORECASE)
    s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    return s.strip().lower() or raw.strip()


# ==================================================================
# FUNÇÕES — configuração
# ==================================================================
def load_config() -> dict:
    """Carrega configuração do JSON com validação de schema e tipos."""
    base = DEFAULT_CONFIG.copy()
    try:
        path = settings_path(CONFIG_FILE)
        version = file_version(check_destination(path, writing=False))
        loaded = read_settings(path)
        if file_version(check_destination(path, writing=False)) != version:
            raise OSError("Settings changed while loading")
        # Keep the profile and revision together even for a first run with
        # no file. Underscore-prefixed fields never go into the saved JSON.
        base["_settings_snapshot"] = (str(path), version)
        locale = current_language(fallback=normalize_language(loaded.get("language")))
        for key, value in loaded.items():
            if key.startswith("_") or key.startswith("scanner_") or key in {"scan_cache_ttl", "cve_records_path", "param_probe_limit"}:
                continue
            if key in DEFAULT_CONFIG and not isinstance(value, type(DEFAULT_CONFIG[key])):
                # BUG FIX: config editada a mao com tipo errado (ex: max_pages="cem")
                # nao deve quebrar o programa no meio de um scan — cai no default
                warning = translate(locale, "Invalid type for {key}. Using the default.")
                print(Fore.YELLOW + warning.format(key=key) + Style.RESET_ALL, file=sys.stderr)
                continue
            base[key] = value
    except InvalidHome:
        base["_config_unreadable"] = True
        base["language"] = current_language(fallback="en")
        print(translate(base["language"], InvalidHome.message), file=sys.stderr)
    except (ValueError, OSError, RecursionError) as exc:
        base["_config_unreadable"] = True
        hint = exc.language if isinstance(exc, InvalidStoragePath) else None
        base["language"] = current_language(fallback=hint or base["language"])
        print(translate(base["language"], "Cannot read {path}. The original file will be preserved.").format(path=CONFIG_FILE), file=sys.stderr)
    base["language"] = normalize_language(base.get("language"))
    raw = base.get("shodan_api_key", "")
    # Authentication audit guardrails were added in v6.6.6. Clamp old config
    # files that may still contain the previous 50k attempt setting.
    try:
        base["bf_attempts"] = min(100, max(1, int(base.get("bf_attempts", 100))))
    except (TypeError, ValueError):
        base["bf_attempts"] = 100
    try:
        base["bf_attempts_per_user"] = min(100, max(1, int(base.get("bf_attempts_per_user", 5))))
    except (TypeError, ValueError):
        base["bf_attempts_per_user"] = 5
    try:
        base["bf_delay"] = min(60.0, max(1.0, float(base.get("bf_delay", 1.0))))
    except (TypeError, ValueError):
        base["bf_delay"] = 1.0
    try:
        base["_shodan_decoded"] = _decode_secret(raw)
    except Exception:
        base["_shodan_decoded"] = raw
    raw_vt = base.get("virustotal_api_key", "")
    try:
        base["_vt_decoded"] = _decode_secret(raw_vt)
    except Exception:
        base["_vt_decoded"] = raw_vt
    raw_cse = base.get("google_cse_api_key", "")
    try:
        base["_google_cse_decoded"] = _decode_secret(raw_cse)
    except Exception:
        base["_google_cse_decoded"] = raw_cse
    for provider in ("censys", "netlas", "leakix"):
        field, decoded_field, _global_name = _API_KEY_SPECS[provider]
        base[decoded_field] = _decode_secret(str(base.get(field, "") or ""))
    return base


def _publish_settings(temporary: Path, destination: Path, expected) -> None:
    """Create without clobbering, or coordinate writers on the old inode."""
    if expected is None:
        os.link(temporary, destination, follow_symlinks=False)
        temporary.unlink()
        return

    with private_open(destination, "rb") as previous:
        if os.name == "posix":
            import fcntl
            # A nonblocking lock also avoids deadlock on a nested SIGINT save.
            fcntl.flock(previous, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (file_version(os.fstat(previous.fileno())) != expected
                or file_version(check_destination(destination)) != expected):
            raise FileExistsError("Settings changed while saving")
        os.replace(temporary, destination)


def save_config(cfg: dict) -> bool:
    """Save privately and atomically. Environment credentials stay in memory."""
    if cfg.get("_config_unreadable"):
        print(translate(cfg.get("language"), "Cannot read {path}. The original file will be preserved.").format(path=CONFIG_FILE), file=sys.stderr)
        return False
    temporary = None
    try:
        destination = settings_path(CONFIG_FILE)
        existing = check_destination(destination)
        before = file_version(existing)
        if ("_settings_snapshot" in cfg
                and cfg["_settings_snapshot"] != (str(destination), before)):
            warning = translate(cfg.get("language"), "Settings changed outside this session. Restart RavenEye to reload them.")
            print(warning, file=sys.stderr)
            return False
        if not settings_allow_update(existing):
            raise PermissionError
        check_storage_paths(cfg)
        out = {k: v for k, v in cfg.items() if not k.startswith("_")}
        for field, decoded_field, _ in _API_KEY_SPECS.values():
            if decoded_field in cfg:
                value = str(cfg[decoded_field] or "")
                out[field] = base64.b64encode(value.encode()).decode() if value else ""
        out["verbose"] = state.VERBOSE_LEVEL
        prepare_parent(destination)
        # The source archive and ZIP filters exclude the settings basename and its suffixes.
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=destination.parent, prefix=destination.name + ".", delete=False
        ) as stream:
            temporary = Path(stream.name)
            if os.fstat(stream.fileno()).st_mode & 0o777 != 0o600:
                raise PermissionError
            json.dump(out, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
            try:
                _publish_settings(temporary, destination, before)
            except (FileExistsError, FileNotFoundError):
                warning = translate(cfg.get("language"), "Settings changed while saving. The newer file was preserved.")
                print(warning, file=sys.stderr)
                return False
            except BlockingIOError:
                print(translate(cfg.get("language"), "Another session is saving settings. Try again."), file=sys.stderr)
                return False
            temporary = None
            if "_settings_snapshot" in cfg:
                # Use the descriptor we published. A later replacement by a
                # different session must not become this session's revision.
                cfg["_settings_snapshot"] = (str(destination), file_version(os.fstat(stream.fileno())))
        return True
    except (InvalidHome, StorageConflict) as exc:
        print(translate(cfg.get("language"), exc.message), file=sys.stderr)
        return False
    except PermissionError:
        print(translate(cfg.get("language"), "Permission denied when saving settings."), file=sys.stderr)
        return False
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        warning = translate(cfg.get("language"), "Could not save the configuration.")
        print(f"{warning} ({type(exc).__name__})", file=sys.stderr)
        return False
    finally:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
