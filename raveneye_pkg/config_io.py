from __future__ import annotations

"""Carregamento e persistencia da configuracao (raven_eye_config.json)."""


import json
import os
import re
import tempfile
import stat
import sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl
from raveneye.core.json_safety import loads as strict_json_loads
from raveneye.core import credential_vault
from raveneye_pkg.terminal import Fore, Style
from raveneye_pkg import state
from raveneye_pkg.constants import CONFIG_FILE, DEFAULT_CONFIG
from raveneye_pkg.i18n import normalize_language, translate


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
    directory = Path.cwd()
    for parent in (directory, *directory.parents):
        candidate = parent / ".env"
        if candidate.exists() or candidate.is_symlink():
            info = candidate.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (os.name == "posix" and
                    (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
                print("[WARN] " + translate(state.config.get("language"), "Non-private or unsafe .env; not loaded."), file=sys.stderr)
                break
            # Existing .env is read-only compatibility; never create or modify it.
            load_dotenv(candidate, override=False)
            break
    _ENVIRONMENT_LOADED = True


_VAULT_READ_WARNED = set()
_SECRET_FIELDS = {name for field, decoded, _env in _API_KEY_SPECS.values()
                  for name in (field, decoded)}


def _has_legacy_keys(config: dict) -> bool:
    return any(config.get(name) for name in _SECRET_FIELDS)


_URL_SETTINGS = {
    "proxy": {"http", "https", "socks4", "socks4a", "socks5", "socks5h"},
    "searxng_url": {"http", "https"},
}
_AUTH_QUERY_NAMES = {
    "user", "username", "userid", "login", "password", "passwd", "pwd",
    "pass", "apikey", "key", "accesskey", "secretkey", "token", "accesstoken",
    "refreshtoken", "idtoken", "authtoken", "bearer", "authorization",
    "proxyauthorization", "auth", "authentication", "secret", "clientsecret",
    "clientid", "credential", "credentials", "cookie", "session", "sessionid",
    "signature", "sig", "xapikey", "jwt", "oauth", "oauth2", "oauthtoken",
    "code", "assertion", "privatekey", "proxypassword", "proxyuser",
}


def _url_setting_safe(field: str, value: object) -> bool:
    """Persistence-only policy. Never return or include the URL in diagnostics."""
    if not isinstance(value, str):
        return False
    if not value:
        return True
    # urlsplit removes some whitespace/control characters silently. Refuse
    # ambiguous input rather than persisting a different interpretation.
    if any(c.isspace() or ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        return False
    if "\\" in value or re.search(r"%(?![0-9A-Fa-f]{2})", value):
        return False
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in _URL_SETTINGS[field] or not parts.hostname:
            return False
        if not parts.netloc or "@" in parts.netloc or "%" in parts.netloc:
            return False
        if parts.username is not None or parts.password is not None:
            return False
        # Force validation of the port; reject ambiguous empty port syntax.
        port = parts.port
        if parts.netloc.endswith(":") or port == 0:
            return False
        # urlsplit accepts some malformed bracketed authorities (e.g.
        # characters after a closing bracket). Require an exact shape.
        authority = (r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?"
                     if parts.netloc.startswith("[")
                     else r"[A-Za-z0-9_.-]+(?::[0-9]+)?")
        if not re.fullmatch(authority, parts.netloc):
            return False
        # Fragments and alternate query delimiters are ambiguous for
        # authentication. Do not silently strip or rewrite any component.
        if "#" in value or ";" in parts.query:
            return False
        for key, _ in parse_qsl(parts.query, keep_blank_values=True,
                                strict_parsing=True, errors="strict", max_num_fields=256):
            if not re.fullmatch(r"[A-Za-z0-9_.~-]+", key):
                return False
            normalized = re.sub(r"[^a-z0-9]", "", key.casefold())
            if (normalized in _AUTH_QUERY_NAMES or
                    normalized.endswith(("apikey", "token", "password", "passwd",
                                         "secret", "signature", "credential", "authorization",
                                         "username", "userid", "sessionid", "accesskey"))):
                return False
    except (ValueError, UnicodeError):
        return False
    return True


def _unsafe_url_settings(config: dict) -> bool:
    return any(field in config and not _url_setting_safe(field, config[field])
               for field in _URL_SETTINGS)


def get_api_key(provider: str) -> str:
    """Environment, explicit session override, then native system vault."""
    load_environment()
    try:
        _field, decoded_field, global_name = _API_KEY_SPECS[provider]
    except KeyError as exc:
        raise ValueError("Unknown API provider") from exc
    env_key = os.environ.get(global_name, "").strip()
    if env_key:
        return env_key
    if decoded_field in state.config:
        return str(state.config[decoded_field] or "").strip()
    backend = credential_vault.native_backend()
    if backend is None:
        return ""
    try:
        return str(backend.get_password(credential_vault.SERVICE, provider) or "").strip()
    except Exception:
        if provider not in _VAULT_READ_WARNED:
            _VAULT_READ_WARNED.add(provider)
            print("[WARN] " + translate(state.config.get("language"), "Could not read the credential vault."), file=sys.stderr)
        return ""


def get_google_cse_id() -> str:
    """Return the Custom Search Engine ID with the same env-first policy."""
    load_environment()
    return os.environ.get("GOOGLE_CSE_ID", "").strip() or str(
        state.config.get("google_cse_id", "") or ""
    ).strip()


def set_api_key(provider: str, value: str) -> str:
    """Explicit user action: set/clear in session and, if available, native vault."""
    try:
        _field, decoded_field, global_name = _API_KEY_SPECS[provider]
    except KeyError as exc:
        raise ValueError("Unknown API provider") from exc
    key = str(value or "").strip()
    setattr(state, global_name, os.environ.get(global_name, "").strip() or key)
    state.config[decoded_field] = key
    backend = credential_vault.native_backend()
    if backend is None:
        return "session_only" if key else "clear_unconfirmed"
    try:
        if key:
            backend.set_password(credential_vault.SERVICE, provider, key)
            if backend.get_password(credential_vault.SERVICE, provider) != key:
                return "vault_unconfirmed"
            return "vault"
        if backend.get_password(credential_vault.SERVICE, provider) is not None:
            backend.delete_password(credential_vault.SERVICE, provider)
        if backend.get_password(credential_vault.SERVICE, provider) is not None:
            return "clear_unconfirmed"
        return "cleared"
    except Exception:
        # A failed operation may have partially succeeded; never claim it did not persist.
        return "vault_unconfirmed" if key else "clear_unconfirmed"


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
    config_path = Path(CONFIG_FILE)
    if config_path.exists():
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                loaded = strict_json_loads(f.read())
            if not isinstance(loaded, dict):
                raise ValueError("Config must contain a JSON object")
            diagnostic_language = normalize_language(loaded.get("language"))
            if _unsafe_url_settings(loaded):
                print("[WARN] " + translate(diagnostic_language, "Invalid or potentially sensitive proxy/SearXNG URL in the old JSON; file preserved. Remove the data manually (docs/LOCAL_DATA.md)."), file=sys.stderr)
            if _has_legacy_keys(loaded):
                print("[WARN] " + translate(diagnostic_language, "Configuration contains legacy credentials; file preserved. See docs/LOCAL_DATA.md for manual migration."), file=sys.stderr)
            for key, value in loaded.items():
                if key in _SECRET_FIELDS:
                    continue
                if key in DEFAULT_CONFIG and type(value) is not type(DEFAULT_CONFIG[key]):
                    # BUG FIX: config editada a mao com tipo errado (ex: max_pages="cem")
                    # nao deve quebrar o programa no meio de um scan — cai no default
                    message = translate(diagnostic_language, "Config: '{key}' has an invalid type; using default.").format(key=key)
                    print(Fore.YELLOW + "[!] " + message + Style.RESET_ALL)
                    continue
                base[key] = value
        except (ValueError, OSError, RecursionError):
            print("[WARN] " + translate(base.get("language"), "Invalid configuration; using defaults."), file=sys.stderr)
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
    base["language"] = normalize_language(base.get("language"))
    return base


def save_config(cfg: dict) -> bool:
    """Save non-secret settings only; never rewrite a legacy credential file."""
    out = {k: v for k, v in cfg.items() if not k.startswith("_") and k not in _SECRET_FIELDS}
    for field, _decoded, _env in _API_KEY_SPECS.values():
        out[field] = ""  # Compatibility with existing non-secret schema.
    out["language"] = normalize_language(out.get("language"))
    out["verbose"] = state.VERBOSE_LEVEL
    destination = Path(CONFIG_FILE)
    temp_name = None
    try:
        # mkstemp creates a private file (0600 on POSIX) for non-secret settings.
        # Replace only after a complete, flushed JSON document is available.
        if destination.is_symlink():
            raise OSError("Refusing symbolic-link configuration")
        if destination.exists():
            info = destination.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("Refusing unsafe configuration")
            existing = strict_json_loads(destination.read_text(encoding="utf-8"))
            if not isinstance(existing, dict) or _has_legacy_keys(existing) or _unsafe_url_settings(existing):
                print("[WARN] " + translate(out.get("language"), "Old configuration preserved; save blocked. See docs/LOCAL_DATA.md."), file=sys.stderr)
                return False
        if _unsafe_url_settings(out):
            print("[WARN] " + translate(out.get("language"), "Save blocked: invalid or potentially sensitive proxy/SearXNG URL. Use a URL without credentials; see docs/LOCAL_DATA.md."), file=sys.stderr)
            return False
        fd, temp_name = tempfile.mkstemp(prefix=".raveneye-config-", dir=destination.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2, ensure_ascii=False, allow_nan=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_name, destination)
        temp_name = None
        return True
    except (OSError, ValueError, TypeError, RecursionError):
        # Do not include configuration values or credentials in diagnostics.
        print("[WARN] save_config: " + translate(out.get("language"), "Could not save the configuration."), file=sys.stderr)
        return False
    finally:
        if temp_name is not None:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
