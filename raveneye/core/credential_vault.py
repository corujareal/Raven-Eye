"""Native system credential stores only; never use a file-based fallback."""
from importlib import import_module
import sys

SERVICE = "RavenEye"


def native_backend():
    # Explicit native implementations avoid configurable third-party file backends.
    if sys.platform == "win32":
        candidates = [("Windows", "WinVaultKeyring")]
    elif sys.platform == "darwin":
        candidates = [("macOS", "Keyring")]
    elif sys.platform.startswith("linux"):
        candidates = [("SecretService", "Keyring"), ("kwallet", "DBusKeyring")]
    else:
        return None
    for module, name in candidates:
        try:
            cls = getattr(import_module("keyring.backends." + module), name)
            if cls.priority > 0:
                return cls()
        except Exception:
            continue
    return None
