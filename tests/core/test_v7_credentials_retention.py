"""Synthetic credential and local retention checks; never touch a real vault."""
import base64
import json
import os
import stat
from pathlib import Path

import pytest

from raveneye.core import credential_vault
from raveneye.core.retention import ensure_private_directory, PrivateDirectoryError
from raveneye.cli.log_viewer import safe_delete
from raveneye_pkg import config_io, state


class FakeVault:
    def __init__(self):
        self.items = {}

    def get_password(self, service, provider):
        return self.items.get((service, provider))

    def set_password(self, service, provider, value):
        self.items[(service, provider)] = value

    def delete_password(self, service, provider):
        del self.items[(service, provider)]


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    path = tmp_path / "settings.json"
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    monkeypatch.setattr(config_io, "_ENVIRONMENT_LOADED", True)
    monkeypatch.setattr(state, "config", {})
    monkeypatch.setattr(config_io, "_VAULT_READ_WARNED", set())
    for _, _, env in config_io._API_KEY_SPECS.values():
        monkeypatch.delenv(env, raising=False)
        monkeypatch.setattr(state, env, "")
    monkeypatch.setattr(credential_vault, "native_backend", lambda: None)
    return path


@pytest.mark.parametrize("provider", list(config_io._API_KEY_SPECS))
def test_session_and_vault_do_not_persist_in_json(provider, isolated, monkeypatch):
    assert config_io.set_api_key(provider, "fixture-session") == "session_only"
    assert config_io.get_api_key(provider) == "fixture-session"
    assert config_io.save_config(state.config)
    assert "fixture-session" not in isolated.read_text()
    assert base64.b64encode(b"fixture-session").decode() not in isolated.read_text()
    monkeypatch.setattr(state, "config", config_io.load_config())
    assert config_io.get_api_key(provider) == ""
    vault = FakeVault()
    monkeypatch.setattr(credential_vault, "native_backend", lambda: vault)
    assert config_io.set_api_key(provider, "fixture-vault") == "vault"
    assert config_io.save_config(state.config)
    monkeypatch.setattr(state, "config", config_io.load_config())
    assert config_io.get_api_key(provider) == "fixture-vault"
    monkeypatch.setenv(config_io._API_KEY_SPECS[provider][2], "fixture-env")
    assert config_io.get_api_key(provider) == "fixture-env"
    monkeypatch.delenv(config_io._API_KEY_SPECS[provider][2])
    assert config_io.set_api_key(provider, "") == "cleared"
    assert not vault.items
    assert config_io.get_api_key(provider) == ""


@pytest.mark.parametrize("legacy", ["fixture-old", base64.b64encode(b"fixture-old").decode()])
def test_legacy_config_not_loaded_or_overwritten(isolated, legacy, capsys):
    original = json.dumps({"shodan_api_key": legacy, "verbose": 1})
    isolated.write_text(original)
    assert config_io.load_config()["shodan_api_key"] == ""
    assert config_io.get_api_key("shodan") == ""
    assert config_io.save_config({"verbose": 2}) is False
    assert isolated.read_text() == original
    assert legacy not in capsys.readouterr().err


def test_vault_failure_keeps_session_and_does_not_disclose_error(isolated, monkeypatch, capsys):
    class Broken:
        def get_password(self, *_):
            raise RuntimeError("fixture-sensitive-error")
        def set_password(self, *_):
            raise RuntimeError("fixture-sensitive-error")
    monkeypatch.setattr(credential_vault, "native_backend", lambda: Broken())
    assert config_io.get_api_key("shodan") == ""
    assert config_io.set_api_key("shodan", "fixture-key") == "vault_unconfirmed"
    assert config_io.get_api_key("shodan") == "fixture-key"
    assert config_io.save_config(state.config)
    assert "fixture-key" not in isolated.read_text()
    assert config_io.set_api_key("shodan", "") == "clear_unconfirmed"
    assert config_io.get_api_key("shodan") == ""
    assert "fixture-sensitive-error" not in capsys.readouterr().err


def test_unavailable_native_backend_does_not_try_file_backend(monkeypatch):
    # Reload-free test of the actual selector (not a user-configurable backend).
    attempts = []
    def unavailable(module):
        attempts.append(module)
        raise ImportError
    monkeypatch.setattr(credential_vault, "import_module", unavailable)
    assert credential_vault.native_backend() is None
    assert all(name in {"keyring.backends.SecretService", "keyring.backends.kwallet",
                        "keyring.backends.macOS", "keyring.backends.Windows"} for name in attempts)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode assertions")
@pytest.mark.parametrize("mode", [0o755, 0o770, 0o777, 0o500])
def test_existing_trash_not_private_refuses_without_mutation(tmp_path, mode):
    trash = tmp_path / "trash"
    trash.mkdir(mode=0o700)
    trash.chmod(mode)
    source = tmp_path / "source.log"
    source.write_text("fixture")
    with pytest.raises(PrivateDirectoryError, match="0700"):
        safe_delete(str(source), str(trash), "SIM")
    assert source.read_text() == "fixture"
    assert stat.S_IMODE(trash.stat().st_mode) == mode


@pytest.mark.parametrize("kind", ["symlink", "ancestor_symlink", "file"])
def test_unsafe_retention_path_rejected(tmp_path, kind):
    target = tmp_path / "actual"
    target.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    if kind == "file":
        alias.write_text("fixture")
        dest = alias
    else:
        alias.symlink_to(target, target_is_directory=True)
        dest = alias if kind == "symlink" else alias / "new"
    with pytest.raises(PrivateDirectoryError):
        ensure_private_directory(dest)
    assert not list(target.iterdir())


def test_new_and_existing_private_trash(tmp_path):
    trash = tmp_path / "trash"
    for number in range(2):
        source = tmp_path / f"source{number}.log"
        source.write_text("fixture")
        moved = safe_delete(str(source), str(trash), "SIM")
        assert moved.read_text() == "fixture"
        assert not source.exists()
    assert len(list(trash.iterdir())) == 2
    if os.name == "posix":
        assert stat.S_IMODE(trash.stat().st_mode) == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode assertions")
def test_report_and_database_retention_fail_closed(tmp_path, monkeypatch):
    from raveneye_pkg import menus
    from raveneye.database.repository import ScanRepository
    monkeypatch.chdir(tmp_path)
    for dirname in ("reports", "data"):
        directory = tmp_path / dirname
        directory.mkdir(mode=0o700)
        directory.chmod(0o755)
    with pytest.raises(PrivateDirectoryError):
        menus._make_output_dir("fixture.test")
    with pytest.raises(PrivateDirectoryError):
        ScanRepository(tmp_path / "data" / "fixture.db").init()
    assert not list((tmp_path / "reports").iterdir())
    assert not list((tmp_path / "data").iterdir())


@pytest.mark.parametrize("language,expected", [
    ("en", "Non-private or unsafe .env; not loaded."),
    ("pt", ".env não privado ou inseguro; não carregado."),
    ("es", ".env no privado o inseguro; no se ha cargado."),
    ("ru", "Небезопасный файл .env или недостаточно ограниченные права доступа; файл не загружен."),
    ("invalid", "Non-private or unsafe .env; not loaded."),
    (None, "Non-private or unsafe .env; not loaded."),
])
def test_unsafe_environment_warning_is_localized(isolated, monkeypatch, capsys, language, expected):
    import sys
    from types import SimpleNamespace

    monkeypatch.setattr(state, "config", {} if language is None else {"language": language})
    monkeypatch.chdir(isolated.parent)
    candidate = isolated.parent / ".env"
    candidate.mkdir()
    calls = []
    monkeypatch.setitem(sys.modules, "dotenv", SimpleNamespace(load_dotenv=lambda *a, **kw: calls.append(a)))
    config_io.load_environment(force=True)
    captured = capsys.readouterr()
    assert captured.err == "[WARN] " + expected + "\n"
    assert str(candidate) not in captured.err + captured.out
    assert not calls
    assert candidate.is_dir()
    assert not list(candidate.iterdir())


@pytest.mark.parametrize("language,expected", [
    ("en", "Could not read the credential vault."),
    ("pt", "Não foi possível consultar o cofre de credenciais."),
    ("es", "No se pudo consultar el almacén de credenciales."),
    ("ru", "Не удалось прочитать хранилище учётных данных."),
    ("invalid", "Could not read the credential vault."),
    (None, "Could not read the credential vault."),
])
def test_vault_read_failure_warning_is_localized(isolated, monkeypatch, capsys, language, expected):
    class Broken:
        def get_password(self, *_):
            raise RuntimeError("synthetic-private-error")

    monkeypatch.setattr(state, "config", {} if language is None else {"language": language})
    monkeypatch.setattr(credential_vault, "native_backend", lambda: Broken())
    assert config_io.get_api_key("shodan") == ""
    assert config_io.get_api_key("shodan") == ""
    captured = capsys.readouterr()
    assert captured.err == "[WARN] " + expected + "\n"
    assert "synthetic-private-error" not in captured.err + captured.out
    assert not isolated.exists()
