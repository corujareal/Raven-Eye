"""Offline storage, identity, diagnostic and startup regressions."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3

import pytest

from raveneye_pkg import config_io, database, doctor, local_settings, state
from raveneye_pkg.constants import CONFIG_FILE


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(doctor, "_available", lambda name: True)
    monkeypatch.setattr(doctor, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor, "system_chromium_executable", lambda: None)
    monkeypatch.setattr(doctor, "chromium_runtime_smoke", lambda: (False, ""))
    monkeypatch.delenv("RAVENEYE_HEADLESS_RENDERING", raising=False)
    database.close()
    yield
    database.close()


def test_diagnostic_uses_runtime_bool_rules():
    Path(CONFIG_FILE).write_text('{"headless_rendering":"false"}')
    assert config_io.load_config()["headless_rendering"] is False
    result = doctor.run_doctor()
    assert result["headless_rendering"]["configured"] is False
    assert result["ok"]


def test_config_hard_link_is_never_read_or_replaced():
    other = Path("private")
    other.write_text('{"language":"ru"}')
    Path(CONFIG_FILE).hardlink_to(other)
    assert not doctor.run_doctor()["filesystem"]["settings_readable"]
    assert config_io.load_config().get("_config_unreadable")
    assert not config_io.save_config({"language": "en"})
    assert Path(CONFIG_FILE).samefile(other)


def test_database_private_even_under_permissive_umask():
    previous = os.umask(0)
    try:
        path = database.initialize({"database_path": "nested/data/storage.db"})
    finally:
        os.umask(previous)
    for entry in (path.parent.parent, path.parent, path, Path(str(path)+"-wal"), Path(str(path)+"-shm")):
        assert entry.stat().st_mode & 0o077 == 0


def make_db(path):
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE test(i)")


def test_closed_wal_check_never_creates_files(tmp_path):
    path = tmp_path / "closed.db"
    make_db(path)
    before = path.read_bytes()
    assert list(tmp_path.iterdir()) == [path]
    assert database.check_existing_database(path)
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == before


@pytest.mark.parametrize("suffix", ["", "-wal", "-shm", "-journal"])
@pytest.mark.parametrize("link", ["symlink_to", "hardlink_to"])
def test_indirect_storage_rejected_before_sqlite_open(tmp_path, link, suffix):
    path = tmp_path / "local.db"
    make_db(path)
    alias = Path(str(path) + suffix)
    other = tmp_path / "other"
    if suffix:
        other.write_bytes(b"untouched")
    else:
        path.rename(other)
    getattr(alias, link)(other)
    before = other.read_bytes()
    config = {"database_path": str(path)}
    assert not doctor.run_doctor(config)["filesystem"]["database_path_ready"]
    with pytest.raises(PermissionError):
        database.check_existing_database(path)
    with pytest.raises(PermissionError):
        database.initialize(config)
    assert other.read_bytes() == before and alias.samefile(other)


def test_wal_snapshot_includes_committed_pages(tmp_path):
    path = tmp_path / "live.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE items(i)")
        db.execute("INSERT INTO items VALUES (9)")
        db.commit()
        # The main file is healthy but the committed WAL has invalid metadata.
        db.execute("PRAGMA writable_schema=ON")
        db.execute("UPDATE sqlite_schema SET rootpage=999 WHERE name='items'")
        db.commit()
        before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
        try:
            valid = database.check_existing_database(path)
        except sqlite3.DatabaseError:
            valid = False
        assert not valid
        assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


def test_unresolved_journal_never_ignored_or_recovered_in_place(tmp_path):
    path = tmp_path / "pending.db"
    make_db(path)
    journal = tmp_path / "pending.db-journal"
    journal.write_bytes(b"pending")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert not database.check_existing_database(path)
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.parametrize("failure", ["open", "integrity", "logger"])
def test_storage_errors_stop_startup_before_menu(monkeypatch, failure, capsys):
    import RavenEye as cli

    monkeypatch.setattr(state, "config", {})
    monkeypatch.setattr(cli, "load_config", lambda: {"language": "en"})
    monkeypatch.setattr(cli, "verify_integrity", lambda: None)
    monkeypatch.setattr(cli, "get_api_key", lambda provider: "")
    monkeypatch.setattr(cli, "check_dependencies", lambda: pytest.fail("startup continued"))
    monkeypatch.setattr(cli, "_setup_logger", lambda *args: failure != "logger")
    monkeypatch.setattr(cli, "database_integrity_check", lambda: failure != "integrity")

    def open_db(cfg):
        if failure == "open":
            raise PermissionError("PRIVATE")

    monkeypatch.setattr(cli, "initialize_database", open_db)
    with pytest.raises(SystemExit) as caught:
        cli.main(cli._build_argparser().parse_args([]))
    assert caught.value.code not in (None, 0)
    assert "PRIVATE" not in str(caught.value) + capsys.readouterr().err


def test_installed_local_paths_stay_stable_between_directories(tmp_path, monkeypatch):
    # Simulate an installed copy, without creating a real installation.
    home = tmp_path / "home"
    package = home / "app" / "raveneye_pkg"
    package.mkdir(parents=True)
    (package.parent / ".raveneye-install").write_text("RavenEye 6.6.6\n")
    monkeypatch.setattr(local_settings, "__file__", str(package / "local_settings.py"))
    monkeypatch.setenv("HOME", str(home))
    for name in ("CONFIG", "DATA", "STATE"):
        monkeypatch.setenv("XDG_" + name + "_HOME", str(home / name))
    assert config_io.save_config({"language": "ru"})
    assert (home / "CONFIG" / "raveneye" / CONFIG_FILE).is_file()
    monkeypatch.chdir(home)
    assert config_io.load_config()["language"] == "ru"
    db = home / "DATA" / "raveneye" / "raveneye.db"
    assert local_settings.diagnostic_database_path() == db
    assert database.initialize(config_io.load_config()) == db
    assert local_settings.log_path(config_io.load_config()) == home / "STATE" / "raveneye" / "raveneye.log"


def test_privileged_session_never_creates_root_files_inside_user_tree(tmp_path, monkeypatch):
    if tmp_path.stat().st_uid == 0:
        pytest.skip("Requires a user-owned test directory")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_UID", str(tmp_path.stat().st_uid))
    monkeypatch.setenv("SUDO_USER", "fixture")
    assert not config_io.save_config({"language": "ru"})
    with pytest.raises(PermissionError):
        database.initialize({})
    assert not state._setup_logger("test.log")
    assert not list(tmp_path.iterdir())


def test_persistent_but_inactive_journal(tmp_path):
    path = tmp_path / "persist.db"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=PERSIST").fetchone()[0] == "persist"
        db.execute("CREATE TABLE example(x)")
        db.execute("INSERT INTO example VALUES (1)")
        db.commit()
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert before["persist.db-journal"][:8] == bytes(8)
    assert database.check_existing_database(path)
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.parametrize("language,expected", [
    ("en", "Settings changed"), ("pt", "As configurações mudaram"),
    ("es", "La configuración cambió"), ("ru", "Настройки изменились"),
])
def test_settings_edit_of_same_size_within_one_second_is_preserved(monkeypatch, capsys, language, expected):
    settings = Path(CONFIG_FILE)
    settings.write_text('{"language":"en"}')
    tick = 1_700_000_000_000_000_000
    os.utime(settings, ns=(tick, tick))
    before = settings.stat()
    sync = os.fsync

    def concurrent_edit(fd):
        sync(fd)
        settings.write_text('{"language":"es"}')
        os.utime(settings, ns=(tick, tick + 300_000_000))
        assert before.st_mtime_ns != settings.stat().st_mtime_ns

    monkeypatch.setattr(config_io.os, "fsync", concurrent_edit)
    assert not config_io.save_config({"language": language})
    assert expected in capsys.readouterr().err
    assert settings.read_text() == '{"language":"es"}'
    assert list(Path(".").iterdir()) == [settings]


@pytest.mark.parametrize("language,warning", [
    ("en", "Settings changed outside"), ("pt", "As configurações mudaram fora"),
    ("es", "La configuración cambió fuera"), ("ru", "Настройки изменились вне"),
])
def test_stale_session_cannot_replace_another_sessions_settings(language, warning, capsys):
    path = Path(CONFIG_FILE)
    path.write_text('{"language":"en"}')
    first, second = config_io.load_config(), config_io.load_config()
    first["language"] = "ru"
    assert config_io.save_config(first)
    latest = path.read_bytes()
    second["language"] = language
    assert not config_io.save_config(second)
    assert warning in capsys.readouterr().err
    assert path.read_bytes() == latest
    assert second["language"] == language
    assert list(Path(".").iterdir()) == [path]


@pytest.mark.parametrize("existing", [False, True])
def test_settings_snapshot_survives_saves_but_never_resurrects_deleted_data(existing):
    path = Path(CONFIG_FILE)
    if existing:
        path.write_text("{}")
    cfg = config_io.load_config()
    for language in ("ru", "pt", "es"):
        cfg["language"] = language
        assert config_io.save_config(cfg)
        saved = json.loads(path.read_text())
        assert saved["language"] == language
        assert not any(key.startswith("_") for key in saved)
        assert path.stat().st_mode & 0o077 == 0
    path.unlink()
    assert not config_io.save_config(cfg)
    assert not list(Path(".").iterdir())


def test_session_loaded_without_file_preserves_new_external_settings():
    cfg = config_io.load_config()
    path = Path(CONFIG_FILE)
    path.write_text('{"language":"es"}')
    assert not config_io.save_config(cfg)
    assert path.read_text() == '{"language":"es"}'


def test_settings_are_never_copied_to_another_profile(monkeypatch, tmp_path):
    cfg = config_io.load_config()
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.chdir(other)
    assert not config_io.save_config(cfg)
    assert not list(other.iterdir())


def test_settings_changed_during_read_cannot_be_saved(monkeypatch):
    path = Path(CONFIG_FILE)
    path.write_text('{"language":"en"}')
    read = config_io.read_settings

    def edited_during_load(source):
        settings = read(source)
        path.write_text('{"language":"ru", "verbose":1}')
        return settings

    monkeypatch.setattr(config_io, "read_settings", edited_during_load)
    cfg = config_io.load_config()
    assert not config_io.save_config(cfg)
    assert json.loads(path.read_text())["language"] == "ru"


def test_another_writer_cannot_publish_between_check_and_replace(monkeypatch):
    """Model two writers that both finished staging before the first rename."""
    path = Path(CONFIG_FILE)
    path.write_text('{"language":"en"}')
    first, second = config_io.load_config(), config_io.load_config()
    first["language"], second["language"] = "es", "pt"
    replace = os.replace
    concurrent = []

    def publish(source, target):
        monkeypatch.setattr(os, "replace", replace)
        concurrent.append(config_io.save_config(second))
        replace(source, target)

    monkeypatch.setattr(os, "replace", publish)
    assert config_io.save_config(first)
    assert concurrent == [False]
    assert json.loads(path.read_text())["language"] == "es"
    assert list(Path(".").iterdir()) == [path]


@pytest.mark.parametrize("invalid", ["secret", "nesting"])
def test_unserializable_preference_preserves_previous_settings(invalid, capsys):
    path = Path(CONFIG_FILE)
    path.write_text('{"language":"pt"}')
    cfg = config_io.load_config()
    if invalid == "secret":
        cfg["_vt_decoded"] = "PRIVATE\udcff"
    else:
        nested = "PRIVATE"
        for _ in range(3000):
            nested = [nested]
        cfg["extras"] = nested
    assert not config_io.save_config(cfg)
    warning = capsys.readouterr().err
    assert "Não foi possível salvar" in warning and "PRIVATE" not in warning
    assert path.read_text() == '{"language":"pt"}'
    assert list(Path(".").iterdir()) == [path]
