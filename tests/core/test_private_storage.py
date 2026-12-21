"""Offline storage, identity, diagnostic and startup regressions."""
from contextlib import closing
import json
import logging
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


@pytest.mark.parametrize("db,log", [
    (CONFIG_FILE, ""), ("local.db", CONFIG_FILE),
    ("local.db", "./local.db"), ("local.db", "folder/../local.db-wal"),
    ("local.db", "local.db-shm"), ("local.db", "local.db-journal"),
    ("events.log.1", "events.log"), ("events.log.2", "events.log"),
    ("events.log.3", "events.log"), ("local.db", "local.db/log"),
    ("events.log/data.db", "events.log"),
])
def test_storage_conflicts_rejected_before_creation(tmp_path, db, log, capsys):
    cfg = {"language": "en", "database_path": str(tmp_path / db), "log_file": log}
    result = doctor.run_doctor(cfg)
    assert not result["ok"] and not result["filesystem"]["database_path_ready"]
    assert result["filesystem"]["log_path_ready"] is (False if log else None)
    assert "Choose separate paths" in doctor.render_doctor(result, "en")
    assert not config_io.save_config(cfg)
    assert "Choose separate paths" in capsys.readouterr().err
    with pytest.raises(ValueError):
        database.initialize(cfg)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("language,phrase", [
    ("en", "Choose separate paths"), ("pt", "Escolha caminhos diferentes"),
    ("es", "Elige rutas distintas"), ("ru", "Выберите разные пути"),
])
@pytest.mark.parametrize("override", [False, True])
def test_startup_rejects_overlapping_paths_before_writes(monkeypatch, language, phrase, override, capsys):
    import RavenEye as cli

    cfg = {"language": language, "database_path": "PRIVATE.db",
           "log_file": "ordinary.log" if override else "PRIVATE.db-shm"}
    saved = json.dumps(cfg).encode()
    Path(CONFIG_FILE).write_bytes(saved)
    monkeypatch.setattr(state, "config", {})
    monkeypatch.setattr(cli, "verify_integrity", lambda: None)
    monkeypatch.setattr(cli, "get_api_key", lambda *_: pytest.fail("continued after storage conflict"))
    args = cli._build_argparser().parse_args(["--log-file", "PRIVATE.db-wal"] if override else [])
    with pytest.raises(SystemExit) as failure:
        cli.main(args)
    assert phrase in str(failure.value)
    assert "PRIVATE" not in str(failure.value) + capsys.readouterr().err
    assert Path(CONFIG_FILE).read_bytes() == saved
    assert list(Path.cwd().iterdir()) == [Path.cwd() / CONFIG_FILE]


def test_logger_rejects_settings_and_database_without_replacing_previous(tmp_path, monkeypatch, capsys):
    settings = Path(CONFIG_FILE)
    settings.write_text('{"language":"en"}')
    db = tmp_path / "PRIVATE.log.1"
    cfg = {"database_path": str(db), "log_file": "active.log", "language": "pt"}
    monkeypatch.setattr(state, "config", cfg)
    monkeypatch.setattr(state, "logger", logging.Logger("test"))
    database.initialize(cfg)
    assert state._setup_logger("active.log")
    try:
        handler, = state.logger.handlers
        before = {p: p.read_bytes() for p in tmp_path.iterdir()}
        for path in (CONFIG_FILE, str(db), str(db) + "-wal", "PRIVATE.log"):
            assert not state._setup_logger(path)
            assert state.logger.handlers == [handler]
            assert {p: p.read_bytes() for p in tmp_path.iterdir()} == before
        warning = capsys.readouterr().err
        assert "Escolha caminhos diferentes" in warning and "PRIVATE" not in warning
        assert database.integrity_check()
        state.logger.warning("still active")
        assert "still active" in Path("active.log").read_text()
    finally:
        state._setup_logger("")


def test_database_switch_cannot_take_active_override_or_backup(monkeypatch):
    cfg = {"database_path": "current.db", "log_file": "configured.log", "language": "en"}
    monkeypatch.setattr(state, "config", cfg)
    monkeypatch.setattr(state, "logger", logging.Logger("test"))
    original = database.initialize(cfg)
    assert state._setup_logger("override.log")
    try:
        for name in ("configured.log.1", "override.log", "override.log.2"):
            with pytest.raises(ValueError):
                database.initialize(dict(cfg, database_path=name))
            assert database._OPEN_PATH == original and database.integrity_check()
        assert config_io.save_config(cfg)
        assert "override.log" not in Path(CONFIG_FILE).read_text()
        assert "override.log" not in json.dumps(doctor.run_doctor(cfg))
    finally:
        state._setup_logger("")


def test_installed_collisions_use_actual_xdg_locations(tmp_path, monkeypatch):
    site = tmp_path / "lib" / "site-packages" / "raveneye_pkg"
    monkeypatch.setattr(local_settings, "__file__", str(site / "local_settings.py"))
    for kind in ("DATA", "STATE", "CONFIG"):
        monkeypatch.setenv("XDG_" + kind + "_HOME", str(tmp_path / kind))
    cfg = {"database_path": "store.db", "log_file": "store.db"}
    assert doctor.run_doctor(cfg)["ok"]
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "DATA"))
    assert not doctor.run_doctor(cfg)["ok"]
    assert not doctor.run_doctor({"log_file": "raveneye.db"})["ok"]
    assert doctor.run_doctor({"log_file": ""})["ok"]
    assert not list(tmp_path.iterdir())


def test_setting_conflict_does_not_replace_saved_profile(capsys):
    cfg = Path(CONFIG_FILE)
    cfg.write_text('{"language":"pt"}')
    original = cfg.read_bytes()
    proposed = dict(config_io.load_config(), language="es", log_file=CONFIG_FILE)
    assert not config_io.save_config(proposed)
    assert cfg.read_bytes() == original
    assert "Elige rutas distintas" in capsys.readouterr().err


def test_local_menu_rejects_conflicts_and_keeps_previous_paths(monkeypatch, capsys):
    from raveneye_pkg import menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    cfg = dict(DEFAULT_CONFIG, language="es", database_path="local.db", log_file="notes.log")
    monkeypatch.setattr(state, "config", cfg)
    monkeypatch.setattr(state, "logger", logging.Logger("test"))
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    inputs = iter(["18", "local.db-shm", "21", "notes.log.2", "00"])
    monkeypatch.setattr("builtins.input", lambda *_: next(inputs))
    try:
        menus.menu_config()
        assert cfg["database_path"] == "local.db" and cfg["log_file"] == "notes.log"
        output = capsys.readouterr()
        assert (output.out + output.err).count("Elige rutas distintas") == 2
        assert not list(Path.cwd().iterdir())
    finally:
        state._setup_logger("")


def test_log_level_change_preserves_unresolvable_path(monkeypatch, capsys):
    from raveneye_pkg import menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    def unavailable(_):
        raise RuntimeError("PRIVATE")

    cfg = dict(DEFAULT_CONFIG, language="en", log_file="~unavailable/notes.log", log_level="INFO")
    monkeypatch.setattr(state, "config", cfg)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_book", lambda: None)
    monkeypatch.setattr(menus, "log_path", unavailable)
    inputs = iter(["19", "ERROR", "00", "00"])
    monkeypatch.setattr("builtins.input", lambda *_: next(inputs))
    menus.menu_config()
    menus.menu_logs()
    assert cfg["log_level"] == "INFO"
    output = capsys.readouterr()
    assert "Previous logging setting retained." in output.out and "PRIVATE" not in output.out + output.err
    assert "The log file is missing or unreadable." in output.out


@pytest.mark.parametrize("value", ["current.db", True, {"key": "PRIVATE"}])
def test_active_log_override_is_never_loaded_from_disk(value):
    Path(CONFIG_FILE).write_text(json.dumps({"_active_log_path": value, "database_path": "current.db"}))
    assert "_active_log_path" not in config_io.load_config()
    assert doctor.run_doctor()["ok"]


def test_conflict_visible_in_standalone_doctor_without_writes(tmp_path):
    import subprocess
    import sys

    cli = Path(__file__).resolve().parents[2] / "RavenEye.py"
    cfg = Path(CONFIG_FILE)
    original = b'{"language":"ru","database_path":"PRIVATE.db","log_file":"PRIVATE.db-journal"}'
    cfg.write_bytes(original)
    for extra in ([], ["--json"]):
        result = subprocess.run([sys.executable, "-S", str(cli), "doctor", *extra],
                                text=True, capture_output=True, timeout=20)
        assert result.returncode == 1 and "PRIVATE" not in result.stdout + result.stderr
        if extra:
            assert json.loads(result.stdout)["filesystem"]["storage_paths_conflict"] is True
        else:
            assert "Выберите разные пути" in result.stdout
        assert cfg.read_bytes() == original
        assert list(tmp_path.iterdir()) == [tmp_path / CONFIG_FILE]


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


@pytest.mark.parametrize("mode", [0o640, 0o644, 0o660, 0o666])
def test_existing_database_restricts_permissions_before_wal(tmp_path, mode):
    path = tmp_path / "existing.db"
    make_db(path)
    path.chmod(mode)
    untouched = tmp_path / "another.db"
    make_db(untouched)
    untouched.chmod(0o644)
    old = untouched.read_bytes()
    config = {"database_path": str(path)}
    assert database.initialize(config) == path
    assert database.integrity_check()
    for name in ("existing.db", "existing.db-wal", "existing.db-shm"):
        info = (tmp_path / name).stat()
        assert info.st_uid == os.geteuid()
        assert info.st_mode & 0o777 == 0o600
    database.close()
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT * FROM test").fetchall() == []
    assert untouched.stat().st_mode & 0o777 == 0o644 and untouched.read_bytes() == old


@pytest.mark.parametrize("language,warning", [
    ("en", "group or other users"), ("pt", "grupo ou outros usuários"),
    ("es", "grupo u otros usuarios"), ("ru", "группы или других пользователей"),
])
def test_database_permissions_diagnostic_preserves_original(tmp_path, language, warning):
    path = tmp_path / "PRIVATE.db"
    make_db(path)
    path.chmod(0o644)
    config = {"database_path": str(path)}
    original = path.read_bytes(), path.stat().st_mode, path.stat().st_ctime_ns
    result = doctor.run_doctor(config)
    assert result["filesystem"]["database_files_private"] is False and not result["ok"]
    text = doctor.render_doctor(result, language)
    assert warning in text and "PRIVATE" not in text
    assert database.check_existing_database(path)
    assert original == (path.read_bytes(), path.stat().st_mode, path.stat().st_ctime_ns)
    assert list(tmp_path.iterdir()) == [path]
    database.initialize(config)
    after = doctor.run_doctor(config)
    assert after["filesystem"]["database_files_private"] is True and after["ok"]


@pytest.mark.parametrize("alias", [False, True])
def test_active_database_permissions_are_rechecked(tmp_path, alias):
    path = database.initialize({"database_path": "local.db"})
    if alias:
        (tmp_path / "subdir").mkdir()
        path = tmp_path / "subdir" / ".." / path.name
    wal = tmp_path / "local.db-wal"
    wal.chmod(0o644)
    original = wal.read_bytes(), wal.stat().st_mode
    with pytest.raises(PermissionError):
        database.initialize({"database_path": str(path)})
    assert (wal.read_bytes(), wal.stat().st_mode) == original
    assert database.integrity_check()


def test_database_permissions_do_not_trust_replaced_active_path(tmp_path, monkeypatch):
    cfg = {"database_path": "local.db"}
    database.initialize(cfg)
    other = tmp_path / "different.db"
    make_db(other)
    other.chmod(0o600)
    files = database.storage_files

    def different_inode(path, *, writing=False):
        return {**files(path, writing=writing), "": other.stat()}

    monkeypatch.setattr(database, "storage_files", different_inode)
    with pytest.raises(PermissionError):
        database.initialize(cfg)
    assert database.integrity_check()


def test_database_permissions_checked_again_after_chmod(tmp_path, monkeypatch):
    path = tmp_path / "permissive.db"
    make_db(path)
    path.chmod(0o644)
    before = path.read_bytes()
    monkeypatch.setattr(os, "fchmod", lambda *_: None)
    with pytest.raises(PermissionError):
        database.initialize({"database_path": str(path)})
    assert path.read_bytes() == before and list(tmp_path.iterdir()) == [path]


def test_database_permission_error_keeps_previous_connection(tmp_path, monkeypatch):
    current = database.initialize({"database_path": "current.db"})
    other = tmp_path / "other.db"
    make_db(other)
    other.chmod(0o644)
    previous = other.read_bytes(), other.stat().st_mode
    original = os.fchmod

    def deny(fd, mode):
        if os.path.samestat(os.fstat(fd), other.stat()):
            raise PermissionError("fixture")
        return original(fd, mode)

    monkeypatch.setattr(os, "fchmod", deny)
    with pytest.raises(PermissionError):
        database.initialize({"database_path": str(other)})
    assert (other.read_bytes(), other.stat().st_mode) == previous
    assert current == database._OPEN_PATH and database.integrity_check()


def test_read_only_or_damaged_file_permissions_are_never_changed(tmp_path):
    path = tmp_path / "readonly.db"
    make_db(path)
    path.chmod(0o444)
    damaged = tmp_path / "damaged.db"
    damaged.write_bytes(b"not a database")
    damaged.chmod(0o644)
    for src in (path, damaged):
        original = src.read_bytes(), src.stat().st_mode
        with pytest.raises((PermissionError, sqlite3.DatabaseError)):
            database.initialize({"database_path": str(src)})
        assert (src.read_bytes(), src.stat().st_mode) == original


def test_existing_private_database_does_not_need_a_snapshot(tmp_path, monkeypatch):
    path = tmp_path / "private.db"
    make_db(path)
    path.chmod(0o600)
    monkeypatch.setattr(database, "check_existing_database", lambda *_: pytest.fail("unnecessary copy"))
    database.initialize({"database_path": str(path)})
    assert database.integrity_check()


def test_database_permissions_cover_previous_wal_before_connection(tmp_path, monkeypatch):
    path = tmp_path / "copy.db"
    config = {"database_path": str(path)}
    parts = [Path(str(path) + suffix) for suffix in ("", "-wal", "-shm")]
    with closing(sqlite3.connect("source.db")) as source:
        source.execute("PRAGMA journal_mode=WAL")
        source.execute("CREATE TABLE previous(value)")
        source.execute("INSERT INTO previous VALUES (7)")
        source.commit()
        for copy in parts:
            copy.write_bytes(Path(copy.name.replace("copy", "source")).read_bytes())
            copy.chmod(0o600 if copy == path else 0o644)
    assert doctor.run_doctor(config)["filesystem"]["database_files_private"] is False
    connect = sqlite3.connect

    def checked(name, *args, **kwargs):
        if name == str(path):
            assert all(p.stat().st_mode & 0o777 == 0o600 for p in parts)
        return connect(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", checked)
    database.initialize(config)
    database.close()
    with closing(connect(path)) as db:
        assert db.execute("SELECT value FROM previous").fetchone() == (7,)


def test_database_permissions_reject_replacement_after_integrity(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    make_db(path)
    path.chmod(0o644)
    other = tmp_path / "other"
    other.write_bytes(b"keep")
    other.chmod(0o640)
    check = database.check_existing_database

    def replace(original):
        assert check(original)
        other.replace(original)
        return True

    monkeypatch.setattr(database, "check_existing_database", replace)
    with pytest.raises(PermissionError):
        database.initialize({"database_path": str(path)})
    assert path.read_bytes() == b"keep" and path.stat().st_mode & 0o777 == 0o640


def test_database_permissions_preserve_pending_journal(tmp_path):
    path = tmp_path / "pending.db"
    make_db(path)
    journal = tmp_path / "pending.db-journal"
    journal.write_bytes(b"pending")
    for entry in (path, journal):
        entry.chmod(0o644)
    before = {p: (p.read_bytes(), p.stat().st_mode) for p in tmp_path.iterdir()}
    with pytest.raises(sqlite3.DatabaseError):
        database.initialize({"database_path": str(path)})
    assert before == {p: (p.read_bytes(), p.stat().st_mode) for p in tmp_path.iterdir()}


def test_database_permissions_unknown_for_missing_storage(tmp_path):
    result = doctor.run_doctor({"database_path": "missing.db"})
    assert result["ok"] and result["filesystem"]["database_files_private"] is None
    assert not list(tmp_path.iterdir())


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
