"""Log ownership, startup and rotation using only temporary files."""
import json
import logging
from pathlib import Path

import pytest

from raveneye.core.logger import JsonlHandler, PrivateRotatingFileHandler
from raveneye.core.private_files import private_open
from raveneye_pkg import config_io, database, doctor, state
from raveneye_pkg.constants import CONFIG_FILE


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": "en", "log_file": "session.log"})
    monkeypatch.setattr(state, "logger", logging.Logger("local-only"))
    monkeypatch.setattr(doctor, "_available", lambda _: True)
    monkeypatch.setattr(doctor, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor, "system_chromium_executable", lambda: None)
    monkeypatch.setattr(doctor, "chromium_runtime_smoke", lambda: (True, ""))
    yield
    for handler in state.logger.handlers:
        handler.close()


def snapshot():
    return {f.name: (f.lstat().st_ino, f.lstat().st_ctime_ns, f.lstat().st_mode,
                     f.read_bytes() if f.is_file() and not f.is_symlink() else None)
            for f in Path.cwd().iterdir()}


@pytest.mark.parametrize("suffix", ["1", "2", "3"])
@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink", "directory"])
def test_unsafe_backup_rejected_before_open_and_keeps_previous_logger(suffix, kind, capsys):
    assert state._setup_logger("previous.log")
    previous, = state.logger.handlers
    target = Path("PRIVATE")
    target.write_text("unchanged")
    backup = Path("session.log." + suffix)
    if kind == "directory":
        backup.mkdir()
    elif kind == "hardlink":
        backup.hardlink_to(target)
    else:
        backup.symlink_to(target if kind == "symlink" else "absent")
    before = snapshot()
    status = doctor.run_doctor(state.config)
    assert not status["ok"] and status["filesystem"]["log_path_ready"] is False
    assert not state._setup_logger("session.log")
    assert state.logger.handlers == [previous]
    assert "PRIVATE" not in json.dumps(status) + capsys.readouterr().err
    assert snapshot() == before
    state.logger.warning("available")
    assert "available" in Path("previous.log").read_text()


def test_unsafe_backup_blocks_startup_before_database(monkeypatch):
    import RavenEye

    Path(CONFIG_FILE).write_text('{"language":"es","log_file":"PRIVATE.log"}')
    Path("PRIVATE.log.3").mkdir()
    before = snapshot()
    monkeypatch.setattr(RavenEye, "initialize_database", lambda *_: pytest.fail("opened database"))
    with pytest.raises(SystemExit) as exc:
        RavenEye.main(RavenEye._build_argparser().parse_args([]))
    assert "Permiso denegado" in str(exc.value) and "PRIVATE" not in str(exc.value)
    assert snapshot() == before


@pytest.mark.parametrize("name", ["session.log", "session.log.1", "session.log.2", "session.log.3"])
@pytest.mark.parametrize("mode", [0o644, 0o660])
def test_diagnosis_is_read_only_and_rotation_keeps_old_logs_private(name, mode):
    path = Path(name)
    path.write_text("history")
    path.chmod(mode)
    before = snapshot()
    status = doctor.run_doctor(state.config)
    assert status["filesystem"]["log_files_private"] is False
    assert status["filesystem"]["log_path_ready"] is True
    assert not status["ok"] and snapshot() == before
    assert state._setup_logger("session.log")
    assert path.read_text() == "history" and path.stat().st_mode & 0o777 == 0o600
    assert doctor.run_doctor(state.config)["filesystem"]["log_files_private"] is True
    handler, = state.logger.handlers
    handler.doRollover()
    assert all(not f.stat().st_mode & 0o077 for f in Path.cwd().iterdir())


def test_append_never_grants_read_permission():
    path = Path("log")
    path.touch()
    path.chmod(0o244)
    with private_open(path, "a") as stream:
        stream.write("entry")
    assert path.stat().st_mode & 0o777 == 0o200


@pytest.mark.parametrize("changed", ["active", "new", "edited", "replaced", "removed"])
def test_external_change_aborts_rotation_before_any_rename(changed):
    live = Path("session.log")
    backup = Path("session.log.2")
    backup.write_text("previous")
    assert state._setup_logger(str(live))
    state.logger.warning("first")
    if changed == "active":
        live.rename("original")
        live.write_text("unrelated")
        live.chmod(0o600)
    elif changed == "new":
        Path("session.log.1").write_text("new")
    elif changed == "edited":
        backup.write_text("external update")
    elif changed == "replaced":
        backup.rename("older")
        backup.write_text("different")
        backup.chmod(0o600)
    else:
        backup.unlink()
    before = snapshot()
    handler, = state.logger.handlers
    with pytest.raises(PermissionError):
        handler.doRollover()
    assert snapshot() == before


@pytest.mark.parametrize("code,warning,exposed", [
    ("en", "Could not write", "group or other users"),
    ("pt", "Não foi possível gravar", "grupo ou outros usuários"),
    ("es", "No se pudo escribir", "grupo u otros usuarios"),
    ("ru", "Не удалось записать", "другим пользователям"),
])
def test_rotation_errors_follow_live_language_and_do_not_echo_record(code, warning, exposed, capsys, monkeypatch):
    path = Path("PRIVATE.log")
    backup = Path("PRIVATE.log.1")
    backup.write_text("history")
    backup.chmod(0o644)
    state.config["log_file"] = str(path)
    assert state._setup_logger(str(path))
    state.config["language"] = code
    handler, = state.logger.handlers
    handler.maxBytes = 1
    state.logger.warning("first")
    backup.chmod(0o644)
    before = snapshot()
    report = doctor.render_doctor(doctor.run_doctor(state.config))
    monkeypatch.setattr(logging, "raiseExceptions", False)
    state.logger.warning("PRIVATE MESSAGE")
    error = capsys.readouterr().err
    assert warning in error and exposed in report
    assert "PRIVATE" not in report + error and snapshot() == before


def test_multiple_rotations_keep_expected_private_files():
    with_handler = PrivateRotatingFileHandler("events", maxBytes=40, backupCount=3)
    try:
        for n in range(6):
            with_handler.handle(logging.makeLogRecord({"msg": str(n)}))
            with_handler.doRollover()
        assert [Path("events." + str(n)).read_text().strip() for n in range(1, 4)] == ["5", "4", "3"]
    finally:
        with_handler.close()


@pytest.mark.parametrize("key", ["database_path", "log_file", "_active_log_path"])
@pytest.mark.parametrize("name", [".env", ".ENV", "profile/.env"])
def test_environment_files_reserved_before_any_writes(key, name, capsys):
    env = Path(name)
    env.parent.mkdir(exist_ok=True)
    env.write_text("KEY=PRIVATE")
    cfg = dict(state.config, **{key: name})
    before = snapshot()
    status = doctor.run_doctor(cfg)
    assert status["filesystem"]["storage_paths_conflict"] is True
    assert not config_io.save_config(cfg)
    with pytest.raises(ValueError):
        database.initialize(cfg)
    assert not state._setup_logger(name)
    assert "PRIVATE" not in capsys.readouterr().err
    assert env.read_text() == "KEY=PRIVATE" and snapshot() == before


@pytest.mark.parametrize("kind", ["rotation", "jsonl"])
def test_direct_writers_cannot_create_environment_file(kind):
    target = Path(".env")
    with pytest.raises(PermissionError):
        if kind == "rotation":
            PrivateRotatingFileHandler(target, backupCount=3).close()
        else:
            JsonlHandler(target).handle(logging.makeLogRecord({"msg": "sample"}))
    assert not target.exists()


def _fill_log():
    handler = PrivateRotatingFileHandler("session.log", maxBytes=1024, backupCount=3)
    for i in range(4):
        if i:
            handler.doRollover()
        handler.handle(logging.makeLogRecord({"msg": f"record {i}"}))
    return handler


@pytest.mark.parametrize("failure", ["session.log.3", "session.log.2", "session.log.1", "session.log", "open"])
def test_rotation_failure_preserves_all_records_and_can_retry(monkeypatch, failure):
    import os

    def records():
        return {p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_mode) for p in Path.cwd().iterdir()}

    handler = _fill_log()
    try:
        before = records()
        fired = []

        def inject(operation):
            def wrapped(source, *args, **kwargs):
                name = Path(source).name
                if not fired and (name == failure or (operation is os_open and failure == "open"
                                                       and name == "session.log")):
                    fired.append(True)
                    raise OSError("simulated filesystem failure")
                return operation(source, *args, **kwargs)
            return wrapped

        os_open = os.open
        with monkeypatch.context() as patch:
            for operation in ("rename", "replace", "link", "open"):
                patch.setattr(os, operation, inject(getattr(os, operation)))
            with pytest.raises(OSError):
                handler.doRollover()
        assert fired and records() == before
        handler.doRollover()
        assert Path("session.log").read_bytes() == b""
        assert [Path(f"session.log.{i}").read_text().strip() for i in range(1, 4)] == [
            "record 3", "record 2", "record 1"]
    finally:
        handler.close()


def test_rotation_never_adopts_a_backup_created_during_move(monkeypatch):
    import os
    handler = PrivateRotatingFileHandler("session.log", maxBytes=1000, backupCount=3)
    target = Path("session.log.1")
    link = os.link

    def collision(source, destination, **kwargs):
        target.write_bytes(b"another session")
        target.chmod(0o600)
        return link(source, destination, **kwargs)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "link", collision)
            with pytest.raises(FileExistsError):
                handler.doRollover()
        before = snapshot()
        with pytest.raises(PermissionError):
            handler.doRollover()
        assert snapshot() == before and target.read_bytes() == b"another session"
    finally:
        handler.close()


@pytest.mark.parametrize("change", ["mode", "link", "rename"])
def test_append_stops_if_open_log_becomes_unsafe(change, capsys):
    live = Path("session.log")
    assert state._setup_logger(str(live))
    state.logger.warning("first")
    if change == "mode":
        live.chmod(0o644)
    elif change == "link":
        Path("other").hardlink_to(live)
    else:
        live.rename("old")
        live.write_text("unrelated")
    before = snapshot()
    state.logger.warning("PRIVATE MESSAGE")
    err = capsys.readouterr().err
    assert snapshot() == before and "Could not write" in err and "PRIVATE" not in err
