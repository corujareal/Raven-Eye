"""Offline legacy logger and rotation regressions."""
import logging
import os
import stat

import pytest

from raveneye.core.logger import PrivateRotatingFileHandler
from raveneye_pkg import state


def record(message, args=(), exc=None):
    return logging.LogRecord("fixture", logging.WARNING, "fake-path", 1, message, args, exc)


def test_rotating_logs_private_and_redacted(tmp_path):
    path = tmp_path / "legacy.log"
    path.write_text("old safe log\n")
    backup = tmp_path / "legacy.log.1"
    backup.write_text("old safe backup\n")
    if os.name == "posix":
        path.chmod(0o644)
        backup.chmod(0o644)
    handler = PrivateRotatingFileHandler(path, maxBytes=180, backupCount=3)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    try:
        for i in range(8):
            item = record('password="%s"; status=%s', ("synthetic-secret", f"safe-{i}"))
            item.api_key = "synthetic-extra"
            item.stack_info = "synthetic-stack"
            try:
                raise ValueError("synthetic-exception")
            except ValueError:
                import sys
                item.exc_info = sys.exc_info()
                item.exc_text = "synthetic-cached-exception"
            handler.handle(item)
        assert backup.exists()
        assert (tmp_path / "legacy.log.2").exists()
        for file in tmp_path.glob("legacy.log*"):
            data = file.read_text()
            assert "synthetic-" not in data
            if os.name == "posix":
                assert stat.S_IMODE(file.stat().st_mode) == 0o600
        assert "safe-7" in path.read_text()
        assert "exception details omitted" in path.read_text()
    finally:
        handler.close()


@pytest.mark.parametrize("suffix", ["", ".1", ".3"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory"])
def test_rotating_logger_rejects_unsafe_chain(tmp_path, suffix, kind):
    path = tmp_path / "legacy.log"
    original = tmp_path / "original"
    original.write_text("untouched")
    unsafe = tmp_path / ("legacy.log" + suffix)
    if kind == "symlink":
        unsafe.symlink_to(original)
    elif kind == "hardlink":
        os.link(original, unsafe)
    else:
        unsafe.mkdir()
    with pytest.raises(OSError):
        PrivateRotatingFileHandler(path)
    assert original.read_text() == "untouched"


def test_rotation_refuses_new_unsafe_backup(tmp_path, capsys):
    path = tmp_path / "legacy.log"
    handler = PrivateRotatingFileHandler(path, maxBytes=100, backupCount=3)
    try:
        handler.handle(record("safe message"))
        before = path.read_bytes()
        original = tmp_path / "original"
        original.write_text("untouched")
        (tmp_path / "legacy.log.2").symlink_to(original)
        handler.handle(record("password=synthetic-secret; " + "x" * 200))
        assert path.read_bytes() == before
        assert original.read_text() == "untouched"
        assert "synthetic-secret" not in capsys.readouterr().err
    finally:
        handler.close()


def test_legacy_setup_isolates_destination_and_closes_old_handler(tmp_path, monkeypatch):
    logger = logging.Logger("fixture")
    monkeypatch.setattr(state, "logger", logger)
    first, second = tmp_path / "first.log", tmp_path / "second.log"
    try:
        state._setup_logger(str(first), "INFO")
        old = logger.handlers[0]
        logger.info("first marker")
        state._setup_logger(str(second), "INFO")
        assert old.stream is None
        assert not logger.propagate
        logger.info("second marker")
        assert "second marker" not in first.read_text()
        assert "first marker" not in second.read_text()
    finally:
        state._setup_logger("")


def test_log_format_failure_does_not_disclose_raw_arguments(tmp_path, capsys):
    path = tmp_path / "legacy.log"
    handler = PrivateRotatingFileHandler(path)
    try:
        handler.handle(record("%d", ("synthetic-secret",)))
        assert "synthetic-secret" not in capsys.readouterr().err
        assert path.read_text() == ""
    finally:
        handler.close()


def test_structured_message_and_metadata_are_not_persisted_raw(tmp_path):
    path = tmp_path / "legacy.log"
    handler = PrivateRotatingFileHandler(path)
    try:
        item = record({"api_key": "synthetic-key", "status": "safe"})
        item.extra_context = {"password": "synthetic-metadata"}
        handler.handle(item)
        text = path.read_text()
        assert "synthetic-" not in text and "safe" in text
    finally:
        handler.close()


def test_failed_private_log_switch_retains_previous_handler(tmp_path, monkeypatch, capsys):
    logger = logging.Logger("fixture")
    monkeypatch.setattr(state, "logger", logger)
    first = tmp_path / "first.log"
    original = tmp_path / "original.txt"
    original.write_text("untouched", encoding="utf-8")
    rejected = tmp_path / "synthetic-rejected.log"
    rejected.symlink_to(original)
    try:
        assert state._setup_logger(str(first), "INFO") is True
        previous = logger.handlers[0]
        assert state._setup_logger(str(rejected), "DEBUG") is False
        assert logger.handlers == [previous]
        assert previous.stream is not None
        assert logger.level == logging.INFO
        logger.info("retained marker")
        assert "retained marker" in first.read_text(encoding="utf-8")
        assert original.read_text(encoding="utf-8") == "untouched"
        assert str(rejected) not in capsys.readouterr().err
    finally:
        assert state._setup_logger("") is True


def test_disabled_private_log_does_not_fall_back_to_stderr(tmp_path, monkeypatch, capsys):
    logger = logging.Logger("fixture")
    monkeypatch.setattr(state, "logger", logger)
    path = tmp_path / "private.log"
    try:
        assert state._setup_logger(str(path), "INFO") is True
        old = logger.handlers[0]
        logger.warning("before disable")
        assert state._setup_logger("") is True
        assert old.stream is None
        before = path.read_bytes()
        logger.warning("synthetic-disabled-marker")
        assert path.read_bytes() == before
        assert "synthetic-disabled-marker" not in capsys.readouterr().err
        assert not logger.propagate
        assert state._setup_logger(str(path), "INFO") is True
        logger.info("after enable")
        assert "after enable" in path.read_text()
    finally:
        state._setup_logger("")


@pytest.mark.parametrize("settings,expected", [
    ({"language": "en"}, "Could not open the private log."),
    ({"language": "pt"}, "Não foi possível abrir o log privado."),
    ({"language": "es"}, "No se pudo abrir el registro privado."),
    ({"language": "ru"}, "Не удалось открыть приватный журнал."),
    ({"language": "invalid"}, "Could not open the private log."),
    ({}, "Could not open the private log."),
])
def test_failed_initial_private_log_has_no_implicit_stderr_output(tmp_path, monkeypatch, capsys, settings, expected):
    logger = logging.Logger("fixture")
    monkeypatch.setattr(state, "logger", logger)
    monkeypatch.setattr(state, "config", settings)
    path = tmp_path / "rejected"
    path.mkdir()
    try:
        assert state._setup_logger(str(path), "INFO") is False
        assert capsys.readouterr().err == "[WARN] " + expected + "\n"
        logger.error("synthetic-rejected-marker")
        assert "synthetic-rejected-marker" not in capsys.readouterr().err
        assert not logger.propagate
        assert not list(path.iterdir())
    finally:
        state._setup_logger("")


@pytest.mark.parametrize("settings,expected", [
    ({"language": "en"}, "Could not write the private log."),
    ({"language": "pt"}, "Não foi possível gravar o log privado."),
    ({"language": "es"}, "No se pudo escribir en el registro privado."),
    ({"language": "ru"}, "Не удалось записать данные в приватный журнал."),
    ({"language": "invalid"}, "Could not write the private log."),
    ({}, "Could not write the private log."),
])
def test_local_log_write_failure_warning(tmp_path, monkeypatch, capsys, settings, expected):
    logger = logging.Logger("fixture")
    monkeypatch.setattr(state, "logger", logger)
    monkeypatch.setattr(state, "config", settings)
    path = tmp_path / "private.log"
    try:
        assert state._setup_logger(str(path), "INFO") is True
        capsys.readouterr()
        logger.warning("%d", "synthetic-private-argument")
        captured = capsys.readouterr()
        assert captured.err == "[WARN] " + expected + "\n"
        assert "synthetic-private-argument" not in captured.out + captured.err
        assert str(path) not in captured.err
        assert path.read_bytes() == b""
    finally:
        state._setup_logger("")
