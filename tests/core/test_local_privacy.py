"""File-only tests for local logs, imported documents and export language."""
import asyncio
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from raveneye.cli import log_viewer as logs
from raveneye.core import logger
from raveneye_pkg import config_io, reports, state
from raveneye_pkg.constants import CONFIG_FILE
from raveneye_pkg.i18n import LocalDisplayError


@pytest.mark.parametrize("header", ["Cookie", "SET-COOKIE"])
def test_every_cookie_in_header_is_redacted(header):
    text = f"ready {header}: first=PRIVATE; second=PRIVATE, last=PRIVATE\nfinished"
    for safe in (logger.redact_text(text), logger.redact(json.dumps({"message": text}))):
        assert "PRIVATE" not in safe and "ready" in safe and "finished" in safe


@pytest.mark.parametrize("kind", ["rotation", "json"])
def test_log_mode_and_rotation(tmp_path, kind):
    target = tmp_path / "local.log"
    previous = os.umask(0)
    try:
        handler = (state.RotatingFileHandler(target, maxBytes=18, backupCount=2, encoding="utf-8")
                   if kind == "rotation" else logger.JsonlHandler(target))
        try:
            for _ in range(3):
                handler.handle(logging.makeLogRecord({"msg": "example local line"}))
        finally:
            handler.close()
    finally:
        os.umask(previous)
    if kind == "rotation":
        assert Path(str(target) + ".1").is_file()
    assert all(not (p.stat().st_mode & 0o077) for p in tmp_path.iterdir())


@pytest.mark.parametrize("link", ["symlink_to", "hardlink_to"])
def test_log_link_destinations_rejected(tmp_path, link):
    original = tmp_path / "original"
    original.write_bytes(b"unchanged")
    target = tmp_path / "log"
    getattr(target, link)(original)
    with pytest.raises(PermissionError):
        logger.JsonlHandler(target).handle(logging.makeLogRecord({"msg": "hello"}))
    assert not state._setup_logger(str(target))
    assert original.read_bytes() == b"unchanged"


def test_plain_watch_keeps_word_and_private_fields_together(tmp_path, monkeypatch, capsys):
    path = tmp_path / "hello.log"
    path.write_bytes(b"caf\xc3")
    chunks = iter([b"\xa9 tok", b"en=PRIVATE\n"])

    async def tick(_):
        chunk = next(chunks, None)
        if chunk is None:
            raise StopAsyncIteration
        with path.open("ab") as log:
            log.write(chunk)

    monkeypatch.setattr(logs.asyncio, "sleep", tick)
    with pytest.raises(StopAsyncIteration):
        asyncio.run(logs.watch(path))
    assert capsys.readouterr().out == "café token=<redacted>\n"


def test_legacy_notes_and_controls(tmp_path):
    src = tmp_path / "notes.jsonl"
    src.write_text("note\u202e local token=PRIVATE\n")
    preview = logs.read_log_lines(src, language="en")
    assert "note" in preview[0] and "PRIVATE" not in preview[0] and "\u202e" not in preview[0]
    assert "\u202e" not in logs._safe_log_line('{"message":"note\u202e"}')
    assert "PRIVATE" not in logs.export_report_file(src, tmp_path / "copy", "csv").read_text()


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "1e999", '1,"n":2', '"\\ud800"'])
def test_bad_json_never_partially_exported(tmp_path, bad):
    src = tmp_path / "bad.json"
    src.write_text('{"target":{},"n":' + bad + '}')
    with pytest.raises(ValueError):
        reports.convert_report(src, tmp_path / "result", "json")
    with pytest.raises(LocalDisplayError):
        logs.export_report_file(src, tmp_path / "out", "csv", language="en")
    assert list(tmp_path.iterdir()) == [src]


def test_duplicate_config_is_preserved(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = Path(CONFIG_FILE)
    raw = '{"language":"en","language":"ru"}'
    path.write_text(raw)
    cfg = config_io.load_config()
    assert cfg.get("_config_unreadable") and not config_io.save_config(cfg)
    assert path.read_text() == raw


def test_pdf_conversion_uses_unsaved_language(tmp_path, monkeypatch):
    from raveneye.reports import pdf
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"en"}')
    monkeypatch.setattr(state, "config", {"language": "ru"})
    src = Path("note.json")
    src.write_text('{"target":{"domain":"Привет.test"}}')
    seen = []
    original = pdf.render_pdf

    def capture(*args, **kwargs):
        seen.append(kwargs.get("language"))
        return original(*args, **kwargs)

    monkeypatch.setattr(pdf, "render_pdf", capture)
    if pdf._font_pair()[0] == "Helvetica":
        pytest.skip("No Cyrillic font installed")
    out = reports.convert_report(src, "copy", "pdf")
    assert seen == ["ru"]
    if shutil.which("pdftotext"):
        text = subprocess.check_output(["pdftotext", "-layout", str(out), "-"], encoding="utf-8")
        assert "Сводка" in text and "Привет.test" in text and "Executive summary" not in text


@pytest.mark.parametrize("value", ["\tfield", "\rfield", "\nfield", "  =1", "\u00a0+1", "\x1c-1", " @x"])
def test_csv_rejects_formula_prefixes_including_leading_whitespace(value):
    assert reports._csv_safe_cell(value) == "'" + value
    assert reports._csv_safe_cell("ordinary value") == "ordinary value"


def test_invalid_utf8_in_json_key_cannot_expose_private_value(tmp_path):
    original = tmp_path / "source.json"
    original.write_bytes(b'{"api_ke\xffy":"PRIVATE"}')
    with pytest.raises(LocalDisplayError):
        logs.export_report_file(original, tmp_path / "copy", "csv", language="en")
    with pytest.raises(LocalDisplayError):
        logs.read_log_lines(original, language="en")
    assert list(tmp_path.iterdir()) == [original]


def test_log_reader_and_export_use_the_session_language(tmp_path, monkeypatch, capsys):
    from click.testing import CliRunner
    from raveneye.cli.main import main

    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"en"}')
    monkeypatch.setattr(state, "config", {"language": "ru"})
    src = Path("events.jsonl")
    src.write_text('{"field":"PRIVATE"\n')

    async def stop(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(logs.asyncio, "sleep", stop)
    runner = CliRunner()
    result = runner.invoke(main, ["log-watch", str(src)])
    assert result.exit_code == 0 and "запись JSONL скрыта" in result.output
    assert "PRIVATE" not in result.output
    result = runner.invoke(main, ["log-export", str(src), "local", "--output", "out.csv"])
    assert result.exit_code == 1 and "строка 1" in result.output and "PRIVATE" not in result.output
    with pytest.raises(LocalDisplayError, match="строка 1"):
        logs.export_report_file(src, "copy", "csv")
    with pytest.raises(LocalDisplayError, match="línea 1"):
        logs.export_report_file(src, "copy", "csv", language="es")
    assert not list(tmp_path.glob("*.csv"))
    with pytest.raises(KeyboardInterrupt):
        logs.run_watch(str(src))
    assert "запись JSONL скрыта" in capsys.readouterr().out


@pytest.mark.parametrize("requested,heading", [(None, "Сводка"), ("es", "Resumen ejecutivo")])
def test_standalone_pdf_language_precedence(tmp_path, monkeypatch, requested, heading):
    from raveneye.reports import pdf

    if not shutil.which("pdftotext") or pdf._font_pair()[0] == "Helvetica":
        pytest.skip("Requires pdftotext and a local Cyrillic font")
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"en"}')
    monkeypatch.setattr(state, "config", {"language": "ru"})
    path = tmp_path / "session.pdf"
    pdf.render_pdf({"target": {"domain": "Проверка.test"}}, str(path), language=requested)
    text = subprocess.check_output(["pdftotext", "-layout", str(path), "-"], encoding="utf-8")
    assert heading in text and "Проверка.test" in text and "Executive summary" not in text
