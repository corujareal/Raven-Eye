"""File-only checks for broken JSONL records in local logs."""
import asyncio
import json
from pathlib import Path
import subprocess
import sys

import pytest
from click.testing import CliRunner

from raveneye.cli import log_viewer as logs
from raveneye.cli.main import main
from raveneye_pkg.constants import CONFIG_FILE
from raveneye_pkg.i18n import LocalDisplayError

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = '{"category":"local","id":1}\n\n{"api_key":"PRIVATE"\n{"category":"local","id":2}\n'


@pytest.mark.parametrize("code,notice,line", [
    ("pt", "Registro JSONL inválido", "linha 3"),
    ("en", "Invalid JSONL record", "line 3"),
    ("es", "Registro JSONL no válido", "línea 3"),
    ("ru", "Некорректная запись JSONL", "строка 3"),
])
def test_mixed_log_never_shows_raw_fragment_or_publishes_partial_export(
    tmp_path, monkeypatch, capsys, code, notice, line
):
    monkeypatch.chdir(tmp_path)
    src = Path("events.JSONL")
    src.write_text(SAMPLE, encoding="utf-8-sig")
    original = src.read_bytes()
    preview = logs.read_log_lines(src, language=code)
    assert notice in preview[2] and "PRIVATE" not in str(preview)
    assert '"id": 1' in preview[0] and '"id": 2' in preview[-1]

    async def stop(_interval):
        raise StopAsyncIteration

    monkeypatch.setattr(logs.asyncio, "sleep", stop)
    with pytest.raises(StopAsyncIteration):
        asyncio.run(logs.watch(src, language=code))
    watched = capsys.readouterr().out
    assert notice in watched and "PRIVATE" not in watched and '"id": 2' in watched

    for fmt in ("csv", "jsonl", "pdf"):
        dest = Path(f"output.{fmt}")
        for export, args in ((logs.export_category, ("local", dest)),
                             (logs.export_report_file, (dest, fmt))):
            with pytest.raises(LocalDisplayError) as exc:
                export(src, *args, language=code)
            assert line in str(exc.value) and "PRIVATE" not in str(exc.value)
            assert not dest.exists()
    assert src.read_bytes() == original


def test_both_log_commands_reject_partial_export_in_saved_language(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"es"}')
    Path("log.jsonl").write_text(SAMPLE)
    click = CliRunner().invoke(main, ["log-export", "log.jsonl", "local", "--output", "out.csv"])
    cli = subprocess.run([sys.executable, str(ROOT / "RavenEye.py"), "logs", "--export",
                          "log.jsonl", "--category", "local", "--output", "other.csv"],
                         text=True, capture_output=True, timeout=15)
    assert cli.returncode != 0 and click.exit_code == 1
    for text in (click.output, cli.stderr):
        assert "línea 3" in text and "PRIVATE" not in text and "Traceback" not in text
    assert not list(tmp_path.glob("*.csv"))


def test_jsonl_ignores_blank_lines_and_keeps_complete_last_record(tmp_path):
    src = tmp_path / "source.jsonl"
    src.write_text('\n{"category":"local","name":"Привет"}\n  \n{"category":"local","name":"Olá"}',
                   encoding="utf-8-sig")
    paths = [logs.export_category(src, "local", tmp_path / "filtered.jsonl"),
             logs.export_report_file(src, tmp_path / "full", "jsonl")]
    for path in paths:
        rows = map(json.loads, path.read_text(encoding="utf-8").splitlines())
        assert [row["name"] for row in rows] == ["Привет", "Olá"]


@pytest.mark.parametrize("fragment", [
    b'{"api_ke\xffy": "PRIVATE"}',
    b'  "api_key": "PRIVATE",',
    b'{"api_key": "PRIVATE"',
    b'[' * 5000,
], ids=["invalid-utf8", "fragment", "truncated", "too-deep"])
def test_unreadable_first_record_is_not_treated_as_text(tmp_path, fragment):
    src = tmp_path / "broken.jsonl"
    src.write_bytes(fragment + b'\n{"category":"local","id":1}\n')
    preview = logs.read_log_lines(src, language="en")
    assert "Invalid JSONL record" in preview[0] and "PRIVATE" not in str(preview)
    with pytest.raises(LocalDisplayError, match="line 1"):
        logs.export_report_file(src, tmp_path / "copy", "csv", language="en")
    with pytest.raises(LocalDisplayError, match="line 1"):
        logs.export_category(src, "local", tmp_path / "copy.csv", language="en")
    assert list(tmp_path.iterdir()) == [src]


def test_plain_log_keeps_text_but_hides_unfinished_object(tmp_path):
    path = tmp_path / "local.log"
    path.write_text('[INFO] ready\n{"api_key":"PRIVATE"\n')
    lines = logs.read_log_lines(path, language="en")
    assert lines == ["[INFO] ready", "[Invalid JSONL record hidden]"]


@pytest.mark.parametrize("language,notice,failure", [
    ("en", "Invalid UTF-8", "line 2"),
    ("pt", "UTF-8 inválido", "linha 2"),
    ("es", "UTF-8 no válido", "línea 2"),
    ("ru", "Некорректный UTF-8", "строка 2"),
])
def test_invalid_bytes_in_plain_log_never_expose_a_damaged_key(
    tmp_path, monkeypatch, capsys, language, notice, failure
):
    from raveneye_pkg import state
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"es"}' if language == "en" else '{"language":"en"}')
    monkeypatch.setattr(state, "config", {"language": language})
    source = Path("events.log")
    data = b'{"category":"local","id":1}\napi_ke\xffy=PRIVATE\nfinished\n'
    source.write_bytes(data)
    preview = logs.read_log_lines(source, language=language)

    async def stop(_):
        raise StopAsyncIteration

    monkeypatch.setattr(logs.asyncio, "sleep", stop)
    with pytest.raises(StopAsyncIteration):
        asyncio.run(logs.watch(source))
    watched = capsys.readouterr().out
    assert preview == watched.splitlines()
    assert "PRIVATE" not in watched and notice in preview[1] and preview[2] == "finished"
    for fmt in ("csv", "jsonl", "pdf"):
        out = tmp_path / ("copy." + fmt)
        for export, args in ((logs.export_report_file, (out, fmt)),
                             (logs.export_category, ("local", out))):
            with pytest.raises(LocalDisplayError, match=failure) as exc:
                export(source, *args)
            assert "PRIVATE" not in str(exc.value)
            assert not out.exists()
    assert source.read_bytes() == data
