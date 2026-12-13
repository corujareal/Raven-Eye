"""File-only regression tests for local exports and previews."""
import json
from pathlib import Path
import subprocess
import sys

import pytest
from click.testing import CliRunner

from raveneye.cli import log_viewer as logs
from raveneye.cli.main import main
from raveneye.core.logger import redact_text
from raveneye_pkg import menus, state
from raveneye_pkg.constants import CONFIG_FILE
from raveneye_pkg.i18n import LocalDisplayError

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("suffix", ["", "?view=PRIVATE", "#PRIVATE", "?view=PRIVATE#PRIVATE"])
def test_url_credentials_and_fragments_are_private(suffix):
    safe = redact_text(f"Info https://user:PRIVATE@[::1]:8080/doc{suffix} .")
    assert "PRIVATE" not in safe and "user:" not in safe
    assert "https://[::1]:8080/doc" in safe


@pytest.mark.parametrize("fmt", ["jsonl", "csv"])
@pytest.mark.parametrize("as_array", [False, True])
def test_pretty_printed_json_redacted_as_a_document(tmp_path, monkeypatch, capsys, fmt, as_array):
    item = {"api_key": "PRIVATE", "nested": {"password": "PRIVATE"}, "message": "Добро",
            "url": "https://user:PRIVATE@example.test/f#PRIVATE"}
    src = tmp_path / "notes.json"
    src.write_text(json.dumps([item] if as_array else item, indent=2), encoding="utf-8")
    before = src.read_bytes()
    out = logs.export_report_file(src, tmp_path / "notes-copy", fmt)
    answers = iter(["head 50", "00"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    menus._log_file_viewer(str(src))
    for value in (out.read_text(encoding="utf-8"), capsys.readouterr().out):
        assert "PRIVATE" not in value and "Добро" in value
    assert src.read_bytes() == before


@pytest.mark.parametrize("category", [True, False])
@pytest.mark.parametrize("fmt", ["csv", "jsonl", "pdf"])
def test_new_outputs_are_private_and_existing_files_survive(tmp_path, monkeypatch, category, fmt):
    monkeypatch.chdir(tmp_path)
    src = Path("source.jsonl")
    src.write_text('{"category":"notes","title":"hello"}\n')
    dest = Path("export." + fmt)

    def export():
        if category:
            return logs.export_category(src, "notes", dest)
        return logs.export_report_file(src, dest, fmt)

    assert export() == dest
    assert dest.stat().st_mode & 0o777 == 0o600
    dest.write_bytes(b"previous file")
    with pytest.raises(FileExistsError):
        export()
    assert dest.read_bytes() == b"previous file"


def test_race_does_not_replace_another_writers_output(tmp_path, monkeypatch):
    src = tmp_path / "input.txt"
    src.write_text("a\n")
    dest = tmp_path / "output.csv"
    original = logs._write_csv

    def concurrent_write(path, rows):
        original(path, rows)
        dest.write_bytes(b"other writer")

    monkeypatch.setattr(logs, "_write_csv", concurrent_write)
    with pytest.raises(FileExistsError):
        logs.export_report_file(src, dest, "csv")
    assert dest.read_bytes() == b"other writer"
    assert set(tmp_path.iterdir()) == {src, dest}


def test_export_failure_removes_partial_data(tmp_path, monkeypatch):
    src = tmp_path / "input.txt"
    src.write_text("example\n")

    def fail(path, rows):
        path.write_text("partial")
        raise OSError("write failed")

    monkeypatch.setattr(logs, "_write_csv", fail)
    with pytest.raises(OSError):
        logs.export_report_file(src, tmp_path / "result", "csv")
    assert list(tmp_path.iterdir()) == [src]


@pytest.mark.parametrize("code,warning,pdf_warning", [
    ("en", "already exists", "PDF export requires"),
    ("pt", "já existe", "exportação em PDF exige"),
    ("es", "ya existe", "exportación a PDF requiere"),
    ("ru", "уже существует", "Для экспорта в PDF"),
])
def test_localized_output_errors(tmp_path, monkeypatch, code, warning, pdf_warning):
    from raveneye.reports import pdf
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text(json.dumps({"language": code}))
    Path("log.jsonl").write_text('{"category":"local"}\n')
    Path("out.csv").write_text("keep")
    click = CliRunner().invoke(main, ["log-export", "log.jsonl", "local", "--output", "out.csv"])
    assert click.exit_code == 1 and warning in click.output
    cmd = [sys.executable, str(ROOT / "RavenEye.py"), "logs", "--export", "log.jsonl",
           "--category", "local", "--output", "out.csv"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    assert result.returncode != 0 and warning in result.stderr
    assert Path("out.csv").read_text() == "keep"
    monkeypatch.setattr(pdf, "_REPORTLAB_AVAILABLE", False)
    with pytest.raises(LocalDisplayError, match=pdf_warning):
        logs.export_category("log.jsonl", "local", "out.pdf")
    assert not Path("out.pdf").exists()


def test_guided_pdf_uses_active_language(tmp_path, monkeypatch, capsys):
    from raveneye.reports import pdf
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"pt"}')
    monkeypatch.setattr(state, "config", {"language": "ru"})
    monkeypatch.setattr(pdf, "_REPORTLAB_AVAILABLE", False)
    Path("input.log").write_text("fixture")
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_list_exportable_reports", lambda: ["input.log"])
    answers = iter(["1", "3", "out", "SIM", ""])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    menus._export_report_submenu()
    assert "Для экспорта в PDF" in capsys.readouterr().out


@pytest.mark.parametrize("ext", [".json", ".jsonl"])
def test_watch_never_prints_incomplete_json_or_split_utf8(tmp_path, capsys, monkeypatch, ext):
    import asyncio

    path = tmp_path / ("doc" + ext)
    record = json.dumps({"api_key": "PRIVATE", "label": "Добро"}, ensure_ascii=False,
                        indent=2 if ext == ".json" else None).encode() + b"\n"
    split = record.index("Д".encode()) + 1
    path.write_bytes(record[:split])
    polls = 0

    async def step(_interval):
        nonlocal polls
        polls += 1
        if polls == 1:
            with path.open("ab") as stream:
                stream.write(record[split:])
        if polls == 3:
            raise StopAsyncIteration

    monkeypatch.setattr(logs.asyncio, "sleep", step)
    with pytest.raises(StopAsyncIteration):
        asyncio.run(logs.watch(path))
    seen = capsys.readouterr().out
    assert seen.count("Добро") == 1 and "PRIVATE" not in seen and "\ufffd" not in seen


def test_malformed_json_does_not_fall_back_to_exposing_private_text(tmp_path):
    src = tmp_path / "broken.json"
    src.write_text('{\n  "api_key": "PRIVATE",\n')
    with pytest.raises(LocalDisplayError):
        logs.export_report_file(src, tmp_path / "broken-copy", "csv")
    with pytest.raises(LocalDisplayError):
        logs.read_log_lines(src, language="en")
    assert list(tmp_path.iterdir()) == [src]


def test_generic_json_with_target_keeps_message(tmp_path):
    src = tmp_path / "input.json"
    src.write_text('{"target":"local","message":"hello","password":"PRIVATE"}')
    out = logs.export_report_file(src, tmp_path / "copy", "jsonl")
    result = json.loads(out.read_text())
    assert result["message"] == "hello" and "PRIVATE" not in str(result)


@pytest.mark.parametrize("code,choice,copy", [
    ("en", "Choose CSV", "only be copied"),
    ("pt", "Escolha CSV", "só pode ser copiado"),
    ("es", "Elige CSV", "solo se puede copiar"),
    ("ru", "Выберите CSV", "скопировать только"),
])
def test_export_validation_is_localized(tmp_path, code, choice, copy):
    src = tmp_path / "example.pdf"
    src.write_bytes(b"%PDF-1.4\n")
    with pytest.raises(LocalDisplayError, match=copy):
        logs.export_report_file(src, tmp_path / "out.csv", "csv", language=code)
    with pytest.raises(LocalDisplayError, match=choice):
        logs.export_category(src, "local", tmp_path / "out.unknown", language=code)
    assert list(tmp_path.iterdir()) == [src]


def test_secondary_copy_failure_reports_existing_main_pdf(tmp_path, monkeypatch):
    from raveneye_pkg import reports

    def fail_copy(_):
        raise PermissionError

    monkeypatch.setattr(reports, "_publish_pdf_for_easy_access", fail_copy)
    src = tmp_path / "notes.txt"
    src.write_text("sample")
    out = tmp_path / "saved.pdf"
    with pytest.raises(LocalDisplayError, match="extra copy") as error:
        logs.export_report_file(src, out, "pdf", language="en")
    assert str(out) in str(error.value)
    assert out.read_bytes().startswith(b"%PDF")
