"""Read only local fixtures. Never change system permissions or real user data."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
from click.testing import CliRunner

from raveneye.cli import log_viewer as logs
from raveneye.cli.main import main
from raveneye.core import private_files
from raveneye_pkg import reports, state
from raveneye_pkg.constants import CONFIG_FILE
from raveneye_pkg.i18n import LocalDisplayError

ROOT = Path(__file__).resolve().parents[2]


def _read(action, src, out):
    if action == "preview":
        return logs.read_log_lines(src, language="en")
    if action == "category":
        return logs.export_category(src, "note", out, "jsonl")
    if action == "convert":
        return reports.convert_report(src, out, "json")
    if action == "publish":
        return reports._publish_pdf_for_easy_access(str(src), str(out))
    return logs.export_report_file(src, out, "pdf" if action == "copy" else "csv")


@pytest.mark.parametrize("action,suffix", [
    ("preview", ".log"), ("category", ".jsonl"), ("export", ".txt"),
    ("export", ".json"), ("export", ".jsonl"), ("convert", ".json"),
    ("copy", ".pdf"), ("publish", ".pdf"),
])
@pytest.mark.parametrize("kind", ["symlink", "hardlink", "parent", "owner"])
def test_only_direct_single_owner_files_can_be_read(tmp_path, monkeypatch, action, suffix, kind):
    folder = tmp_path / "files"
    folder.mkdir()
    original = folder / ("data" + suffix)
    content = b'%PDF-1.4\nfixture' if suffix == ".pdf" else b'{"target":{},"category":"note"}\n'
    original.write_bytes(content)
    mode = original.stat().st_mode
    src = tmp_path / ("alias" + suffix)
    if kind == "parent":
        (tmp_path / "alias").symlink_to(folder, target_is_directory=True)
        src = tmp_path / "alias" / original.name
    elif kind == "owner":
        src = original
        info = original.stat()
        check = private_files.check_regular

        def simulate_foreign_owner(current):
            if os.path.samestat(info, current):
                with monkeypatch.context() as patch:
                    patch.setattr(private_files, "_uid", lambda: info.st_uid + 1)
                    return check(current)
            return check(current)

        monkeypatch.setattr(private_files, "check_regular", simulate_foreign_owner)
    elif kind == "symlink":
        src.symlink_to(original)
    else:
        src.hardlink_to(original)
    before = set(tmp_path.rglob("*"))
    with pytest.raises(PermissionError):
        _read(action, src, tmp_path / "result")
    assert set(tmp_path.rglob("*")) == before
    assert original.read_bytes() == content and original.stat().st_mode == mode


@pytest.mark.parametrize("code,phrase", [
    ("en", "your account"), ("pt", "sua conta"), ("es", "tu cuenta"), ("ru", "учётной записи"),
])
def test_cli_input_error_uses_selected_language_without_paths(tmp_path, monkeypatch, code, phrase):
    monkeypatch.chdir(tmp_path)
    src = Path("PRIVATE.json")
    src.write_text('{"target":{},"category":"local"}\n')
    alias = Path("PRIVATE-link.json")
    alias.symlink_to(src)
    Path(CONFIG_FILE).write_text(json.dumps({"language": code}))
    result = subprocess.run(
        [sys.executable, str(ROOT / "RavenEye.py"), "report", str(alias), "-f", "txt", "-o", "copy"],
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode != 0 and phrase in result.stderr
    assert "PRIVATE" not in result.stderr and "Traceback" not in result.stderr
    Path(CONFIG_FILE).write_text('{"language":"en"}')
    monkeypatch.setattr(state, "config", {"language": code})
    click = CliRunner().invoke(main, ["log-export", str(alias), "local", "--output", "copy.csv"])
    assert click.exit_code == 1 and phrase in click.output and "PRIVATE" not in click.output
    assert not list(tmp_path.glob("copy*"))


@pytest.mark.parametrize("filtered", [True, False])
@pytest.mark.parametrize("fmt", ["csv", "jsonl", "pdf"])
def test_replaced_input_cancels_even_streamed_export(tmp_path, monkeypatch, filtered, fmt):
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "events.jsonl"
    src.write_text('{"category":"note","id":1}\n')
    replacement = Path("next")
    replacement.write_text('{"category":"note","id":2}\n')
    original = logs.redact_event

    def change_file(row):
        replacement.replace(src)
        return original(row)

    monkeypatch.setattr(logs, "redact_event", change_file)
    with pytest.raises(LocalDisplayError, match="cambió"):
        if filtered:
            logs.export_category(src, "note", "copy", fmt, language="es")
        else:
            logs.export_report_file(src, "copy", fmt, language="es")
    assert list(tmp_path.iterdir()) == [src]
    assert json.loads(src.read_text())["id"] == 2


@pytest.mark.parametrize("action", ["copy", "publish"])
def test_pdf_input_changed_during_copy_does_not_replace_previous_files(tmp_path, monkeypatch, action):
    source = tmp_path / "sample.pdf"
    source.write_bytes(b"%PDF-1.4\nfixture")
    dest = tmp_path / "published"
    dest.mkdir()
    latest = dest / "LATEST.pdf"
    latest.write_bytes(b"%PDF-1.4\nprevious")
    index = dest / "INDEX.txt"
    index.write_bytes(b"old index\n")
    before = set(tmp_path.rglob("*"))
    original = shutil.copyfileobj

    def change_file(reader, writer, *args, **kwargs):
        original(reader, writer, *args, **kwargs)
        with source.open("ab") as changed:
            changed.write(b"changed")

    monkeypatch.setattr(shutil, "copyfileobj", change_file)
    with pytest.raises(PermissionError):
        _read(action, source, dest)
    assert set(tmp_path.rglob("*")) == before
    assert index.read_bytes() == b"old index\n" and latest.read_bytes() == b"%PDF-1.4\nprevious"


def test_pdf_copy_preserves_binary_content_and_access_time_is_not_a_write(tmp_path):
    src = tmp_path / "fixture.pdf"
    original = b"%PDF-1.4\n" + bytes(range(256)) * 1000
    src.write_bytes(original)
    out = logs.export_report_file(src, tmp_path / "copy", "pdf")
    assert out.read_bytes() == src.read_bytes() == original
    assert out.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "encoding"])
def test_immediate_preview_hides_linked_or_damaged_lines(tmp_path, monkeypatch, capsys, kind):
    monkeypatch.setattr(state, "config", {"language": "pt"})
    monkeypatch.setattr(reports.shutil, "which", lambda *_: None)
    monkeypatch.setattr("builtins.input", lambda *_: "s")
    src = tmp_path / "original"
    report = tmp_path / "copy.txt"
    if kind == "encoding":
        report.write_bytes(b'{"api_ke\xffy":"PRIVATE"}\nvalid\n')
    else:
        src.write_text("PRIVATE")
        getattr(report, kind + "_to")(src)
    reports._offer_open_report(str(report))
    result = capsys.readouterr()
    assert "PRIVATE" not in result.out + result.err
    if kind == "encoding":
        assert "valid" in result.out and "UTF-8" in result.out
    else:
        assert "sua conta" in result.err


def test_invalid_pdf_leaves_original_and_no_copy(tmp_path):
    src = tmp_path / "broken.pdf"
    src.write_bytes(b"invalid")
    with pytest.raises(ValueError, match="PDF"):
        logs.export_report_file(src, tmp_path / "copy", "pdf")
    assert list(tmp_path.iterdir()) == [src] and src.read_bytes() == b"invalid"


@pytest.mark.parametrize("suffix", [".txt", ".log"])
@pytest.mark.parametrize("fmt", ["jsonl", "csv"])
def test_mixed_text_does_not_export_private_json_fields(tmp_path, suffix, fmt):
    src = tmp_path / ("notes" + suffix)
    src.write_text(
        '[INFO] started\n{"message":"café","api_key":"PRIVATE","details":{"password":"PRIVATE"}}\n'
        '{"token":"PRIVATE"\n  "password": "PRIVATE",\n[INFO] finished\n', encoding="utf-8"
    )
    before = src.read_bytes()
    shown = logs.read_log_lines(src, language="en")
    output = logs.export_report_file(src, tmp_path / "copy", fmt, language="en")
    for text in ("\n".join(shown), output.read_text(encoding="utf-8")):
        assert "PRIVATE" not in text
        assert "café" in text and "started" in text and "finished" in text
        assert "[REDACTED]" in text and "Invalid JSONL" in text
    assert src.read_bytes() == before


@pytest.mark.parametrize("suffix", [".log", ".txt"])
def test_plain_text_stream_keeps_original_lines_and_full_json_records(tmp_path, monkeypatch, suffix):
    src = tmp_path / ("notes" + suffix)
    doc = {"schema_version": "1.0", "event": "integration.status",
           "data": {"message": "Olá\u2028Mundo", "token": "PRIVATE", "extra": "kept"}}
    src.write_text("1.00\n\twords\n\n" + json.dumps(doc, ensure_ascii=False) + "\n", encoding="utf-8")
    write = logs._write_export

    def check(out, fmt, rows, *args, **kwargs):
        assert not isinstance(rows, list)
        return write(out, fmt, rows, *args, **kwargs)

    monkeypatch.setattr(logs, "_write_export", check)
    out = logs.export_report_file(src, tmp_path / "copy", "jsonl")
    records = [json.loads(line) for line in out.read_text(encoding="utf-8").split("\n") if line]
    assert [row["line"] for row in records] == [1, 2, 3, 4]
    assert [row["content"] for row in records[:3]] == ["1.00", "\twords", ""]
    doc["data"]["token"] = "[REDACTED]"
    assert json.loads(records[3]["content"]) == doc
