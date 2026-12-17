import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from raveneye_pkg.reports import save_report_json, convert_report

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("fmt", ["txt", "json", "html", "markdown", "csv", "pdf"])
def test_local_conversion(tmp_path, fmt):
    source = tmp_path / "saved.json"
    save_report_json({
        "target": {"domain": "example.test"},
        "crawler": {"list": [{"title": "=danger", "url": "https://example.test/a?token=private-value"}],
                    "endpoints": ["<script>unsafe</script>"]},
        "unrecognized": "private-value",
    }, str(source))
    run = subprocess.run(
        [sys.executable, str(ROOT / "RavenEye.py"), "report", str(source), "-f", fmt, "-o", "result"],
        capture_output=True, text=True, cwd=tmp_path, timeout=20,
    )
    assert run.returncode == 0, run.stderr
    out = tmp_path / ("result." + ("md" if fmt == "markdown" else fmt))
    data = out.read_bytes()
    assert data and b"private-value" not in data
    assert not (tmp_path / "data").exists()
    if fmt == "html":
        assert b"&lt;script&gt;" in data and b"<script>" not in data
    if fmt == "csv":
        assert b"'=danger" in data
    if fmt == "pdf":
        assert data.startswith(b"%PDF")
    with pytest.raises(FileExistsError):
        convert_report(source, out, fmt)
    assert out.read_bytes() == data


@pytest.mark.parametrize("code,heading", [
    ("pt", "Resumo executivo"),
    ("es", "Resumen ejecutivo"),
    ("en", "Executive summary"),
    ("ru", "Сводка"),
])
def test_pdf_language_and_unicode(tmp_path, monkeypatch, code, heading):
    from raveneye.reports.pdf import _font_pair
    from raveneye_pkg.constants import CONFIG_FILE

    if not shutil.which("pdftotext") or _font_pair()[0] == "Helvetica":
        pytest.skip("Text extraction requires pdftotext and a local Cyrillic font")
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text(json.dumps({"language": code}))
    src = tmp_path / "saved.json"
    src.write_text(json.dumps({"target": {"domain": "Проверка.test"}}))
    out = convert_report(src, tmp_path / "result", "pdf")
    text = subprocess.check_output(["pdftotext", "-layout", str(out), "-"], encoding="utf-8")
    assert "Проверка.test" in text and heading in text
    assert "■" not in text and "\ufffd" not in text


def test_russian_pdf_never_silently_drops_cyrillic(tmp_path, monkeypatch):
    from raveneye.reports import pdf
    monkeypatch.setattr(pdf, "_font_pair", lambda: ("Helvetica", "Helvetica-Bold"))
    out = tmp_path / "result.pdf"
    with pytest.raises(RuntimeError, match="кириллицей"):
        pdf.render_pdf({"target": {"domain": "Проверка.test"}}, str(out), language="ru")
    assert not out.exists()


@pytest.fixture
def log_pdf(tmp_path, monkeypatch):
    from raveneye.reports.pdf import _font_pair

    if not shutil.which("pdftotext") or not shutil.which("pdfinfo") or _font_pair()[0] == "Helvetica":
        pytest.skip("Log PDF inspection requires Poppler and a local Cyrillic font")
    monkeypatch.chdir(tmp_path)

    def inspect(out):
        text = subprocess.check_output(["pdftotext", "-layout", str(out), "-"], encoding="utf-8", timeout=30)
        info = subprocess.check_output(["pdfinfo", str(out)], encoding="utf-8", timeout=30)
        assert out.stat().st_mode & 0o077 == 0
        assert "PRIVATE" not in text + info
        assert "■" not in text and "\ufffd" not in text
        return text, info

    return inspect


@pytest.mark.parametrize("code,title,line,record,empty", [
    ("en", "Local logs", "Line 1", "Record 1", "No records to display."),
    ("pt", "Logs locais", "Linha 1", "Registro 1", "Nenhum registro para exibir."),
    ("es", "Registros locales", "Línea 1", "Registro 1", "No hay registros para mostrar."),
    ("ru", "Локальные журналы", "Строка 1", "Запись 1", "Нет записей для отображения."),
])
def test_log_pdf_session_language_and_metadata(log_pdf, monkeypatch, code, title, line, record, empty):
    from raveneye.cli import log_viewer as logs
    from raveneye_pkg import state
    from raveneye_pkg.constants import CONFIG_FILE

    saved = json.dumps({"language": "es" if code == "en" else "en"})
    Path(CONFIG_FILE).write_text(saved)
    monkeypatch.setattr(state, "config", {"language": code})
    notes = Path("PRIVATE-client.log")
    notes.write_text("Проверка <b>literal</b> & café\ntoken=PRIVATE\n", encoding="utf-8")
    text, info = log_pdf(logs.export_report_file(notes, "notes", "pdf"))
    assert title in text and title in info and line in text
    assert "Проверка <b>literal</b> & café" in text and "N/A" not in text
    assert "'content'" not in text

    src = Path("PRIVATE-client.jsonl")
    src.write_text('{"category":"local","data":{"api_key":"PRIVATE","ok":false,"n":0}}\n')
    text, info = log_pdf(logs.export_category(src, "local", "selected.pdf"))
    assert title in info and record in text and '"ok": false' in text and '"n": 0' in text
    text, info = log_pdf(logs.export_category(src, "other", "empty.pdf"))
    assert empty in text and title in info and "N/A" not in text
    assert Path(CONFIG_FILE).read_text() == saved


def test_log_pdf_includes_last_record_and_long_values(log_pdf):
    from raveneye.cli.log_viewer import export_report_file

    src = Path("rows.jsonl")
    rows = [{"message": f"ROW-{n:04d}"} for n in range(1, 1002)]
    rows[0].update(note="segment " * 1500 + "ENDMARKER", password="PRIVATE")
    src.write_text("".join(json.dumps(row) + "\n" for row in rows))
    text, _ = log_pdf(export_report_file(src, "all", "pdf", language="en"))
    assert "ENDMARKER" in text
    assert [word for word in text.split('"') if word.startswith("ROW-")] == [row["message"] for row in rows]
    assert "Record 1001" in text


def test_log_pdf_missing_font_preserves_originals(tmp_path, monkeypatch):
    from raveneye.cli.log_viewer import export_report_file
    from raveneye.reports import pdf

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(pdf, "_font_pair", lambda: ("Helvetica", "Helvetica-Bold"))
    src = Path("notes.txt")
    src.write_text("Проверка\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="cirílicos"):
        export_report_file(src, "notes", "pdf", language="pt")
    assert src.read_text(encoding="utf-8") == "Проверка\n"
    assert not list(tmp_path.rglob("*.pdf"))


def test_log_pdf_hides_broken_json_and_keeps_adjacent_lines(log_pdf):
    from raveneye.cli.log_viewer import export_report_file

    src = Path("mixto.log")
    src.write_text('inicio\n{"token":"PRIVATE"\n"cookie": "PRIVATE",\n'
                   '{"token":"PRIVATE","message":"visible"}\nfin\n')
    text, _ = log_pdf(export_report_file(src, "informe", "pdf", language="es"))
    assert text.count("[Registro JSONL no válido oculto]") == 2
    assert all(word in text for word in ("inicio", "visible", "fin"))


def test_log_pdf_event_without_target_does_not_disclose_source(log_pdf):
    from raveneye.cli.log_viewer import export_report_file

    src = Path("PRIVATE-events.jsonl")
    src.write_text('{"schema_version":"1.0","event":"local.note","data":{}}\n')
    text, info = log_pdf(export_report_file(src, "events", "pdf", language="pt"))
    assert "[alvo omitido]" in text and "[alvo omitido]" in info


def test_log_pdf_bad_record_list_cannot_publish(tmp_path):
    from raveneye.reports.pdf import render_pdf
    from raveneye_pkg.i18n import LocalDisplayError

    out = tmp_path / "malformed.pdf"
    with pytest.raises(LocalDisplayError, match="lista de registros"):
        render_pdf({"records": "wrong type"}, str(out), language="es")
    assert not out.exists()


def test_log_pdf_interruption_keeps_published_copy(tmp_path, monkeypatch):
    from raveneye.cli.log_viewer import export_report_file
    from raveneye.reports import pdf

    monkeypatch.chdir(tmp_path)
    src = Path("notes.txt")
    src.write_text("example\n")
    out = export_report_file(src, "existing", "pdf", language="en")
    original = out.read_bytes()
    with pytest.raises(FileExistsError):
        export_report_file(src, "existing", "pdf", language="en")

    def interrupt(self, story, *, filename):
        Path(filename).write_bytes(b"%PDF partial")
        raise KeyboardInterrupt

    monkeypatch.setattr(pdf.BaseDocTemplate, "build", interrupt)
    with pytest.raises(KeyboardInterrupt):
        export_report_file(src, "cancelled", "pdf", language="en")
    assert not Path("cancelled.pdf").exists()
    assert out.read_bytes() == Path("reports/PDF/LATEST.pdf").read_bytes() == original
    assert all(path.read_bytes() == original for path in tmp_path.rglob("*.pdf"))
