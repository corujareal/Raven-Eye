import json
from pathlib import Path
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
    import shutil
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
