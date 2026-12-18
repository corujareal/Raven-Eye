import json
from pathlib import Path
import subprocess
import sys

import pytest

from raveneye_pkg.reports import save_report_json, convert_report

ROOT = Path(__file__).resolve().parents[2]


def _pdf_output(path):
    import shutil

    if not shutil.which("pdftotext") or not shutil.which("pdfinfo"):
        pytest.skip("PDF inspection requires Poppler")
    body = subprocess.check_output(["pdftotext", "-layout", str(path), "-"],
                                   encoding="utf-8", timeout=15)
    info = subprocess.check_output(["pdfinfo", str(path)], encoding="utf-8", timeout=15)
    return body, next(line for line in info.splitlines() if line.startswith("Title:"))


@pytest.mark.parametrize("language,missing", [
    ("en", "No data"), ("pt", "Sem dados"), ("es", "Sin datos"), ("ru", "Нет данных"),
])
@pytest.mark.parametrize("fmt", ["txt", "html", "markdown", "pdf"])
def test_export_target_fields_are_private_and_use_live_language(tmp_path, monkeypatch, language, missing, fmt):
    from raveneye_pkg import state
    from raveneye_pkg.constants import CONFIG_FILE

    monkeypatch.chdir(tmp_path)
    saved = json.dumps({"language": "pt" if language == "en" else "en"})
    Path(CONFIG_FILE).write_text(saved)
    monkeypatch.setattr(state, "config", {"language": language})
    src = tmp_path / "old.json"
    for i, target in enumerate((
        {"ip": "192.0.2.42", "note": "PRIVATE_COMMENT"},
        {"domain": {"note": "PRIVATE_NOTE"}, "ip": ["PRIVATE_IP"]},
        {"domain": None, "ip": "N/A"},
        {"domain": "   ", "ip": None},
    )):
        original = json.dumps({"target": target})
        src.write_text(original)
        out = convert_report(src, f"out-{i}", fmt)
        if fmt == "pdf":
            body, title = _pdf_output(out)
            assert missing in title and "PRIVATE" not in title and "192.0.2.42" not in title
        else:
            body = out.read_text(encoding="utf-8")
        assert missing in body
        assert all(word not in body for word in ("N/A", "None", "PRIVATE"))
        if i == 0:
            assert "192.0.2.42" in body
        assert src.read_text() == original
        assert out.stat().st_mode & 0o077 == 0
    assert Path(CONFIG_FILE).read_text() == saved


@pytest.mark.parametrize("language,labels,missing,date", [
    ("en", ("Registrar", "Created on", "Expires on", "Name servers", "Contact email", "Archived page"),
     "No data", "Date"),
    ("pt", ("Registrador", "Criação", "Expiração", "Servidores de nomes", "E-mail de contato", "Página arquivada"),
     "Sem dados", "Data"),
    ("es", ("Registrador", "Creación", "Vencimiento", "Servidores de nombres", "Correo de contacto", "Página archivada"),
     "Sin datos", "Fecha"),
    ("ru", ("Регистратор", "Дата регистрации", "Срок действия", "Серверы имён", "Контактная почта", "Архивная страница"),
     "Нет данных", "Дата"),
])
def test_saved_report_optional_text_labels(tmp_path, monkeypatch, language, labels, missing, date):
    from raveneye_pkg import state

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": language})
    src = tmp_path / "local.json"
    src.write_text(json.dumps({
        "target": {"domain": "пример.test"},
        "whois": {"registrador": "Пример", "criacao": "2020", "expiracao": "N/A",
                  "name_servers": ["a.test", "b.test"], "email_contato": None},
        "archive": {"status": "ok", "url": "https://example.test/?token=PRIVATE", "timestamp": "2024"},
    }))
    text = convert_report(src, "result", "txt").read_text(encoding="utf-8")
    for label, value in zip(labels, ("Пример", "2020", missing, "a.test, b.test", missing, "https://example.test/")):
        assert f"{label}: {value}" in text
    assert f"{date}: 2024" in text and "PRIVATE" not in text and "N/A" not in text


@pytest.mark.parametrize("fmt", ["txt", "html", "markdown", "pdf", "json", "csv", "jsonl"])
def test_wrapped_local_report_with_metadata_target(tmp_path, monkeypatch, fmt):
    from raveneye.cli.log_viewer import export_report_file

    monkeypatch.chdir(tmp_path)
    src = tmp_path / "saved.json"
    original = json.dumps({
        "meta": {"target": {"domain": "пример.test", "ip": "192.0.2.42", "note": "PRIVATE"},
                 "timestamp": "2024-06-05"},
        "data": {"crawler": {"list": [{"url": "https://example.test/", "title": "Проверка"}]}},
    })
    src.write_text(original)
    if fmt == "jsonl":
        out = export_report_file(src, "result", fmt)
    else:
        out = convert_report(src, "result", fmt)
    if fmt == "pdf":
        body, title = _pdf_output(out)
        assert "пример.test" in title
    else:
        body = out.read_text(encoding="utf-8")
    if fmt == "csv":
        assert "Проверка" in body
    elif fmt in ("json", "jsonl"):
        data = json.loads(body)
        if fmt == "json":
            assert data["meta"]["target"] == data["data"]["target"]
            data = data["data"]
        assert data["target"] == {"domain": "пример.test", "ip": "192.0.2.42"}
        assert data["timestamp"].startswith("2024-06-05")
    else:
        assert "пример.test" in body and "192.0.2.42" in body and "2024-06-05" in body
    assert "PRIVATE" not in body and src.read_text() == original


@pytest.mark.parametrize("language,unknown", [
    ("en", "Unknown"), ("pt", "Desconhecido"), ("es", "Desconocido"), ("ru", "Неизвестно"),
])
@pytest.mark.parametrize("fmt", ["txt", "html", "markdown", "pdf"])
def test_optional_status_is_localized_without_echoing_objects(tmp_path, monkeypatch, language, unknown, fmt):
    from raveneye_pkg import state

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": language})
    src = tmp_path / "saved.json"
    src.write_text(json.dumps({
        "target": {"domain": "example.test"},
        "asset_intelligence": {
            "LocalA": {},
            "LocalB": {"status": {"note": "PRIVATE"}, "message": ["PRIVATE"], "http_status": {"note": "PRIVATE"}},
            "LocalC": {"status": "OK", "message": "Пример\n2026", "http_status": "204"},
        },
    }))
    out = convert_report(src, "report", fmt)
    body = _pdf_output(out)[0] if fmt == "pdf" else out.read_text(encoding="utf-8")
    assert body.count(unknown) >= 2 and "PRIVATE" not in body
    assert "unknown" not in body and "LocalC" in body and "Пример" in body and "2026" in body
    assert "204" in body


def test_metadata_target_never_overrides_explicit_data_or_converts_events():
    from raveneye.reports.local import read_saved_report

    meta = {"target": {"domain": "other.test", "ip": "192.0.2.42"}}
    target = {"domain": "original.test"}
    assert read_saved_report({"meta": meta, "data": {"target": target}})["target"] == target
    assert read_saved_report({"meta": meta, "data": {"event": "local"}}) is None
    assert read_saved_report({"meta": meta, "event": "local", "data": {"crawler": {}}}) is None
    assert read_saved_report({"meta": meta, "data": {"unrelated": "PRIVATE"}}) is None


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
