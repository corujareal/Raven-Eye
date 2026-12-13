from pathlib import Path

import pytest

from raveneye_pkg import reports, state


@pytest.mark.parametrize("language,saved,prompt", [
    ("pt", "Arquivos salvos", "Abrir o relatório"),
    ("en", "Files saved", "Open the report"),
    ("es", "Archivos guardados", "Abrir el informe"),
    ("ru", "Файлы сохранены", "Открыть отчёт"),
])
def test_failed_exports_never_advertise_stale_files(tmp_path, monkeypatch, capsys, language, saved, prompt):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": language})
    monkeypatch.setattr(state, "QUIET_MODE", False)
    monkeypatch.setattr(state, "VERBOSE_LEVEL", 0)
    old = [Path("reports/PDF/fixture_report.pdf"), Path("fixture_report.pdf"),
           Path("fixture_events.jsonl"), Path("reports/PDF/LATEST.pdf")]
    for p in old:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("previous")

    def failed(*args):
        raise OSError("synthetic-secret")

    monkeypatch.setattr(reports, "save_report_pdf", failed)
    monkeypatch.setattr(reports, "save_scan_events", failed)
    prompts = []
    monkeypatch.setattr("builtins.input", lambda question: prompts.append(question) or "")
    reports.save_all_reports({"target": {"domain": "example.test"}}, "fixture")
    out = capsys.readouterr().out
    assert saved in out and prompt in prompts[0]
    assert "fixture_report.json" in out and "fixture_report.html" in out
    assert "OSError" in out and "synthetic-secret" not in out
    assert all(p.name not in out and p.read_text() == "previous" for p in old)
    assert "LATEST.pdf" not in out


def test_quiet_status_lists_only_current_files(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {})
    monkeypatch.setattr(state, "QUIET_MODE", True)
    monkeypatch.setattr(state, "VERBOSE_LEVEL", 3)

    def failed(*args):
        raise OSError("simulated failure")

    monkeypatch.setattr(reports, "save_report_pdf", failed)
    Path("demo_report.pdf").write_text("old")
    reports.save_all_reports({"target": {"domain": "example.test"}}, "demo")
    out = capsys.readouterr().out.splitlines()
    assert "demo.txt" in out
    assert all(Path(item).is_file() and not item.endswith(".pdf") for item in out)


@pytest.mark.parametrize("lang,answer", [("ru", "Д"), ("es", "S"), ("en", "Y"), ("pt", "s")])
def test_report_preview_accepts_local_answer_and_sanitizes_text(tmp_path, monkeypatch, capsys, lang, answer):
    monkeypatch.setattr(state, "config", {"language": lang})
    monkeypatch.setattr(reports.shutil, "which", lambda *_: None)
    monkeypatch.setattr("builtins.input", lambda *_: answer)
    path = tmp_path / "example.txt"
    original = "Café\x1b[31m https://example.test/?q=private-value\n"
    path.write_text(original, encoding="utf-8")
    reports._offer_open_report(str(path))
    rendered = capsys.readouterr().out
    assert "Café" in rendered and "private-value" not in rendered and "\x1b" not in rendered
    assert path.read_text(encoding="utf-8") == original


def test_failed_optional_export_does_not_reuse_old_path(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": "en"})
    monkeypatch.setattr(state, "QUIET_MODE", True)
    old = Path("demo_endpoints.txt")
    old.write_text("previous")
    write = Path.write_text

    def fail_one(path, *args, **kwargs):
        if path == old:
            raise PermissionError("synthetic-secret")
        return write(path, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", fail_one)
    reports.save_all_reports({"target": {"domain": "example.test"}}, "demo")
    result = capsys.readouterr()
    assert old.name not in result.out
    assert "Could not save" in result.err and "synthetic-secret" not in result.err
    assert old.read_text() == "previous"
    assert "demo_report.json" in result.out
