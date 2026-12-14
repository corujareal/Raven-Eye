import json
from pathlib import Path

import pytest

from raveneye_pkg.constants import CONFIG_FILE
from raveneye_pkg.reports import convert_report, save_report_json


@pytest.mark.parametrize("language,summary,target,pages", [
    ("en", "Executive summary", "Target", "Pages"),
    ("pt", "Resumo executivo", "Alvo", "Páginas"),
    ("es", "Resumen ejecutivo", "Objetivo", "Páginas"),
    ("ru", "Сводка", "Цель", "Страницы"),
])
@pytest.mark.parametrize("fmt", ["html", "txt", "markdown"])
def test_saved_locale_in_readable_reports(tmp_path, monkeypatch, language, summary, target, pages, fmt):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text(json.dumps({"language": language}))
    src = tmp_path / "input.json"
    save_report_json({
        "target": {"domain": "café.test"},
        "timestamp": "2025-02-03T12:34:56+00:00",
        "elapsed": 67.25,
        "crawler": {"endpoints": ["https://café.test/данные"]},
    }, str(src))
    text = convert_report(src, "output", fmt).read_text(encoding="utf-8")
    for value in [summary, target, pages, "café.test", "2025-02-03", "1m07s"]:
        assert value.casefold() in text.casefold()
    if fmt == "html":
        tag = "pt-BR" if language == "pt" else language
        assert f'<html lang="{tag}">' in text
    if language in {"en", "ru"}:
        assert "Subdomínios" not in text and "Paginas crawladas" not in text


def test_reexport_preserves_original_time_and_never_renders_untrusted_html(tmp_path):
    src = tmp_path / "saved.json"
    src.write_text(json.dumps({"meta": {"timestamp": "2025-01-02T03:04:05+00:00"},
        "summary": {"duration_seconds": 125}, "data": {"target": {"domain": "example.test"}}}))
    result = json.loads(convert_report(src, tmp_path / "again", "json").read_text())
    assert result["meta"]["timestamp"] == "2025-01-02T03:04:05+00:00"
    assert result["summary"]["duration_seconds"] == 125
    result["data"]["timestamp"] = "<script>bad()</script>"
    result["data"]["elapsed"] = "nan"
    src.write_text(json.dumps(result))
    html = convert_report(src, tmp_path / "example", "html").read_text()
    assert "<script>" not in html


def test_menu_and_cli_preserve_report_metadata(tmp_path):
    from raveneye.cli.log_viewer import export_report_file
    src = tmp_path / "input.json"
    src.write_text(json.dumps({"meta": {"timestamp": "2025-01-02T03:04:05+00:00"},
                               "summary": {"duration_seconds": 125},
                               "data": {"target": {"domain": "example.test"},
                                        "screenshots": ["local.png"]}}))
    out = json.loads(export_report_file(src, tmp_path / "menu", "jsonl").read_text())
    assert "screenshots" not in out
    assert out["timestamp"] == "2025-01-02T03:04:05+00:00"
    assert out["elapsed"] == 125


@pytest.mark.parametrize("code,anchor,summary,no_data", [
    ("PT-BR", "português", "RESUMO EXECUTIVO", "Sem dados"),
    ("EN", "english", "EXECUTIVE SUMMARY", "No data"),
    ("ES", "español", "RESUMEN EJECUTIVO", "Sin datos"),
    ("RU", "русский", "СВОДКА", "Нет данных"),
])
def test_localized_readme_examples_match_converter(tmp_path, monkeypatch, code, anchor, summary, no_data):
    from raveneye_pkg import state

    root = Path(__file__).resolve().parents[2]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": code[:2].lower()})
    readme = (root / f"README.{code}.md").read_text(encoding="utf-8")
    guide = (root / f"DOCUMENTATION.{code}.md").read_text(encoding="utf-8")
    sample = "examples/sample_report" + ("" if code == "PT-BR" else "." + code) + ".txt"
    assert f"]({sample})" in readme and "](examples/sample_report.json)" in readme
    assert f"](MIGRATION.md#{anchor})" in readme
    for doc in ("MIGRATION.md", "docs/scan-event-log-v1.md"):
        assert f"]({doc}#{anchor})" in guide
        assert f"## {anchor}" in (root / doc).read_text(encoding="utf-8").lower().splitlines()
    result = convert_report(root / "examples/sample_report.json", tmp_path / "out", "txt")
    text = result.read_text(encoding="utf-8")
    assert text == (root / sample).read_text(encoding="utf-8")
    assert summary in text and no_data in text and "example.test" in text
    assert not any(line.endswith(": ") for line in text.splitlines())
