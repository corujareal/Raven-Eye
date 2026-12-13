"""Offline behavior of the two log interfaces."""
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from raveneye.cli.log_viewer import _safe_log_line
from raveneye.cli.main import main
from raveneye_pkg import menus, state
from raveneye_pkg.constants import CONFIG_FILE


@pytest.mark.parametrize("code,label,help_text", [
    ("pt", "RESPOSTA", "Exporta registros"),
    ("en", "RESPONSE", "Export records"),
    ("es", "RESPUESTA", "Exporta registros"),
    ("ru", "ОТВЕТ", "Экспорт записей"),
])
def test_local_log_language(tmp_path, monkeypatch, code, label, help_text):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text(json.dumps({"language": code}))
    event = {"event": "search.response", "schema_version": "1.0", "data": {"titulo": "Café"}}
    line = _safe_log_line(json.dumps(event), language=code)
    assert label in line and "Café" in line
    runner = CliRunner()
    help_result = runner.invoke(main, ["log-export", "-h"])
    assert help_result.exit_code == 0 and help_text in help_result.output
    failure = runner.invoke(main, ["log-export", "missing", "all", "--output", "a.csv"])
    assert failure.exit_code == 1 and "FileNotFoundError" in failure.output
    assert "Traceback" not in failure.output


@pytest.mark.parametrize("needle", ["ação", "árbol", "ответ"])
def test_log_search_matches_unicode(tmp_path, monkeypatch, capsys, needle):
    path = tmp_path / "events.log"
    path.write_text(needle.upper() + "\n", encoding="utf-8")
    answers = iter([f"grep {needle}", "00"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    menus._log_file_viewer(str(path))
    assert needle.upper() in capsys.readouterr().out


def test_log_line_counts_and_invalid_numbers(tmp_path, monkeypatch, capsys):
    path = tmp_path / "events.log"
    path.write_text("hidden-content\n")
    answers = iter(["tail 0", "head ²", "tail " + "9" * 5000, "00"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    menus._log_file_viewer(str(path))
    assert "hidden-content" not in capsys.readouterr().out


def test_inventory_lists_regular_reports_once(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    root = tmp_path / "reports" / "sub"
    root.mkdir(parents=True)
    file = root / "RavenEye_virustotal_local.txt"
    file.write_text("fixture")
    (root / "RavenEye_link.txt").symlink_to(file)
    (root / "RavenEye_directory.txt").mkdir()
    (tmp_path / "outside.log").write_text("private")
    (root / "RavenEye_external.txt").symlink_to(tmp_path / "outside.log")
    assert menus._list_exportable_reports() == [str(file)]
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_book", lambda: None)
    monkeypatch.setattr(state, "config", {"log_file": ""})
    monkeypatch.setattr("builtins.input", lambda *_: "00")
    calls = []
    original = Path.rglob

    def counted(self, pattern):
        calls.append(pattern)
        return original(self, pattern)

    monkeypatch.setattr(Path, "rglob", counted)
    menus.menu_logs()
    output = capsys.readouterr().out
    assert output.count(str(file)) == 1 and "outside.log" not in output
    assert len(calls) == 1


def test_click_locale_updates_between_invocations(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    for code, text in [("ru", "локальные журналы"), ("es", "registros locales"), ("en", "local logs")]:
        Path(CONFIG_FILE).write_text(json.dumps({"language": code}))
        result = runner.invoke(main, ["-h"])
        assert result.exit_code == 0 and text in result.output


def test_local_log_confirmation_preserves_file_when_declined(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"es"}')
    src = Path("test.log")
    src.write_text("test data")
    result = CliRunner().invoke(main, ["log-delete", str(src)], input="no\n")
    assert result.exit_code == 1 and "Escribe 'SIM'" in result.output
    assert src.read_text() == "test data"
