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


@pytest.mark.parametrize("code,heading", [
    ("en", "Available formats:"), ("pt", "Formatos disponíveis:"),
    ("es", "Formatos disponibles:"), ("ru", "Доступные форматы:"),
])
def test_format_menu_prefers_unsaved_language_and_respects_custom_title(
    tmp_path, monkeypatch, capsys, code, heading
):
    from raveneye.cli.log_viewer import format_menu

    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"ru"}' if code == "en" else '{"language":"en"}')
    monkeypatch.setattr(state, "config", {"language": code})
    format_menu()
    assert capsys.readouterr().out.splitlines()[0] == heading
    format_menu(heading="CSV / PDF")
    assert capsys.readouterr().out.splitlines()[0] == "CSV / PDF"


def test_local_log_confirmation_preserves_file_when_declined(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"es"}')
    src = Path("test.log")
    src.write_text("test data")
    result = CliRunner().invoke(main, ["log-delete", str(src)], input="no\n")
    assert result.exit_code == 1 and "Escribe 'SIM'" in result.output
    assert src.read_text() == "test data"


@pytest.mark.parametrize("code,denied,missing", [
    ("en", "Permission denied", "missing or unreadable"),
    ("pt", "Permissão negada", "não existe"),
    ("es", "Permiso denegado", "no existe"),
    ("ru", "Доступ запрещён", "отсутствует"),
])
def test_watch_errors_use_the_live_language(tmp_path, monkeypatch, capsys, code, denied, missing):
    from raveneye.cli import log_viewer
    from raveneye_pkg.i18n import LocalDisplayError

    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"pt"}' if code == "en" else '{"language":"en"}')
    monkeypatch.setattr(state, "config", {"language": code})
    log = Path("events.log")
    log.write_text("ready\n")
    alias = Path("alias.log")
    alias.symlink_to(log)

    async def no_retry(_):
        pytest.fail("An initial input error must not leave the CLI waiting indefinitely")

    monkeypatch.setattr(log_viewer.asyncio, "sleep", no_retry)
    result = CliRunner().invoke(main, ["log-watch", str(alias)])
    assert result.exit_code == 1 and denied in result.output
    assert "PermissionError" not in result.output
    with pytest.raises(LocalDisplayError, match=missing):
        log_viewer.run_watch("missing.log")

    choices = iter(["watch alias.log", "00"])
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_book", lambda: None)
    monkeypatch.setattr("builtins.input", lambda *_: next(choices))
    menus.menu_logs()
    assert denied in capsys.readouterr().out

    choices = iter(["watch", "00"])
    monkeypatch.setattr(menus, "read_log_lines", lambda *_args, **_kwargs: [])
    menus._log_file_viewer(str(alias))
    assert denied in capsys.readouterr().out


@pytest.mark.parametrize("language,notice", [
    ("pt", "Ação cancelada. O arquivo não foi movido."),
    ("en", "Cancelled. The file was not moved."),
    ("es", "Acción cancelada. El archivo no se movió."),
    ("ru", "Действие отменено. Файл не перемещён."),
])
@pytest.mark.parametrize("interface", ["click", "logs", "menu", "viewer"])
def test_declined_log_move_keeps_file_and_explains_cancellation(
    tmp_path, monkeypatch, capsys, language, notice, interface,
):
    import subprocess
    import sys

    monkeypatch.chdir(tmp_path)
    saved = language if interface == "logs" else ("ru" if language == "en" else "en")
    settings = Path(CONFIG_FILE)
    original = json.dumps({"language": saved})
    settings.write_text(original, encoding="utf-8")
    monkeypatch.setattr(state, "config", {"language": language, "log_file": ""})
    source = Path("local.log")
    source.write_bytes(b"private-content\n")
    before = source.stat()
    if interface == "click":
        result = CliRunner().invoke(main, ["log-delete", source.name, "--confirm", "no"])
        assert result.exit_code == 1
        output = result.output
    elif interface == "logs":
        script = Path(__file__).resolve().parents[2] / "RavenEye.py"
        result = subprocess.run(
            [sys.executable, str(script), "logs", "--delete", source.name],
            input="no\n", text=True, capture_output=True, timeout=15,
        )
        assert result.returncode == 1
        output = result.stdout + result.stderr
    else:
        monkeypatch.setattr(menus, "_clear_screen", lambda: None)
        monkeypatch.setattr(menus, "ascii_book", lambda: None)
        choice = "delete local.log" if interface == "menu" else "delete"
        answers = iter([choice, "no", "00"])
        monkeypatch.setattr("builtins.input", lambda *_: next(answers))
        if interface == "menu":
            menus.menu_logs()
        else:
            menus._log_file_viewer(source.name)
        output = capsys.readouterr().out
    assert source.read_bytes() == b"private-content\n"
    assert source.stat().st_ino == before.st_ino and source.stat().st_mode == before.st_mode
    assert settings.read_text(encoding="utf-8") == original
    assert set(tmp_path.iterdir()) == {source.resolve(), settings.resolve()}
    assert "private-content" not in output
    assert notice in output and "PermissionError" not in output


def test_refused_link_is_not_a_cancelled_move(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": "en"})
    source = Path("notes.log")
    source.write_bytes(b"private-content")
    alias = Path("alias.log")
    alias.symlink_to(source)
    result = CliRunner().invoke(main, ["log-delete", alias.name, "--confirm", "SIM"])
    assert result.exit_code == 1 and "Cancelled" not in result.output
    assert "private-content" not in result.output
    assert alias.is_symlink() and source.read_bytes() == b"private-content"
    assert not Path(".raveneye_trash").exists()
