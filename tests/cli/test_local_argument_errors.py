"""Language, privacy and return codes of the two local command interfaces."""
import json
from pathlib import Path
import subprocess
import sys

from click.testing import CliRunner
import pytest

from raveneye.cli.main import main
from raveneye_pkg.constants import CONFIG_FILE

LAUNCHER = Path(__file__).resolve().parents[2] / "RavenEye.py"
LOCALES = [
    ("pt", "Uso", "[ERRO]", "Formato inválido", "Informe um valor", "Argumentos inválidos"),
    ("en", "Usage", "[ERROR]", "Invalid format", "Provide a value", "Invalid arguments"),
    ("es", "Uso", "[ERROR]", "Formato no válido", "Indica un valor", "Argumentos no válidos"),
    ("ru", "Использование", "[ОШИБКА]", "Недопустимый формат", "Укажите значение", "Неверные аргументы"),
]


def run(folder, *args):
    return subprocess.run([sys.executable, "-S", str(LAUNCHER), *args], cwd=folder,
                          capture_output=True, text=True, timeout=15)


@pytest.mark.parametrize("lang,usage,error,invalid,missing,generic", LOCALES)
def test_local_argument_errors(tmp_path, lang, usage, error, invalid, missing, generic):
    settings = tmp_path / CONFIG_FILE
    settings.write_text(json.dumps({"language": lang}))
    for args, reason in [
        (["report", "--format", "PRIVATE"], invalid),
        (["logs", "--category"], missing),
        (["report", "--format"], missing),
        (["logs", "--watch", "PRIVATE", "--delete", "PRIVATE"], generic),
        (["database", "--unknown=PRIVATE"], generic),
        (["doctor", "PRIVATE"], generic),
    ]:
        result = run(tmp_path, *args)
        assert result.returncode == 2 and not result.stdout
        assert result.stderr.startswith(f"{usage}: raven {args[0]} ")
        assert result.stderr.count(usage + ":") == 1
        assert error in result.stderr and reason in result.stderr
        assert "PRIVATE" not in result.stderr and "Traceback" not in result.stderr
        if args[0] == "report":
            assert "markdown" in result.stderr and "pdf" in result.stderr
        if args[-1] == "--category":
            assert "--category" in result.stderr.splitlines()[-1]
    assert set(tmp_path.iterdir()) == {settings}


@pytest.mark.parametrize("lang,usage,error,invalid,missing,generic", LOCALES)
def test_click_argument_errors(tmp_path, monkeypatch, lang, usage, error, invalid, missing, generic):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text(json.dumps({"language": lang}))
    runner = CliRunner()
    for args, reason in [
        (["log-export", "PRIVATE", "events"], "--output"),
        (["log-export", "PRIVATE", "events", "--output"], missing),
        (["log-watch", "PRIVATE"], None),
        (["log-delete", "--unknown=PRIVATE"], generic),
    ]:
        result = runner.invoke(main, args)
        assert result.exit_code == 2
        assert result.output.startswith(f"{usage}: main {args[0]} ")
        assert error in result.output
        if reason:
            assert reason in result.output
        assert "PRIVATE" not in result.output
        assert "Try '" not in result.output and "Error:" not in result.output
    failure = runner.invoke(main, ["log-export", "PRIVATE", "local", "--output", "out.csv"])
    assert failure.exit_code == 1 and failure.output.startswith(error)
    assert "PRIVATE" not in failure.output and "FileNotFoundError" in failure.output
    assert list(tmp_path.iterdir()) == [tmp_path / CONFIG_FILE]


@pytest.mark.parametrize("lang,usage,error,invalid,missing,generic", LOCALES)
def test_root_errors_hide_unrecognized_input(tmp_path, monkeypatch, lang, usage, error, invalid, missing, generic):
    monkeypatch.chdir(tmp_path)
    settings = tmp_path / CONFIG_FILE
    settings.write_text(json.dumps({"language": lang}))
    runner = CliRunner()
    for arg in ("PRIVATE", "--PRIVATE=untrusted"):
        cli = run(tmp_path, arg)
        click = runner.invoke(main, [arg])
        assert cli.returncode == click.exit_code == 2
        for output in (cli.stderr, click.output):
            assert "PRIVATE" not in output and "untrusted" not in output
            assert output.startswith(usage + ":") and error in output and generic in output
    help_result = runner.invoke(main, [])
    assert "--help" in help_result.output and generic not in help_result.output
    assert list(tmp_path.iterdir()) == [settings]
