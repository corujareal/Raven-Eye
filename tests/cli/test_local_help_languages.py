import json
from pathlib import Path
import subprocess
import sys

from click.testing import CliRunner
import pytest
from raveneye.cli.main import main
from raveneye_pkg.constants import CONFIG_FILE


@pytest.mark.parametrize("code,usage,options,commands,category,required", [
    ("pt", "Uso", "Opções", "Comandos", "CATEGORIA", "obrigatório"),
    ("es", "Uso", "Opciones", "Comandos", "CATEGORÍA", "obligatorio"),
    ("en", "Usage", "Options", "Commands", "CATEGORY", "required"),
    ("ru", "Использование", "Параметры", "Команды", "КАТЕГОРИЯ", "обязательно"),
])
def test_local_help_uses_saved_language(tmp_path, monkeypatch, code, usage, options, commands, category, required):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text(json.dumps({"language": code}))
    runner = CliRunner()
    root = runner.invoke(main, ["-h"])
    assert root.exit_code == 0 and commands + ":" in root.output
    export = runner.invoke(main, ["log-export", "--help"])
    assert export.exit_code == 0 and category in export.output
    assert required in export.output
    for out in [root.output, export.output]:
        assert out.startswith(usage) and options + ":" in out
        if code != "en":
            assert "Show this message" not in out and "[OPTIONS]" not in out
    launcher = Path(__file__).resolve().parents[2] / "RavenEye.py"
    for command in ("doctor", "report", "database", "logs"):
        run = subprocess.run([sys.executable, "-S", str(launcher), command, "-h"],
                             text=True, capture_output=True, timeout=10, check=True)
        assert run.stdout.startswith(f"{usage}: raven {command} ")
        assert options + ":" in run.stdout
        if code != "en":
            assert "show this help" not in run.stdout and "positional arguments:" not in run.stdout
    assert set(tmp_path.iterdir()) == {tmp_path / CONFIG_FILE}


@pytest.mark.parametrize("lang,usage,options,slogan,module,manual", [
    ("pt", "Uso", "Opções", "Eu vejo você", "FORÇA BRUTA", "MANUAL"),
    ("en", "Usage", "Options", "I see you", "BRUTE FORCE", "MANUAL"),
    ("es", "Uso", "Opciones", "Te veo", "FUERZA BRUTA", "MANUAL"),
    ("ru", "Использование", "Параметры", "Я тебя вижу", "ПЕРЕБОР", "РУКОВОДСТВО"),
])
def test_general_labels_and_banner(tmp_path, monkeypatch, capsys, lang, usage, options, slogan, module, manual):
    from raveneye_pkg import ascii_art, menus, state
    from raveneye_pkg.constants import TOOL_VERSION

    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text(json.dumps({"language": lang}))
    monkeypatch.setattr(state, "config", {"language": lang})
    launcher = Path(__file__).resolve().parents[2] / "RavenEye.py"

    def run(arg):
        return subprocess.check_output([sys.executable, "-S", str(launcher), arg], text=True, timeout=10)

    help_text = run("--help")
    assert help_text.startswith(usage + ":") and options + ":" in help_text
    assert module in help_text and slogan in help_text
    assert "show program's version number" not in help_text
    version = run("--version").strip()
    assert version == CliRunner().invoke(main, ["version"]).output.strip()
    assert TOOL_VERSION in version and slogan in version
    ascii_art.ascii_raven_eye_logo()
    ascii_art.ascii_main_hall()
    banner = capsys.readouterr().out
    assert slogan in banner and slogan.upper() in banner
    rows = [line for line in banner.splitlines() if line.startswith(("╔", "║", "╚"))]
    assert len(rows) == 14 and {len(line) for line in rows} == {72}
    assert len({len(line[1:-1].strip()) for line in rows[2:8]}) == 1
    monkeypatch.setattr("builtins.input", lambda *_: "")
    menus.show_manual("hall")
    output = capsys.readouterr().out
    assert module in output and manual in output
    assert list(tmp_path.iterdir()) == [Path(CONFIG_FILE).resolve()]
