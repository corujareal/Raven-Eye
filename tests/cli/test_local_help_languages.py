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
        assert run.stdout.startswith(usage)
        assert options + ":" in run.stdout
        if code != "en":
            assert "show this help" not in run.stdout and "positional arguments:" not in run.stdout
    assert set(tmp_path.iterdir()) == {tmp_path / CONFIG_FILE}
