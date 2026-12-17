"""Check the launcher's failure paths without installing or starting the app."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("code,missing,invalid,incomplete", [
    ("pt", "Não foi possível ler", "Caminho de instalação inválido", "incompleta ou inacessível"),
    ("en", "Could not read", "Invalid installation path", "incomplete or inaccessible"),
    ("es", "No se pudo leer", "Ruta de instalación no válida", "incompleta o es inaccesible"),
    ("ru", "Не удалось прочитать", "Неверный путь", "не завершена или недоступна"),
])
def test_launcher_messages_without_python(tmp_path, code, missing, invalid, incomplete):
    launcher = tmp_path / "raven"
    shutil.copyfile(ROOT / "installer/raven", launcher)
    sidecar = tmp_path / "raven.home"
    for content, expected in ((None, missing), ("PRIVATE", invalid), ("/PRIVATE/missing", incomplete)):
        if content:
            sidecar.write_text(content + "\n")
        result = subprocess.run(["sh", str(launcher)], cwd=tmp_path, text=True, capture_output=True,
                                env={"PATH": os.defpath, "RAVENEYE_LANG": code}, timeout=5)
        assert result.returncode == 1 and expected in result.stderr
        assert not result.stdout and "PRIVATE" not in result.stderr


def test_launcher_error_defaults_to_english(tmp_path):
    launcher = tmp_path / "raven"
    shutil.copyfile(ROOT / "installer/raven", launcher)
    result = subprocess.run(["sh", str(launcher)], cwd=tmp_path, text=True, capture_output=True,
                            env={"PATH": os.defpath}, timeout=5)
    assert result.returncode == 1
    assert "Could not read the raven.home file." in result.stderr


def test_version_probe_does_not_claim_an_elevated_session():
    script = (ROOT / "installer/install.sh").read_text()
    assert "sudo raven" not in script
    assert "Os privilégios administrativos não foram testados." in script
    assert "Administrative privileges were not tested." in script
    assert "No se comprobaron los permisos de administrador." in script
    assert "Права администратора не проверялись." in script
