"""Only operate on isolated fake installation trees."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "installer" / "uninstall.sh"


def run(root, *args, language=None, response="", directory=None):
    env = {"PATH": os.defpath, "PYTHON": sys.executable, "HOME": str(root),
           "RAVENEYE_BIN_DIR": str(root / "bin"),
           "RAVENEYE_LIB_DIR": str(directory or root / "lib"),
           "RAVENEYE_SYSTEM_BIN_DIR": str(root / "system")}
    if language:
        env["RAVENEYE_LANG"] = language
    return subprocess.run(["sh", str(SCRIPT), *args], env=env, cwd=root, text=True,
                          capture_output=True, input=response, timeout=10)


@pytest.mark.parametrize("lang,heading,dry,cancel", [
    ("pt", "Uso", "nenhum arquivo", "Cancelado"),
    ("es", "Uso", "ningún archivo", "Cancelado"),
    ("en", "Usage", "no files", "Cancelled"),
    ("ru", "Использование", "Файлы не изменены", "Отменено"),
])
def test_saved_language_help_preview_and_cancel(tmp_path, lang, heading, dry, cancel):
    (tmp_path / "raven_eye_config.json").write_text(json.dumps({"language": lang}))
    lib = tmp_path / "lib"
    lib.mkdir()
    marker = lib / ".raveneye-install"
    marker.write_text("RavenEye 6.6.6\n")
    assert heading in run(tmp_path, "--help").stdout
    preview = run(tmp_path, "--dry-run")
    assert preview.returncode == 0 and dry in preview.stdout
    refused = run(tmp_path, response="n\n")
    assert refused.returncode != 0 and cancel in refused.stderr
    assert marker.is_file()


@pytest.mark.parametrize("marker,git", [(None, False), ("not RavenEye", False),
    ("RavenEye 6.6.6", True)])
def test_source_tree_is_not_an_installation(tmp_path, marker, git):
    lib = tmp_path / "lib"
    (lib / "raveneye_pkg").mkdir(parents=True)
    (lib / "RavenEye.py").touch()
    (lib / "raveneye_pkg" / "constants.py").touch()
    if marker:
        (lib / ".raveneye-install").write_text(marker)
    if git:
        (lib / ".git").write_text("gitdir: elsewhere")
    original = lib / "local-work"
    original.write_text("keep")
    result = run(tmp_path, "-y")
    assert result.returncode != 0
    assert original.read_text() == "keep"


def test_symlinked_parent_and_trailing_slash_do_not_bypass_checks(tmp_path):
    lib = tmp_path / "other" / "lib"
    lib.mkdir(parents=True)
    marker = lib / ".raveneye-install"
    marker.write_text("RavenEye 6.6.6\n")
    parent = tmp_path / "shortcut"
    parent.symlink_to(lib.parent, target_is_directory=True)
    for path in [str(parent / "lib"), str(parent / "lib") + "/"]:
        assert run(tmp_path, "-y", directory=path).returncode != 0
        assert marker.is_file()


def test_legacy_inventory_cannot_authorize_removing_private_data(tmp_path):
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / ".raveneye-install").write_text("RavenEye 6.6.6\n")
    private = ["raven_eye_config.json", "raven_eye_config.json.bak", ".env.local", ".env~",
               "raveneye_audit_log.txt.1", "records.jsonl", "logs/events.jsonl.1",
               "cache.sqlite", "cache.sqlite-shm", "custom.db", "custom.db-wal",
               "personal.sqlite3.bak", "data/notes.txt", "reports/saved.pdf", "app.log.1",
               "activity.LoG", "logs/trace.JSONL.1", "profile.Db", "profile.Db-wal",
               "session.sQLite-shm", "session.SQLite3-journal", "storage.db~", "state.jsonl~",
               ".ENV.local", "Reports/private.txt", "Data/second.txt", "RAVEN_EYE_CONFIG.JSON.bak"]
    supplied = ["RavenEye.py", ".env.example", "raveneye/reports/pdf.py"]
    entries = {}
    for name in private + supplied:
        path = lib / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"unchanged")
        entries[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (lib / ".raveneye-files.json").write_text(json.dumps(entries))
    result = run(tmp_path, "-y")
    assert result.returncode == 0, result.stderr
    assert all((lib / name).read_bytes() == b"unchanged" for name in private)
    assert not any((lib / name).exists() for name in supplied)


def test_language_override_and_invalid_config_do_not_execute_input(tmp_path):
    (tmp_path / "raven_eye_config.json").write_text("broken")
    assert "Uso" in run(tmp_path, "--help").stdout
    assert "Usage" in run(tmp_path, "--help", language="en").stdout
    invalid = run(tmp_path, "--help", language="$(touch should-not-run)")
    assert not (tmp_path / "should-not-run").exists()
    assert "Uso" in invalid.stdout


def test_uninstall_help_ignores_relative_home_and_honors_absolute_xdg(tmp_path):
    fake = tmp_path / "PRIVATE/.config/raveneye/raven_eye_config.json"
    fake.parent.mkdir(parents=True)
    fake.write_text('{"language":"ru"}')
    env = {"PATH": os.defpath, "HOME": "PRIVATE"}

    def help_text():
        return subprocess.run(["sh", str(SCRIPT), "--help"], env=env, cwd=tmp_path,
                              text=True, capture_output=True, timeout=10, check=True).stdout

    assert "Usage" in help_text()
    (tmp_path / "raven_eye_config.json").write_text('{"language":"es"}')
    assert "Usage" in help_text()
    env["RAVENEYE_PORTABLE"] = "1"
    assert "Opciones" in help_text()
    del env["RAVENEYE_PORTABLE"]
    env["XDG_CONFIG_HOME"] = str(fake.parents[1])
    assert "Использование" in help_text()
    assert fake.read_text() == '{"language":"ru"}'


def test_foreign_command_with_launcher_comment_is_preserved(tmp_path):
    command = tmp_path / "bin" / "raven"
    command.parent.mkdir()
    command.write_text("#!/bin/sh\n# RAVENEYE_LAUNCHER=1\n")
    assert run(tmp_path, "-y").returncode != 0
    assert command.exists()


@pytest.mark.parametrize("active", [True, False])
def test_incomplete_or_busy_install_is_preserved(tmp_path, active):
    directory = tmp_path / "lib"
    directory.mkdir()
    marker = directory / ".raveneye-install"
    if active:
        marker.write_text("RavenEye 6.6.6\n")
        (directory / ".raveneye-install.lock").mkdir()
    else:
        marker.write_text("RavenEye 6.6.6\nnot an installation\n")
    assert run(tmp_path, "-y").returncode != 0
    assert marker.exists()
