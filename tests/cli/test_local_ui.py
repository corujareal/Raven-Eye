"""Offline regression coverage for common menus, diagnostics and local data."""
import ast
import json
from pathlib import Path
import sqlite3
from string import Formatter
import subprocess
import sys

import pytest

from raveneye_pkg import config_io, database, i18n, menus, state
from raveneye_pkg.constants import CONFIG_FILE, DEFAULT_CONFIG
from raveneye_pkg.doctor import render_doctor
from raveneye.cli.log_viewer import export_category, export_report_file

ROOT = Path(__file__).resolve().parents[2]


def test_catalog_is_complete_and_preserves_fields():
    def fields(text):
        return sorted(name for _, name, _, _ in Formatter().parse(text) if name is not None)

    catalog = i18n.CATALOG
    source = ast.parse(Path(i18n.__file__).read_text(encoding="utf-8"))
    data = next(n.value for n in source.body if isinstance(n, ast.Assign) and n.targets[0].id == "CATALOG")
    assert len(data.keys) == len(catalog)
    for key, row in catalog.items():
        assert len(row) == 3 and all(value.strip() for value in row)
        for value in row:
            assert fields(value) == fields(key), key
    for name in ("RavenEye.py", "raveneye_pkg/menus.py", "raveneye_pkg/doctor.py",
                 "raveneye/cli/log_viewer.py", "raveneye/cli/main.py", "raveneye/reports/pdf.py",
                 "raveneye_pkg/reports.py"):
        tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
        for call in ast.walk(tree):
            if isinstance(call, ast.Call) and getattr(call.func, "id", None) in {"_t", "t", "tr"}:
                for string in ast.walk(call.args[0]):
                    if isinstance(string, ast.Constant) and isinstance(string.value, str):
                        assert string.value in catalog


@pytest.mark.parametrize("index,code,title", [
    ("1", "en", "GENERAL SETTINGS"), ("2", "pt", "CONFIGURAÇÕES GERAIS"),
    ("3", "es", "CONFIGURACIÓN GENERAL"), ("4", "ru", "ОБЩИЕ НАСТРОЙКИ"),
])
def test_language_save_and_reopen(monkeypatch, tmp_path, capsys, index, code, title):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", DEFAULT_CONFIG.copy())
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    answers = iter(["33", index, "32", "00"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    menus.menu_config()
    assert title in capsys.readouterr().out
    assert config_io.load_config()["language"] == code == i18n.saved_language()
    assert Path(CONFIG_FILE).stat().st_mode & 0o077 == 0
    run = subprocess.run([sys.executable, "-S", str(ROOT / "RavenEye.py"), "report", "--version"],
                         cwd=tmp_path, capture_output=True, text=True, timeout=15, check=True)
    assert i18n.translate(code, "Available formats:") in run.stdout
    assert set(tmp_path.iterdir()) == {tmp_path / CONFIG_FILE}
    result = {"environment": {"termux": False, "venv": True}, "ok": False,
              "python": {"version": "3.11", "supported": True}, "runtime_dependencies": {},
              "playwright_browsers": {}, "filesystem": {"browser_locations": [],
              "database_parent_writable": True, "cwd_writable": True}}
    assert i18n.translate(code, "INCOMPLETE") in render_doctor(result, code)


@pytest.mark.parametrize("data", [b"[]", b"{", b"\xff", b"[" * 5000])
def test_unreadable_config_is_not_overwritten(monkeypatch, tmp_path, data):
    monkeypatch.chdir(tmp_path)
    path = Path(CONFIG_FILE)
    path.write_bytes(data)
    assert i18n.saved_language() == "pt"
    assert not config_io.save_config(config_io.load_config())
    assert path.read_bytes() == data


def test_config_does_not_follow_links(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    original = tmp_path / "other.json"
    original.write_text('{"language":"ru"}')
    Path(CONFIG_FILE).symlink_to(original)
    assert i18n.saved_language() == config_io.load_config()["language"] == "pt"
    assert not config_io.save_config(DEFAULT_CONFIG.copy())
    assert Path(CONFIG_FILE).is_symlink()
    assert original.read_text() == '{"language":"ru"}'


def test_failed_save_preserves_file(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    path = Path(CONFIG_FILE)
    path.write_text("{}", encoding="utf-8")
    config = config_io.load_config()
    assert config["language"] == "pt"
    monkeypatch.setattr(config_io.os, "replace", lambda *_: (_ for _ in ()).throw(PermissionError()))
    assert not config_io.save_config(config)
    assert path.read_text() == "{}"
    assert list(tmp_path.iterdir()) == [path.resolve()]


def test_environment_key_never_written_to_disk(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "SHODAN_API_KEY", "environment-only")
    cfg = config_io.load_config()
    assert config_io.save_config(cfg)
    assert not json.loads(Path(CONFIG_FILE).read_text())["shodan_api_key"]


def test_local_database_switch_preserves_last_good_connection(tmp_path):
    first, second, broken = [tmp_path / name for name in ("a.db", "b.db", "bad.db")]
    broken.write_bytes(b"invalid file")
    database.close()
    try:
        for path in (first, second):
            database.initialize({"database_path": str(path)})
            assert database.integrity_check()
            with sqlite3.connect(path) as db:
                assert db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [("meta",)]
        with pytest.raises(sqlite3.DatabaseError):
            database.initialize({"database_path": str(broken)})
        assert database.integrity_check()
        assert database._OPEN_PATH == second
    finally:
        database.close()


def test_unavailable_menu_option_never_requests_target(monkeypatch, capsys):
    monkeypatch.setattr(state, "config", DEFAULT_CONFIG.copy())
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_radiation", lambda: None)
    monkeypatch.setattr(menus.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(menus, "_get_target", lambda: pytest.fail("unexpected target prompt"))
    answers = iter(["1", "3", "4", "00"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    menus.menu_nuke()
    text = capsys.readouterr().out
    assert "indisponível nesta sessão" in text
    assert "install.sh" not in text and "sudo" not in text
    assert "3 -" not in text and "4 -" not in text


@pytest.mark.parametrize("args", [["scan"], ["scanner"], ["full"], ["full-scan"], ["-m", "scanner"],
                                  ["nuke", "--with-scanner"]])
def test_removed_commands_stop_before_initialization(tmp_path, args):
    p = subprocess.run([sys.executable, "-S", str(ROOT / "RavenEye.py"), *args],
                       cwd=tmp_path, text=True, capture_output=True, timeout=15)
    assert p.returncode == 2, p.stderr
    assert "Traceback" not in p.stderr
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("export", [export_report_file, export_category])
def test_export_never_truncates_input(tmp_path, export):
    src = tmp_path / "input.jsonl"
    src.write_text('{"category":"local","event":"test"}\n', encoding="utf-8")
    before = src.read_bytes()
    with pytest.raises(ValueError):
        if export == export_category:
            export(src, "local", src)
        else:
            export(src, src, "jsonl")
    assert src.read_bytes() == before
