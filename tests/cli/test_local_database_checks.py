"""Offline regression tests for diagnostics against a user-selected database."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from raveneye_pkg import doctor
from raveneye_pkg.constants import CONFIG_FILE

LAUNCHER = Path(__file__).resolve().parents[2] / "RavenEye.py"


def cli(folder, *args):
    return subprocess.run([sys.executable, str(LAUNCHER), *args], cwd=folder,
                          capture_output=True, text=True, timeout=15)


def config(folder, path, language="en"):
    (folder / CONFIG_FILE).write_text(json.dumps({
        "language": language, "database_path": str(path), "secret": "PRIVATE-VALUE",
    }), encoding="utf-8")


@pytest.mark.parametrize("language,missing", [
    ("pt", "Banco de dados não encontrado"),
    ("en", "Database not found"),
    ("es", "No se encontró la base de datos"),
    ("ru", "База данных не найдена"),
])
def test_check_missing_database_is_read_only(tmp_path, language, missing):
    config(tmp_path, "missing/local.db", language)
    result = cli(tmp_path, "database", "--integrity")
    assert result.returncode != 0
    assert missing in result.stderr and "integrity=FAILED" in result.stderr
    assert "PRIVATE-VALUE" not in result.stderr
    assert set(tmp_path.iterdir()) == {tmp_path / CONFIG_FILE}


@pytest.mark.parametrize("args", [("database", "--integrity"), ("database", "-i"), ("database",)])
def test_integrity_never_writes_to_an_existing_database(tmp_path, args):
    path = tmp_path / "Пример #1 ?á%.db"
    config(tmp_path, path.name)
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE example (name TEXT)")
        con.execute("INSERT INTO example VALUES ('café')")
        con.commit()
    finally:
        con.close()
    before = path.read_bytes()
    result = cli(tmp_path, *args)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "integrity=OK"
    assert path.read_bytes() == before
    assert set(tmp_path.iterdir()) == {path, tmp_path / CONFIG_FILE}


@pytest.mark.parametrize("raw", [b"", b"not a database"])
def test_empty_or_invalid_database_is_never_reinitialized(tmp_path, raw):
    config(tmp_path, "local.db")
    path = tmp_path / "local.db"
    path.write_bytes(raw)
    result = cli(tmp_path, "database", "-i")
    assert result.returncode != 0 and "integrity=FAILED" in result.stderr
    assert "Traceback" not in result.stderr
    assert path.read_bytes() == raw


def test_bad_configuration_never_checks_the_default_database(tmp_path):
    (tmp_path / CONFIG_FILE).write_text('{"database_path": 5}')
    path = tmp_path / "data" / "raveneye.db"
    path.parent.mkdir()
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE example (name TEXT)")
    con.close()
    before = path.read_bytes()
    result = cli(tmp_path, "database", "--integrity")
    assert result.returncode != 0 and "integrity=FAILED" in result.stderr
    assert path.read_bytes() == before


def test_doctor_checks_saved_directory_without_leaking_settings(tmp_path):
    config(tmp_path, "blocked/db.sqlite")
    (tmp_path / "blocked").write_text("ordinary file")
    result = cli(tmp_path, "doctor", "--json")
    assert "PRIVATE-VALUE" not in result.stdout + result.stderr
    assert "blocked" not in result.stdout
    report = json.loads(result.stdout)
    assert not report["filesystem"]["database_parent_writable"]
    assert not report["ok"] and result.returncode != 0
    assert not (tmp_path / "data").exists()


@pytest.mark.parametrize("setting,expected", [
    ("new/nested/folder/db.sqlite", True),
    ("occupied/local.db", False),
    ("existing_directory", False),
    ("link/local.db", False),
    ("", False),
    (None, False),
])
def test_doctor_status_tracks_usable_paths(tmp_path, monkeypatch, setting, expected):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "occupied").write_text("not a directory")
    (tmp_path / "existing_directory").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "absent")
    monkeypatch.setattr(doctor, "_available", lambda name: True)
    monkeypatch.setattr(doctor, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor, "chromium_runtime_smoke", lambda: (True, ""))
    result = doctor.run_doctor({"database_path": setting})
    assert result["filesystem"]["database_path_ready"] is expected
    assert result["ok"] is expected
    assert not (tmp_path / "new").exists() and not (tmp_path / "absent").exists()


def test_integrity_keeps_a_live_wal_database_unchanged(tmp_path):
    path = tmp_path / "live.db"
    config(tmp_path, path.name)
    con = sqlite3.connect(path)
    try:
        assert con.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        con.execute("CREATE TABLE example (name TEXT)")
        con.execute("INSERT INTO example VALUES ('café')")
        con.commit()
        wal = tmp_path / "live.db-wal"
        before = path.read_bytes(), wal.read_bytes()
        result = cli(tmp_path, "database", "--integrity")
        assert result.returncode == 0, result.stderr
        assert before == (path.read_bytes(), wal.read_bytes())
        assert con.execute("SELECT * FROM example").fetchone() == ("café",)
    finally:
        con.close()


@pytest.mark.parametrize("language,text", [
    ("pt", "Caminho do banco pronto"),
    ("en", "Database path ready"),
    ("es", "Ruta de la base de datos preparada"),
    ("ru", "Путь к базе данных готов"),
])
def test_doctor_path_status_is_localized(tmp_path, language, text):
    config(tmp_path, "missing/local.db", language)
    result = cli(tmp_path, "doctor")
    assert text + ": OK" in result.stdout
    assert "PRIVATE-VALUE" not in result.stdout + result.stderr
    assert not (tmp_path / "missing").exists()


def isolated_check(folder, *, without_sqlite=False):
    """Run outside the project with third-party Python packages unavailable."""
    import os
    env = os.environ.copy()
    env.pop("VIRTUAL_ENV", None)
    env.pop("PYTHONPATH", None)
    script = (
        "import runpy, sys\n"
        "sys.argv = [sys.argv[1], 'database', '--integrity']\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n"
    )
    if without_sqlite:
        script = "import sys\nsys.modules['sqlite3'] = None\n" + script
    return subprocess.run([sys.executable, "-I", "-S", "-c", script, str(LAUNCHER)],
                          cwd=folder, env=env, text=True, capture_output=True, timeout=15)


def test_integrity_uses_only_standard_library(tmp_path):
    config(tmp_path, "prueba.db", "es")
    path = tmp_path / "prueba.db"
    db = sqlite3.connect(path)
    try:
        db.execute("CREATE TABLE example (name TEXT)")
    finally:
        db.close()
    before = path.read_bytes()
    result = isolated_check(tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "integrity=OK"
    assert not result.stderr and path.read_bytes() == before
    assert set(tmp_path.iterdir()) == {path, tmp_path / CONFIG_FILE}


@pytest.mark.parametrize("language,warning", [
    ("pt", "Este Python não inclui suporte a SQLite"),
    ("en", "This Python installation lacks SQLite support"),
    ("es", "Esta instalación de Python no incluye soporte para SQLite"),
    ("ru", "В этой установке Python нет поддержки SQLite"),
])
def test_sqlite_unavailable_is_localized_without_traceback(tmp_path, language, warning):
    config(tmp_path, "missing/example.db", language)
    result = isolated_check(tmp_path, without_sqlite=True)
    assert result.returncode != 0
    assert "integrity=FAILED" in result.stderr and warning in result.stderr
    assert "Traceback" not in result.stderr and "PRIVATE-VALUE" not in result.stderr
    assert set(tmp_path.iterdir()) == {tmp_path / CONFIG_FILE}
