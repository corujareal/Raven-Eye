"""Synthetic offline regression fixtures for local data maintenance."""
import base64
import csv
import json
import logging
import os
import sqlite3
import stat

import pytest

from raveneye.core import logger
from raveneye.cli.log_viewer import export_report_file, export_category
from raveneye.core.config import load_config
from raveneye.database.repository import ScanRepository
from raveneye.database.async_repository import AsyncScanRepository
from raveneye_pkg import config_io, state


def test_environment_only_key_is_not_persisted(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    monkeypatch.setattr(state, "SHODAN_API_KEY", "synthetic-env-only")
    monkeypatch.setattr(state, "config", {"_shodan_decoded": ""})
    config_io.save_config(state.config)
    assert json.loads(path.read_text())["shodan_api_key"] == ""
    config_io.save_config({"_shodan_decoded": "synthetic-explicit"})
    saved = json.loads(path.read_text())["shodan_api_key"]
    assert base64.b64decode(saved).decode() == "synthetic-explicit"


@pytest.mark.parametrize("raw", ["null", "[]", "scope: {exclude: [a], exclude: [b]}", "timeout_seconds: .nan"])
def test_yaml_ambiguous_or_invalid_config_is_rejected(tmp_path, raw):
    path = tmp_path / "config.yaml"
    path.write_text(raw)
    with pytest.raises(ValueError):
        load_config(path)


def test_logger_destinations_are_isolated(tmp_path):
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    first, second = logger.get_logger(str(a)), logger.get_logger(str(b))
    first.info("local-first")
    second.info("local-second")
    assert first is logger.get_logger(str(a))
    assert "local-first" in a.read_text() and "local-second" not in a.read_text()
    assert "local-second" in b.read_text() and "local-first" not in b.read_text()
    if os.name == "posix":
        assert stat.S_IMODE(a.stat().st_mode) == 0o600
    for instance in (first, second):
        for handler in list(instance.handlers):
            instance.removeHandler(handler)
            handler.close()


def test_jsonl_handler_refuses_link_destination(tmp_path):
    real = tmp_path / "real"
    real.write_text("unchanged")
    alias = tmp_path / "alias"
    alias.symlink_to(real)
    handler = logger.JsonlHandler(alias)
    record = logging.LogRecord("fixture", logging.INFO, "", 1, "local", (), None)
    with pytest.raises(OSError):
        handler.handle(record)
    assert real.read_text() == "unchanged"


def test_text_redaction_covers_cookie_and_quoted_values():
    raw = 'Cookie: a=fixture-one; b=fixture-two\n  fixture-folded\npassword="fixture three four"'
    clean = logger.redact(raw)
    for marker in ("fixture-one", "fixture-two", "fixture-folded", "fixture three four"):
        assert marker not in clean
    assert "fixture-hidden" not in logger.redact('{"password":"fixture-hidden","password":"other"}')


@pytest.mark.parametrize("category_export", [False, True])
def test_csv_formula_text_is_neutralized_without_changing_jsonl(tmp_path, category_export):
    source = tmp_path / "source.jsonl"
    row = {"category": "fixture", "=header": "@local", "value": "  =1+1", "numeric": -3}
    source.write_text(json.dumps(row) + "\n")
    out = tmp_path / "safe.csv"
    if category_export:
        export_category(str(source), "fixture", str(out), "csv")
    else:
        export_report_file(str(source), str(out), "csv")
    with out.open(newline="") as stream:
        result = list(csv.DictReader(stream))[0]
    assert result["'=header"] == "'@local"
    assert result["value"] == "'  =1+1"
    assert result["numeric"] == "-3"
    assert json.loads(source.read_text()) == row


@pytest.mark.asyncio
@pytest.mark.parametrize("driver", ["sync", "stdlib", "aiosqlite"])
async def test_evidence_migration_preserves_old_rows_and_is_idempotent(tmp_path, monkeypatch, driver):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            CREATE TABLE scans(id INTEGER PRIMARY KEY,target TEXT NOT NULL,created_at TEXT NOT NULL,mode TEXT,risk_score REAL);
            CREATE TABLE findings(id INTEGER PRIMARY KEY,scan_id INTEGER,name TEXT,severity TEXT,confidence TEXT,url TEXT,evidence TEXT,remediation TEXT,cwe TEXT,cve TEXT);
            INSERT INTO scans VALUES(1,'fixture.test','old','historical',0);
            INSERT INTO findings(id,scan_id,name) VALUES(1,1,'old finding');
        """)
    if driver == "sync":
        repo = ScanRepository(path)
        repo.init()
        repo.init()
    else:
        from raveneye.database import async_repository
        if driver == "aiosqlite":
            pytest.importorskip("aiosqlite")
        monkeypatch.setattr(async_repository, "USE_AIOSQLITE", driver == "aiosqlite")
        repo = AsyncScanRepository(path)
        await repo.init()
        await repo.init()
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT name,stage FROM findings").fetchall() == [("old finding","POSSIBLE")]
        assert conn.execute("SELECT target FROM scans").fetchall() == [("fixture.test",)]
