"""Synthetic maintenance disclosure checks, without network or real secrets."""
import json
import logging
import traceback

import pytest

from raveneye.core.logger import redact_data
from raveneye.cli.log_viewer import export_report_file, _safe_log_line
from raveneye_pkg import menus, reports, state
from raveneye.database.migrator import migrate, MigrationError


MARKER = "SYNTHETIC_LOCAL_MAINTENANCE_ONLY"
SAFE = "readable fixture status"


@pytest.mark.parametrize("field", ["apiKey", "accessToken", "refreshToken", "clientSecret",
                                  "sessionId", "_shodan_decoded", "id_token"])
def test_new_structured_aliases(field):
    value = redact_data({field: MARKER, "status": SAFE})
    assert value[field] == "[REDACTED]"
    assert value["status"] == SAFE


@pytest.mark.parametrize("fmt", ["jsonl", "csv"])
def test_historical_js_values_in_converted_report(tmp_path, fmt):
    source = tmp_path / "old.json"
    original = {"secrets_js": [{"valor": MARKER, "value": MARKER, "tipo": SAFE}],
                "value": "ordinary value"}
    source.write_text(json.dumps(original))
    output = export_report_file(str(source), str(tmp_path / "safe"), fmt)
    result = output.read_text()
    assert MARKER not in result
    assert SAFE in result and "ordinary value" in result
    assert json.loads(source.read_text()) == original


def test_historical_js_event_value_in_view():
    row = {"event": "javascript.secret_hint",
           "data": {"value": MARKER, "type": SAFE}}
    result = _safe_log_line(json.dumps(row))
    assert MARKER not in result and SAFE in result


def test_legacy_pager_only_receives_sanitized_text(tmp_path, monkeypatch):
    path = tmp_path / "old.log"
    path.write_text(json.dumps({"api_key": MARKER, "status": SAFE}) + "\n")
    answers = iter(["less", "00"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    monkeypatch.setattr(menus.shutil, "which", lambda _: "/usr/bin/less")
    calls = []
    def pager(args, **kwargs):
        calls.append(args)
        assert args == ["less"]
        assert MARKER not in kwargs["input"] and SAFE in kwargs["input"]
        assert kwargs["env"]["LESSSECURE"] == "1"
    monkeypatch.setattr(menus.subprocess, "run", pager)
    menus._log_file_viewer(str(path))
    assert calls == [["less"]]
    assert MARKER in path.read_text()


@pytest.mark.parametrize("language, expected_error", [
    ("en", "Export failed (OSError)."),
    ("pt", "Falha na exportação (OSError)."),
    ("es", "Error de exportación (OSError)."),
    ("ru", "Ошибка экспорта (OSError)."),
])
def test_legacy_export_error_does_not_echo_exception(tmp_path, monkeypatch, capsys, language, expected_error):
    monkeypatch.setattr(state, "config", {"language": language})
    path = tmp_path / "old.log"
    path.write_text(SAFE)
    answers = iter(["export api out.jsonl", "00"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    def fail(*args):
        raise OSError(MARKER)
    monkeypatch.setattr(menus, "_export_log_category", fail)
    menus._log_file_viewer(str(path))
    shown = capsys.readouterr().out
    assert MARKER not in shown
    assert expected_error in shown
    assert path.read_text() == SAFE


def test_release_audit_redacts_historical_evidence(tmp_path):
    path = tmp_path / "audit.txt"
    report = {"target": {"domain": "fixture.test"},
              "vulnerability_scan": {"findings": [{"description": SAFE,
                    "evidence": {"clientSecret": MARKER, "status": SAFE},
                    "url": "https://fixture.test/?token=" + MARKER}]}}
    reports.save_release_audit(report, str(path))
    shown = path.read_text()
    assert MARKER not in shown and SAFE in shown
    assert report["vulnerability_scan"]["findings"][0]["evidence"]["clientSecret"] == MARKER


def test_migration_traceback_omits_raw_sqlite_error(tmp_path):
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "001_fixture.sql").write_text("SELECT " + MARKER + ";")
    with pytest.raises(MigrationError) as caught:
        migrate(str(tmp_path / "fixture.db"), str(migrations))
    shown = "".join(traceback.format_exception(caught.value))
    assert MARKER not in shown and "SQLite migration failed" in shown


@pytest.mark.parametrize("language, warning", [
    ("en", "[WARN] config op1: invalid input (ValueError)"),
    ("pt", "[WARN] config op1: entrada inválida (ValueError)"),
    ("es", "[WARN] config op1: entrada no válida (ValueError)"),
    ("ru", "[WARN] config op1: недопустимый ввод (ValueError)"),
])
def test_maintenance_config_error_and_url_display(monkeypatch, capsys, caplog, language, warning):
    from raveneye_pkg.constants import DEFAULT_CONFIG
    config = dict(DEFAULT_CONFIG, language=language, proxy="http://user:" + MARKER + "@fixture.test",
                  searxng_url="http://fixture.test/?token=" + MARKER)
    monkeypatch.setattr(state, "config", config)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: SAFE)
    monkeypatch.setattr(state, "VERBOSE_LEVEL", 2)
    answers = iter(["1", MARKER, "00"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    menus.menu_config()
    shown = capsys.readouterr().out
    assert MARKER not in shown and SAFE in shown
    assert warning in shown
    assert MARKER not in caplog.text
    assert warning in caplog.text
    assert config["max_pages"] == DEFAULT_CONFIG["max_pages"]
