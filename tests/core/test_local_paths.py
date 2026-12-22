"""Fresh settings, legacy preferences and installed CLI compatibility."""
import json
from pathlib import Path

import pytest

from raveneye_pkg import config_io, i18n, local_settings
from raveneye_pkg.constants import CONFIG_FILE


def test_fresh_profile_starts_in_english_and_honors_saved_locale(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert i18n.saved_language() == config_io.load_config()["language"] == "en"
    assert not list(tmp_path.iterdir())
    Path(CONFIG_FILE).write_text('{"language":"es"}')
    assert i18n.saved_language() == config_io.load_config()["language"] == "es"


def test_installed_config_ignores_unrelated_cwd_and_relative_xdg(tmp_path, monkeypatch):
    home = tmp_path / "home"
    app = home / "app"
    app.mkdir(parents=True)
    (app / ".raveneye-install").write_text("RavenEye 6.6.6\n")
    monkeypatch.setattr(local_settings, "__file__", str(app / "raveneye_pkg" / "local_settings.py"))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative")
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"language":"ru"}')
    assert i18n.saved_language() == "en"
    assert local_settings.settings_path() == home / ".config" / "raveneye" / CONFIG_FILE
    monkeypatch.setenv("RAVENEYE_PORTABLE", "1")
    assert i18n.saved_language() == "ru"
    assert local_settings.settings_path() == tmp_path / CONFIG_FILE


def test_invalid_database_type_does_not_initialize_the_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path(CONFIG_FILE).write_text('{"database_path": false}')
    assert config_io.load_config().get("_config_unreadable")
    assert not (tmp_path / "data").exists()


@pytest.mark.parametrize("kind", ["file", "filtered"])
def test_jsonl_output_iterates_without_buffering_the_file(tmp_path, monkeypatch, kind):
    from raveneye.cli import log_viewer as logs
    src = tmp_path / "data.jsonl"
    src.write_text('{"category":"note","cookie":"PRIVATE"}\n' * 64)
    write = logs._write_export

    def inspect_rows(out, fmt, rows, *args, **kwargs):
        assert not isinstance(rows, list)
        return write(out, fmt, rows, *args, **kwargs)

    monkeypatch.setattr(logs, "_write_export", inspect_rows)
    if kind == "file":
        output = logs.export_report_file(src, tmp_path / "copy", "jsonl")
    else:
        output = logs.export_category(src, "note", tmp_path / "filtered.jsonl")
    text = output.read_text()
    assert len(text.splitlines()) == 64 and "PRIVATE" not in text


def test_child_symlink_in_staged_directory_is_not_published(tmp_path):
    from raveneye.reports.local import new_export
    old = tmp_path / "old"
    old.write_text("unchanged")
    with pytest.raises(PermissionError):
        with new_export(tmp_path / "new") as staged:
            staged.hardlink_to(old)
    assert old.read_text() == "unchanged" and not (tmp_path / "new").exists()


def test_settings_are_not_loaded_from_cwd_in_wheel(tmp_path, monkeypatch):
    site = tmp_path / "lib" / "site-packages"
    monkeypatch.setattr(local_settings, "__file__", str(site / "raveneye_pkg" / "local_settings.py"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    assert local_settings.settings_path() == tmp_path / "config" / "raveneye" / CONFIG_FILE


def test_installed_log_catalog_keeps_older_reports(tmp_path, monkeypatch):
    from raveneye_pkg import menus
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(local_settings, "installed", lambda: True)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    old = tmp_path / "reports" / "RavenEye_old.txt"
    new = local_settings.report_directory() / "RavenEye_new.txt"
    for report in (old, new):
        report.parent.mkdir(parents=True)
        report.write_text("test")
    assert set(menus._find_report_files("RavenEye_*")) == {str(old), str(new)}


@pytest.fixture
def installed_profile(tmp_path, monkeypatch):
    site = tmp_path / "lib" / "site-packages" / "raveneye_pkg"
    monkeypatch.setattr(local_settings, "__file__", str(site / "local_settings.py"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("RAVENEYE_PORTABLE", raising=False)
    for base in ("CONFIG", "DATA", "STATE"):
        monkeypatch.delenv(f"XDG_{base}_HOME", raising=False)
    return tmp_path


@pytest.mark.parametrize("home", ["", ".", "relative", "folder/.."])
def test_installed_paths_refuse_invalid_home(installed_profile, monkeypatch, home):
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative-xdg")
    for get_path in (local_settings.settings_path, local_settings.report_directory,
                     lambda: local_settings.diagnostic_database_path({}),
                     lambda: local_settings.log_path({}),
                     lambda: local_settings.diagnostic_database_path({"database_path": "~/profile.db"}),
                     lambda: local_settings.log_path({"log_file": "~/notes.log"})):
        with pytest.raises(OSError):
            get_path()
    assert not list(installed_profile.iterdir())


def test_installed_profile_never_reads_or_changes_relative_home(installed_profile, monkeypatch, capsys):
    from raveneye_pkg import database

    monkeypatch.setenv("HOME", "PRIVATE")
    monkeypatch.setenv("SUDO_USER", "IGNORED")
    monkeypatch.setenv("SUDO_UID", "0")
    fake = installed_profile / "PRIVATE" / ".config" / "raveneye" / CONFIG_FILE
    fake.parent.mkdir(parents=True)
    fake.write_text('{"language":"ru"}')
    original = fake.read_bytes()
    assert i18n.saved_language() == "en"
    assert config_io.load_config().get("_config_unreadable")
    assert not config_io.save_config({"language": "es"})
    with pytest.raises(OSError):
        database.initialize({})
    errors = capsys.readouterr().err
    assert "HOME" in errors and "PRIVATE" not in errors
    assert fake.read_bytes() == original
    assert not (installed_profile / "PRIVATE" / ".local").exists()


@pytest.mark.parametrize("home", ["", "relative"])
def test_absolute_xdg_has_precedence_over_invalid_home(installed_profile, monkeypatch, home):
    from raveneye_pkg import database

    monkeypatch.setenv("HOME", home)
    for base in ("CONFIG", "DATA", "STATE"):
        monkeypatch.setenv(f"XDG_{base}_HOME", str(installed_profile / base))
    assert config_io.save_config({"language": "es"})
    assert i18n.saved_language() == "es"
    assert local_settings.settings_path() == installed_profile / "CONFIG/raveneye" / CONFIG_FILE
    assert local_settings.report_directory() == installed_profile / "DATA/raveneye/reports"
    assert local_settings.log_path({}) == installed_profile / "STATE/raveneye/raveneye.log"
    database.close()
    try:
        assert database.initialize({}) == installed_profile / "DATA/raveneye/raveneye.db"
        assert database.integrity_check()
    finally:
        database.close()
    assert not (installed_profile / "relative").exists()


def test_portable_mode_preserves_local_profile_with_relative_home(installed_profile, monkeypatch):
    monkeypatch.setenv("RAVENEYE_PORTABLE", "1")
    monkeypatch.setenv("HOME", "PRIVATE")
    assert config_io.save_config({"language": "ru"})
    assert local_settings.settings_path() == installed_profile / CONFIG_FILE
    assert i18n.saved_language() == "ru"
    assert not (installed_profile / "PRIVATE").exists()


def test_absent_home_uses_account_directory_only_if_available(installed_profile, monkeypatch):
    monkeypatch.delenv("HOME", raising=False)
    account = installed_profile / "account"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: account))
    assert local_settings.settings_path() == account / ".config/raveneye" / CONFIG_FILE

    def unavailable(cls):
        raise RuntimeError("PRIVATE")

    monkeypatch.setattr(Path, "home", classmethod(unavailable))
    with pytest.raises(OSError):
        local_settings.settings_path()
    assert i18n.saved_language() == "en"
    assert not list(installed_profile.iterdir())


@pytest.mark.parametrize("language,phrase", [
    ("en", "absolute path"), ("pt", "caminho absoluto"),
    ("es", "ruta absoluta"), ("ru", "абсолютный путь"),
])
def test_invalid_home_diagnostic_is_localized_and_read_only(installed_profile, monkeypatch, language, phrase):
    from raveneye_pkg import doctor

    monkeypatch.setenv("HOME", "PRIVATE")
    monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    monkeypatch.setattr(doctor, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor, "system_chromium_executable", lambda: None)
    monkeypatch.setattr(doctor, "chromium_runtime_smoke", lambda: (False, ""))
    for use_config in (False, True):
        if use_config:
            monkeypatch.setenv("XDG_CONFIG_HOME", str(installed_profile / "config"))
        result = doctor.run_doctor()
        assert not result["ok"]
        assert result["filesystem"]["settings_readable"] is use_config
        assert not result["filesystem"]["database_path_ready"]
        assert not result["filesystem"]["log_path_ready"]
        rendered = doctor.render_doctor(result, language)
        assert phrase in rendered and "HOME" in rendered
        assert "PRIVATE" not in rendered + json.dumps(result)
        assert not list(installed_profile.iterdir())


def test_report_directory_can_be_the_only_unresolved_location(installed_profile, monkeypatch, capsys):
    from raveneye_pkg import doctor, menus, state

    monkeypatch.setenv("HOME", "PRIVATE")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(installed_profile / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(installed_profile / "state"))
    monkeypatch.setattr(doctor, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor, "_available", lambda _: True)
    monkeypatch.setattr(doctor, "system_chromium_executable", lambda: None)
    monkeypatch.setattr(doctor, "chromium_runtime_smoke", lambda: (False, ""))
    cfg = {"database_path": str(installed_profile / "local.db"), "language": "es"}
    monkeypatch.setattr(state, "config", cfg)
    result = doctor.run_doctor(cfg)
    assert result["filesystem"]["invalid_home"] and not result["ok"]
    assert result["filesystem"]["database_path_ready"] and result["filesystem"]["log_path_ready"]
    assert menus._list_exportable_reports() == []
    warning = capsys.readouterr().out
    assert "ruta absoluta" in warning and "PRIVATE" not in warning
    assert not list(installed_profile.iterdir())


@pytest.mark.parametrize("action", ["move", "trash", "export", "convert", "read"])
def test_tilde_does_not_redirect_local_operations_into_cwd(installed_profile, monkeypatch, action):
    from raveneye.cli import log_viewer as logs
    from raveneye_pkg.reports import convert_report

    monkeypatch.setenv("HOME", "PRIVATE")
    folder = installed_profile / "PRIVATE"
    folder.mkdir()
    original = '{"target":{"domain":"example.test"}}'
    (folder / "notes.json").write_text(original)
    Path("source.json").write_text(original)
    with pytest.raises(OSError):
        if action == "move":
            logs.safe_delete("~/notes.json", confirmation="SIM")
        elif action == "trash":
            logs.safe_delete("source.json", trash="~/trash", confirmation="SIM")
        elif action == "export":
            logs.export_report_file("source.json", "~/copy.csv", "csv")
        elif action == "convert":
            convert_report("source.json", "~/copy.txt", "txt")
        else:
            convert_report("~/notes.json", "copy.txt", "txt")
    assert (folder / "notes.json").read_text() == Path("source.json").read_text() == original
    assert set(installed_profile.rglob("*")) == {folder, folder / "notes.json", installed_profile / "source.json"}


def test_tilde_export_uses_absolute_home_and_active_language(installed_profile, monkeypatch):
    from click.testing import CliRunner
    from raveneye.cli.main import main
    from raveneye_pkg import state

    home = installed_profile / "profile"
    home.mkdir()
    src = installed_profile / "notes.jsonl"
    src.write_text('{"category":"note","message":"example"}\n')
    args = ["log-export", str(src), "note", "--output", "~/notes.csv"]
    monkeypatch.setattr(state, "config", {"language": "es"})
    monkeypatch.setenv("HOME", "PRIVATE")
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 1 and "ruta absoluta" in result.output
    assert "PRIVATE" not in result.output and not (installed_profile / "PRIVATE").exists()
    monkeypatch.setenv("HOME", str(home))
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0 and "example" in (home / "notes.csv").read_text()


@pytest.mark.parametrize("language,warning", [
    ("en", "The original file will be preserved."),
    ("es", "Se conservará el archivo original."),
    ("ru", "Исходный файл останется без изменений."),
    ("pt", "O arquivo original será preservado."),
])
@pytest.mark.parametrize("field,value", [("database_path", False), ("log_file", "PRIVATE\0path")])
def test_invalid_storage_path_preserves_language_and_original(
    tmp_path, monkeypatch, capsys, language, warning, field, value,
):
    from raveneye_pkg import state

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {})
    settings = tmp_path / CONFIG_FILE
    original = json.dumps({"language": language, field: value, "note": "PRIVATE"})
    settings.write_text(original, encoding="utf-8")
    cfg = config_io.load_config()
    assert cfg["_config_unreadable"] and "note" not in cfg
    assert not config_io.save_config(cfg)
    out = capsys.readouterr().err
    assert "PRIVATE" not in out
    assert settings.read_text(encoding="utf-8") == original
    assert list(tmp_path.iterdir()) == [settings]
    assert cfg["language"] == i18n.saved_language() == language
    assert out.count(warning) == 2


@pytest.mark.parametrize("invalid", ["{", '{"language":"pt","database_path":false}'])
def test_settings_warning_prefers_unsaved_language(tmp_path, monkeypatch, capsys, invalid):
    from raveneye_pkg import state

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": "es"})
    settings = tmp_path / CONFIG_FILE
    settings.write_text(invalid, encoding="utf-8")
    cfg = config_io.load_config()
    assert cfg["_config_unreadable"] and not config_io.save_config(cfg)
    assert settings.read_text(encoding="utf-8") == invalid
    assert capsys.readouterr().err.count("Se conservará el archivo original.") == 2


def test_invalid_home_warning_uses_session_without_reading_working_directory(
    installed_profile, monkeypatch, capsys,
):
    from raveneye_pkg import state

    monkeypatch.setenv("HOME", "PRIVATE")
    monkeypatch.setattr(state, "config", {"language": "es"})
    cfg = config_io.load_config()
    warning = capsys.readouterr().err
    assert cfg["_config_unreadable"] and cfg["language"] == "es"
    assert "ruta absoluta" in warning and "PRIVATE" not in warning
    assert not list(installed_profile.iterdir())


def test_wrong_type_warning_respects_session_without_changing_saved_language(
    tmp_path, monkeypatch, capsys,
):
    from raveneye_pkg import state

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(state, "config", {"language": "ru"})
    settings = tmp_path / CONFIG_FILE
    original = '{"language":"es","verbose":"PRIVATE"}'
    settings.write_text(original, encoding="utf-8")
    assert config_io.load_config()["language"] == "es"
    warning = capsys.readouterr().err
    assert "Неверный тип" in warning and "PRIVATE" not in warning
    assert settings.read_text(encoding="utf-8") == original
