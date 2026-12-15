"""Fresh settings, legacy preferences and installed CLI compatibility."""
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
