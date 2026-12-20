"""Local file permissions and process identity, without privilege changes."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from raveneye_pkg import doctor, menus, state
from raveneye_pkg.constants import CONFIG_FILE

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def local_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(doctor, "_available", lambda _name: True)
    monkeypatch.setattr(doctor, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor, "system_chromium_executable", lambda: None)
    monkeypatch.setattr(doctor, "chromium_runtime_smoke", lambda: (True, ""))
    return tmp_path


def test_inaccessible_log_is_reported_before_startup(local_only):
    private = Path("PRIVATE.log")
    private.write_text("content")
    private.chmod(0o400)
    if os.access(private, os.W_OK):
        pytest.skip("This filesystem allows the process to write read-only files")
    Path(CONFIG_FILE).write_text(json.dumps({"log_file": str(private), "language": "es"}))
    result = doctor.run_doctor()
    assert result["ok"] is False
    assert result["filesystem"]["log_path_ready"] is False
    assert result["filesystem"]["database_path_ready"] is True
    assert "PRIVATE" not in json.dumps(result)
    assert private.read_text() == "content"
    assert len(list(local_only.iterdir())) == 2


def test_cwd_needs_write_and_search_permission(local_only, monkeypatch):
    directory = local_only / "folder"
    directory.mkdir()
    monkeypatch.chdir(directory)
    directory.chmod(0o600)
    try:
        if os.access(directory, os.X_OK):
            pytest.skip("Directory search restriction is ineffective on this platform")
        result = doctor.run_doctor({})
        assert not result["filesystem"]["cwd_writable"]
        assert not result["ok"]
    finally:
        directory.chmod(0o700)


@pytest.mark.parametrize("value,ready", [
    ("", None), ("new.log", True), ("absent/log", False), (".", False), ("dangling", False),
])
def test_log_path_readiness_is_read_only(local_only, value, ready):
    Path("dangling").symlink_to("absent")
    result = doctor.run_doctor({"log_file": value})
    assert result["filesystem"]["log_path_ready"] is ready
    assert result["ok"] is (ready is not False)
    assert list(local_only.iterdir()) == [local_only / "dangling"]


def test_identity_is_informational_and_never_inferred_from_environment(local_only, monkeypatch):
    monkeypatch.setenv("SUDO_USER", "PRIVATE")
    monkeypatch.setenv("SUDO_UID", "0")
    for uid in (1001, 0, None):
        monkeypatch.setattr(os, "geteuid", lambda: uid, raising=False)
        result = doctor.run_doctor({})
        assert result["environment"]["effective_uid"] == uid
        # The environment cannot grant access. A privileged process must not
        # create files in a private directory owned by a different account.
        assert result["ok"] is (uid != 0 or local_only.stat().st_uid == 0)
        assert "PRIVATE" not in json.dumps(result)
    assert not list(local_only.iterdir())


@pytest.mark.parametrize("code,label,denied", [
    ("pt", "UID efetivo", "Permissão negada"),
    ("en", "Effective UID", "Permission denied"),
    ("es", "UID efectivo", "Permiso denegado"),
    ("ru", "Эффективный UID", "Доступ запрещён"),
])
def test_session_text_and_log_permission_error(local_only, monkeypatch, capsys, code, label, denied):
    monkeypatch.setattr(state, "config", {"language": code})
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_raven_eye_logo", lambda: None)
    monkeypatch.setattr(menus, "save_config", lambda *_: True)
    monkeypatch.setattr("builtins.input", lambda *_: "00")
    monkeypatch.setattr(os, "geteuid", lambda: 4242, raising=False)
    with pytest.raises(SystemExit):
        menus.menu_principal()
    assert label + ": 4242" in capsys.readouterr().out
    assert label + ": 4242" in doctor.render_doctor(doctor.run_doctor({}), code)

    def refuse(*args, **kwargs):
        raise PermissionError("PRIVATE")

    old_handlers = list(state.logger.handlers)
    monkeypatch.setattr(state, "RotatingFileHandler", refuse)
    assert not state._setup_logger("PRIVATE.log")
    warning = capsys.readouterr().err
    assert denied in warning and "PRIVATE" not in warning
    assert list(state.logger.handlers) == old_handlers
    assert not list(local_only.iterdir())


def test_cli_doctor_json_preserves_files_and_omits_log_name(tmp_path):
    settings = tmp_path / CONFIG_FILE
    settings.write_text('{"log_file":"hidden-name/f.log","language":"ru"}')
    run = subprocess.run([sys.executable, "-S", str(ROOT / "RavenEye.py"), "doctor", "--json"],
                         text=True, capture_output=True, timeout=15, cwd=tmp_path)
    result = json.loads(run.stdout)
    assert not result["filesystem"]["log_path_ready"]
    assert result["environment"]["effective_uid"] == getattr(os, "geteuid", lambda: None)()
    assert run.returncode == 1 and "hidden-name" not in run.stdout + run.stderr
    assert list(tmp_path.iterdir()) == [settings]


def test_unreadable_configuration_does_not_report_default_paths_as_checked(local_only):
    Path(CONFIG_FILE).write_text('{"language":"en","PRIVATE":')
    result = doctor.run_doctor()
    assert not result["ok"] and not result["filesystem"]["settings_readable"]
    output = doctor.render_doctor(result, "en")
    assert "Cannot read settings" in output
    assert "Log path ready" not in output and "Database path ready" not in output
    assert "PRIVATE" not in output
    assert len(list(local_only.iterdir())) == 1


def test_local_file_checks_use_effective_access_where_available(local_only, monkeypatch):
    calls = []

    def check(path, mode, *, effective_ids=False):
        calls.append((Path(path), mode, effective_ids))
        return effective_ids

    monkeypatch.setattr(os, "access", check)
    monkeypatch.setattr(os, "supports_effective_ids", {check})
    result = doctor.run_doctor({"log_file": "local.log", "database_path": "local.db"})
    assert result["ok"]
    assert (local_only, os.X_OK | os.W_OK, True) in calls
    assert (Path("."), os.X_OK | os.W_OK, True) in calls
    monkeypatch.setattr(os, "supports_effective_ids", set())
    assert not doctor.run_doctor({})["ok"]


def test_config_write_denied_preserves_previous_settings(local_only, monkeypatch, capsys):
    from raveneye_pkg import config_io

    path = Path(CONFIG_FILE)
    path.write_text('{"language":"es"}')
    before = path.read_bytes()

    def denied(*_):
        raise PermissionError("PRIVATE")

    monkeypatch.setattr(config_io.os, "replace", denied)
    assert not config_io.save_config(config_io.load_config())
    text = capsys.readouterr().err
    assert "Permiso denegado" in text and "PRIVATE" not in text
    assert path.read_bytes() == before and len(list(local_only.iterdir())) == 1


def test_report_folder_error_does_not_recommend_recursive_owner_changes(local_only, monkeypatch, capsys):
    monkeypatch.setattr(state, "config", {"language": "ru"})

    def denied(*args, **kwargs):
        raise PermissionError("PRIVATE")

    monkeypatch.setattr(Path, "mkdir", denied)
    assert menus._make_output_dir("fixture") == Path(".")
    output = capsys.readouterr().out
    assert "Доступ запрещён" in output and "текущий каталог" in output
    assert "PRIVATE" not in output and "chown" not in output


def test_doctor_survives_inaccessible_current_directory(local_only, monkeypatch):
    def denied(cls):
        raise PermissionError("PRIVATE")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "cwd", classmethod(denied))
        result = doctor.run_doctor({})
    assert result["ok"] is False
    assert result["filesystem"]["cwd_writable"] is False
    assert "PRIVATE" not in json.dumps(result)


def test_termux_doctor_matches_installer_dependencies(local_only, monkeypatch):
    monkeypatch.setattr(doctor.sys, "platform", "linux")
    monkeypatch.setattr(doctor, "_available", lambda name: name != "uvloop")
    monkeypatch.setenv("PREFIX", "/data/data/com.termux/files/usr")
    result = doctor.run_doctor({})
    assert result["environment"]["termux"]
    assert "uvloop" not in result["runtime_dependencies"]
    assert result["ok"]
    state.check_dependencies()


def test_doctor_checks_ownership_policy_before_files_exist(local_only, monkeypatch):
    if local_only.stat().st_uid == 0:
        pytest.skip("Requires a user-owned directory")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    result = doctor.run_doctor({})
    for field in ("database_path_ready", "log_path_ready"):
        assert not result["filesystem"][field]
    assert not result["ok"]
    assert not list(local_only.iterdir())


@pytest.mark.parametrize("index,code,options,slogan,uid", [
    ("1", "en", "Options", "I see you", "Effective UID"),
    ("2", "pt", "Opções", "Eu vejo você", "UID efetivo"),
    ("3", "es", "Opciones", "Te veo", "UID efectivo"),
    ("4", "ru", "Параметры", "Я тебя вижу", "Эффективный UID"),
])
def test_unsaved_language_across_local_interfaces(local_only, monkeypatch, index, code, options, slogan, uid):
    from click.testing import CliRunner
    import RavenEye
    from raveneye.cli.main import main
    from raveneye_pkg import i18n

    previous = "es" if code == "en" else "en"
    settings = local_only / CONFIG_FILE
    settings.write_text(json.dumps({"language": previous}))
    monkeypatch.setattr(state, "config", {"language": previous})
    assert i18n.choose_language(state.config, lambda _: index, lambda _: None)
    assert i18n.saved_language() == previous
    runner = CliRunner()
    result = runner.invoke(main, ["log-export", "--help"])
    assert result.exit_code == 0 and options + ":" in result.output
    assert slogan in runner.invoke(main, ["version"]).output
    assert slogan in RavenEye._build_argparser().format_help()
    assert uid in doctor.render_doctor(doctor.run_doctor({}))
    assert i18n.saved_language() == previous
    assert list(local_only.iterdir()) == [settings]


@pytest.mark.parametrize("as_json", [True, False])
def test_imported_doctor_never_starts_app(local_only, monkeypatch, capsys, as_json):
    import RavenEye

    live = {"language": "ru"}
    monkeypatch.setattr(state, "config", live)
    settings = local_only / CONFIG_FILE
    settings.write_text('{"language":"es","log_file":"missing/PRIVATE.log"}')
    monkeypatch.setattr(RavenEye, "initialize_database", lambda *_: pytest.fail("opened a database"))
    args = RavenEye._build_argparser().parse_args(["doctor"] + (["--json"] if as_json else []))
    with pytest.raises(SystemExit) as exc:
        RavenEye.main(args)
    assert exc.value.code == 1
    out = capsys.readouterr()
    assert "PRIVATE" not in out.out + out.err
    if as_json:
        result = json.loads(out.out)
        assert not result["ok"] and not result["filesystem"]["log_path_ready"]
    else:
        assert "Эффективный UID" in out.out
    assert state.config is live
    assert list(local_only.iterdir()) == [settings]


def test_imported_local_commands_do_not_reset_the_session(local_only, monkeypatch, capsys):
    import RavenEye

    Path(CONFIG_FILE).write_text('{"language":"en"}')
    live = {"language": "ru"}
    monkeypatch.setattr(state, "config", live)
    for command in (["report"], ["logs"]):
        args = RavenEye._build_argparser().parse_args(command)
        if command == ["report"]:
            RavenEye.main(args)
            assert "форматы" in capsys.readouterr().out.lower()
        else:
            with pytest.raises(SystemExit) as error:
                RavenEye.main(args)
            assert "Выберите" in str(error.value)
        assert state.config is live


@pytest.mark.parametrize("error", ["ImportError", "RuntimeError"])
@pytest.mark.parametrize("lang,message", [
    ("en", "Could not load the Playwright driver."),
    ("pt", "Não foi possível carregar o driver do Playwright."),
    ("es", "No se pudo cargar el controlador de Playwright."),
    ("ru", "Не удалось загрузить драйвер Playwright."),
])
def test_doctor_driver_import_errors_are_private(tmp_path, lang, message, error):
    package = tmp_path / "playwright"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "sync_api.py").write_text(f'raise {error}("PRIVATE token=example")\n')
    profile = json.dumps({"language": lang, "headless_rendering": True})
    (tmp_path / CONFIG_FILE).write_text(profile)
    env = dict(os.environ, PYTHONPATH=str(tmp_path), PYTHONDONTWRITEBYTECODE="1")
    for flag in ([], ["--json"]):
        run = subprocess.run(
            [sys.executable, "-S", str(ROOT / "RavenEye.py"), "doctor", *flag],
            env=env, cwd=tmp_path, text=True, capture_output=True, timeout=15,
        )
        assert run.returncode == 1
        assert "PRIVATE" not in run.stdout + run.stderr
        assert not run.stderr and message in run.stdout
        if flag:
            data = json.loads(run.stdout)
            assert data["ok"] is False
            assert data["headless_rendering"] == {
                "configured": True, "optional": True, "available": False, "diagnostic": message,
            }
    assert (tmp_path / CONFIG_FILE).read_text() == profile


@pytest.mark.parametrize("lang,success,failure", [
    ("en", "Chromium rendered the local test page.", "Chromium failed the local page test."),
    ("pt", "O Chromium renderizou a página de teste local.", "O Chromium falhou no teste da página local."),
    ("es", "Chromium mostró la página de prueba local.", "Chromium falló en la prueba de la página local."),
    ("ru", "Chromium отобразил локальную тестовую страницу.", "Проверка локальной страницы в Chromium не пройдена."),
])
@pytest.mark.parametrize("available", [False, True])
def test_doctor_live_language_hides_untrusted_details(local_only, monkeypatch, capsys, lang, success, failure, available):
    import RavenEye

    previous = "pt" if lang == "en" else "en"
    profile = json.dumps({"language": previous, "headless_rendering": True})
    Path(CONFIG_FILE).write_text(profile)
    monkeypatch.setattr(state, "config", {"language": lang})
    monkeypatch.setattr(doctor, "chromium_runtime_smoke", lambda: (available, "PRIVATE\n\x1b[31m"))
    expected = success if available else failure
    plain = doctor.render_doctor(doctor.run_doctor())
    assert expected in plain and "PRIVATE" not in plain
    for flag in (False, True):
        if available:
            RavenEye._show_doctor(flag)
        else:
            with pytest.raises(SystemExit) as exc:
                RavenEye._show_doctor(flag)
            assert exc.value.code == 1
        out = capsys.readouterr()
        assert "PRIVATE" not in out.out + out.err
        assert expected in out.out
        if flag:
            data = json.loads(out.out)
            assert data["headless_rendering"]["diagnostic"] == expected
            assert data["ok"] is available
    assert Path(CONFIG_FILE).read_text() == profile


@pytest.mark.parametrize("lang,status", [("en", "Effective UID"), ("pt", "UID efetivo"),
                                          ("es", "UID efectivo"), ("ru", "Эффективный UID")])
def test_termux_script_uses_saved_locale(tmp_path, lang, status):
    (tmp_path / CONFIG_FILE).write_text(json.dumps({"language": lang}))
    run = subprocess.run(
        [sys.executable, "-S", str(ROOT / "scripts" / "termux_smoke.py")],
        env=dict(os.environ, TERMUX_VERSION="test", PYTHONPATH=""), cwd=tmp_path,
        text=True, capture_output=True, timeout=15,
    )
    assert status in run.stdout and not run.stderr
    assert "Termux: browser headless indisponível" not in run.stdout


@pytest.mark.parametrize("lang,label", [("en", "local logs"), ("pt", "logs locais"),
                                         ("es", "registros locales"), ("ru", "локальные журналы")])
def test_local_help_and_doctor_track_version(local_only, monkeypatch, lang, label):
    from importlib import import_module
    from click.testing import CliRunner

    cli = import_module("raveneye.cli.main")
    monkeypatch.setattr(state, "config", {"language": lang})
    monkeypatch.setattr(cli, "TOOL_VERSION", "9.8.7")
    monkeypatch.setattr(doctor, "TOOL_VERSION", "9.8.7", raising=False)
    root = CliRunner().invoke(cli.main, ["--help"])
    assert root.exit_code == 0 and label in root.output
    assert "RavenEye 9.8.7" in root.output
    assert "RavenEye v9.8.7" in doctor.render_doctor(doctor.run_doctor())


@pytest.mark.parametrize("phase,message", [
    ("driver", "The Playwright driver failed to start."),
    ("browser", "Chromium failed the local page test."),
])
def test_diagnostic_stage_errors_are_safe_in_python(tmp_path, monkeypatch, phase, message):
    from types import ModuleType

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(doctor, "_browser_inventory", lambda: {})
    monkeypatch.setattr("raveneye.core.browser.system_chromium_executable", lambda: None)

    class Browser:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        @property
        def chromium(self):
            raise RuntimeError("PRIVATE")

    def driver():
        if phase == "driver":
            raise OSError("PRIVATE")
        return Browser()

    api = ModuleType("playwright.sync_api")
    api.sync_playwright = driver
    monkeypatch.setitem(sys.modules, "playwright.sync_api", api)
    data = doctor.run_doctor({"headless_rendering": True})
    assert "PRIVATE" not in json.dumps(data)
    assert data["headless_rendering"]["diagnostic"] == message
    assert message in doctor.render_doctor(data, "en")


@pytest.mark.parametrize("lang,message", [
    ("en", "The Playwright driver failed to start."),
    ("pt", "O driver do Playwright não iniciou."),
    ("es", "El controlador de Playwright no se inició."),
    ("ru", "Не удалось запустить драйвер Playwright."),
])
def test_diagnostic_installer_output_is_private(tmp_path, lang, message):
    # Run only the local diagnostic with a fake driver. No install or downloads.
    package = tmp_path / "playwright"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "sync_api.py").write_text('def sync_playwright():\n    raise OSError("PRIVATE")\n')
    script = (ROOT / "installer" / "install.sh").read_text()
    start = script.index("run_chromium_smoke_test() {")
    function = script[start:script.index("\n}", start) + 2]
    run = subprocess.run(
        ["sh", "-c", function + '\nrun_chromium_smoke_test "$1" "$2" "$2"', "sh", str(ROOT), str(tmp_path)],
        env=dict(os.environ, PYTHON=sys.executable, RAVENEYE_LANG=lang, PYTHONPATH=""),
        cwd=tmp_path, text=True, capture_output=True, timeout=15,
    )
    assert run.returncode == 1 and not run.stdout
    assert run.stderr.strip() == message


@pytest.mark.parametrize("lang,message", [
    ("en", "Cannot resolve the local Chromium path."),
    ("pt", "Não foi possível determinar o caminho local do Chromium."),
    ("es", "No se pudo determinar la ruta local de Chromium."),
    ("ru", "Не удалось определить локальный путь к Chromium."),
])
def test_diagnostic_invalid_chromium_home(tmp_path, lang, message):
    (tmp_path / CONFIG_FILE).write_text(json.dumps({"language": lang, "headless_rendering": True}))
    run = subprocess.run(
        [sys.executable, "-S", str(ROOT / "RavenEye.py"), "doctor", "--json"],
        env=dict(os.environ, RAVENEYE_CHROMIUM_EXECUTABLE="~RAVEN_PRIVATE_MISSING_USER/browser"),
        cwd=tmp_path, text=True, capture_output=True, timeout=15,
    )
    assert run.returncode == 1 and not run.stderr
    data = json.loads(run.stdout)
    assert not data["ok"] and data["system_chromium"] is None
    assert data["headless_rendering"]["diagnostic"] == message
    assert "PRIVATE" not in run.stdout


@pytest.mark.parametrize("mode", [0o400, 0o440, 0o444])
@pytest.mark.parametrize("language,warning", [
    ("en", "Permission denied when saving settings."),
    ("pt", "Permissão negada ao salvar as configurações."),
    ("es", "Permiso denegado al guardar la configuración."),
    ("ru", "Доступ запрещён при сохранении настроек."),
])
def test_settings_read_only_never_replaced(local_only, capsys, mode, language, warning):
    from raveneye_pkg import config_io

    path = local_only / CONFIG_FILE
    path.write_text('{"language":"pt","note":"PRIVATE"}')
    path.chmod(mode)
    before = path.stat()
    cfg = config_io.load_config()
    cfg["language"] = language
    cfg["note"] = "changed"
    assert not config_io.save_config(cfg)
    assert capsys.readouterr().err.strip() == warning
    assert path.read_text() == '{"language":"pt","note":"PRIVATE"}'
    assert before.st_ino == path.stat().st_ino and before.st_ctime_ns == path.stat().st_ctime_ns
    assert path.stat().st_mode & 0o777 == mode
    assert list(local_only.iterdir()) == [path]


@pytest.mark.parametrize("language,warning", [
    ("en", "Cannot save settings at this location."),
    ("pt", "Não é possível salvar as configurações neste local."),
    ("es", "No se puede guardar la configuración en esta ubicación."),
    ("ru", "Не удаётся сохранить настройки в этом каталоге."),
])
def test_settings_diagnostic_distinguishes_reading_from_saving(local_only, language, warning):
    path = local_only / CONFIG_FILE
    path.write_text('{"language":"es","note":"PRIVATE"}')
    path.chmod(0o400)
    before = path.stat()
    result = doctor.run_doctor()
    assert result["filesystem"]["settings_readable"]
    assert result["filesystem"]["settings_path_ready"] is False
    assert not result["ok"]
    text = doctor.render_doctor(result, language)
    assert warning in text and "PRIVATE" not in text + json.dumps(result)
    assert path.stat().st_ctime_ns == before.st_ctime_ns
    assert list(local_only.iterdir()) == [path]


def test_settings_diagnostic_checks_config_parent_without_creating_it(local_only, monkeypatch):
    from raveneye_pkg import local_settings

    monkeypatch.setattr(local_settings, "installed", lambda: True)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(local_only / "local" / "empty"))
    for kind in ("STATE", "DATA"):
        monkeypatch.setenv("XDG_" + kind + "_HOME", str(local_only))
    assert doctor.run_doctor()["filesystem"]["settings_path_ready"] is True
    assert not list(local_only.iterdir())
    parent = local_only / "local"
    parent.mkdir()
    access = doctor._access
    monkeypatch.setattr(doctor, "_access", lambda p, mode: p != parent and access(p, mode))
    result = doctor.run_doctor()
    assert result["filesystem"]["settings_readable"] and not result["ok"]
    assert result["filesystem"]["settings_path_ready"] is False
    assert not list(parent.iterdir())


@pytest.mark.parametrize("mask", [0o277, 0o477, 0o677])
def test_settings_unusable_staged_file_preserves_previous_config(local_only, mask, capsys):
    from raveneye_pkg import config_io

    path = local_only / CONFIG_FILE
    path.write_text('{"language":"en"}')
    path.chmod(0o600)
    before = path.stat()
    previous = os.umask(mask)
    try:
        saved = config_io.save_config({"language": "en", "note": "PRIVATE"})
    finally:
        os.umask(previous)
    assert not saved and capsys.readouterr().err.strip() == "Permission denied when saving settings."
    assert path.read_text() == '{"language":"en"}'
    assert path.stat().st_ino == before.st_ino and list(local_only.iterdir()) == [path]


@pytest.mark.parametrize("existing", [False, True])
def test_settings_not_packaged_during_save(local_only, existing, monkeypatch):
    import shutil
    import zipfile
    from raveneye_pkg import config_io

    source = local_only / "source"
    source.mkdir()
    (source / "RavenEye.py").write_text("# public entry point")
    builder = source / "scripts" / "build_release.py"
    builder.parent.mkdir()
    shutil.copyfile(ROOT / "scripts" / builder.name, builder)
    monkeypatch.chdir(source)
    path = source / CONFIG_FILE
    if existing:
        path.write_text('{"language":"pt"}')
        path.chmod(0o600)
    publish = config_io._publish_settings
    archive = local_only / "snapshot.zip"

    def snapshot(stage, destination, expected):
        assert stage.stat().st_mode & 0o777 == 0o600
        assert "PRIVATE" in stage.read_text()
        subprocess.run([sys.executable, "-IS", str(builder), "-o", str(archive)],
                       check=True, capture_output=True, timeout=15)
        with zipfile.ZipFile(archive) as z:
            assert set(z.namelist()) == {"RavenEye.py", "scripts/build_release.py"}
        publish(stage, destination, expected)

    monkeypatch.setattr(config_io, "_publish_settings", snapshot)
    assert config_io.save_config({"note": "PRIVATE", "language": "es"})
    assert archive.exists() and json.loads(path.read_text())["language"] == "es"
    assert path.stat().st_mode & 0o777 == 0o600
    assert {p.name for p in source.iterdir()} == {CONFIG_FILE, "RavenEye.py", "scripts"}
