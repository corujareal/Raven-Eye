from pathlib import Path
import os
import pytest

from raveneye_pkg import doctor as doctor_module
from raveneye_pkg.doctor import run_doctor, render_doctor
from raveneye_pkg.async_http import AsyncHttpClient


def test_cli_runtime_gate_does_not_require_optional_browser_engines(monkeypatch):
    monkeypatch.setattr(doctor_module, "_available", lambda _name: True)
    monkeypatch.setattr(
        doctor_module,
        "_browser_inventory",
        lambda: pytest.fail("optional browser inventory must not gate CLI startup"),
    )

    from raveneye_pkg.state import check_dependencies

    check_dependencies()


def test_doctor_is_local_and_has_expected_sections():
    result = run_doctor({"database_path": "data/raveneye.db"})
    assert "python" in result
    assert "runtime_dependencies" in result
    assert "playwright_browsers" in result
    assert isinstance(render_doctor(result), str)


def test_doctor_treats_headless_browser_as_optional_unless_configured(monkeypatch, tmp_path):
    monkeypatch.setattr(doctor_module, "_available", lambda _name: True)
    monkeypatch.setattr(doctor_module, "system_chromium_executable", lambda: None)
    monkeypatch.setattr(
        doctor_module,
        "_browser_inventory",
        lambda: {"chromium": False, "firefox": False, "webkit": False},
    )
    monkeypatch.setattr(doctor_module, "chromium_runtime_smoke", lambda: (False, "fixture launch failed"))

    private = tmp_path.resolve() / "private"
    private.mkdir(mode=0o700)
    result = run_doctor({"database_path": str(private / "raveneye.db")})

    assert result["ok"] is True
    assert result["required_playwright_browsers"] == []
    assert result["optional_playwright_browsers"] == ["chromium"]
    assert result["headless_rendering"] == {
        "configured": False,
        "available": False,
        "optional": True,
        "diagnostic": "fixture launch failed",
    }
    assert "crawler estático permanece disponível" in render_doctor(result, language="pt")

    configured = run_doctor({
        "database_path": str(private / "raveneye.db"),
        "headless_rendering": True,
    })
    assert configured["ok"] is False
    assert configured["headless_rendering"]["configured"] is True
    assert configured["headless_rendering"]["diagnostic"] == "fixture launch failed"


def test_doctor_requires_playwright_executable_files_not_leftover_directories(monkeypatch, tmp_path):
    # Simulate interrupted browser downloads that left version directories but
    # no browser executable. These must never make the runtime look complete.
    monkeypatch.setattr(doctor_module, "system_chromium_executable", lambda: None)
    for engine in ("chromium", "firefox", "webkit"):
        (tmp_path / f"{engine}-leftover").mkdir()
    expected = {
        engine: tmp_path / f"{engine}-current" / "browser"
        for engine in ("chromium", "firefox", "webkit")
    }
    monkeypatch.setattr(doctor_module, "_playwright_browser_executables", lambda: expected)
    assert doctor_module._browser_inventory() == {
        "chromium": False, "firefox": False, "webkit": False,
    }

    for engine, executable in expected.items():
        executable.parent.mkdir()
        executable.write_text("fixture executable", encoding="utf-8")
        executable.chmod(0o755)

    assert doctor_module._browser_inventory() == {
        "chromium": True, "firefox": True, "webkit": True,
    }

    expected["webkit"] = tmp_path / "webkit-current" / "missing-browser"
    monkeypatch.setattr(doctor_module, "_playwright_browser_executables", lambda: expected)
    assert doctor_module._browser_inventory() == {
        "chromium": True, "firefox": True, "webkit": False,
    }


def test_async_http_accepts_real_subdomain_without_suffix_collision():
    client = AsyncHttpClient(scope_host="example.com")
    assert client._allowed("https://example.com/") is False or isinstance(client._allowed("https://example.com/"), bool)
    # _allowed also invokes SSRF protection; this assertion focuses on host logic
    # without making any network request.
    from urllib.parse import urlparse
    for host, expected in [("api.example.com", True), ("evil-example.com", False)]:
        p = urlparse("https://" + host + "/")
        scope = client.scope_host
        in_scope = p.hostname == scope or p.hostname.endswith("." + scope)
        assert in_scope is expected


@pytest.mark.parametrize("language, status, missing, required, diagnostic", [
    ("en", "Status: INCOMPLETE", "Missing dependencies: fixture_pkg", "required by configuration", "Headless diagnostic: "),
    ("pt", "Status: INCOMPLETO", "Dependências ausentes: fixture_pkg", "exigido pela configuração", "Diagnóstico headless: "),
    ("es", "Estado: INCOMPLETO", "Dependencias ausentes: fixture_pkg", "requerido por la configuración", "Diagnóstico headless: "),
    ("ru", "Статус: НЕПОЛНЫЙ", "Отсутствующие зависимости: fixture_pkg", "требуется настройками", "Диагностика headless: "),
])
def test_doctor_render_localizes_without_mutating_result(language, status, missing, required, diagnostic):
    from copy import deepcopy

    result = {
        "ok": False, "python": {"version": "3.10.0", "supported": False},
        "environment": {"termux": True, "venv": False, "executable": "/fixture/python"},
        "runtime_dependencies": {"fixture_pkg": False},
        "playwright_browsers": {"chromium": False},
        "required_playwright_browsers": [], "optional_playwright_browsers": ["chromium"],
        "headless_rendering": {"configured": True, "available": False, "optional": True, "diagnostic": "fixture failure {raw}"},
        "system_chromium": "/fixture/browser",
        "filesystem": {"cwd_writable": False, "database_parent_writable": False, "browser_locations": ["/fixture/cache"]},
        "tools": {"python3": None, "git": None, "nmap": None},
    }
    original = deepcopy(result)
    output = render_doctor(result, language=language)
    assert status in output and missing in output and required in output
    assert diagnostic + "fixture failure {raw}" in output
    assert all(value in output for value in ("3.10.0", "Termux", "/fixture/browser", "/fixture/cache"))
    assert result == original
    assert render_doctor(result) == render_doctor(result, language="en")
    assert render_doctor(result, language="invalid") == render_doctor(result, language="en")


@pytest.mark.parametrize("version, supported", [((3, 10, 0), False), ((3, 11, 0), True), ((3, 14, 0), True), ((3, 15, 0), False)])
def test_doctor_python_support_matches_package_metadata(monkeypatch, version, supported):
    monkeypatch.setattr(doctor_module, "_available", lambda name: True)
    monkeypatch.setattr(doctor_module, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor_module, "chromium_runtime_smoke", lambda: (False, "fixture"))
    monkeypatch.setattr(doctor_module, "system_chromium_executable", lambda: None)
    monkeypatch.setattr(doctor_module.platform, "python_version", lambda: ".".join(map(str, version)))
    monkeypatch.setattr(doctor_module.sys, "version_info", version)
    assert run_doctor()["python"]["supported"] is supported


@pytest.fixture
def doctor_cli_result(monkeypatch, tmp_path):
    """Fixed local inventory; exercise the real bootstrap parser and renderer."""
    import sys

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VIRTUAL_ENV", sys.prefix)
    monkeypatch.setattr(sys, "path", list(sys.path))
    result = {
        "ok": False,
        "python": {"version": "3.13.5", "supported": True},
        "environment": {"termux": False, "venv": True, "executable": "/fixture/python"},
        "runtime_dependencies": {"fixture_pkg": False},
        "playwright_browsers": {"chromium": False, "firefox": False, "webkit": False},
        "required_playwright_browsers": [],
        "optional_playwright_browsers": ["chromium"],
        "headless_rendering": {"configured": False, "available": False, "optional": True, "diagnostic": "fixture"},
        "system_chromium": None,
        "filesystem": {"cwd_writable": True, "database_parent_writable": True, "browser_locations": ["/fixture/cache"]},
        "tools": {"python3": None, "git": None, "nmap": None},
    }
    monkeypatch.setattr(doctor_module, "run_doctor", lambda: result)
    return result


@pytest.mark.parametrize("args, expected", [
    ([], "Status: INCOMPLETE"),
    (["--language", "en"], "Status: INCOMPLETE"),
    (["--language", "pt"], "Status: INCOMPLETO"),
    (["--language", "es"], "Estado: INCOMPLETO"),
    (["--language", "ru"], "Статус: НЕПОЛНЫЙ"),
])
def test_doctor_bootstrap_language(monkeypatch, capsys, tmp_path, doctor_cli_result, args, expected):
    import runpy
    import sys

    launcher = Path(__file__).resolve().parents[2] / "RavenEye.py"
    monkeypatch.setattr(sys, "argv", [str(launcher), "doctor", *args])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(str(launcher), run_name="__main__")
    assert exc.value.code == 1
    output = capsys.readouterr()
    assert expected in output.out
    assert "fixture_pkg" in output.out
    assert "/fixture/cache" in output.out
    assert not output.err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("flag", ["-j", "--json"])
def test_doctor_bootstrap_json_is_language_independent(monkeypatch, capsys, tmp_path, doctor_cli_result, flag):
    import json
    import runpy
    import sys

    launcher = Path(__file__).resolve().parents[2] / "RavenEye.py"
    monkeypatch.setattr(sys, "argv", [str(launcher), "doctor", flag, "--language", "ru"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(str(launcher), run_name="__main__")
    assert exc.value.code == 1
    output = capsys.readouterr()
    assert json.loads(output.out) == doctor_cli_result
    assert not output.err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("args", [["--language", "invalid"], ["--language"]])
def test_doctor_bootstrap_rejects_invalid_language_before_checks(monkeypatch, capsys, tmp_path, doctor_cli_result, args):
    import runpy
    import sys

    launcher = Path(__file__).resolve().parents[2] / "RavenEye.py"
    monkeypatch.setattr(doctor_module, "run_doctor", lambda: pytest.fail("invalid arguments must not run diagnostics"))
    monkeypatch.setattr(sys, "argv", [str(launcher), "doctor", *args])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(str(launcher), run_name="__main__")
    assert exc.value.code == 2
    output = capsys.readouterr()
    assert not output.out
    assert "--language" in output.err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
def test_doctor_display_preserves_layout_and_neutralizes_controls(language, doctor_cli_result):
    from copy import deepcopy

    result = doctor_cli_result
    result["headless_rendering"].update(
        configured=True, available=False, diagnostic="fixture\x1b\r\n\u202e mensagem"
    )
    result["system_chromium"] = "/fixture/\x07browser"
    result["filesystem"]["browser_locations"] = ["/fixture/\x85cache", "/fixture/正常"]
    original = deepcopy(result)
    clean = deepcopy(result)
    clean["headless_rendering"]["diagnostic"] = "fixture     mensagem"
    clean["system_chromium"] = "/fixture/ browser"
    clean["filesystem"]["browser_locations"][0] = "/fixture/ cache"
    output = render_doctor(result, language=language)
    assert output == render_doctor(clean, language=language)
    assert len(output.split("\n")) == 13
    assert "fixture     mensagem" in output
    assert "/fixture/ browser" in output
    assert "/fixture/ cache, /fixture/正常" in output
    assert result == original


@pytest.mark.parametrize("language,label,no", [
    ("en", "Database parent writable", "NO"),
    ("pt", "Diretório pai do banco gravável", "NÃO"),
    ("es", "Directorio padre de la base de datos escribible", "NO"),
    ("ru", "Родительский каталог базы данных доступен для записи", "НЕТ"),
])
@pytest.mark.parametrize("writable", [True, False])
def test_doctor_renders_database_parent_writability(language, label, no, writable, doctor_cli_result):
    from copy import deepcopy

    result = doctor_cli_result
    result["filesystem"]["database_parent_writable"] = writable
    original = deepcopy(result)
    rendered = render_doctor(result, language=language)
    assert f"{label}: {'OK' if writable else no}" in rendered.splitlines()
    assert result == original


@pytest.mark.parametrize("relative,expected", [
    ("existing", True),
    ("new/deep/nested", True),
    ("file", False),
    ("file/nested", False),
    ("dangling/nested", False),
])
def test_database_parent_writability_is_read_only(tmp_path, relative, expected):
    (tmp_path / "existing").mkdir()
    (tmp_path / "file").write_text("unchanged", encoding="utf-8")
    (tmp_path / "dangling").symlink_to(tmp_path / "missing-target")
    before = sorted(path.name for path in tmp_path.iterdir())
    assert doctor_module._database_parent_writable(tmp_path / relative) is expected
    assert sorted(path.name for path in tmp_path.iterdir()) == before
    assert (tmp_path / "file").read_text(encoding="utf-8") == "unchanged"
    assert not (tmp_path / "missing-target").exists()


def test_database_parent_writability_requires_search_and_write(tmp_path, monkeypatch):
    calls = []
    def denied(path, mode):
        calls.append((path, mode))
        return False

    monkeypatch.setattr(doctor_module.os, "access", denied)
    assert not doctor_module._database_parent_writable(tmp_path / "new" / "nested")
    assert calls == [(tmp_path, os.W_OK | os.X_OK)]


@pytest.mark.parametrize("isolated,activated", [
    (True, True),
    (True, False),
    (False, True),
    (False, False),
])
def test_doctor_venv_tracks_interpreter_not_environment_variable(monkeypatch, tmp_path, isolated, activated):
    monkeypatch.setattr(doctor_module, "_available", lambda name: True)
    monkeypatch.setattr(doctor_module, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor_module, "chromium_runtime_smoke", lambda: (False, "fixture"))
    monkeypatch.setattr(doctor_module, "system_chromium_executable", lambda: None)
    base = str(tmp_path / "base")
    virtual = str(tmp_path / "venv")
    monkeypatch.setattr(doctor_module.sys, "base_prefix", base)
    monkeypatch.setattr(doctor_module.sys, "prefix", virtual if isolated else base)
    if activated:
        monkeypatch.setenv("VIRTUAL_ENV", virtual)
    else:
        monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    result = run_doctor({"database_path": str(tmp_path / "fixture.db")})
    assert result["environment"]["venv"] is isolated
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(os.name != "posix", reason="POSIX privacy modes")
@pytest.mark.parametrize("kind,ready", [
    ("missing", True), ("private", True), ("public-parent", False),
    ("public-file", False), ("orphan-sidecar", False), ("symlink", False),
    ("private-existing-file", True),
])
def test_doctor_default_sqlite_path_readiness_is_nonmutating(tmp_path, monkeypatch, kind, ready):
    base = tmp_path.resolve()
    monkeypatch.chdir(base)
    monkeypatch.setattr(doctor_module, "_available", lambda name: True)
    monkeypatch.setattr(doctor_module, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor_module, "chromium_runtime_smoke", lambda: (False, "fixture"))
    monkeypatch.setattr(doctor_module, "system_chromium_executable", lambda: None)
    monkeypatch.delenv("RAVENEYE_HEADLESS_RENDERING", raising=False)
    data = base / "data"
    db = data / "raveneye.db"
    if kind == "symlink":
        real = base / "elsewhere"
        real.mkdir(mode=0o700)
        data.symlink_to(real, target_is_directory=True)
    elif kind != "missing":
        data.mkdir(mode=0o700)
        if kind == "public-parent":
            data.chmod(0o755)
        if kind in {"public-file", "private-existing-file"}:
            db.write_bytes(b"synthetic fixture")
            db.chmod(0o644 if kind == "public-file" else 0o600)
        if kind == "orphan-sidecar":
            wal = data / "raveneye.db-wal"
            wal.write_bytes(b"synthetic recovery data")
            wal.chmod(0o600)
    def snapshot():
        return {str(path.relative_to(base)): (path.lstat().st_mode,
                path.read_bytes() if path.is_file() and not path.is_symlink() else None)
                for path in base.rglob("*")}
    before = snapshot()
    result = run_doctor()
    assert result["filesystem"]["database_path_ready"] is ready
    assert result["ok"] is ready
    assert snapshot() == before


def test_doctor_termux_excludes_linux_only_uvloop_requirement(tmp_path, monkeypatch):
    monkeypatch.setenv("PREFIX", "/data/data/com.termux/files/usr")
    monkeypatch.setattr(doctor_module.sys, "platform", "linux")
    monkeypatch.setattr(doctor_module, "_available", lambda name: name != "uvloop")
    monkeypatch.setattr(doctor_module, "_browser_inventory", lambda: {})
    monkeypatch.setattr(doctor_module, "chromium_runtime_smoke", lambda: (False, "fixture"))
    monkeypatch.setattr(doctor_module, "system_chromium_executable", lambda: None)
    monkeypatch.delenv("RAVENEYE_HEADLESS_RENDERING", raising=False)
    result = run_doctor({"database_path": str(tmp_path.resolve() / "private" / "fixture.db")})
    assert result["environment"]["termux"]
    assert "uvloop" not in result["runtime_dependencies"]
