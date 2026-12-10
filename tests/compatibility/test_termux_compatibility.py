import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def test_termux_smoke_runs_from_source_without_installed_package_or_pythonpath(tmp_path):
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)

    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "termux_smoke.py")],
        cwd=tmp_path,
        env=environment,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )

    assert "RavenEye v7.0.0 — Doctor" in result.stdout
    assert "ModuleNotFoundError" not in result.stderr

def test_full_runtime_dependencies_and_playwright_browsers_are_installed():
    text = Path("installer/install.sh").read_text()
    runtime = text.lower()
    pyproject = Path("pyproject.toml").read_text().lower()
    for name in (
        "pydantic", "pyyaml", "sqlalchemy", "lxml", "pillow", "reportlab",
        "playwright", "asyncssh", "aioftp", "aiosmtplib", "motor", "asyncpg",
        "aiomysql", "smbprotocol", "uvloop", "shodan",
    ):
        assert name in runtime
    # Scoped WebSocket routing used by the async browser crawler requires the
    # 1.48 API; the installer and the project manifest must agree.
    assert 'playwright = ">=1.48,<2"' in pyproject
    assert "optional = true" not in pyproject
    assert "[tool.poetry.extras]" not in pyproject
    assert "RAVENEYE_SKIP_DEPS" not in text
    assert "-m playwright install chromium" in text
    assert "-m playwright install --with-deps" not in text
    assert "PROTOCOL_DEPS=\"" in text
    assert "sys_platform == 'linux'" in text
    # The staged probe must not import packages from the ambient interpreter.
    assert '"$PYTHON" -I -S -B -c' in text
    assert "sys.path.insert(0, sys.argv[1])" in text
    assert "import bs4, requests, colorama" in text
    assert "import Fernet" in text

def test_xml_detector():
    from raveneye_pkg.crawler import RavenCrawler
    assert RavenCrawler._looks_like_xml("https://example.test/sitemap.xml", "<urlset></urlset>")
    assert RavenCrawler._looks_like_xml("https://example.test/feed", '<?xml version="1.0"?><rss></rss>')
    assert not RavenCrawler._looks_like_xml("https://example.test/", "<html><body>x</body></html>")


def test_pdf_module_is_lazy_when_reportlab_unavailable():
    import importlib
    mod = importlib.import_module("raveneye.reports.pdf")
    assert hasattr(mod, "render_pdf")

def test_cli_does_not_import_reportlab_at_module_import():
    import importlib
    mod = importlib.import_module("raveneye.cli.main")
    assert hasattr(mod, "main")


@pytest.mark.parametrize("args,status", [
    ([], "Status: INCOMPLETE"),
    (["--language", "en"], "Status: INCOMPLETE"),
    (["--language", "pt"], "Status: INCOMPLETO"),
    (["--language", "es"], "Estado: INCOMPLETO"),
    (["--language", "ru"], "Статус: НЕПОЛНЫЙ"),
])
def test_termux_smoke_localized_runtime_result(monkeypatch, capsys, args, status):
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    fixture = {
        "ok": False,
        "python": {"version": "3.13.5", "supported": True},
        "environment": {"termux": True, "venv": False, "executable": "/fixture/python"},
        "runtime_dependencies": {"fixture_pkg": False},
        "playwright_browsers": {"chromium": True},
        "required_playwright_browsers": [],
        "optional_playwright_browsers": ["chromium"],
        "headless_rendering": {"configured": False, "available": True, "optional": True, "diagnostic": ""},
        "system_chromium": "/fixture/browser",
        "filesystem": {"cwd_writable": True, "database_parent_writable": True, "browser_locations": []},
        "tools": {"python3": None, "git": None, "nmap": None},
    }
    monkeypatch.setattr(doctor, "run_doctor", lambda: fixture)
    assert termux_smoke.main(args) == 1
    output = capsys.readouterr().out
    assert status in output
    assert "Termux" in output
    assert "Termux: browser headless indisponível" not in output
    fixture["ok"] = True
    fixture["runtime_dependencies"]["fixture_pkg"] = True
    assert termux_smoke.main(args) == 0


@pytest.mark.parametrize("args,code", [(["--help"], 0), (["--language", "xx"], 2)])
def test_termux_smoke_validates_arguments_before_runtime_probe(monkeypatch, capsys, args, code):
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    monkeypatch.setattr(doctor, "run_doctor", lambda: pytest.fail("unexpected runtime probe"))
    with pytest.raises(SystemExit) as exc:
        termux_smoke.main(args)
    assert exc.value.code == code
    captured = capsys.readouterr()
    assert "--language" in (captured.out if code == 0 else captured.err)


@pytest.mark.parametrize("flag", ["-j", "--json"])
@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
@pytest.mark.parametrize("ok", [True, False])
def test_termux_smoke_json_preserves_result_and_exit_status(monkeypatch, capsys, tmp_path, flag, language, ok):
    import json
    from copy import deepcopy
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    monkeypatch.chdir(tmp_path)
    fixture = {
        "ok": ok,
        "environment": {"termux": True},
        "headless_rendering": {"diagnostic": "fixture\u202e\x1b[31m"},
    }
    original = deepcopy(fixture)
    monkeypatch.setattr(doctor, "run_doctor", lambda: fixture)
    monkeypatch.setattr(doctor, "render_doctor", lambda *a, **k: pytest.fail("unexpected text renderer"))
    assert termux_smoke.main([flag, "--language", language]) == (0 if ok else 1)
    captured = capsys.readouterr()
    assert json.loads(captured.out) == original == fixture
    assert captured.out.isascii()
    assert not captured.err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
@pytest.mark.parametrize("ok", [True, False])
def test_termux_shareable_json_omits_free_text(monkeypatch, capsys, tmp_path, language, ok):
    import json
    from copy import deepcopy
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    monkeypatch.chdir(tmp_path)
    private = "synthetic-private-value"
    fixture = {
        "ok": ok,
        "python": {"supported": True, "version": private},
        "environment": {"termux": True, "venv": False, "executable": private},
        "headless_rendering": {"configured": False, "available": True, "optional": True, "diagnostic": private},
        "filesystem": {"cwd_writable": True, "database_parent_writable": False, "database_path_ready": private, "browser_locations": [private]},
        "playwright_browsers": {"chromium": True, "firefox": False, "webkit": private, private: True},
        "runtime_dependencies": {private: False},
        "system_chromium": private,
        "tools": {"git": private},
        private: {"future_field": private},
    }
    original = deepcopy(fixture)
    monkeypatch.setattr(doctor, "run_doctor", lambda: fixture)
    assert termux_smoke.main(["--shareable-json", "--language", language]) == (0 if ok else 1)
    captured = capsys.readouterr()
    assert private not in captured.out
    assert json.loads(captured.out) == {
        "schema_version": 2,
        "ok": ok,
        "python": {"supported": True},
        "environment": {"termux": True, "venv": False},
        "headless_rendering": {"configured": False, "available": True, "optional": True},
        "filesystem": {"cwd_writable": True, "database_parent_writable": False, "database_path_ready": None},
        "playwright_browsers": {"chromium": True, "firefox": False, "webkit": None},
    }
    assert fixture == original
    assert not captured.err
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("flag", ["-j", "--json"])
def test_termux_shareable_json_conflicts_with_raw_json(monkeypatch, capsys, flag):
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    monkeypatch.setattr(doctor, "run_doctor", lambda: pytest.fail("unexpected runtime probe"))
    with pytest.raises(SystemExit) as exc:
        termux_smoke.main([flag, "--shareable-json"])
    assert exc.value.code == 2
    assert not capsys.readouterr().out


def test_termux_shareable_json_marks_missing_status_unknown():
    from scripts.termux_smoke import shareable_summary

    summary = shareable_summary({"ok": False})
    assert summary["ok"] is False
    assert summary["python"]["supported"] is None
    assert summary["environment"]["termux"] is None


@pytest.mark.parametrize("section,fields", [
    ("python", ("supported",)),
    ("environment", ("termux", "venv")),
    ("headless_rendering", ("configured", "available", "optional")),
    ("filesystem", ("cwd_writable", "database_parent_writable", "database_path_ready")),
    ("playwright_browsers", ("chromium", "firefox", "webkit")),
])
@pytest.mark.parametrize("value", [None, "synthetic-private-value", [], 42])
def test_termux_shareable_json_rejects_malformed_sections(section, fields, value):
    from scripts.termux_smoke import shareable_summary

    summary = shareable_summary({"ok": False, section: value})
    assert summary[section] == dict.fromkeys(fields)
    assert summary["ok"] is False


@pytest.mark.parametrize("fixture", [
    None,
    [],
    "synthetic-private-value",
    {},
    {"ok": 1},
    {"ok": "synthetic-private-value"},
    {"ok": None},
])
def test_termux_shareable_json_fails_closed_for_invalid_readiness(monkeypatch, capsys, fixture):
    import json
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    monkeypatch.setattr(doctor, "run_doctor", lambda: fixture)
    assert termux_smoke.main(["--shareable-json"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["ok"] is None
    assert "synthetic-private-value" not in captured.out
    assert not captured.err


@pytest.mark.parametrize("error_type", [RuntimeError, OSError, ImportError])
def test_shareable_diagnostic_probe_failure_omits_exception(monkeypatch, capsys, error_type):
    import json
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    def fail():
        raise error_type("synthetic-private-path")

    monkeypatch.setattr(doctor, "run_doctor", fail)
    assert termux_smoke.main(["--shareable-json"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == termux_smoke.shareable_summary(None)
    assert "synthetic-private-path" not in captured.out + captured.err
    assert not captured.err


def test_shareable_diagnostic_import_failure_omits_exception(monkeypatch, capsys):
    import builtins
    import json
    from scripts import termux_smoke

    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name == "raveneye_pkg.doctor":
            raise ImportError("synthetic-private-path")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    assert termux_smoke.main(["--shareable-json"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == termux_smoke.shareable_summary(None)
    assert not captured.err


@pytest.mark.parametrize("args", [[], ["--json"]])
def test_full_diagnostic_preserves_exception_for_local_debugging(monkeypatch, args):
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    def fail():
        raise RuntimeError("synthetic-local-debug")

    monkeypatch.setattr(doctor, "run_doctor", fail)
    with pytest.raises(RuntimeError, match="synthetic-local-debug"):
        termux_smoke.main(args)


def test_shareable_diagnostic_does_not_swallow_keyboard_interrupt(monkeypatch):
    from raveneye_pkg import doctor
    from scripts import termux_smoke

    def interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr(doctor, "run_doctor", interrupted)
    with pytest.raises(KeyboardInterrupt):
        termux_smoke.main(["--shareable-json"])
