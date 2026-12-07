"""Offline local-command failures: no traceback, no raw error disclosure."""
import pytest
from click.testing import CliRunner

from raveneye.cli import main as cli


@pytest.mark.parametrize("command, function, args", [
    ("log-delete", "safe_delete", ["fixture.log", "--confirm", "SIM"]),
    ("log-export", "export_category", ["fixture.log", "fixture", "--output", "out.jsonl"]),
])
@pytest.mark.parametrize("error", [PermissionError, ValueError])
def test_local_cli_failure_is_explicit_and_redacted(monkeypatch, command, function, args, error):
    def fail(*_args, **_kwargs):
        raise error("private-error-fixture")
    monkeypatch.setattr(cli, function, fail)
    result = CliRunner().invoke(cli.main, [command, *args])
    assert result.exit_code == 1
    assert "Error:" in result.output
    assert "private-error-fixture" not in result.output
    assert "Traceback" not in result.output


def test_delete_cancel_preserves_original(tmp_path):
    source = tmp_path / "fixture.log"
    source.write_text("fixture")
    runner = CliRunner()
    result = runner.invoke(cli.main, ["log-delete", str(source), "--confirm", "NAO"])
    assert result.exit_code == 1
    assert source.read_text() == "fixture"


def test_invalid_export_preserves_original(tmp_path):
    source = tmp_path / "fixture.jsonl"
    source.write_text('{"category":"fixture"}\\n'.replace("\\n", "\n"))
    result = CliRunner().invoke(cli.main, ["log-export", str(source), "fixture", "--output", str(tmp_path / "out.unsupported")])
    assert result.exit_code == 1
    assert not (tmp_path / "out.unsupported").exists()


def test_log_watch_error_returns_failure(monkeypatch):
    async def fail(*_args, **_kwargs):
        raise ValueError("private-error-fixture")
    monkeypatch.setattr(cli, "watch_log", fail)
    result = CliRunner().invoke(cli.main, ["log-watch", "fixture.log"])
    assert result.exit_code == 1
    assert "private-error-fixture" not in result.output


def test_log_watch_keyboard_interrupt_returns_130(monkeypatch):
    def interrupt(coro):
        coro.close()
        raise KeyboardInterrupt
    monkeypatch.setattr(cli.asyncio, "run", interrupt)
    result = CliRunner().invoke(cli.main, ["log-watch", "fixture.log"])
    assert result.exit_code == 130


def test_local_export_success_escapes_rich_markup(monkeypatch):
    monkeypatch.setattr(cli, "export_category", lambda *_args: "result[bold].jsonl")
    result = CliRunner().invoke(cli.main, ["log-export", "fixture.log", "fixture", "--output", "out.jsonl"])
    assert result.exit_code == 0
    assert "result[bold].jsonl" in result.output
