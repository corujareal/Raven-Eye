"""Retired Click commands must never start network or create output."""
import pytest
from click.testing import CliRunner
from raveneye.cli import main as cli_module


@pytest.mark.parametrize("args", [
    ["scan", "https://example.test/"],
    ["scan", "https://example.test/", "--crawl-file", "missing.jsonl"],
    ["inspect", "https://example.test/"],
    ["full-scan", "https://example.test/"],
])
def test_retired_commands_fail_before_configuration(monkeypatch, tmp_path, args):
    def forbidden(*_args, **_kwargs):
        pytest.fail("Retired command initialized configuration or crawler")
    monkeypatch.setattr(cli_module, "load_config", forbidden)
    monkeypatch.setattr(cli_module, "Crawler", forbidden)
    runner = CliRunner()
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(cli_module.main, args, input="y\n")
    assert result.exit_code != 0
    assert "descontinuado" in result.output.lower()
    assert not list(tmp_path.iterdir())
