from click.testing import CliRunner

from raveneye.cli.main import main


def test_click_cli_accepts_short_help_at_root_and_subcommand(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "raven_eye_config.json").write_text('{"language":"en"}')
    runner = CliRunner()

    root = runner.invoke(main, ["-h"])
    export = runner.invoke(main, ["log-export", "-h"])

    assert root.exit_code == 0
    assert "Commands:" in root.output
    assert "log-export" in root.output
    assert export.exit_code == 0
    assert "CATEGORY" in export.output
    assert "--output" in export.output
