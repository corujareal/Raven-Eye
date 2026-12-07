"""Retirement regression plus scope-file validation retained for shared callers."""
import pytest

from raveneye_pkg import menus
from raveneye_pkg.crawler import RavenCrawler


@pytest.mark.parametrize("authorized", [False, True])
def test_crawler_refuses_retired_embedded_scanner(authorized):
    with pytest.raises(PermissionError, match="descontinuado"):
        RavenCrawler("https://fixture.test/", max_pages=1, max_depth=0, delay=0,
                     include_vuln_scanner=True, scanner_authorized=authorized)


def test_retired_menu_does_not_prompt_or_create_files(monkeypatch, tmp_path, capsys):
    working_dir = tmp_path / "retired-menu"
    working_dir.mkdir()
    monkeypatch.chdir(working_dir)
    monkeypatch.setattr(menus, "ascii_anarchy", lambda: None)
    def forbidden(*args, **kwargs):
        pytest.fail("Retired menu requested a target or attempted execution")
    monkeypatch.setattr("builtins.input", forbidden)
    monkeypatch.setattr(menus, "_get_targets_for_safe_operation", forbidden)
    monkeypatch.setattr(menus, "_run_vulnerability_scanner", forbidden)
    menus.menu_vulnerability_scanner()
    assert "descontinuado" in capsys.readouterr().out
    assert not list(working_dir.iterdir())


def test_configured_scope_file_preserves_rules(monkeypatch, tmp_path):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("# authorized hosts\nExample.test\n*.example.test\n", encoding="utf-8")
    monkeypatch.setattr(menus.state, "config", {"scope_file": str(scope_file)})
    assert menus._load_scanner_scope() == {"example.test", "*.example.test"}


def test_missing_scope_file_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(menus.state, "config", {"scope_file": str(tmp_path / "missing.txt")})
    with pytest.raises(ValueError):
        menus._load_scanner_scope()
