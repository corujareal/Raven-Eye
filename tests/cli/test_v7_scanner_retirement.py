"""Retired entrypoints must fail before network, credentials or file writes."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

@pytest.mark.parametrize("args", [
    ["scanner", "https://fixture.test"],
    ["scan", "https://fixture.test"],
    ["full", "https://fixture.test"],
    ["full-scan", "https://fixture.test"],
    ["-u", "https://fixture.test", "-m", "scanner"],
    ["nuke", "https://fixture.test", "--with-scanner"],
])
def test_retired_legacy_cli_fails_before_initialization(tmp_path, args):
    result = subprocess.run(
        [sys.executable, str(ROOT / "RavenEye.py"), *args],
        cwd=tmp_path, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert "descontinuado" in result.stderr.lower()
    assert not list(tmp_path.iterdir())


def test_legacy_crawler_rejects_retired_integration():
    from raveneye_pkg.crawler import RavenCrawler
    with pytest.raises(PermissionError, match="descontinuado"):
        RavenCrawler("https://fixture.test", max_pages=1, max_depth=0, delay=0,
                     include_vuln_scanner=True, scanner_authorized=True)


def test_legacy_menu_runner_refuses_retired_scanner():
    from raveneye_pkg.menus import _run_vulnerability_scanner
    with pytest.raises(RuntimeError, match="descontinuado"):
        _run_vulnerability_scanner("https://fixture.test")


@pytest.mark.asyncio
async def test_retired_orchestrator_does_not_create_output(tmp_path):
    from types import SimpleNamespace
    from raveneye.core.orchestrator import RavenOrchestrator
    instance = RavenOrchestrator(SimpleNamespace(database_path=str(tmp_path / "db.sqlite")))
    with pytest.raises(RuntimeError, match="descontinuado"):
        await instance.full_passive("https://fixture.test", output_dir=tmp_path / "reports")
    with pytest.raises(RuntimeError, match="descontinuado"):
        await instance.full_passive_many(["https://fixture.test"], output_dir=tmp_path / "reports")
    assert not list(tmp_path.iterdir())


def test_legacy_scanner_module_is_not_importable():
    import importlib.util
    assert importlib.util.find_spec("raveneye_pkg.vuln_scanner") is None


def test_modular_scanner_pipeline_is_not_importable():
    import importlib.util
    assert importlib.util.find_spec("raveneye.scanner.pipeline") is None
