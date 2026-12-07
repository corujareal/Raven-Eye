"""Retired entrypoints must fail before network, credentials or file writes."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

@pytest.mark.parametrize("args", [
    ["scanner", "https://fixture.test"],
    ["scan", "https://fixture.test"],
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
