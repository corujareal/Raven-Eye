import json
from pathlib import Path
import subprocess
import sys

import pytest

from raveneye_pkg.reports import save_report_json, convert_report

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("fmt", ["txt", "json", "html", "markdown", "csv", "pdf"])
def test_local_conversion(tmp_path, fmt):
    source = tmp_path / "saved.json"
    save_report_json({
        "target": {"domain": "example.test"},
        "crawler": {"list": [{"title": "=danger", "url": "https://example.test/a?token=private-value"}],
                    "endpoints": ["<script>unsafe</script>"]},
        "unrecognized": "private-value",
    }, str(source))
    run = subprocess.run(
        [sys.executable, str(ROOT / "RavenEye.py"), "report", str(source), "-f", fmt, "-o", "result"],
        capture_output=True, text=True, cwd=tmp_path, timeout=20,
    )
    assert run.returncode == 0, run.stderr
    out = tmp_path / ("result." + ("md" if fmt == "markdown" else fmt))
    data = out.read_bytes()
    assert data and b"private-value" not in data
    assert not (tmp_path / "data").exists()
    if fmt == "html":
        assert b"&lt;script&gt;" in data and b"<script>" not in data
    if fmt == "csv":
        assert b"'=danger" in data
    if fmt == "pdf":
        assert data.startswith(b"%PDF")
    with pytest.raises(FileExistsError):
        convert_report(source, out, fmt)
    assert out.read_bytes() == data
