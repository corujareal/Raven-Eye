"""Local legacy writer fixtures; no network calls."""
import csv
import json
import os
import stat

import pytest

from raveneye_pkg import reports


WRITERS = [
    ("save_report", "txt", (200,)),
    ("save_report_json", "json", ()),
    ("save_report_html", "html", ()),
    ("save_report_markdown", "md", ()),
    ("save_report_csv", "csv", ()),
    ("save_wordlist", "txt", ()),
    ("save_endpoints", "txt", ()),
    ("save_dorks_file", "txt", ()),
    ("save_nmap_file", "txt", ()),
    ("save_release_audit", "txt", ()),
    ("save_scan_events", "jsonl", ()),
]


@pytest.fixture
def report():
    return {"target": {"domain": "fixture.test", "url": "https://fixture.test"},
            "crawler": {"all_urls": ["https://fixture.test/local"],
                        "endpoints": ["/local"]},
            "nmap": {}}


def write(name, report, path, args):
    getattr(reports, name)(report, str(path), *args)


@pytest.mark.parametrize("name,ext,args", WRITERS)
def test_legacy_writers_private(name, ext, args, tmp_path, report):
    path = tmp_path / ("report." + ext)
    path.write_text("old")
    if os.name == "posix":
        path.chmod(0o644)
    write(name, report, path, args)
    assert path.read_text() != "old"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    if ext == "json":
        assert json.loads(path.read_text())["meta"]["target"]["domain"] == "fixture.test"
    elif ext == "csv":
        assert next(csv.reader(path.open(encoding="utf-8")))
    elif ext == "html":
        assert "<html" in path.read_text().lower()
    elif ext == "jsonl":
        assert all(json.loads(line) for line in path.read_text().splitlines())


@pytest.mark.parametrize("name,ext,args", WRITERS)
@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory"])
def test_legacy_writers_reject_unsafe_destinations(name, ext, args, kind, tmp_path, report):
    original = tmp_path / "original"
    original.write_text("untouched")
    target = tmp_path / ("report." + ext)
    if kind == "symlink":
        target.symlink_to(original)
    elif kind == "hardlink":
        os.link(original, target)
    else:
        target.mkdir()
    try:
        write(name, report, target, args)
    except ValueError:
        pass  # Some legacy writers report errors, others propagate them.
    assert original.read_text() == "untouched"
    if kind == "symlink":
        assert target.is_symlink()
    elif kind == "hardlink":
        assert target.samefile(original)
    else:
        assert target.is_dir()
    assert not list(tmp_path.glob(".raveneye-export-*"))


@pytest.mark.parametrize("name,ext,args", WRITERS)
def test_legacy_writers_keep_previous_file_on_commit_failure(name, ext, args, tmp_path, report, monkeypatch):
    from raveneye.core import private_output
    path = tmp_path / ("report." + ext)
    path.write_bytes(b"previous")
    calls = []
    def fail(source, destination):
        calls.append(destination)
        assert source.read_bytes() != b"previous"
        raise OSError("synthetic write failure")
    monkeypatch.setattr(private_output.os, "replace", fail)
    try:
        write(name, report, path, args)
    except OSError:
        pass
    assert calls == [path]
    assert path.read_bytes() == b"previous"
    assert not list(tmp_path.glob(".raveneye-export-*"))
