"""No network or privileged access. Each test owns its entire output tree."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from raveneye.reports.local import new_export
from raveneye.reports.pdf import render_pdf
from raveneye_pkg import reports

REPORT = {"target": {"domain": "local.test"}, "crawler": {"list": []}}
WRITERS = [
    reports.save_report_json, reports.save_report_html, reports.save_report_csv,
    reports.save_report_markdown, reports.save_scan_events, render_pdf,
    pytest.param(lambda data, path: reports.save_report(data, path, 5), id="text"),
]


@pytest.mark.parametrize("writer", WRITERS)
def test_direct_writer_is_private_and_never_replaces(tmp_path, writer):
    out = tmp_path / "fixture.pdf"
    writer(REPORT, str(out))
    original = out.read_bytes()
    assert original and out.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        writer({"target": {"domain": "another.test"}}, str(out))
    assert out.read_bytes() == original
    assert list(tmp_path.iterdir()) == [out]


@pytest.mark.parametrize("link", ["symlink_to", "hardlink_to"])
def test_existing_links_are_not_write_destinations(tmp_path, link):
    original = tmp_path / "original"
    original.write_bytes(b"precious")
    out = tmp_path / "output"
    getattr(out, link)(original)
    with pytest.raises(FileExistsError):
        reports.save_report_json(REPORT, str(out))
    assert original.read_bytes() == out.read_bytes() == b"precious"


def test_interruption_leaves_no_report(tmp_path, monkeypatch):
    target = tmp_path / "report.txt"
    def interrupted(*args):
        raise KeyboardInterrupt
    monkeypatch.setattr(reports, "_duration", interrupted)
    with pytest.raises(KeyboardInterrupt):
        reports.save_report(REPORT, str(target), 10)
    assert not list(tmp_path.iterdir())


def test_same_name_race_has_one_winner(tmp_path):
    def save(number):
        try:
            reports.save_report_json({"target": {"domain": str(number)}}, str(tmp_path / "file"))
        except FileExistsError:
            return False
        return True
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sum(pool.map(save, range(8))) == 1


def test_daily_pdf_names_do_not_replace_previous_reports(tmp_path):
    src = tmp_path / "day.pdf"
    src.write_bytes(b"%PDF-1.4\nnew")
    dest = tmp_path / "PDF"
    dest.mkdir()
    old = dest / src.name
    old.write_bytes(b"%PDF-1.4\nold")
    published = Path(reports._publish_pdf_for_easy_access(str(src), str(dest)))
    assert old.read_bytes() == b"%PDF-1.4\nold"
    assert published != old and published.read_bytes() == src.read_bytes()
    assert (dest / "LATEST.pdf").read_bytes() == src.read_bytes()


def test_reject_redirected_parent_directory(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "alias").symlink_to(tmp_path / "real", target_is_directory=True)
    with pytest.raises(PermissionError):
        with new_export(tmp_path / "alias" / "folder" / "out") as staged:
            staged.write_bytes(b"private")
    assert not list((tmp_path / "real").iterdir())


def test_reject_replaced_staging_file(tmp_path):
    victim = tmp_path / "victim"
    victim.write_bytes(b"original")
    before = victim.stat().st_mode
    with pytest.raises(PermissionError):
        with new_export(tmp_path / "out") as staged:
            staged.symlink_to(victim)
    assert victim.stat().st_mode == before and not (tmp_path / "out").is_symlink()
