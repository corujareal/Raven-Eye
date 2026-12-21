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


def test_pdf_index_does_not_import_another_files_contents(tmp_path):
    source = tmp_path / "new.pdf"
    source.write_bytes(b"%PDF-1.4\nexample")
    secret = tmp_path / "private.txt"
    secret.write_bytes(b"PRIVATE\n")
    folder = tmp_path / "published"
    folder.mkdir()
    index = folder / "INDEX.txt"
    index.hardlink_to(secret)
    latest = folder / "LATEST.pdf"
    latest.write_bytes(b"%PDF-1.4\nold")
    with pytest.raises(PermissionError):
        reports._publish_pdf_for_easy_access(str(source), str(folder))
    assert secret.read_bytes() == b"PRIVATE\n" and index.samefile(secret)
    assert latest.read_bytes() == b"%PDF-1.4\nold"
    assert set(folder.iterdir()) == {index, latest}


def test_pdf_index_accepts_read_access_time_changes(tmp_path):
    import os

    folder = tmp_path / "pdfs"
    folder.mkdir()
    index = folder / "INDEX.txt"
    index.write_text("2025 | first.pdf\n")
    os.utime(index, (1, 2))
    source = tmp_path / "second.pdf"
    source.write_bytes(b"%PDF-1.4\nlast")
    reports._publish_pdf_for_easy_access(str(source), str(folder))
    assert index.read_text().splitlines()[1] == "2025 | first.pdf"
    assert index.read_text().splitlines()[0].endswith("| second.pdf")


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("kind", ["text", "pdf"])
def test_release_omits_reports_in_progress(tmp_path, monkeypatch, nested, kind):
    """Build a real ZIP while temporary bytes still exist in the source tree."""
    import os
    import shutil
    import subprocess
    import sys
    import zipfile

    root = Path(__file__).resolve().parents[2]
    project = tmp_path / "project"
    builder = project / "scripts/build_release.py"
    builder.parent.mkdir(parents=True)
    shutil.copyfile(root / "scripts/build_release.py", builder)
    shutil.copyfile(root / "pyproject.toml", project / "pyproject.toml")
    (project / "RavenEye.py").write_text("# public")
    directory = project / "session" if nested else project
    directory.mkdir(exist_ok=True)
    archive = tmp_path / "preview.zip"

    def check_archive(stage):
        assert stage.is_dir() and stage.stat().st_mode & 0o077 == 0
        assert any(stage.iterdir())
        subprocess.run([sys.executable, "-IS", str(builder), "preview", "-o", str(archive)],
                       check=True, capture_output=True, timeout=15)
        prefix = stage.relative_to(project).as_posix() + "/"
        with zipfile.ZipFile(archive) as z:
            assert z.read("RavenEye.py") == b"# public"
            assert not any(name.startswith(prefix) for name in z.namelist())

    if kind == "text":
        with new_export(directory / "notes.txt") as partial:
            partial.write_bytes(b"unfinished")
            check_archive(partial.parent)
        assert (directory / "notes.txt").read_bytes() == b"unfinished"
    else:
        original = tmp_path / "fixture.pdf"
        original.write_bytes(b"%PDF-1.4\nsample")
        replace = os.replace

        def before_replace(source, target, *args, **kwargs):
            if Path(target) == directory / "LATEST.pdf":
                stage = Path(source).parent
                assert (stage / "index.txt").is_file()
                assert Path(source).read_bytes() == original.read_bytes()
                check_archive(stage)
            return replace(source, target, *args, **kwargs)

        monkeypatch.setattr(os, "replace", before_replace)
        reports._publish_pdf_for_easy_access(str(original), str(directory))
        assert (directory / "LATEST.pdf").read_bytes() == original.read_bytes()
    assert archive.is_file()
