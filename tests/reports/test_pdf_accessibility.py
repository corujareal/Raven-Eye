from pathlib import Path
from raveneye_pkg.reports import _publish_pdf_for_easy_access

def test_publish_pdf_for_easy_access(tmp_path):
    src = tmp_path / 'scan_report.pdf'
    src.write_bytes(b'%PDF-1.4\nTEST')
    dest_dir = tmp_path / 'reports' / 'PDF'
    dest = Path(_publish_pdf_for_easy_access(str(src), str(dest_dir)))
    assert dest.is_file()
    assert dest.read_bytes().startswith(b'%PDF')
    assert (dest_dir / 'LATEST.pdf').is_file()
    assert (dest_dir / 'LATEST.pdf').read_bytes().startswith(b'%PDF')
    assert 'scan_report.pdf' in (dest_dir / 'INDEX.txt').read_text(encoding='utf-8')


def test_pdf_publication_keeps_unrelated_files_and_restricts_access(tmp_path):
    import pytest
    src = tmp_path / "report.pdf"
    src.write_bytes(b"%PDF-1.4\nexample")
    other = tmp_path / "other"
    other.write_text("do not overwrite")
    root = tmp_path / "published"
    root.mkdir()
    latest = root / "LATEST.pdf"
    latest.symlink_to(other)
    with pytest.raises(PermissionError):
        _publish_pdf_for_easy_access(str(src), str(root))
    assert other.read_text() == "do not overwrite"
    latest.unlink()
    latest.hardlink_to(other)
    dest = Path(_publish_pdf_for_easy_access(str(src), str(root)))
    assert other.read_text() == "do not overwrite"
    assert dest.read_bytes() == latest.read_bytes() == src.read_bytes()
    assert all(p.stat().st_mode & 0o077 == 0 for p in root.iterdir())
