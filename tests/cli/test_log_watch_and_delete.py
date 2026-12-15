import asyncio
import json
from pathlib import Path
import pytest
from raveneye.cli.log_viewer import _safe_log_line, safe_delete, watch


def test_safe_delete_requires_file_and_uses_unique_trash(tmp_path):
    f = tmp_path / 'a.log'
    f.write_text('x')
    trash = tmp_path / '.trash'
    out = safe_delete(str(f), str(trash), 'SIM')
    assert not f.exists()
    assert out.exists()
    assert out.parent == trash
    assert out.name.endswith('_a.log')


def test_safe_delete_rejects_directory_and_wrong_confirmation(tmp_path):
    d = tmp_path / 'dir'
    d.mkdir()
    with pytest.raises(PermissionError):
        safe_delete(str(d), str(tmp_path / '.trash'), 'NAO')
    with pytest.raises(IsADirectoryError):
        safe_delete(str(d), str(tmp_path / '.trash'), 'SIM')


def test_watch_rejects_non_positive_interval(tmp_path):
    f = tmp_path / 'x.log'
    f.write_text('x')
    with pytest.raises(ValueError):
        asyncio.run(asyncio.wait_for(watch(str(f), 0), timeout=.1))


def test_crawl_log_summary_shows_dynamic_route_template_count_without_query_values():
    row = {
        "schema_version": "1.0",
        "timestamp": "2026-10-12T10:00:00Z",
        "event": "crawl.summary",
        "target": "example.test",
        "data": {
            "pages": 4,
            "javascript_route_templates": 1,
            "javascript_route_template_examples": ["https://example.test/api/users/{param}"],
        },
    }

    rendered = _safe_log_line(json.dumps(row))

    assert "1 rotas JS dinâmicas" in rendered
    assert "1 rotas dinâmicas" in rendered
    assert "{param}" not in rendered


@pytest.mark.parametrize("kind", ["source-parent", "trash-parent", "multiple-links", "shared-trash"])
def test_move_refuses_untrusted_locations_and_keeps_source(tmp_path, kind):
    original = tmp_path / "source.log"
    original.write_bytes(b"keep this private")
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    source = alias / original.name if kind == "source-parent" else original
    trash = (alias if kind == "trash-parent" else tmp_path) / ".trash"
    if kind == "multiple-links":
        (tmp_path / "copy").hardlink_to(original)
    if kind == "shared-trash":
        trash.mkdir()
        trash.chmod(0o755)
    with pytest.raises(PermissionError):
        safe_delete(source, trash, "SIM")
    assert original.read_bytes() == b"keep this private"
    assert not list(trash.glob("*"))


def test_move_collision_preserves_both_files(tmp_path, monkeypatch):
    from raveneye.cli import log_viewer as logs
    from datetime import datetime
    from uuid import UUID

    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, tzinfo=tz)

    monkeypatch.setattr(logs, "datetime", FixedClock)
    monkeypatch.setattr(logs, "uuid4", lambda: UUID(int=1))
    original = tmp_path / "source.log"
    trash = tmp_path / ".trash"
    original.write_bytes(b"first")
    first = safe_delete(original, trash, "SIM")
    original.write_bytes(b"second")
    with pytest.raises(FileExistsError):
        safe_delete(original, trash, "SIM")
    assert first.read_bytes() == b"first"
    assert original.read_bytes() == b"second"


def test_failed_move_does_not_leave_an_extra_link(tmp_path, monkeypatch):
    from raveneye.cli import log_viewer as logs

    original = tmp_path / "a.log"
    original.write_text("unchanged")
    before = original.stat()
    trash = tmp_path / ".trash"
    unlink = logs.os.unlink

    def refuse(path, *args, **kwargs):
        if Path(path).name == original.name:
            raise PermissionError("test")
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(logs.os, "unlink", refuse)
    with pytest.raises(PermissionError):
        safe_delete(original, trash, "SIM")
    assert original.read_text() == "unchanged" and original.stat().st_nlink == 1
    assert before.st_mode == original.stat().st_mode
    assert not list(trash.iterdir())


@pytest.mark.parametrize("outcome", ["success", "interrupted", "changed"])
def test_move_across_devices_does_not_remove_an_incomplete_source(tmp_path, monkeypatch, outcome):
    import errno
    from raveneye.cli import log_viewer as logs

    original = tmp_path / "events.log"
    original.write_bytes(b"old lines")
    trash = tmp_path / ".trash"
    real_link = logs.os.link
    real_copy = logs.shutil.copyfileobj

    def link(src, *args, **kwargs):
        if Path(src).name == original.name:
            raise OSError(errno.EXDEV, "separate devices")
        return real_link(src, *args, **kwargs)

    def copy(src, dest, *args, **kwargs):
        real_copy(src, dest, *args, **kwargs)
        if outcome == "interrupted":
            raise KeyboardInterrupt
        if outcome == "changed":
            with original.open("ab") as stream:
                stream.write(b"more")

    monkeypatch.setattr(logs.os, "link", link)
    monkeypatch.setattr(logs.shutil, "copyfileobj", copy)
    if outcome == "success":
        moved = safe_delete(original, trash, "SIM")
        assert not original.exists() and moved.read_bytes() == b"old lines"
        assert moved.stat().st_mode & 0o077 == 0
    else:
        with pytest.raises(KeyboardInterrupt if outcome == "interrupted" else PermissionError):
            safe_delete(original, trash, "SIM")
        assert original.read_bytes() == (b"old linesmore" if outcome == "changed" else b"old lines")
        assert not list(trash.iterdir())
