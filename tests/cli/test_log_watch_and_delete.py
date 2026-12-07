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


def test_partial_json_record_is_not_displayed_before_redaction():
    from raveneye.cli.log_viewer import _LogRecordBuffer
    buffer = _LogRecordBuffer()
    assert list(buffer.feed(b'{"password":"fixture-')) == []
    rendered = list(buffer.feed(b'private-value","event":"test"}\n'))
    assert len(rendered) == 1
    assert "fixture-private-value" not in rendered[0]
    assert "[REDACTED]" in rendered[0]


def test_log_record_buffer_preserves_split_utf8():
    from raveneye.cli.log_viewer import _LogRecordBuffer
    buffer = _LogRecordBuffer()
    raw = '{"message":"Olá"}\n'.encode()
    split = raw.index("á".encode()) + 1
    assert list(buffer.feed(raw[:split])) == []
    assert "Olá" in list(buffer.feed(raw[split:]))[0]


def test_oversized_record_is_omitted_and_next_record_is_read(monkeypatch):
    from raveneye.cli import log_viewer
    monkeypatch.setattr(log_viewer, "_MAX_LOG_RECORD_BYTES", 32)
    buffer = log_viewer._LogRecordBuffer()
    assert list(buffer.feed(b"x" * 33)) == []
    assert list(buffer.feed(b"private-suffix")) == []
    rendered = list(buffer.feed(b'\n{"message":"ok"}\n'))
    assert len(rendered) == 2
    assert "omitido" in rendered[0]
    assert "private-suffix" not in "".join(rendered)
    assert '"message": "ok"' in rendered[1]


def test_invalid_structured_log_is_not_echoed():
    assert "fixture-sensitive" not in _safe_log_line('{"password":"fixture-sensitive"')
    assert "omitido" in _safe_log_line('{"x":1,"x":2}')
    assert _safe_log_line("plain line\n") == "plain line\n"


def test_invalid_utf8_record_is_omitted():
    from raveneye.cli.log_viewer import _LogRecordBuffer
    rendered = list(_LogRecordBuffer().feed(b'private\xff\n'))
    assert "private" not in rendered[0]
    assert "UTF-8" in rendered[0]


def test_watch_rejects_nonregular_file(tmp_path):
    import os
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO unavailable")
    path = tmp_path / "fifo"
    os.mkfifo(path)
    with pytest.raises(ValueError, match="arquivo regular"):
        asyncio.run(asyncio.wait_for(watch(str(path), .01), timeout=.5))


@pytest.mark.asyncio
async def test_watch_rotation_discards_incomplete_record(tmp_path, monkeypatch, capsys):
    from raveneye.cli import log_viewer
    source = tmp_path / "fixture.log"
    source.write_bytes(b'{"password":"incomplete-secret')
    iterations = 0
    async def next_poll(_seconds):
        nonlocal iterations
        iterations += 1
        if iterations == 1:
            source.rename(tmp_path / "old.log")
            source.write_bytes(b'{"message":"replacement"}\n')
        else:
            raise asyncio.CancelledError
    monkeypatch.setattr(log_viewer.asyncio, "sleep", next_poll)
    with pytest.raises(asyncio.CancelledError):
        await watch(str(source))
    rendered = capsys.readouterr().out
    assert "replacement" in rendered
    assert "incomplete-secret" not in rendered
