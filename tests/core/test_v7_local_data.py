"""Offline regression fixtures; no network or credentials required."""
import json
import os
import stat

import pytest

from raveneye.core import terminal_safety
from raveneye_pkg import config_io


@pytest.mark.parametrize("text, expected", [
    ("Olá 🐦", "Olá 🐦"),
    ("x\x1b[31m\x00\x85", "x [31m  "),
    ("a\u202eb\u2069c", "a b c"),
])
def test_terminal_sanitizer(text, expected):
    assert terminal_safety._python_strip(text) == expected
    assert terminal_safety.strip_terminal_controls(text) == expected


def test_native_parity():
    native = pytest.importorskip("raveneye_native")
    text = "".join(chr(i) for i in range(0x10000) if not 0xD800 <= i <= 0xDFFF)
    assert native.strip_terminal_controls(text) == terminal_safety._python_strip(text)


@pytest.mark.parametrize("raw", ["[]", "null", '{"a": 1, "a": 2}', '{"a": NaN}'])
def test_invalid_config_object_uses_defaults(tmp_path, monkeypatch, raw):
    path = tmp_path / "config.json"
    path.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    assert isinstance(config_io.load_config(), dict)
    assert path.read_text(encoding="utf-8") == raw


def test_config_save_is_private_and_atomic(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    config_io.save_config({"fixture": "ok"})
    assert json.loads(path.read_text(encoding="utf-8"))["fixture"] == "ok"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    before = path.read_bytes()
    config_io.save_config({"fixture": object()})
    assert path.read_bytes() == before
    assert not list(tmp_path.glob(".raveneye-config-*"))


def test_config_save_preserves_symlink_target(tmp_path, monkeypatch):
    target = tmp_path / "target.json"
    target.write_text("original", encoding="utf-8")
    link = tmp_path / "config.json"
    link.symlink_to(target)
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(link))
    config_io.save_config({"fixture": "ok"})
    assert link.is_symlink()
    assert target.read_text(encoding="utf-8") == "original"


def test_pretty_json_export_preserves_nested_records(tmp_path):
    from raveneye.cli.log_viewer import export_report_file
    source = tmp_path / "fixture.json"
    data = {"name": "local fixture", "nested": {"numbers": [1, 2, 3]}}
    source.write_text(json.dumps(data, indent=2), encoding="utf-8")
    result = export_report_file(str(source), str(tmp_path / "out.jsonl"), "jsonl")
    assert [json.loads(line) for line in result.read_text().splitlines()] == [data]


def test_category_export_ignores_non_object_jsonl_records(tmp_path):
    from raveneye.cli.log_viewer import export_category
    source = tmp_path / "fixture.jsonl"
    source.write_text('null\n42\n[]\n{"event":"local.fixture"}\n', encoding="utf-8")
    result = export_category(str(source), "", str(tmp_path / "out.jsonl"), "jsonl")
    assert [json.loads(line) for line in result.read_text().splitlines()] == [{"event": "local.fixture"}]
