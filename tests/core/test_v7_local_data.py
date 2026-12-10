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


@pytest.mark.parametrize("raw", [
    "[]",
    "null",
    '{"a": 1, "a": 2}',
    '{"a": NaN}',
    '{"a": Infinity}',
    '{"a": -Infinity}',
    '{"a": 1e999}',
    '{"language": "pt", "nested": {"a": 1, "a": 2}}',
    r'{"language": "pt", "\u006canguage": "es"}',
    '{"language": "pt",',
])
def test_invalid_config_object_uses_defaults_and_preserves_file(tmp_path, monkeypatch, raw):
    path = tmp_path / "config.json"
    path.write_text(raw, encoding="utf-8")
    original = path.read_bytes()
    before = path.stat()
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))

    loaded = config_io.load_config()
    assert isinstance(loaded, dict)
    assert loaded["language"] == config_io.normalize_language(
        config_io.DEFAULT_CONFIG.get("language")
    )
    assert path.read_bytes() == original

    assert config_io.save_config({"language": "en", "fixture": "replacement"}) is False
    after = path.stat()
    assert path.read_bytes() == original
    assert after.st_ino == before.st_ino
    assert stat.S_IMODE(after.st_mode) == stat.S_IMODE(before.st_mode)
    assert set(tmp_path.iterdir()) == {path}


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
    with pytest.warns(RuntimeWarning, match="3 registro"):
        result = export_category(str(source), "", str(tmp_path / "out.jsonl"), "jsonl")
    assert [json.loads(line) for line in result.read_text().splitlines()] == [{"event": "local.fixture"}]

@pytest.mark.parametrize("raw", ['{"x":1,"x":2}', '{"x":NaN}', '{"x":1e999}'])
def test_strict_json_rejects_ambiguous_values(raw):
    from raveneye.core.json_safety import loads
    with pytest.raises(ValueError):
        loads(raw)


@pytest.mark.parametrize("suffix, raw", [
    (".json", '{"name":"fixture","name":"duplicate"}'),
    (".json", '{"name":'),
    (".jsonl", '{"event":"ok"}\ninvalid\n'),
])
def test_invalid_structured_export_does_not_replace_existing_file(tmp_path, suffix, raw):
    from raveneye.cli.log_viewer import export_report_file
    source = tmp_path / ("fixture" + suffix)
    source.write_text(raw, encoding="utf-8")
    target = tmp_path / "existing.jsonl"
    target.write_text("original", encoding="utf-8")
    with pytest.raises(ValueError, match="inválid"):
        export_report_file(str(source), str(target), "jsonl")
    assert target.read_text(encoding="utf-8") == "original"


def test_empty_jsonl_stays_empty(tmp_path):
    from raveneye.cli.log_viewer import export_report_file
    source = tmp_path / "fixture.jsonl"
    source.write_text("\n\n", encoding="utf-8")
    target = export_report_file(str(source), str(tmp_path / "out.jsonl"), "jsonl")
    assert target.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize("raw", ["[]", "null", '{"scope":{},"scope":{}}', '{"timeout_seconds":1e999}'])
def test_explicit_modular_config_rejects_invalid_input(tmp_path, raw):
    from raveneye.core.config import load_config
    path = tmp_path / "config.json"
    path.write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)


def test_missing_explicit_modular_config_fails_closed(tmp_path):
    from raveneye.core.config import load_config
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.json")


@pytest.mark.parametrize("url", [
    "https://fixture-user:fixture-password@example.test/path",
    "https://fixture-user:fixture-password@example.test/path?q=fixture-value#fixture-fragment",
    "https://example.test/path#fixture-fragment",
])
def test_log_urls_never_include_userinfo_or_fragments(url):
    from raveneye.core.logger import redact, redact_data
    for result in (redact(url), redact_data({"url":url})["url"]):
        assert "fixture-user" not in result
        assert "fixture-password" not in result
        assert "fixture-fragment" not in result
        assert "fixture-value" not in result
        assert "example.test/path" in result


def test_native_backend_surrogate_fallback():
    text = "a\ud800b\x1bc"
    assert terminal_safety.strip_terminal_controls(text) == terminal_safety._python_strip(text)


def test_python_terminal_sanitizer_preserves_non_control_unicode():
    sample = "Olá 日本語 🦉 e\u0301"
    assert terminal_safety._python_strip(sample) == sample


def test_native_parity_all_unicode_scalars():
    native = pytest.importorskip("raveneye_native")
    # Exhaustively compare all Unicode scalar values in bounded chunks.
    for start in range(0, 0x110000, 4096):
        text = "".join(chr(cp) for cp in range(start, min(start + 4096, 0x110000))
                       if not 0xD800 <= cp <= 0xDFFF)
        assert native.strip_terminal_controls(text) == terminal_safety._python_strip(text)
    assert terminal_safety._native_strip is not None


def test_surrogate_fallback_with_native_installed():
    pytest.importorskip("raveneye_native")
    assert terminal_safety._native_strip is not None
    for sample in ("\ud800", "\udfff", "a\ud800\x1bb\udfff"):
        assert terminal_safety.strip_terminal_controls(sample) == terminal_safety._python_strip(sample)


def test_fallback_matches_original_policy_all_code_points(monkeypatch):
    monkeypatch.setattr(terminal_safety, "_native_strip", None)
    def expected(cp):
        if (cp <= 0x1F or 0x7F <= cp <= 0x9F
                or cp in (0x061C, 0x200E, 0x200F)
                or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069):
            return " "
        return chr(cp)
    for start in range(0, 0x110000, 4096):
        codes = range(start, min(start + 4096, 0x110000))
        sample = "".join(map(chr, codes))
        result = terminal_safety.strip_terminal_controls(sample)
        assert result == "".join(map(expected, codes))
        assert terminal_safety.strip_terminal_controls(result) == result


def test_fallback_on_native_unicode_error(monkeypatch):
    def unavailable_for_text(_text):
        raise UnicodeError("synthetic native conversion failure")
    monkeypatch.setattr(terminal_safety, "_native_strip", unavailable_for_text)
    assert terminal_safety.strip_terminal_controls("a\ud800\x1b\udfff") == "a\ud800 \udfff"


def test_jsonl_conversion_streams_source(tmp_path, monkeypatch):
    from pathlib import Path
    from raveneye.cli.log_viewer import export_report_file
    source = tmp_path / "source.jsonl"
    source.write_bytes('{"event":"local.fixture"}\r\n\n42\u2028null\n["ok"]'.encode("utf-8"))
    original = Path.read_text

    def reject_bulk_source(self, *args, **kwargs):
        if self == source:
            raise AssertionError("JSONL source must be read incrementally")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", reject_bulk_source)
    result = export_report_file(str(source), str(tmp_path / "out.jsonl"), "jsonl")
    assert [json.loads(line) for line in result.read_text().splitlines()] == [
        {"event": "local.fixture"}, {"value": 42}, {"value": None}, {"value": ["ok"]},
    ]


def test_streaming_jsonl_late_error_preserves_destination(tmp_path):
    from raveneye.cli.log_viewer import export_report_file
    source = tmp_path / "source.jsonl"
    source.write_bytes(b'{"event":"local.fixture"}\n' * 2000 + b'{"a":1,"a":2}\n')
    target = tmp_path / "existing.jsonl"
    target.write_text("original", encoding="utf-8")
    with pytest.raises(ValueError, match="linha 2001"):
        export_report_file(str(source), str(target), "jsonl")
    assert target.read_text(encoding="utf-8") == "original"
    assert not list(tmp_path.glob(".raveneye-export-*"))


def test_private_output_rejects_linked_staging_file(tmp_path):
    import os
    import stat
    from raveneye.core.private_output import private_output

    if os.name != "posix":
        pytest.skip("POSIX link and mode semantics")
    original = tmp_path / "unrelated.txt"
    original.write_text("unrelated", encoding="utf-8")
    original.chmod(0o644)
    destination = tmp_path / "existing.txt"
    destination.write_text("previous", encoding="utf-8")
    with pytest.raises(OSError, match="temporário"):
        with private_output(destination) as staged:
            staged.unlink()
            os.link(original, staged)
    assert original.read_text(encoding="utf-8") == "unrelated"
    assert stat.S_IMODE(original.stat().st_mode) == 0o644
    assert destination.read_text(encoding="utf-8") == "previous"
    assert original.stat().st_nlink == 1
    assert not list(tmp_path.glob(".raveneye-export-*"))


def test_private_output_publishes_regular_staging_file(tmp_path):
    import os
    import stat
    from raveneye.core.private_output import private_output

    destination = tmp_path / "existing.txt"
    destination.write_text("previous", encoding="utf-8")
    with private_output(destination) as staged:
        staged.write_text("replacement", encoding="utf-8")
    assert destination.read_text(encoding="utf-8") == "replacement"
    if os.name == "posix":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert not list(tmp_path.glob(".raveneye-export-*"))


@pytest.mark.parametrize("name, size, ascii_only, unchanged", [
    ("ascii_clean_4k", 4096, True, True),
    ("ascii_clean_256k", 262144, True, True),
    ("ascii_dirty_4k", 4096, True, False),
    ("unicode_clean_4k", 4096, False, True),
    ("controls_dense_4k", 4096, False, False),
])
def test_benchmark_workload_coverage(name, size, ascii_only, unchanged):
    from scripts.benchmark_terminal import workloads

    cases = {key: (sample, n) for key, sample, n in workloads()}
    assert name in cases
    sample, n = cases[name]
    assert len(sample) == size and n > 0
    assert sample.isascii() == ascii_only
    assert (terminal_safety._python_strip(sample) == sample) == unchanged
    if name == "controls_dense_4k":
        assert terminal_safety._python_strip(sample) == " " * size


def test_benchmark_original_cases_retained():
    from scripts.benchmark_terminal import workloads

    cases = {key: (sample, n) for key, sample, n in workloads()}
    assert len(cases["short_ascii"][0]) == 46
    assert len(cases["mixed_4k"][0]) == 4096
    assert len(cases["mixed_256k"][0]) == 262144
    assert len(cases) == len(workloads())


@pytest.mark.parametrize("sample, use_native", [
    ("a" * 4095, True),
    ("a" * 4096, False),
    ("a\x00\x1b\x7f" * 1024, False),
    ("a" * 4095 + "é", True),
    ("a" * 4095 + "\ud800", True),
    ("a" * 262144, False),
    ("", True),
], ids=["short-ascii", "threshold", "ascii-controls", "unicode",
        "surrogate", "long-ascii", "empty"])
def test_terminal_backend_selection(monkeypatch, sample, use_native):
    calls = []

    def native(text):
        calls.append(text)
        if "\ud800" in text:
            raise UnicodeError("synthetic native conversion failure")
        return terminal_safety._python_strip(text)

    monkeypatch.setattr(terminal_safety, "_native_strip", native)
    assert terminal_safety.strip_terminal_controls(sample) == terminal_safety._python_strip(sample)
    assert calls == ([sample] if use_native else [])


def test_terminal_dispatch_does_not_invoke_subclass_hooks(monkeypatch):
    class CustomString(str):
        def __len__(self):
            raise AssertionError("unexpected length override")

        def isascii(self):
            raise AssertionError("unexpected ASCII override")

    calls = []

    def native(text):
        calls.append(text)
        return terminal_safety._python_strip(text)

    monkeypatch.setattr(terminal_safety, "_native_strip", native)
    sample = CustomString("a" * 4096)
    assert terminal_safety.strip_terminal_controls(sample) == "a" * 4096
    assert calls == [sample]


def test_category_export_interleaves_redaction_and_serialization(tmp_path, monkeypatch):
    from raveneye.cli import log_viewer

    source = tmp_path / "source.jsonl"
    source.write_text(
        '{"category":"local","token":"fixture"}\n'
        '{"category":"other"}\n'
        '{"category":"local","n":2}\n'
        'null\ninvalid\n', encoding="utf-8")
    target = tmp_path / "out.jsonl"
    events = []
    redactor = log_viewer.redact_data
    dumps = json.dumps

    def redact_spy(obj):
        events.append("redact")
        return redactor(obj)

    def dumps_spy(obj, *args, **kwargs):
        events.append("serialize")
        return dumps(obj, *args, **kwargs)

    monkeypatch.setattr(log_viewer, "redact_data", redact_spy)
    monkeypatch.setattr(log_viewer.json, "dumps", dumps_spy)
    with pytest.warns(RuntimeWarning, match="2 registro"):
        log_viewer.export_category(str(source), "local", str(target), "jsonl")
    assert events == ["redact", "serialize", "redact", "serialize"]
    assert [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()] == [
        {"category": "local", "token": "[REDACTED]"},
        {"category": "local", "n": 2},
    ]


def test_category_export_warning_as_error_preserves_destination(tmp_path):
    import warnings
    from raveneye.cli.log_viewer import export_category

    source = tmp_path / "source.jsonl"
    source.write_text('{"category":"local"}\nnull\n', encoding="utf-8")
    target = tmp_path / "out.jsonl"
    target.write_text("original", encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        with pytest.raises(RuntimeWarning):
            export_category(str(source), "", str(target), "jsonl")
    assert target.read_text(encoding="utf-8") == "original"
    assert not list(tmp_path.glob(".raveneye-export-*"))


def test_category_export_late_utf8_error_preserves_destination(tmp_path):
    from raveneye.cli.log_viewer import export_category

    source = tmp_path / "source.jsonl"
    source.write_bytes(b'{"category":"local"}\n' * 2000 + b'\xff\n')
    target = tmp_path / "out.jsonl"
    target.write_text("original", encoding="utf-8")
    with pytest.raises(UnicodeError):
        export_category(str(source), "", str(target), "jsonl")
    assert target.read_text(encoding="utf-8") == "original"
    assert not list(tmp_path.glob(".raveneye-export-*"))
