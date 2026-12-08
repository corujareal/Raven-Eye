"""Local terminal display sanitization, with an optional Rust backend."""
from __future__ import annotations

try:
    from raveneye_native import strip_terminal_controls as _native_strip
except ImportError:
    _native_strip = None


_CONTROL_TRANSLATION = dict.fromkeys(
    (*range(0x20), *range(0x7F, 0xA0), 0x061C, 0x200E, 0x200F,
     *range(0x202A, 0x202F), *range(0x2066, 0x206A)),
    " ",
)


def _python_strip(text: str) -> str:
    return str.translate(text, _CONTROL_TRANSLATION)


def strip_terminal_controls(text: str) -> str:
    """Replace control and bidi formatting characters, preserving printable text."""
    if _native_strip is not None:
        # Large ASCII strings favor CPython translation in the local benchmarks.
        if type(text) is str and len(text) >= 4096 and text.isascii():
            return _python_strip(text)
        try:
            return _native_strip(text)
        except UnicodeError:
            # Python strings may contain lone surrogates, unlike Rust UTF-8.
            pass
    return _python_strip(text)
