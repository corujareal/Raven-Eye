"""Local terminal display sanitization, with an optional Rust backend."""
from __future__ import annotations

try:
    from raveneye_native import strip_terminal_controls as _native_strip
except ImportError:
    _native_strip = None


def _python_strip(text: str) -> str:
    def unsafe(code: int) -> bool:
        return (code <= 0x1F or 0x7F <= code <= 0x9F
                or code in (0x061C, 0x200E, 0x200F)
                or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069)
    return "".join(" " if unsafe(ord(char)) else char for char in text)


def strip_terminal_controls(text: str) -> str:
    """Replace control and bidi formatting characters, preserving printable text."""
    if _native_strip is not None:
        try:
            return _native_strip(text)
        except UnicodeError:
            # Python strings may contain lone surrogates, unlike Rust UTF-8.
            pass
    return _python_strip(text)
