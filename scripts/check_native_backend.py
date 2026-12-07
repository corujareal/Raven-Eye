"""Dependency-free smoke check for the optional local terminal backend."""
import argparse
import platform
import sys

from raveneye.core import terminal_safety


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=("python", "rust"))
    args = parser.parse_args()
    native = terminal_safety._native_strip
    if (native is not None) != (args.backend == "rust"):
        raise SystemExit(f"Expected {args.backend} backend, but dispatch differs")

    cases = (
        ("", ""),
        ("ASCII printable", "ASCII printable"),
        ("Olá 日本語 🦉 e\u0301", "Olá 日本語 🦉 e\u0301"),
        ("\x00\x1b\x7f\x85\u061c\u200e\u200f\u202e\u2069", " " * 9),
        ("a\ud800\x1bb\udfff", "a\ud800 b\udfff"),
    )
    for index, (sample, expected) in enumerate(cases):
        if terminal_safety.strip_terminal_controls(sample) != expected:
            raise SystemExit(f"Wrapper mismatch in fixture {index}")

    for start in range(0, 0x110000, 4096):
        sample = "".join(chr(cp) for cp in range(start, min(start + 4096, 0x110000))
                         if not 0xD800 <= cp <= 0xDFFF)
        expected = terminal_safety._python_strip(sample)
        if terminal_safety.strip_terminal_controls(sample) != expected:
            raise SystemExit(f"Wrapper parity mismatch in chunk {start}")
        if native is not None and native(sample) != expected:
            raise SystemExit(f"Native parity mismatch in chunk {start}")
    print(f"PASS: {args.backend}; {platform.system()} {platform.machine()}; Python {sys.version.split()[0]}")


if __name__ == "__main__":
    main()
