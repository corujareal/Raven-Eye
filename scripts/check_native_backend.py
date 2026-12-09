"""Dependency-free smoke check for local data and the optional terminal backend."""
import argparse
import os
import platform
import stat
import sys
import tempfile
from pathlib import Path

from raveneye.core import json_safety, terminal_safety
from raveneye.core.private_output import private_output


def check_local_data():
    if json_safety.loads('{"message":"Olá","number":1.25}') != {"message": "Olá", "number": 1.25}:
        raise SystemExit("Valid JSON fixture mismatch")
    for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}', '{"x":1e999}'):
        try:
            json_safety.loads(raw)
        except ValueError:
            pass
        else:
            raise SystemExit("Ambiguous or non-finite JSON accepted")

    with tempfile.TemporaryDirectory(prefix="raveneye-smoke-") as directory:
        root = Path(directory)
        target = root / "report.jsonl"
        target.write_bytes(b"original\n")
        try:
            with private_output(target) as staged:
                staged.write_bytes(b"partial\n")
                raise RuntimeError("synthetic failure")
        except RuntimeError as error:
            if str(error) != "synthetic failure":
                raise
        if target.read_bytes() != b"original\n" or list(root.glob(".raveneye-export-*")):
            raise SystemExit("Atomic output rollback mismatch")

        with private_output(target) as staged:
            staged.write_bytes(b'{"local":true}\n')
            if target.read_bytes() != b"original\n":
                raise SystemExit("Output published before commit")
        if target.read_bytes() != b'{"local":true}\n' or list(root.glob(".raveneye-export-*")):
            raise SystemExit("Atomic output publication mismatch")
        if os.name == "posix":
            if stat.S_IMODE(target.stat().st_mode) != 0o600:
                raise SystemExit("Private output permissions mismatch")
            for name, create_alias in (("symlink", os.symlink), ("hardlink", os.link)):
                alias = root / name
                create_alias(target, alias)
                try:
                    try:
                        with private_output(alias):
                            raise SystemExit(f"Unsafe {name} destination accepted")
                    except ValueError:
                        pass
                    if target.read_bytes() != b'{"local":true}\n':
                        raise SystemExit(f"Target modified through {name}")
                finally:
                    alias.unlink()
    print("PASS: strict JSON and atomic local output")


def check_adaptive_dispatch(native):
    if native is None:
        return
    calls = []

    def observed(sample):
        calls.append(True)
        return native(sample)

    terminal_safety._native_strip = observed
    try:
        for sample, expected_native in (("x" * 4095, True), ("x" * 4096, False),
                                        ("a\x1b" * 2048, False), ("é" * 4096, True),
                                        ("x\ud800", True)):
            calls.clear()
            if terminal_safety.strip_terminal_controls(sample) != terminal_safety._python_strip(sample):
                raise SystemExit("Adaptive dispatch output mismatch")
            if calls != ([True] if expected_native else []):
                raise SystemExit("Adaptive dispatch selection mismatch")
    finally:
        terminal_safety._native_strip = native
    print("PASS: adaptive dispatch and surrogate fallback")


def check_spreadsheet_policy(native_enabled):
    from raveneye.core.spreadsheet_safety import formula_risk, spreadsheet_cell

    candidate = None
    if native_enabled:
        from raveneye_native import spreadsheet_formula_risk as candidate

    fixtures = (
        ("", False), ("ordinary", False), ("  text", False),
        ("=1+1", True), (" +1", True), ("\u00a0-1", True),
        ("\x1c@value", True), ("\tplain", True), ("\rplain", True),
        ("\nplain", True), ("\u200b=1", False), ("'=1", False),
        ("\u2003" * 4096 + "=", True), (" " * 4096, False),
    )
    for sample, expected in fixtures:
        if formula_risk(sample) != expected:
            raise SystemExit("Python CSV policy fixture mismatch")
        if candidate is not None and candidate(sample) != expected:
            raise SystemExit("Native CSV policy fixture mismatch")
    if spreadsheet_cell("\ud800") != "\ud800" or spreadsheet_cell(-2) != -2:
        raise SystemExit("Python CSV guard changed non-formula data")
    if candidate is not None:
        for cp in range(0x110000):
            if 0xD800 <= cp <= 0xDFFF:
                continue
            sample = chr(cp) + "="
            if candidate(sample) != formula_risk(sample):
                raise SystemExit(f"Native CSV policy mismatch at U+{cp:04X}")
    print("PASS: CSV formula policy" + (" and native scalar parity" if candidate else ""))


def check_translation_references(source, function_name, helper, key_index, catalog):
    """Check explicit translation calls in a selected local UI function."""
    import ast

    tree = ast.parse(source)
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name == function_name]
    if len(functions) != 1:
        raise SystemExit(f"Localization function missing or ambiguous: {function_name}")

    def literal_keys(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return (node.value,)
        if isinstance(node, ast.IfExp):
            return literal_keys(node.body) + literal_keys(node.orelse)
        raise SystemExit(f"Localization key must be explicit in {function_name}:{node.lineno}")

    calls = [node for node in ast.walk(functions[0])
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
             and node.func.id == helper]
    if not calls:
        raise SystemExit(f"No translation calls in {function_name}")
    for call in calls:
        if len(call.args) <= key_index:
            raise SystemExit(f"Localization key missing in {function_name}:{call.lineno}")
        for key in literal_keys(call.args[key_index]):
            if key not in catalog:
                raise SystemExit(f"Missing localization catalog entry in {function_name}:{call.lineno}")


def check_localization():
    from collections import Counter
    from string import Formatter

    import ast

    from raveneye_pkg import i18n

    tree = ast.parse(Path(i18n.__file__).read_text(encoding="utf-8"))
    assignments = [node.value for node in tree.body
                   if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == "CATALOG"
                           for target in node.targets)]
    if len(assignments) != 1 or not isinstance(assignments[0], ast.Dict):
        raise SystemExit("Localization catalog must be a single dictionary literal")
    seen = set()
    for node in assignments[0].keys:
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            raise SystemExit("Localization catalog keys must be string literals")
        if node.value in seen:
            raise SystemExit(f"Duplicate localization key at line {node.lineno}")
        seen.add(node.value)

    def fields(template):
        return Counter((name, spec, conversion)
                       for _, name, spec, conversion in Formatter().parse(template)
                       if name is not None)

    for key, row in i18n.CATALOG.items():
        if not isinstance(row, tuple) or len(row) != 3:
            raise SystemExit("Localization row must be a tuple of three translations")
        if any(not isinstance(value, str) or not value.strip() for value in row):
            raise SystemExit("Localization row contains invalid or empty translation")
        expected = fields(key)
        for language in ("en", "pt", "es", "ru"):
            template = i18n.translate(language, key)
            if fields(template) != expected:
                raise SystemExit(f"Localization placeholder mismatch ({language})")
            rendered = template.format(**{name: "FIXTURE" for name, _, _ in expected})
            if not rendered.strip():
                raise SystemExit(f"Localization empty text ({language})")
            if any(terminal_safety.strip_terminal_controls(line) != line
                   for line in rendered.split("\n")):
                raise SystemExit(f"Localization terminal control ({language})")
    root = Path(__file__).resolve().parents[1]
    for filename, function_name, helper, key_index in (
        ("raveneye_pkg/menus.py", "menu_config", "_t", 0),
        ("raveneye_pkg/menus.py", "menu_api_keys", "_t", 0),
        ("raveneye_pkg/doctor.py", "render_doctor", "t", 0),
        ("raveneye_pkg/i18n.py", "choose_language", "translate", 1),
        ("raveneye_pkg/state.py", "_setup_logger", "translate", 1),
        ("raveneye_pkg/config_io.py", "load_environment", "translate", 1),
        ("raveneye_pkg/config_io.py", "get_api_key", "translate", 1),
        ("raveneye_pkg/config_io.py", "load_config", "translate", 1),
        ("raveneye_pkg/config_io.py", "save_config", "translate", 1),
    ):
        source = (root / filename).read_text(encoding="utf-8")
        check_translation_references(source, function_name, helper, key_index, i18n.CATALOG)
    print("PASS: localization catalog and terminal display")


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
    check_adaptive_dispatch(native)
    check_local_data()
    check_spreadsheet_policy(native is not None)
    check_localization()
    print(f"PASS: {args.backend}; {platform.system()} {platform.machine()}; Python {sys.version.split()[0]}")


if __name__ == "__main__":
    main()
