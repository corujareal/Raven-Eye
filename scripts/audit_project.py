#!/usr/bin/env python3
"""Static integrity audit for a RavenEye source tree or release ZIP."""
from __future__ import annotations

import ast
import re
import stat
import sys
import tomllib
import zipfile
import zlib
from pathlib import Path

PYTHON_MARKERS = {"raveneye/__init__.py": "__version__", "raveneye_pkg/constants.py": "TOOL_VERSION"}
METADATA = "pyproject.toml"
VERSION_FILES = {METADATA, *PYTHON_MARKERS}
LAUNCHER = "RavenEye.py"
# Only read the three small declaration files from an untrusted archive.
MAX_METADATA_BYTES = 1024 * 1024
VERSION_PATTERN = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[a-zA-Z][a-zA-Z0-9]*)?(?:[.+_-][a-zA-Z0-9]+)*")
FORBIDDEN = re.compile(r"\b(eval|exec|pickle)\s*\(|\bshell\s*=\s*True|\bos\.system\s*\(")
BAD_NAME = re.compile(r"(?i)(?:^|[_-])(stage|loop|part|audit_stage|test_stage|test_loop)(?:[_-]|\d|$)")


def version_errors(files: dict[str, bytes]) -> list[str]:
    """Compare literal declarations without importing any part of the project."""
    try:
        project = tomllib.loads(files[METADATA].decode("utf-8"))["tool"]["poetry"]
        version = project["version"]
        if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
            raise ValueError
    except (KeyError, TypeError, ValueError, RecursionError):
        return [f"missing or invalid version in {METADATA}"]

    errors = []
    for name, key in PYTHON_MARKERS.items():
        try:
            body = ast.parse(files[name].decode("utf-8"), filename=name).body
        except (KeyError, SyntaxError, ValueError, RecursionError):
            errors.append(f"missing or invalid version in {name}")
            continue
        values = []
        for node in body:
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                targets = [node.target]
            else:
                continue
            if any(isinstance(t, ast.Name) and t.id == key for t in targets):
                literal = isinstance(node.value, ast.Constant) and not isinstance(node, ast.AugAssign)
                values.append(node.value.value if literal else None)
        if values != [version]:
            errors.append(f"expected one literal version matching {METADATA} in {name}")
    return errors


def scan_tree(root: Path) -> list[str]:
    errors: list[str] = []
    markers = {}
    launcher_found = False
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(root)
        if rel.as_posix() == LAUNCHER:
            launcher_found = p.stat().st_nlink == 1
        if rel.as_posix() in VERSION_FILES:
            info = p.stat()
            if info.st_nlink != 1 or info.st_size > MAX_METADATA_BYTES:
                continue
            markers[rel.as_posix()] = p.read_bytes()
        parts = set(rel.parts)
        if "__pycache__" in parts or ".pytest_cache" in parts or p.suffix in {".pyc", ".pyo"}:
            errors.append(f"runtime cache in tree: {rel}")
        if p.name == "raveneye.db" or p.suffix.lower() in {".sqlite", ".sqlite3"}:
            errors.append(f"runtime database in tree: {rel}")
        if any(BAD_NAME.search(part) for part in rel.parts):
            errors.append(f"stage/loop/test-stage style path: {rel}")
        if p.suffix == ".py":
            data = markers.get(rel.as_posix())
            text = (data if data is not None else p.read_bytes()).decode("utf-8", errors="replace")
            if FORBIDDEN.search(text):
                errors.append(f"forbidden primitive in {rel}")
            try:
                ast.parse(text, filename=str(rel))
            except SyntaxError as exc:
                errors.append(f"syntax error in {rel} at line {exc.lineno}")
    if not launcher_found:
        errors.append(f"missing or indirect {LAUNCHER} at project root")
    errors.extend(version_errors(markers))
    return errors


def scan_zip(path: Path) -> list[str]:
    errors: list[str] = []
    markers = {}
    required = VERSION_FILES | {LAUNCHER}
    seen = set()
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            name = info.filename
            p = Path(name)
            if any(part in {"__pycache__", ".pytest_cache", ".venv", "venv"} for part in p.parts):
                errors.append(f"forbidden directory in zip: {name}")
            if p.suffix.lower() in {".pyc", ".pyo", ".sqlite", ".sqlite3"} or p.name == "raveneye.db":
                errors.append(f"runtime artifact in zip: {name}")
            if name not in required:
                continue
            if name in seen or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG):
                errors.append(f"duplicate or indirect file in zip: {name}")
                continue
            seen.add(name)
            if name in VERSION_FILES and info.file_size <= MAX_METADATA_BYTES:
                markers[name] = zf.read(info)
        if LAUNCHER not in seen:
            errors.append("RavenEye.py is not at ZIP root")
    errors.extend(version_errors(markers))
    return errors


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: audit_project.py <project-dir|release.zip>")
        return 2
    target = Path(argv[1]).absolute()
    try:
        if target.is_symlink():
            errors = ["indirect audit target"]
        elif target.is_dir():
            errors = scan_tree(target)
        elif target.is_file() and target.suffix.lower() == ".zip":
            errors = scan_zip(target)
        else:
            print("target must be a project directory or .zip")
            return 2
    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error):
        errors = ["could not read project or archive"]
    if errors:
        for item in errors:
            print(f"FAIL: {item}")
        return 1
    print("AUDIT_OK")
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
