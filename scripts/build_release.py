#!/usr/bin/env python3
"""Build a source ZIP without local runtime files or a mutable staging tree."""
import argparse
import os
from pathlib import Path
import re
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_NAMES = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
                  ".venv", "venv", ".raveneye_trash", "_vendor", ".playwright-browsers"}
EXCLUDED_FILES = {"raveneye.db", ".coverage", ".env", "raven_eye_config.json",
                  "raveneye.log", "raveneye_audit_log.txt"}
RUNTIME_DIRS = {"reports", "data", "me", "output", "build", "dist"}


def excluded(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    name = path.name.lower().rstrip("~")
    return (path.is_symlink() or rel.parts[0].lower() in RUNTIME_DIRS or name in EXCLUDED_NAMES
            or name in EXCLUDED_FILES or name.startswith(".raveneye-")
            or name.startswith(("raven_eye_config.json", "raveneye_audit_log.txt"))
            or (name.startswith(".env.") and rel.parts != (".env.example",))
            or name.endswith((".pyc", ".pyo", ".log", ".jsonl", ".db", ".sqlite", ".sqlite3", ".zip"))
            or any(part in name for part in (".log.", ".jsonl.", ".db-", ".sqlite-", ".sqlite3-",
                                              ".db.", ".sqlite.", ".sqlite3."))
            or (len(rel.parts) == 1 and path.name.startswith("RavenEye_")))


def fail_on_error(error):
    raise error


def default_name() -> str:
    """Read package metadata without importing or executing the application."""
    project = ROOT / "pyproject.toml"
    if project.is_symlink() or not project.is_file() or project.stat().st_nlink != 1:
        raise ValueError
    with project.open("rb") as stream:
        version = tomllib.load(stream)["tool"]["poetry"]["version"]
    pattern = r"[0-9]+\.[0-9]+\.[0-9]+(?:[a-zA-Z][a-zA-Z0-9]*)?(?:[.+_-][a-zA-Z0-9]+)*"
    if not isinstance(version, str) or not re.fullmatch(pattern, version):
        raise ValueError
    return f"RavenEye_v{version.replace('.', '_')}_RELEASE"


def build(destination: Path) -> None:
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staged = Path(temp) / "source.zip"
        with zipfile.ZipFile(staged, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for parent, directories, files in os.walk(ROOT, onerror=fail_on_error):
                folder = Path(parent)
                directories[:] = sorted(d for d in directories
                                        if folder / d != staged.parent and not excluded(folder / d))
                for name in sorted(files):
                    path = folder / name
                    if not excluded(path) and path.is_file() and path.stat().st_nlink == 1:
                        archive.write(path, path.relative_to(ROOT).as_posix())
        with zipfile.ZipFile(staged) as archive:
            if archive.testzip() is not None or "RavenEye.py" not in archive.namelist():
                raise ValueError("Invalid source archive")
        staged.chmod(0o600)
        os.link(staged, destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build a clean RavenEye source ZIP.")
    parser.add_argument("name", nargs="?", help="ZIP basename")
    parser.add_argument("--output", "-o", type=Path, help="Destination ZIP path")
    args = parser.parse_args()
    if args.name is not None and Path(args.name).name != args.name:
        parser.error("Use --output for a path")
    if args.output:
        output = args.output.expanduser().absolute()
    else:
        try:
            name = args.name if args.name is not None else default_name()
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            parser.error("Cannot determine the package version from pyproject.toml.")
        output = ROOT.parent / f"{name}.zip"
    try:
        build(output)
    except FileExistsError:
        parser.error("The output already exists. Choose a new filename.")
    print(output)
