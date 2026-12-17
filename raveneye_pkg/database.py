from __future__ import annotations

"""Metadados de inicialização e integridade do SQLite local."""

from contextlib import ExitStack, closing
import sqlite3
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from raveneye.core.private_files import check_destination, file_version, prepare_parent, private_open
from .local_settings import SQLITE_SUFFIXES, check_storage_paths, diagnostic_database_path

SCHEMA_VERSION = 2

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

"""

_CONN: sqlite3.Connection | None = None
_OPEN_PATH: Path | None = None
_OPEN_FILE: os.stat_result | None = None
_LOCK = threading.RLock()


def _db_path(config: dict[str, Any] | None = None) -> Path:
    return diagnostic_database_path(config if config is not None else {})


def storage_files(path: Path, *, writing: bool = False) -> dict[str, os.stat_result | None]:
    return {suffix: check_destination(Path(str(path) + suffix), writing=writing)
            for suffix in SQLITE_SUFFIXES}


def _require_private(files: dict[str, os.stat_result | None], expected: os.stat_result) -> None:
    main = files[""]
    if main is None or not os.path.samestat(main, expected):
        raise PermissionError("Database file changed while opening")
    if any(info and info.st_mode & 0o077 for info in files.values()):
        raise PermissionError("Expected private SQLite files")


def _protect_existing(path: Path, files: dict[str, os.stat_result | None]) -> None:
    """Restrict legacy files before SQLite inherits their mode for new sidecars."""
    exposed = [key for key, info in files.items() if info and info.st_mode & 0o077]
    if not exposed:
        return
    if any(info and (info.st_mode & 0o600) != 0o600 for info in files.values()):
        raise PermissionError("Cannot grant missing owner permissions")
    main = files[""]
    if main is None or (not main.st_size and any(info for key, info in files.items() if key)):
        raise PermissionError("Missing database or orphaned SQLite files")
    if main.st_size and not check_existing_database(path):
        raise sqlite3.DatabaseError("Cannot verify existing SQLite files")

    # Hold all descriptors and compare against the original snapshot before
    # changing any permissions. Never follow a replacement by name for chmod.
    with ExitStack() as stack:
        handles = {key: stack.enter_context(private_open(Path(str(path) + key), "rb"))
                   for key in exposed}
        current = storage_files(path, writing=True)
        if any(file_version(current[key]) != file_version(files[key]) for key in files):
            raise PermissionError("SQLite files changed during verification")
        for key, stream in handles.items():
            if file_version(os.fstat(stream.fileno())) != file_version(files[key]):
                raise PermissionError("SQLite file changed before permission update")
            os.fchmod(stream.fileno(), 0o600)
            files[key] = os.fstat(stream.fileno())
        current = storage_files(path, writing=True)
        if any(file_version(current[key]) != file_version(files[key]) for key in files):
            raise PermissionError("SQLite files changed during permission update")
        _require_private(current, main)


def initialize(config: dict[str, Any] | None = None) -> Path:
    """Cria/verifica o banco e executa migrações idempotentes."""
    global _CONN, _OPEN_PATH, _OPEN_FILE
    path = _db_path(config)
    with _LOCK:
        check_storage_paths(config or {})
        prepare_parent(path)
        files = storage_files(path, writing=True)
        main = files[""]
        if _CONN is not None:
            # An alias can refer to the live database. Don't open and close
            # another descriptor for it, which can release SQLite's POSIX locks.
            if main is not None and _OPEN_FILE is not None and os.path.samestat(main, _OPEN_FILE):
                _require_private(files, _OPEN_FILE)
                return path
            if _OPEN_PATH == path:
                raise PermissionError("Active database file changed")
        if main is None:
            if any(files.values()):
                raise PermissionError("Orphaned database files")
            with private_open(path, "xb") as stream:
                main = os.fstat(stream.fileno())
        else:
            _protect_existing(path, files)
        # Keep the working connection if the proposed database cannot be opened.
        candidate = sqlite3.connect(str(path), timeout=10, check_same_thread=False)
        try:
            _require_private(storage_files(path, writing=True), main)
            candidate.executescript(_SCHEMA)
            _require_private(storage_files(path, writing=True), main)
            with candidate:
                candidate.execute(
                    "INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version',?)",
                    (str(SCHEMA_VERSION),),
                )
                candidate.execute(
                    "INSERT OR REPLACE INTO meta(key,value) VALUES('last_startup',?)",
                    (str(int(time.time())),),
                )
        except Exception:
            candidate.close()
            raise
        if _CONN is not None:
            _CONN.close()
        _CONN, _OPEN_PATH, _OPEN_FILE = candidate, path, main
    return path


def check_existing_database(path: Path) -> bool:
    """Check a stable, private copy. SQLite must never open the originals.

    Even mode=ro can create a WAL index or update reader marks in shared
    memory. Copy the database and committed WAL together, never its SHM
    index. Fail closed if the source is changing or needs journal recovery.
    """
    before = storage_files(path)
    main = before[""]
    if main is None:
        raise FileNotFoundError(path)
    if not main.st_size:
        return False
    journal = before["-journal"]
    if journal and journal.st_size:
        # PERSIST invalidates the header instead of deleting a committed journal.
        with private_open(Path(str(path) + "-journal"), "rb") as stream:
            if stream.read(8) != bytes(8):
                return False

    with tempfile.TemporaryDirectory(prefix="raveneye-check-") as folder:
        snapshot = Path(folder) / "snapshot.db"
        for suffix in ("", "-wal"):
            if before[suffix] is None:
                continue
            with private_open(Path(str(path) + suffix), "rb") as source:
                if file_version(os.fstat(source.fileno())) != file_version(before[suffix]):
                    raise OSError("Database changed during verification")
                with private_open(Path(str(snapshot) + suffix), "xb") as target:
                    shutil.copyfileobj(source, target, length=1024 * 1024)
        after = storage_files(path)
        if any(file_version(before[key]) != file_version(after[key]) for key in before):
            raise OSError("Database changed during verification")
        uri = snapshot.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
            connection.execute("PRAGMA trusted_schema=OFF")
            return connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def integrity_check() -> bool:
    with _LOCK:
        if _CONN is None:
            raise RuntimeError("Banco ainda não inicializado")
        row = _CONN.execute("PRAGMA integrity_check").fetchone()
        return bool(row and row[0] == "ok")


def close() -> None:
    global _CONN, _OPEN_PATH, _OPEN_FILE
    with _LOCK:
        if _CONN is not None:
            _CONN.close()
            _CONN = None
            _OPEN_PATH = None
            _OPEN_FILE = None
