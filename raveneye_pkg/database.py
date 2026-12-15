from __future__ import annotations

"""Metadados de inicialização e integridade do SQLite local."""

from contextlib import closing
import sqlite3
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from raveneye.core.private_files import check_destination, prepare_parent, private_open
from .local_settings import diagnostic_database_path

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
_LOCK = threading.RLock()


def _db_path(config: dict[str, Any] | None = None) -> Path:
    return diagnostic_database_path(config if config is not None else {})


def storage_files(path: Path, *, writing: bool = False) -> dict[str, os.stat_result | None]:
    return {suffix: check_destination(Path(str(path) + suffix), writing=writing)
            for suffix in ("", "-wal", "-shm", "-journal")}


def initialize(config: dict[str, Any] | None = None) -> Path:
    """Cria/verifica o banco e executa migrações idempotentes."""
    global _CONN, _OPEN_PATH
    path = _db_path(config)
    with _LOCK:
        prepare_parent(path)
        files = storage_files(path, writing=True)
        if files[""] is None:
            if any(files.values()):
                raise PermissionError("Orphaned database files")
            with private_open(path, "xb"):
                pass
        if _CONN is not None and _OPEN_PATH == path:
            return path
        # Keep the working connection if the proposed database cannot be opened.
        candidate = sqlite3.connect(str(path), timeout=10, check_same_thread=False)
        try:
            candidate.executescript(_SCHEMA)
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
        _CONN, _OPEN_PATH = candidate, path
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

    def identity(info):
        return None if info is None else (
            info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
        )

    with tempfile.TemporaryDirectory(prefix="raveneye-check-") as folder:
        snapshot = Path(folder) / "snapshot.db"
        for suffix in ("", "-wal"):
            if before[suffix] is None:
                continue
            with private_open(Path(str(path) + suffix), "rb") as source:
                if identity(os.fstat(source.fileno())) != identity(before[suffix]):
                    raise OSError("Database changed during verification")
                with private_open(Path(str(snapshot) + suffix), "xb") as target:
                    shutil.copyfileobj(source, target, length=1024 * 1024)
        after = storage_files(path)
        if any(identity(before[key]) != identity(after[key]) for key in before):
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
    global _CONN, _OPEN_PATH
    with _LOCK:
        if _CONN is not None:
            _CONN.close()
            _CONN = None
            _OPEN_PATH = None
