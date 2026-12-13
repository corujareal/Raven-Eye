from __future__ import annotations

"""Metadados de inicialização e integridade do SQLite local."""

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 2
_DEFAULT_DB = Path("data") / "raveneye.db"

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
    cfg = config or {}
    raw = cfg.get("database_path", str(_DEFAULT_DB))
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return path


def initialize(config: dict[str, Any] | None = None) -> Path:
    """Cria/verifica o banco e executa migrações idempotentes."""
    global _CONN, _OPEN_PATH
    path = _db_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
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
