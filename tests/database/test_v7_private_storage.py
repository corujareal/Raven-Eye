"""Local synthetic fixtures for database and cache storage only."""
import os
from pathlib import Path
import sqlite3
import stat

import pytest

from raveneye.core.retention import PrivateFileError, PrivateDirectoryError, check_private_file
from raveneye.database.local_storage import connect_private, prepare_sqlite_path, SIDECARS
from raveneye.database.repository import ScanRepository
from raveneye.database.async_repository import AsyncScanRepository
from raveneye.database.migrator import migrate
from raveneye_pkg import database as legacy


def private_fixture(path, content=b"fixture"):
    path.write_bytes(content)
    if os.name == "posix":
        path.chmod(0o600)
    return path


def test_new_and_existing_database(tmp_path):
    path = tmp_path / "private" / "fixture.db"
    previous_umask = os.umask(0)
    try:
        conn = connect_private(path)
        try:
            conn.execute("CREATE TABLE sample (value TEXT)")
            conn.execute("INSERT INTO sample VALUES ('local')")
            conn.commit()
        finally:
            conn.close()
    finally:
        os.umask(previous_umask)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    conn = connect_private(path)
    try:
        assert conn.execute("SELECT value FROM sample").fetchall() == [("local",)]
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("INSERT INTO sample VALUES ('second')")
        conn.commit()
        for suffix in ("-wal", "-shm"):
            assert check_private_file(Path(str(path) + suffix))
        assert prepare_sqlite_path(path) == path
    finally:
        conn.close()


@pytest.mark.parametrize("suffix", ["", *SIDECARS])
@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink", "directory", "fifo", "public"])
def test_unsafe_database_or_sidecar_refused_before_sqlite(tmp_path, monkeypatch, suffix, kind):
    if kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("FIFO unavailable")
    if kind == "public" and os.name != "posix":
        pytest.skip("POSIX mode assertions")
    path = tmp_path / "fixture.db"
    if suffix:
        private_fixture(path, b"old database")
    victim = private_fixture(tmp_path / "untouched", b"unrelated")
    unsafe = Path(str(path) + suffix)
    if kind == "symlink":
        unsafe.symlink_to(victim)
    elif kind == "dangling":
        unsafe.symlink_to(tmp_path / "missing")
    elif kind == "hardlink":
        os.link(victim, unsafe)
    elif kind == "directory":
        unsafe.mkdir()
    elif kind == "fifo":
        os.mkfifo(unsafe)
    else:
        private_fixture(unsafe, b"old unsafe")
        unsafe.chmod(0o644)
    info = unsafe.lstat()
    def forbidden(*args, **kwargs):
        pytest.fail("SQLite was reached before validating the entire path")
    monkeypatch.setattr(sqlite3, "connect", forbidden)
    with pytest.raises(PrivateFileError):
        connect_private(path)
    assert victim.read_bytes() == b"unrelated"
    assert unsafe.lstat().st_ino == info.st_ino
    assert unsafe.lstat().st_mode == info.st_mode
    if suffix:
        assert path.read_bytes() == b"old database"
    if kind == "public":
        assert unsafe.read_bytes() == b"old unsafe"


@pytest.mark.parametrize("suffix", SIDECARS)
def test_orphan_sidecar_preserved(tmp_path, suffix):
    path = tmp_path / "missing.db"
    side = private_fixture(Path(str(path) + suffix))
    with pytest.raises(PrivateFileError, match="auxiliares"):
        connect_private(path)
    assert not path.exists()
    assert side.read_bytes() == b"fixture"


@pytest.mark.skipif(os.name != "posix", reason="POSIX owner check")
def test_private_file_wrong_owner(tmp_path, monkeypatch):
    path = private_fixture(tmp_path / "fixture.db")
    monkeypatch.setattr(os, "geteuid", lambda: path.stat().st_uid + 1)
    with pytest.raises(PrivateFileError, match="pertencer"):
        check_private_file(path)
    assert path.read_bytes() == b"fixture"


@pytest.mark.asyncio
@pytest.mark.parametrize("opener", ["legacy", "repository", "migrator", "async-stdlib", "async-aiosqlite", "db-stdlib", "db-aiosqlite"])
async def test_all_persistent_entrypoints_refuse_unsafe_sidecar(tmp_path, monkeypatch, opener):
    from raveneye.database import async_repository, db
    path = private_fixture(tmp_path / "fixture.db", b"original")
    victim = private_fixture(tmp_path / "victim")
    side = Path(str(path) + "-wal")
    side.symlink_to(victim)
    legacy.close()
    if opener.endswith("aiosqlite"):
        pytest.importorskip("aiosqlite")
    monkeypatch.setattr(async_repository, "USE_AIOSQLITE", opener.endswith("aiosqlite"))
    monkeypatch.setattr(db, "USE_AIOSQLITE", opener.endswith("aiosqlite"))
    try:
        with pytest.raises(PrivateFileError):
            if opener == "legacy":
                legacy.initialize({"database_path": str(path)})
            elif opener == "repository":
                ScanRepository(path).init()
            elif opener == "migrator":
                migrate(str(path))
            elif opener.startswith("async-"):
                await AsyncScanRepository(path).init()
            else:
                await db.init_db(path)
        assert path.read_bytes() == b"original"
        assert side.is_symlink()
        assert victim.read_bytes() == b"fixture"
    finally:
        legacy.close()


def test_legacy_cache_roundtrip_and_refused_path_switch(tmp_path):
    legacy.close()
    path = tmp_path / "fixture.db"
    try:
        legacy.initialize({"database_path": str(path)})
        for put, get in [(legacy.put_fingerprint, legacy.get_fingerprint),
                         (legacy.put_cve, legacy.get_cve),
                         (legacy.put_exploitdb, legacy.get_exploitdb),
                         (legacy.put_scan, legacy.get_scan)]:
            put("local", {"value": "synthetic"})
            assert get("local") == {"value": "synthetic"}
        with pytest.raises(PermissionError):
            legacy.initialize({"database_path": str(tmp_path / "other.db")})
        assert not (tmp_path / "other.db").exists()
        assert legacy.get_scan("local") == {"value": "synthetic"}
    finally:
        legacy.close()


def test_unsafe_parent_rejected(tmp_path):
    actual = tmp_path / "actual"
    actual.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(actual, target_is_directory=True)
    with pytest.raises(PrivateDirectoryError):
        prepare_sqlite_path(alias / "fixture.db")
    assert not list(actual.iterdir())


def test_temporary_sqlite_spool_private():
    from raveneye.crawler.frontier import URLFrontier
    frontier = URLFrontier(max_depth=1, max_items=1)
    path = Path(frontier._db_path)
    try:
        assert check_private_file(path)
        if os.name == "posix":
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    finally:
        frontier.close()
    assert not path.exists()


def builtin_manager(tmp_path):
    from raveneye.wordlists import WordlistManager
    return WordlistManager(tmp_path / "cache",
        builtins={"fixture": ("directories", "fixture", ["local-one", "local-two"])})


def test_builtin_cache_private_and_unchanged_on_reuse(tmp_path):
    manager = builtin_manager(tmp_path)
    path = manager.materialize_builtin("fixture")
    assert path.read_text() == "local-one\nlocal-two\n"
    assert check_private_file(path)
    assert manager.materialize_builtin("fixture") == path


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_existing_builtin_cache_refused_without_chmod(tmp_path):
    from raveneye.wordlists import WordlistIntegrityError
    manager = builtin_manager(tmp_path)
    path = manager.materialize_builtin("fixture")
    before = path.read_bytes()
    path.chmod(0o644)
    with pytest.raises(WordlistIntegrityError):
        manager.materialize_builtin("fixture")
    assert path.read_bytes() == before
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    path.chmod(0o600)
    manager.root.chmod(0o755)
    with pytest.raises(WordlistIntegrityError):
        manager.materialize_builtin("fixture")
    assert stat.S_IMODE(manager.root.stat().st_mode) == 0o755


def test_builtin_cache_refuses_alias(tmp_path):
    from raveneye.wordlists import WordlistIntegrityError
    manager = builtin_manager(tmp_path)
    path = manager.materialize_builtin("fixture")
    alias = tmp_path / "alias"
    os.link(path, alias)
    with pytest.raises(WordlistIntegrityError):
        manager.materialize_builtin("fixture")
    assert path.samefile(alias)
    assert alias.read_text() == "local-one\nlocal-two\n"


def test_builtin_cache_atomic_failure(tmp_path, monkeypatch):
    from raveneye.core import private_output
    manager = builtin_manager(tmp_path)
    def fail(*args):
        raise OSError("synthetic commit failure")
    monkeypatch.setattr(private_output.os, "replace", fail)
    with pytest.raises(OSError):
        manager.materialize_builtin("fixture")
    assert not list(manager.root.rglob("*.txt"))
    assert not list(manager.root.rglob(".raveneye-export-*"))


def test_legacy_failed_initialization_does_not_publish_connection(tmp_path, monkeypatch):
    legacy.close()
    failed = tmp_path / "failed.db"
    retry = tmp_path / "retry.db"
    conn_list = []
    original_connect = legacy.connect_private
    original_schema = legacy._SCHEMA

    def capture(*args, **kwargs):
        conn = original_connect(*args, **kwargs)
        conn_list.append(conn)
        return conn

    monkeypatch.setattr(legacy, "connect_private", capture)
    monkeypatch.setattr(legacy, "_SCHEMA", "THIS IS NOT VALID SQL;")
    try:
        with pytest.raises(sqlite3.OperationalError):
            legacy.initialize({"database_path": str(failed)})
        assert legacy._CONN is None
        assert legacy._CONN_PATH is None
        assert len(conn_list) == 1
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            conn_list[0].execute("SELECT 1")
        assert check_private_file(failed)

        monkeypatch.setattr(legacy, "_SCHEMA", original_schema)
        assert legacy.initialize({"database_path": str(retry)}) == retry
        assert legacy.integrity_check()
        assert check_private_file(failed)
    finally:
        legacy.close()


def test_legacy_invalid_metadata_preserves_existing_file_and_allows_retry(tmp_path):
    legacy.close()
    original = tmp_path / "original.db"
    conn = connect_private(original)
    try:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("INSERT INTO meta VALUES ('schema_version', 'invalid')")
        conn.commit()
    finally:
        conn.close()

    try:
        with pytest.raises(ValueError):
            legacy.initialize({"database_path": str(original)})
        assert legacy._CONN is None
        assert legacy._CONN_PATH is None
        assert check_private_file(original)
        conn = connect_private(original)
        try:
            assert conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone() == ("invalid",)
        finally:
            conn.close()
        legacy.initialize({"database_path": str(tmp_path / "retry.db")})
        assert legacy.integrity_check()
    finally:
        legacy.close()
