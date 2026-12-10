"""Guard local SQLite filenames before SQLite can open or recover them.

Assumes trusted directories and no hostile same-user concurrent mutation.
SQLite manages its own transactions and sidecars; do not replace a live DB.
"""
import os
from pathlib import Path
import sqlite3
import stat

from raveneye.core.retention import ensure_private_directory, check_private_file, PrivateFileError

SIDECARS = ("-wal", "-shm", "-journal")


def sqlite_path_ready(path: str | Path) -> bool:
    """Read-only readiness hint; never create, open, migrate or repair data.

    Mirror the directory/file policy in prepare_sqlite_path and also check
    ordinary write/search access. This cannot certify ACLs, mount behavior,
    database integrity, or changes between inspection and opening.
    """
    try:
        raw = Path(path).expanduser()
        if ".." in raw.parts:
            return False
        target = raw.absolute()
        parent = target.parent
        nearest = None
        for directory in reversed((parent, *parent.parents)):
            try:
                info = directory.lstat()
            except FileNotFoundError:
                break
            if not stat.S_ISDIR(info.st_mode):
                return False
            if os.name == "posix":
                mode = stat.S_IMODE(info.st_mode)
                if directory == parent:
                    if info.st_uid != os.geteuid() or mode != 0o700:
                        return False
                elif mode & 0o022 and not mode & stat.S_ISVTX:
                    return False
            if not os.access(directory, os.X_OK):
                return False
            nearest = directory
        if nearest is None or not os.access(nearest, os.W_OK | os.X_OK):
            return False
        main_exists = check_private_file(target, missing_ok=True)
        if main_exists and not os.access(target, os.R_OK | os.W_OK):
            return False
        for suffix in SIDECARS:
            auxiliary = Path(str(target) + suffix)
            if check_private_file(auxiliary, missing_ok=True):
                if not main_exists or not os.access(auxiliary, os.R_OK | os.W_OK):
                    return False
        return True
    except (OSError, ValueError, TypeError, RuntimeError):
        return False


def prepare_sqlite_path(path: str | Path, *, create: bool = True) -> Path:
    raw = Path(path).expanduser()
    if ".." in raw.parts:
        raise PrivateFileError("Caminho SQLite ambíguo; use um caminho real.")
    target = raw.absolute()
    ensure_private_directory(target.parent)
    main_exists = check_private_file(target, missing_ok=True)
    auxiliary = [check_private_file(Path(str(target) + suffix), missing_ok=True)
                 for suffix in SIDECARS]
    if not main_exists:
        if any(auxiliary):
            raise PrivateFileError("SQLite sem banco principal mas com arquivos auxiliares; dados preservados.")
        if not create:
            raise FileNotFoundError("Banco SQLite não encontrado.")
        # Exclusive creation gives SQLite an already private file, regardless
        # of the ordinary process umask. Never chmod a preexisting file.
        try:
            fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                         getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:
            pass
        else:
            try:
                if os.name == "posix":
                    os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
    check_private_file(target)
    for suffix in SIDECARS:
        check_private_file(Path(str(target) + suffix), missing_ok=True)
    return target


def connect_private(path: str | Path, **kwargs):
    # This API accepts file paths only, never SQLite URI parameters.
    return sqlite3.connect(prepare_sqlite_path(path), **kwargs)
