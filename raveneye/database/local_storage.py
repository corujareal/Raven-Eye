"""Guard local SQLite filenames before SQLite can open or recover them.

Assumes trusted directories and no hostile same-user concurrent mutation.
SQLite manages its own transactions and sidecars; do not replace a live DB.
"""
import os
from pathlib import Path
import sqlite3

from raveneye.core.retention import ensure_private_directory, check_private_file, PrivateFileError

SIDECARS = ("-wal", "-shm", "-journal")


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
