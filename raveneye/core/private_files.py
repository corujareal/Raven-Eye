"""Storage policy for local, single-owner files. Never change ownership."""
from __future__ import annotations

import os
from pathlib import Path
import stat
import sys


def _uid() -> int | None:
    return os.geteuid() if hasattr(os, "geteuid") else None


def check_parent(path: Path, *, writing: bool = True) -> None:
    """Reject indirect ancestors and privileged writes in user directories."""
    for parent in reversed(path.absolute().parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            continue
        if writing and _uid() == 0 and info.st_uid != 0:
            raise PermissionError("Refusing privileged writes in a user-owned location")
        if stat.S_ISLNK(info.st_mode):
            # macOS exposes these system paths through root-owned aliases.
            if (sys.platform == "darwin" and info.st_uid == 0
                    and str(parent) in {"/tmp", "/var", "/etc"}
                    and parent.resolve() == Path("/private") / parent.name):
                continue
            raise PermissionError("Refusing an indirect directory")
        if not stat.S_ISDIR(info.st_mode):
            raise NotADirectoryError(parent)


def prepare_parent(path: Path) -> None:
    """Create only missing components, keeping each private even with umask 0."""
    check_parent(path)
    missing = []
    parent = path.absolute().parent
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for folder in reversed(missing):
        folder.mkdir(mode=0o700, exist_ok=True)
        if folder.is_symlink():
            raise PermissionError("Refusing an indirect directory")
    check_parent(path)


def check_regular(info: os.stat_result) -> None:
    uid = _uid()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or (uid is not None and info.st_uid != uid)):
        raise PermissionError("Expected a private regular file")


def file_version(info: os.stat_result | None) -> tuple[int, ...] | None:
    """Compare file identity and edits with nanosecond precision, ignoring reads."""
    if info is None:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def check_destination(path: Path, *, writing: bool = True) -> os.stat_result | None:
    check_parent(path, writing=writing)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    check_regular(info)
    return info


def log_files(path: Path, backups: int) -> dict[Path, os.stat_result | None]:
    """Inspect every name rotation can touch without opening or modifying it."""
    files = {path: check_destination(path)}
    for index in range(1, backups + 1):
        backup = Path(f"{path}.{index}")
        files[backup] = check_destination(backup)
    return files


def private_open(path: Path, mode: str, *, exclusive: bool = False):
    """Read a verified regular file or append to a private log without truncation."""
    if mode not in {"rb", "a", "xb"} or (exclusive and mode != "a"):
        raise ValueError("Unsupported file mode")
    if mode != "rb" and path.name.casefold() == ".env":
        raise PermissionError("Reserved environment file")
    before = check_destination(path, writing=mode != "rb")

    def opener(name, flags):
        if exclusive:
            flags |= os.O_EXCL
        fd = os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK, 0o600)
        try:
            current = os.fstat(fd)
            check_regular(current)
            if before is not None and not os.path.samestat(before, current):
                raise PermissionError("Local file changed while opening")
            if mode != "rb" and current.st_mode & 0o077:
                os.fchmod(fd, current.st_mode & 0o600)
            return fd
        except BaseException:
            os.close(fd)
            raise

    return open(path, mode, encoding="utf-8" if mode == "a" else None, opener=opener)
