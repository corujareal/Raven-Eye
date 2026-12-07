"""Local retention directory guard. No automatic repair or deletion."""
import os
from pathlib import Path
import stat


class PrivateDirectoryError(PermissionError):
    """The selected retention destination needs explicit user review."""


def ensure_private_directory(path: Path) -> Path:
    path = Path(path).expanduser()
    if ".." in path.parts:
        raise PrivateDirectoryError("Diretório de retenção ambíguo; use um caminho real.")
    absolute = path.absolute()
    # Inspect ancestors without following symbolic links. A sticky shared
    # ancestor (e.g. /tmp) is permitted; final retention directory is private.
    for part in reversed((absolute, *absolute.parents)):
        try:
            info = part.lstat()
        except FileNotFoundError:
            try:
                part.mkdir(mode=0o700)
            except FileExistsError:
                pass
            info = part.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise PrivateDirectoryError("Diretório de retenção inseguro (link ou não diretório); operação bloqueada.")
        if os.name == "posix":
            mode = stat.S_IMODE(info.st_mode)
            if part == absolute:
                if info.st_uid != os.geteuid() or mode != 0o700:
                    raise PrivateDirectoryError("Diretório de retenção deve pertencer ao usuário e ter modo 0700; revise antes de tentar novamente.")
            elif mode & 0o022 and not mode & stat.S_ISVTX:
                raise PrivateDirectoryError("Diretório ancestral gravável por terceiros; operação bloqueada.")
    return path
