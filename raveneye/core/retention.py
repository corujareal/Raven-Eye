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


class PrivateFileError(PermissionError):
    """Existing local data must be reviewed by its owner before use."""


def check_private_file(path: Path, *, missing_ok: bool = False) -> bool:
    """Check without following links or modifying existing files."""
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        if missing_ok:
            return False
        raise
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PrivateFileError("Arquivo de dados inseguro: deve ser regular e sem links adicionais.")
    if os.name == "posix":
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise PrivateFileError("Arquivo de dados deve pertencer ao usuário e ter modo 0600; operação bloqueada.")
    return True
