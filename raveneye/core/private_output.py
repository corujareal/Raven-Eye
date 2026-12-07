"""Atomic local output for sensitive reports.

The caller must choose a trusted destination directory. This is not a
sandbox against other processes with write access to that directory.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import tempfile


def reject_output_alias(source: Path, destination: Path) -> None:
    if destination.is_symlink():
        raise ValueError("Destino de exportação não pode ser um link simbólico.")
    if source.resolve() == destination.resolve() or (
        destination.exists() and source.samefile(destination)
    ):
        raise ValueError("Origem e destino da exportação devem ser distintos.")


@contextmanager
def private_output(destination: Path):
    destination = Path(destination)
    if destination.is_symlink():
        raise ValueError("Destino de exportação não pode ser um link simbólico.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".raveneye-export-", suffix=destination.suffix,
                                dir=destination.parent)
    os.close(fd)
    temporary = Path(name)
    try:
        yield temporary
        if temporary.is_symlink() or not temporary.is_file():
            raise OSError("Arquivo temporário de exportação inválido.")
        if os.name == "posix":
            temporary.chmod(0o600)
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        if destination.is_symlink():
            raise ValueError("Destino de exportação não pode ser um link simbólico.")
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def validate_pdf_header(path: Path) -> None:
    with Path(path).open("rb") as stream:
        if stream.read(4) != b"%PDF":
            raise ValueError("O arquivo não possui uma assinatura PDF válida.")
