"""Required terminal styling supplied by the full RavenEye runtime."""
from __future__ import annotations

import shutil

from colorama import Fore, Style, init as _colorama_init


def init(*args, **kwargs) -> None:
    _colorama_init(*args, **kwargs)


def _print_art(color: str, art: str, compact: str, *, min_width: int = 0) -> bool:
    """Preserve the original art when it fits; otherwise print a compact label."""
    width = max(1, shutil.get_terminal_size(fallback=(80, 24)).columns)
    required = max(min_width, max((len(line) for line in art.splitlines()), default=0))
    if width >= required:
        print(color + art + Style.RESET_ALL)
        return True
    lines = [line[i:i + width] for line in compact.splitlines()
             for i in range(0, len(line), width)]
    print(color + "\n" + "\n".join(lines) + Style.RESET_ALL)
    return False
