import os
import re
import shutil

import pytest
from raveneye_pkg import credits

from raveneye_pkg.credits import show_credits


def test_credits_show_only_thiago_and_stylized_tandai_sec(capsys):
    show_credits()

    output = capsys.readouterr().out
    assert output.count("Thiago") == 1
    assert "TΛNDΛI SΞC" in output
    assert "Pedro" not in output
    assert "Thiagofatal" not in output
    assert "nickname" not in output.casefold()


@pytest.mark.parametrize('width', [8, 20, 32, 40, 80, 120])
def test_credits_fit_terminal(monkeypatch, capsys, width):
    monkeypatch.setattr(shutil, 'get_terminal_size', lambda **kw: os.terminal_size((width, 24)))
    credits.show_credits()
    output = re.sub(r'\x1b\[[0-9;]*m', '', capsys.readouterr().out)
    assert output.count('Thiago') == 1
    assert 'TΛNDΛI SΞC' in output.replace('\n', '')
    assert all(len(line) <= width for line in output.splitlines())
    if width >= 80:
        assert output == credits.TANDAISEC_LOGO + '\n       TΛNDΛI SΞC\n\n  Thiago\n'


def test_credit_integrity_still_fails_closed(monkeypatch, capsys):
    monkeypatch.setattr(credits, '_CREDITS_TEXT', 'fixture')
    with pytest.raises(SystemExit) as exc:
        credits.show_credits()
    assert exc.value.code == 1
    assert credits.TANDAISEC_LOGO not in capsys.readouterr().out
