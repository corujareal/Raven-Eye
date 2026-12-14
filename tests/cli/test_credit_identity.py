from raveneye_pkg.credits import show_credits


def test_credits_show_only_thiago_and_stylized_tandai_sec(capsys):
    show_credits()

    output = capsys.readouterr().out
    assert output.count("Thiago") == 1
    assert "TΛNDΛI SΞC" in output
    assert "Pedro" not in output
    assert "Thiagofatal" not in output
    assert "nickname" not in output.casefold()


def test_credit_integrity_check_survives_without_terminal_package(monkeypatch, capsys):
    import sys
    import pytest
    from raveneye_pkg import credits

    monkeypatch.setitem(sys.modules, "raveneye_pkg.terminal", None)
    monkeypatch.setattr(credits, "_current_hash", lambda: "different")
    with pytest.raises(SystemExit) as failure:
        credits.verify_integrity()
    assert failure.value.code == 1
    assert "credits.py" in capsys.readouterr().err
