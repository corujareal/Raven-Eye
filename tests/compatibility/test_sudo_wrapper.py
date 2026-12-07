from pathlib import Path

def test_installer_configures_sudo_wrapper_automatically_in_one_run():
    text = Path("installer/install.sh").read_text(encoding="utf-8")
    assert "sudo" in text
    assert "/usr/local/bin" in text
    # O instalador simplificado não expõe mais um modo/flag separado para
    # configurar o wrapper global; tudo acontece numa única execução.
    assert "--system-wrapper" not in text
    assert "--minimal" not in text
    assert "--no-sudo-wrapper" not in text

def test_nuke_rejects_retired_options_and_unprivileged_root_mode(monkeypatch, capsys):
    import pytest
    from raveneye_pkg import menus

    answers = iter(("3", "4", "1", "00"))
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_radiation", lambda: None)
    monkeypatch.setattr(menus.os, "geteuid", lambda: 1000)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    def unexpected(*args, **kwargs):
        pytest.fail("Rejected option attempted target input or execution")
    monkeypatch.setattr(menus, "_get_target", unexpected)
    monkeypatch.setattr(menus, "_confirm_aggressive", unexpected)
    monkeypatch.setattr(menus, "_run_crawler", unexpected)
    monkeypatch.setattr(menus, "enumerate_paths", unexpected)
    monkeypatch.setattr(menus, "enumerate_endpoints", unexpected)
    monkeypatch.setattr(menus, "enumerate_parameters", unexpected)
    menus.menu_nuke()
    rendered = capsys.readouterr().out
    assert rendered.count("Opção inválida ou descontinuada") == 2
    assert "privilégios administrativos" in rendered
    assert "Esta opção usa recursos locais" in rendered


def test_nuke_initializes_root_mode_before_execution(monkeypatch, tmp_path):
    """Check privilege/consent ordering without executing any operation."""
    import pytest
    from raveneye_pkg import menus

    monkeypatch.chdir(tmp_path)
    events = []
    answers = iter(("1", "2", "00"))
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_radiation", lambda: None)
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    monkeypatch.setattr(menus.os, "geteuid", lambda: events.append("privilege") or 0)
    monkeypatch.setattr(menus, "_get_target", lambda: events.append("target") or "fixture.test")
    monkeypatch.setattr(menus, "_confirm_aggressive", lambda _target: events.append("consent-denied") or False)

    def forbidden(*args, **kwargs):
        pytest.fail("Cancelled choice attempted execution or enumeration")

    for name in ("_run_crawler", "_run_vulnerability_scanner",
                 "enumerate_paths", "enumerate_endpoints", "enumerate_parameters"):
        monkeypatch.setattr(menus, name, forbidden)
    menus.menu_nuke()
    assert events == ["privilege", "target", "consent-denied", "target", "consent-denied"]
    assert not list(tmp_path.iterdir())
