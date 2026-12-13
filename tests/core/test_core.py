import socket
from pathlib import Path

import pytest

from raveneye_pkg import state
from raveneye_pkg import database
from raveneye_pkg.network import normalize_url, classify_link, is_safe_url

@pytest.fixture(autouse=True)
def clean_state(tmp_path, monkeypatch):
    state.config = {
        "database_path": str(tmp_path / "raveneye.db"),
        "delay": 0,
        "proxy": "",
        "stealth_mode": False,
    }
    database.close()
    database.initialize(state.config)
    yield
    database.close()


def test_database_auto_init_and_integrity():
    path = database.initialize(state.config)
    assert path.exists()
    assert database.integrity_check()


def test_network_normalization_and_scope(monkeypatch):
    assert normalize_url("https://example.com/a#frag") == "https://example.com/a"
    assert classify_link("https://example.com/app.js") == "[Comum]"
    answers = ["93.184.216.34"]
    monkeypatch.setattr(
        "raveneye_pkg.network.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))
            for address in answers
        ],
    )
    assert is_safe_url("https://example.com")
    answers.append("10.0.0.1")
    assert not is_safe_url("https://example.com")
    assert not is_safe_url("http://127.0.0.1")


def test_menu_and_ascii_contracts():
    art = Path("raveneye_pkg/ascii_art.py").read_text()
    assert "SALAO PRINCIPAL" not in art
    assert "6.6.7" not in Path("RavenEye.py").read_text()

def test_nuke_menu_has_http_enumeration(monkeypatch):
    from raveneye_pkg import menus
    src = Path(menus.__file__).read_text(encoding="utf-8")
    assert 'enumerate_paths(target' in src
    assert 'enumerate_endpoints(target' in src
    assert 'enumerate_parameters(target' in src
    assert 'preflight_enumeration=enum_results' in src
