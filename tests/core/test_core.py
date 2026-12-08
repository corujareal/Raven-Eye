import json
import socket
import sqlite3
from pathlib import Path

import pytest

from raveneye_pkg import state
from raveneye_pkg import database
from raveneye_pkg.config_io import load_config
from raveneye_pkg.network import normalize_url, classify_link, is_safe_url
from raveneye_pkg.reports import save_release_audit


@pytest.fixture(autouse=True)
def clean_state(tmp_path, monkeypatch):
    state.config = {
        "database_path": str(tmp_path / "raveneye.db"),
        "scanner_rate_limit": 1000,
        "scanner_max_workers": 2,
        "scan_cache_ttl": 60,
        "delay": 0,
        "proxy": "",
        "stealth_mode": False,
    }
    database.close()
    database.initialize(state.config)
    yield
    database.close()


def test_database_auto_init_cache_and_integrity():
    path = database.initialize(state.config)
    assert path.exists()
    assert database.integrity_check()
    database.put_scan("k", {"ok": True}, ttl=60)
    assert database.get_scan("k") == {"ok": True}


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


def test_release_audit(tmp_path):
    out = tmp_path / "audit.txt"
    save_release_audit({"vulnerability_scan": {"findings": [], "summary": {}}}, str(out), {
        "executados": 5, "aprovados": 5, "falhos": 0, "cobertura": "N/A"
    })
    text = out.read_text()
    assert "RELATÓRIO RAVENEYE 6.6.6" in text
    assert "MATRIZ DE REGRESSÃO" in text


def test_menu_and_ascii_contracts():
    menu = Path("raveneye_pkg/menus.py").read_text()
    art = Path("raveneye_pkg/ascii_art.py").read_text()
    assert "Scanner de vulnerabilidades legado descontinuado." in menu
    assert "9. SCANNER DE VULNERABILIDADES" not in menu
    assert "3 - NUKE + Scanner" not in menu
    assert "4 - C4 + Scanner" not in menu
    from raveneye_pkg.i18n import translate
    assert 'translate(state.config.get("language"), "MAIN HALL")' in art
    assert translate("en", "MAIN HALL") == "MAIN HALL"
    assert translate("pt", "MAIN HALL") == "SALÃO PRINCIPAL"
    assert "6.6.7" not in Path("RavenEye.py").read_text()

def test_nuke_menu_has_http_enumeration(monkeypatch):
    from raveneye_pkg import menus
    src = Path(menus.__file__).read_text(encoding="utf-8")
    assert 'enumerate_paths(target' in src
    assert 'enumerate_endpoints(target' in src
    assert 'enumerate_parameters(target' in src
    assert 'preflight_enumeration=enum_results' in src
