"""Persistence-only tests using synthetic URLs and temporary files."""
import json
from pathlib import Path

import pytest

from raveneye_pkg import config_io


@pytest.fixture
def settings(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    return path


@pytest.mark.parametrize("field,url", [
    ("proxy", ""),
    ("proxy", "http://127.0.0.1:8080"),
    ("proxy", "socks5h://localhost:1080"),
    ("proxy", "http://[::1]:8080"),
    ("searxng_url", "https://fixture.test/search?language=pt-BR&format=json"),
    ("searxng_url", "http://localhost:8080/base%20path"),
    ("searxng_url", ""),
])
def test_safe_url_roundtrip(settings, field, url):
    assert config_io.save_config({field: url, "max_pages": 20})
    saved = json.loads(settings.read_text())
    assert saved[field] == url
    assert saved["max_pages"] == 20
    assert config_io.load_config()[field] == url


@pytest.mark.parametrize("field", ["proxy", "searxng_url"])
@pytest.mark.parametrize("url", [
    "http://fixture-user:fixture-sensitive@localhost:8080",
    "http://fixture-sensitive@localhost:8080",
    "http://fixture%2Duser:fixture%2Dsensitive@localhost:8080",
    "http://fixture%40sensitive.local:8080",
    "http://localhost/?access_token=fixture-sensitive",
    "http://localhost/?%61pi%5Fkey=fixture-sensitive",
    "http://localhost/?clientSecret=fixture-sensitive",
    "http://localhost/?password=fixture-sensitive&format=json",
    "http://localhost/?username=fixture-sensitive",
    "http://localhost/?refresh-token=fixture-sensitive",
    "http://localhost/?%2561pi_key=fixture-sensitive",
    "http://localhost/?format=json;token=fixture-sensitive",
    "http://localhost/#fixture-sensitive",
    "http://localhost:fixture-sensitive",
    "http://[fixture-sensitive",
    "http://[::1]fixture-sensitive:8080",
    "http://localhost/?proxy_username=fixture-sensitive",
    "http://localhost/?X-Amz-Credential=fixture-sensitive",
    "http://localhost/%fixture-sensitive",
    "http://localhost/\nfixture-sensitive",
    "http://localhost\\fixture-sensitive",
    "fixture-sensitive",
    "http:///fixture-sensitive",
])
def test_unsafe_url_never_written(settings, field, url, capsys):
    original = b'{"max_pages": 12}\n'
    settings.write_bytes(original)
    assert config_io.save_config({field: url, "max_pages": 20}) is False
    assert settings.read_bytes() == original
    assert not list(settings.parent.glob(".raveneye-config-*"))
    captured = capsys.readouterr()
    assert captured.err == ("[WARN] Save blocked: invalid or potentially sensitive proxy/SearXNG URL. "
                            "Use a URL without credentials; see docs/LOCAL_DATA.md.\n")
    assert "fixture-sensitive" not in captured.err + captured.out
    assert url not in captured.err + captured.out


@pytest.mark.parametrize("field", ["proxy", "searxng_url"])
def test_legacy_url_preserved_even_if_replacement_is_safe(settings, field, capsys):
    original = json.dumps({field: "http://user:fixture-sensitive@localhost:8080",
                           "max_pages": 12}).encode()
    settings.write_bytes(original)
    before = settings.stat()
    config_io.load_config()
    assert config_io.save_config({field: "http://localhost:8080"}) is False
    assert settings.read_bytes() == original
    assert settings.stat().st_ino == before.st_ino
    assert settings.stat().st_mode == before.st_mode
    captured = capsys.readouterr()
    assert captured.err == (
        "[WARN] Invalid or potentially sensitive proxy/SearXNG URL in the old JSON; "
        "file preserved. Remove the data manually (docs/LOCAL_DATA.md).\n"
        "[WARN] Old configuration preserved; save blocked. See docs/LOCAL_DATA.md.\n"
    )
    assert "fixture-sensitive" not in captured.err + captured.out


@pytest.mark.parametrize("field", ["proxy", "searxng_url"])
def test_refusal_does_not_create_new_file(settings, field, capsys):
    assert config_io.save_config({field: "https://localhost/?token=fixture-sensitive"}) is False
    assert not settings.exists()
    assert not list(settings.parent.iterdir())
    assert "fixture-sensitive" not in capsys.readouterr().err


@pytest.mark.parametrize("field", ["proxy", "searxng_url"])
def test_invalid_type_refused(settings, field):
    assert config_io.save_config({field: {"password": "fixture-sensitive"}}) is False
    assert not settings.exists()


@pytest.mark.parametrize("field", ["proxy", "searxng_url"])
@pytest.mark.parametrize("language,load_warning,save_warning", [
    (
        "en",
        "Invalid or potentially sensitive proxy/SearXNG URL in the old JSON; file preserved. Remove the data manually (docs/LOCAL_DATA.md).",
        "Old configuration preserved; save blocked. See docs/LOCAL_DATA.md.",
    ),
    (
        "pt",
        "URL de proxy/SearXNG inválida ou potencialmente sensível no JSON antigo; arquivo preservado. Remova os dados manualmente (docs/LOCAL_DATA.md).",
        "Configuração antiga preservada; salvamento bloqueado. Veja docs/LOCAL_DATA.md.",
    ),
    (
        "es",
        "URL de proxy/SearXNG no válida o potencialmente sensible en el JSON antiguo; archivo conservado. Elimine los datos manualmente (docs/LOCAL_DATA.md).",
        "Configuración antigua conservada; guardado bloqueado. Consulte docs/LOCAL_DATA.md.",
    ),
    (
        "ru",
        "Недопустимый или потенциально конфиденциальный URL прокси/SearXNG в старом JSON; файл сохранён. Удалите данные вручную (docs/LOCAL_DATA.md).",
        "Старая конфигурация сохранена; запись заблокирована. См. docs/LOCAL_DATA.md.",
    ),
])
def test_localized_legacy_file_preservation(settings, field, language, load_warning, save_warning, capsys):
    original = json.dumps({
        field: "http://user:fixture-sensitive@localhost:8080",
        "language": language,
    }).encode("utf-8")
    settings.write_bytes(original)
    before = settings.stat()
    assert config_io.load_config()["language"] == language
    captured = capsys.readouterr()
    assert captured.err == "[WARN] " + load_warning + "\n"
    assert "fixture-sensitive" not in captured.err + captured.out
    assert config_io.save_config({
        field: "http://localhost:8080",
        "language": language,
    }) is False
    captured = capsys.readouterr()
    assert captured.err == "[WARN] " + save_warning + "\n"
    assert "fixture-sensitive" not in captured.err + captured.out
    assert settings.read_bytes() == original
    assert settings.stat().st_ino == before.st_ino
    assert settings.stat().st_mode == before.st_mode
    assert list(settings.parent.iterdir()) == [settings]
