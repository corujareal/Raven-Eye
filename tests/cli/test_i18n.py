import pytest
from string import Formatter

from raveneye_pkg import i18n


@pytest.mark.parametrize('value, expected', [(None, 'en'), ([], 'en'), ({}, 'en'), ('xx', 'en'), (' EN ', 'en'), ('PT', 'pt'), ('es', 'es'), ('ru', 'ru')])
def test_normalize(value, expected):
    assert i18n.normalize_language(value) == expected


@pytest.mark.parametrize('language, expected', [('en', 'Language'), ('pt', 'Idioma'), ('es', 'Idioma'), ('ru', 'Язык')])
def test_translation(language, expected):
    assert i18n.translate(language, 'Language') == expected
    assert i18n.translate(language, 'Unlisted English text') == 'Unlisted English text'


def test_catalog_placeholders():
    for key, row in i18n.CATALOG.items():
        assert len(row) == 3
        fields = {name for _, name, _, _ in Formatter().parse(key) if name is not None}
        for value in row:
            assert value.strip()
            assert {name for _, name, _, _ in Formatter().parse(value) if name is not None} == fields


@pytest.mark.parametrize('choice, expected', [('1', 'en'), ('2', 'pt'), ('3', 'es'), ('4', 'ru')])
def test_choose(choice, expected):
    config = {'language': 'en', 'unrelated': 'keep'}
    output = []
    assert i18n.choose_language(config, lambda prompt: choice, output.append)
    assert config == {'language': expected, 'unrelated': 'keep'}
    assert i18n.LANGUAGE_NAMES[expected] in output[-1]


@pytest.mark.parametrize('choice', ['00', '', '5', '../../ru'])
def test_cancel_or_invalid(choice):
    config = {'language': 'pt'}
    assert not i18n.choose_language(config, lambda prompt: choice, lambda text: None)
    assert config == {'language': 'pt'}


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
def test_language_config_roundtrip(tmp_path, monkeypatch, language):
    from raveneye_pkg import config_io
    from raveneye_pkg.constants import DEFAULT_CONFIG

    monkeypatch.setattr(config_io, "CONFIG_FILE", str(tmp_path / "config.json"))
    assert config_io.load_config()["language"] == "en"
    assert config_io.save_config(dict(DEFAULT_CONFIG, language=language))
    assert config_io.load_config()["language"] == language


@pytest.mark.parametrize("bad_value", [None, [], "unknown", "../../ru"])
def test_invalid_saved_language_uses_english(tmp_path, monkeypatch, bad_value):
    import json
    from raveneye_pkg import config_io

    path = tmp_path / "config.json"
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    path.write_text(json.dumps({"language": bad_value}), encoding="utf-8")
    assert config_io.load_config()["language"] == "en"


def test_settings_language_choice_changes_display_and_saves(tmp_path, monkeypatch, capsys):
    from raveneye_pkg import config_io, menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    monkeypatch.setattr(config_io, "CONFIG_FILE", str(tmp_path / "config.json"))
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus.state, "config", DEFAULT_CONFIG.copy())
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    choices = iter(["33", "4", "32", "00"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(choices))
    menus.menu_config()
    output = capsys.readouterr().out
    assert "GENERAL SETTINGS" in output
    assert "ОБЩИЕ НАСТРОЙКИ" in output
    assert "Язык: Русский" in output
    assert config_io.load_config()["language"] == "ru"


@pytest.mark.parametrize("language, label", [("en", "EXIT"), ("pt", "SAIR"), ("es", "SALIR"), ("ru", "ВЫХОД")])
def test_main_menu_localized(monkeypatch, capsys, language, label):
    from raveneye_pkg import menus
    monkeypatch.setattr(menus.state, "config", {"language": language})
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_raven_eye_logo", lambda: None)
    monkeypatch.setattr(menus, "verify_integrity", lambda: None)
    monkeypatch.setattr(menus, "google_dork_search", lambda *_: [])
    monkeypatch.setattr(menus, "save_config", lambda _: True)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "00")
    with pytest.raises(SystemExit) as exc:
        menus.menu_principal()
    assert exc.value.code == 0
    assert "00. " + label in capsys.readouterr().out
