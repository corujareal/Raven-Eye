import pytest
from collections import Counter
from string import Formatter

from raveneye_pkg import i18n


@pytest.mark.parametrize('value, expected', [(None, 'en'), ([], 'en'), ({}, 'en'), ('xx', 'en'), (' EN ', 'en'), ('PT', 'pt'), ('es', 'es'), ('ru', 'ru')])
def test_normalize(value, expected):
    assert i18n.normalize_language(value) == expected


@pytest.mark.parametrize('language, expected', [('en', 'Language'), ('pt', 'Idioma'), ('es', 'Idioma'), ('ru', 'Язык')])
def test_translation(language, expected):
    assert i18n.translate(language, 'Language') == expected
    assert i18n.translate(language, 'Unlisted English text') == 'Unlisted English text'


@pytest.mark.parametrize("key, expected", [
    ("The file will be moved to .raveneye_trash/: {path}", "O arquivo será movido para .raveneye_trash/: {path}"),
    ("PDF validation: %PDF signature confirmed.", "Validação PDF: assinatura %PDF confirmada."),
    ("Available formats:", "Formatos disponíveis:"),
    ("Link limit: ", "Limite de links: "),
    ("Log file (Enter to disable): ", "Arquivo de log (Enter para desativar): "),
])
def test_local_portuguese_wording(key, expected):
    assert i18n.translate("pt", key) == expected


def _format_fields(template):
    return Counter(
        (name, spec, conversion)
        for _, name, spec, conversion in Formatter().parse(template)
        if name is not None
    )


def test_catalog_placeholders():
    for key, row in i18n.CATALOG.items():
        assert len(row) == 3, key
        fields = _format_fields(key)
        for value in row:
            assert value.strip(), key
            assert _format_fields(value) == fields, key


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
def test_catalog_renders_without_terminal_controls(language):
    from raveneye.core.terminal_safety import strip_terminal_controls

    for key in i18n.CATALOG:
        template = i18n.translate(language, key)
        names = {name for _, name, _, _ in Formatter().parse(key) if name is not None}
        values = {name: "FIXTURE_" + name.upper() + "_END" for name in names}
        rendered = template.format(**values)
        assert rendered.strip(), (language, key)
        for name, marker in values.items():
            assert rendered.count(marker) == key.format(**values).count(marker), (language, key, name)
        # Intentional newlines in manuals are allowed; terminal controls are not.
        for line in rendered.split("\n"):
            assert strip_terminal_controls(line) == line, (language, key)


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


@pytest.mark.parametrize("language, hall, logs, report, back", [
    ("en", "MAIN HALL", "LOG READER", "EXPORT REPORT", "BACK"),
    ("pt", "SALÃO PRINCIPAL", "LEITURA DE LOGS", "EXPORTAR RELATÓRIO", "VOLTAR"),
    ("es", "SALA PRINCIPAL", "LECTOR DE REGISTROS", "EXPORTAR INFORME", "VOLVER"),
    ("ru", "ГЛАВНОЕ МЕНЮ", "ПРОСМОТР ЖУРНАЛОВ", "ЭКСПОРТ ОТЧЁТА", "НАЗАД"),
])
def test_local_navigation_labels_and_dispatch(monkeypatch, capsys, tmp_path, language, hall, logs, report, back):
    from raveneye_pkg import menus

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(menus.state, "config", {"language": language, "log_file": ""})
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_main_hall", lambda: None)
    monkeypatch.setattr(menus, "ascii_book", lambda: None)
    monkeypatch.setattr(menus, "_find_report_files", lambda _: [])
    monkeypatch.setattr(menus, "_list_exportable_reports", lambda: [])
    choices = iter(["6", "export", "00", "00", "00"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(choices))

    menus._menu_sala_principal()
    rendered = capsys.readouterr().out
    assert hall in rendered
    assert logs in rendered
    assert report in rendered
    assert "00. " + back in rendered
    assert "delete <" in rendered and "watch <" in rendered
    assert "99 - " + i18n.translate(language, "Manual") in rendered


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
@pytest.mark.parametrize("confirmation", ["SIM", "sim", "YES", "ДА"])
def test_export_confirmation_token_unchanged(monkeypatch, capsys, tmp_path, language, confirmation):
    from raveneye_pkg import menus

    source = tmp_path / "fixture.txt"
    source.write_text("fixture", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(menus.state, "config", {"language": language})
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    calls = []
    def export(src, dst, fmt):
        calls.append((src, dst, fmt))
        return dst
    monkeypatch.setattr(menus, "_export_report_file", export)
    answers = iter(["1", "1", "", confirmation, ""])
    prompts = []
    def read(prompt=""):
        prompts.append(prompt)
        return next(answers)
    monkeypatch.setattr("builtins.input", read)
    menus._export_report_submenu(str(source))
    rendered = capsys.readouterr().out
    assert any("'SIM'" in prompt for prompt in prompts)
    if confirmation == "SIM":
        assert calls == [(str(source), "fixture_export.csv", "csv")]
        assert i18n.translate(language, "Exported successfully: {path}").format(path="fixture_export.csv") in rendered
    else:
        assert calls == []
        assert i18n.translate(language, "Export cancelled.") in rendered
    assert source.read_text(encoding="utf-8") == "fixture"


@pytest.mark.parametrize("language, opening, unknown, formats", [
    ("en", "1 lines | Enter a command or 'sair'", "Unknown command.", "Available formats:"),
    ("pt", "1 linhas | Digite um comando ou 'sair'", "Comando não reconhecido.", "Formatos disponíveis:"),
    ("es", "1 líneas | Introduce un comando o 'sair'", "Comando no reconocido.", "Formatos disponibles:"),
    ("ru", "Строк: 1 | Введите команду или 'sair'", "Неизвестная команда.", "Доступные форматы:"),
])
def test_log_viewer_translated_interface(monkeypatch, capsys, tmp_path, language, opening, unknown, formats):
    from raveneye_pkg import menus

    source = tmp_path / "fixture.log"
    source.write_text("unchanged local fixture\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(menus.state, "config", {"language": language})
    answers = iter(["head 1", "unknown", "export", "delete", "YES", "sair"])
    prompts = []
    def read(prompt=""):
        prompts.append(prompt)
        return next(answers)
    monkeypatch.setattr("builtins.input", read)
    menus._log_file_viewer(str(source))
    rendered = capsys.readouterr().out
    assert opening in rendered
    assert unknown in rendered
    assert formats in rendered
    assert "unchanged local fixture" in rendered
    assert i18n.translate(language, "Failed to move file ({error}).").format(error="PermissionError") in rendered
    assert any("'SIM'" in prompt for prompt in prompts)
    assert source.read_text(encoding="utf-8") == "unchanged local fixture\n"
    assert not (tmp_path / ".raveneye_trash").exists()


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
def test_log_viewer_missing_file_is_localized(monkeypatch, capsys, tmp_path, language):
    from raveneye_pkg import menus

    monkeypatch.setattr(menus.state, "config", {"language": language})
    menus._log_file_viewer(str(tmp_path / "missing.log"))
    assert i18n.translate(language, "Error opening file ({error}).").format(error="FileNotFoundError") in capsys.readouterr().out


@pytest.mark.parametrize("language, log_prompt, level_prompt, disabled, invalid, db_prompt, db_error", [
    ("en", "Log file (Enter to disable): ", "Log level (DEBUG/INFO/WARNING/ERROR): ", "Logging disabled.", "Invalid level.", "SQLite database path (Enter = default): ", "Database unavailable (OSError)."),
    ("pt", "Arquivo de log (Enter para desativar): ", "Nível do log (DEBUG/INFO/WARNING/ERROR): ", "Log desativado.", "Nível inválido.", "Caminho do banco SQLite (Enter = padrão): ", "banco indisponível (OSError)."),
    ("es", "Archivo de registro (Enter para desactivar): ", "Nivel de registro (DEBUG/INFO/WARNING/ERROR): ", "Registro desactivado.", "Nivel no válido.", "Ruta de la base SQLite (Enter = predeterminada): ", "Base de datos no disponible (OSError)."),
    ("ru", "Файл журнала (Enter — отключить): ", "Уровень журнала (DEBUG/INFO/WARNING/ERROR): ", "Журналирование отключено.", "Недопустимый уровень.", "Путь к базе SQLite (Enter — по умолчанию): ", "База данных недоступна (OSError)."),
])
def test_local_settings_prompts_and_error_privacy(monkeypatch, capsys, tmp_path, language, log_prompt, level_prompt, disabled, invalid, db_prompt, db_error):
    from raveneye_pkg import menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    monkeypatch.chdir(tmp_path)
    config = dict(DEFAULT_CONFIG, language=language, log_file="old.log", log_level="WARNING", database_path="previous.db")
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    calls = []
    monkeypatch.setattr(menus, "_setup_logger", lambda path, level: calls.append((path, level)) or True)
    def fail(candidate):
        assert candidate["database_path"] == "data/raveneye.db"
        assert config["database_path"] == "previous.db"
        raise OSError("SYNTHETIC_DATABASE_ERROR_DETAIL")
    monkeypatch.setattr(menus, "initialize_database", fail)
    answers = iter(["18", "", "19", "invalid", "19", "INFO", "21", "", "00"])
    prompts = []
    def read(prompt=""):
        prompts.append(prompt)
        return next(answers)
    monkeypatch.setattr("builtins.input", read)
    menus.menu_config()
    output = capsys.readouterr().out
    assert log_prompt in prompts and level_prompt in prompts and db_prompt in prompts
    assert disabled in output and invalid in output and db_error in output
    assert "SYNTHETIC_DATABASE_ERROR_DETAIL" not in output
    assert calls == [("", "WARNING"), ("", "INFO")]
    assert config["log_file"] == ""
    assert config["log_level"] == "INFO"
    assert config["database_path"] == "previous.db"
    assert i18n.translate(language, "Previous database setting retained.") in output


def test_local_database_settings_open_private_fixture(monkeypatch, capsys, tmp_path):
    from raveneye_pkg import database, menus
    from raveneye_pkg.constants import DEFAULT_CONFIG
    from raveneye.core.retention import check_private_file

    monkeypatch.chdir(tmp_path)
    config = dict(DEFAULT_CONFIG, language="en")
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    # Keep any connection owned by another test separate from this fixture.
    monkeypatch.setattr(database, "_CONN", None)
    monkeypatch.setattr(database, "_CONN_PATH", None)
    path = tmp_path / "private" / "fixture.db"
    answers = iter(["21", str(path), "00"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    try:
        menus.menu_config()
        rendered = capsys.readouterr().out
        assert "Database verified: " + str(path) in rendered
        assert config["database_path"] == str(path)
        assert check_private_file(path)
        assert database.integrity_check()
    finally:
        database.close()


@pytest.mark.parametrize("language, titles, main_text, export_text, log_text, prompt", [
    ("en", ("MAIN MENU", "EXPORT", "LOG VIEWER"), "1 opens the modules", "Writing requires explicit confirmation.", "after SIM confirmation", "Press Enter to continue..."),
    ("pt", ("MENU PRINCIPAL", "EXPORTAÇÃO", "LEITOR DE LOGS"), "1 inicia os módulos", "A gravação exige confirmação explícita.", "após confirmação SIM", "Pressione Enter para continuar..."),
    ("es", ("MENÚ PRINCIPAL", "EXPORTACIÓN", "LECTOR DE REGISTROS"), "1 abre los módulos", "La escritura requiere confirmación explícita.", "tras confirmar con SIM", "Pulsa Enter para continuar..."),
    ("ru", ("ГЛАВНОЕ МЕНЮ", "ЭКСПОРТ", "ПРОСМОТР ЖУРНАЛОВ"), "1 открывает модули", "Запись требует явного подтверждения.", "после подтверждения SIM", "Нажмите Enter для продолжения..."),
])
def test_local_manuals_are_localized(monkeypatch, capsys, tmp_path, language, titles, main_text, export_text, log_text, prompt):
    from raveneye_pkg import menus

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(menus.state, "config", {"language": language})
    prompts = []
    def read(message=""):
        prompts.append(message)
        return ""
    monkeypatch.setattr("builtins.input", read)
    for context, title, expected in zip(("principal", "exports", "logs"), titles, (main_text, export_text, log_text)):
        menus.show_manual(context)
        rendered = capsys.readouterr().out
        assert title in rendered
        assert expected in rendered
        assert "00" in rendered
        if context == "principal":
            expected_save = {
                "en": "00 attempts to save settings and exits.",
                "pt": "00 tenta salvar as configurações e encerra.",
                "es": "00 intenta guardar la configuración y sale.",
                "ru": "00 пытается сохранить настройки и завершает работу.",
            }
            expected_confirmation = {
                "en": "Check the final message to confirm whether settings were saved.",
                "pt": "Confira a mensagem final para confirmar se foram salvas.",
                "es": "Comprueba el mensaje final para confirmar si se guardó.",
                "ru": "Проверьте итоговое сообщение, чтобы узнать, сохранены ли настройки.",
            }
            assert expected_save[language] in rendered
            assert expected_confirmation[language] in rendered
        if context == "exports":
            assert all(token in rendered for token in ("CSV", "JSONL", "PDF", "99"))
        if context == "logs":
            assert all(token in rendered for token in ("SIM", "delete", "watch", "export", "grep", "head", "tail", "less", "clear", "99"))
    assert prompts == ["\n" + prompt] * 3
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("language, title, hidden, storage, save", [
    ("en", "API KEYS", "Secret values are not displayed", "Without a vault, keys are kept only in the session.", "9 saves only non-secret settings"),
    ("pt", "CHAVES DE API", "Os valores secretos não são exibidos", "Sem cofre, as chaves ficam apenas na sessão.", "9 salva apenas configurações não secretas"),
    ("es", "CLAVES DE API", "Los valores secretos no se muestran", "Sin almacén seguro, las claves se mantienen solo en la sesión.", "9 guarda únicamente los ajustes no secretos"),
    ("ru", "КЛЮЧИ API", "Секретные значения не отображаются", "Без хранилища ключи остаются только в текущем сеансе.", "9 сохраняет только несекретные настройки"),
])
def test_credential_manual_preserves_privacy_guidance(monkeypatch, capsys, tmp_path, language, title, hidden, storage, save):
    from raveneye_pkg import menus

    monkeypatch.chdir(tmp_path)
    config = {"language": language}
    monkeypatch.setattr(menus.state, "config", config)
    prompts = []
    def read(message=""):
        prompts.append(message)
        return ""
    monkeypatch.setattr("builtins.input", read)
    menus.show_manual("api_keys")
    output = capsys.readouterr().out
    assert title in output
    assert hidden in output
    assert storage in output
    expected_unconfirmed = {
        "en": "If the vault operation fails, persistence is not confirmed.",
        "pt": "Se a operação no cofre falhar, a persistência não está confirmada.",
        "es": "Si la operación falla, no se confirma la persistencia.",
        "ru": "При сбое операции сохранение в хранилище не подтверждено.",
    }
    assert expected_unconfirmed[language] in output
    assert save in output
    assert "99" in output and "00" in output
    assert prompts == ["\n" + i18n.translate(language, "Press Enter to continue...")]
    assert config == {"language": language}
    assert not list(tmp_path.iterdir())


def test_catalog_excludes_terminal_controls_except_newlines():
    forbidden = (
        set(range(0x20)) - {0x0A}
        | set(range(0x7F, 0xA0))
        | {0x061C, 0x200E, 0x200F}
        | set(range(0x202A, 0x202F))
        | set(range(0x2066, 0x206A))
    )
    for key, row in i18n.CATALOG.items():
        for value in (key, *row):
            assert not any(ord(character) in forbidden for character in value), key


@pytest.mark.parametrize("language, title, save_label, language_label, help_text", [
    ("en", "SETTINGS", "Save settings", "Language", "Choose 33 to change the language. Use 32 to save the preference."),
    ("pt", "CONFIGURAÇÕES", "Salvar configurações", "Idioma", "Escolha 33 para alterar o idioma. Use 32 para salvar a preferência."),
    ("es", "CONFIGURACIÓN", "Guardar configuración", "Idioma", "Elige 33 para cambiar el idioma. Usa 32 para guardar la preferencia."),
    ("ru", "НАСТРОЙКИ", "Сохранить настройки", "Язык", "Выберите 33, чтобы изменить язык. Нажмите 32 для сохранения настройки."),
])
def test_settings_manual_matches_menu_numbering(monkeypatch, capsys, tmp_path, language, title, save_label, language_label, help_text):
    from raveneye_pkg import menus

    monkeypatch.chdir(tmp_path)
    config = {"language": language, "proxy": "SYNTHETIC_PRIVATE_VALUE"}
    monkeypatch.setattr(menus.state, "config", config)
    prompts = []
    def read(message=""):
        prompts.append(message)
        return ""
    monkeypatch.setattr("builtins.input", read)
    menus.show_manual("config")
    output = capsys.readouterr().out
    assert title in output
    assert all(any(line.startswith(f"{number} - ") for line in output.splitlines()) for number in range(1, 34))
    assert f"32 - {save_label}" in output
    assert f"33 - {language_label}" in output
    assert help_text in output
    assert "99 - " in output and "00 - " in output
    assert "SYNTHETIC_PRIVATE_VALUE" not in output
    assert prompts == ["\n" + i18n.translate(language, "Press Enter to continue...")]
    assert config == {"language": language, "proxy": "SYNTHETIC_PRIVATE_VALUE"}
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("language,title,warning", [
    ("en", "API KEYS", "Secret input unavailable; no changes made."),
    ("pt", "CHAVES DE API", "Entrada secreta indisponível; nenhuma alteração feita."),
    ("es", "CLAVES DE API", "Entrada secreta no disponible; no se realizaron cambios."),
    ("ru", "КЛЮЧИ API", "Скрытый ввод недоступен; изменения не внесены."),
])
def test_credential_menu_rejects_echo_fallback(monkeypatch, capsys, language, title, warning):
    import warnings
    from raveneye_pkg import menus

    monkeypatch.setattr(menus.state, "config", {"language": language})
    monkeypatch.setattr(menus, "get_api_key", lambda name: "SYNTHETIC_OLD_SECRET")
    monkeypatch.setattr(menus, "get_google_cse_id", lambda: "SYNTHETIC_ID")
    def fail(prompt):
        warnings.warn("synthetic echo fallback", menus.GetPassWarning)
        pytest.fail("must not proceed after warning")
    monkeypatch.setattr(menus, "getpass", fail)
    monkeypatch.setattr(menus, "set_api_key", lambda *args: pytest.fail("must not write"))
    answers = iter(["1", "00"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    menus.menu_api_keys()
    output = capsys.readouterr().out
    assert title in output and warning in output
    assert "SYNTHETIC_OLD_SECRET" not in output and "SYNTHETIC_ID" not in output


@pytest.mark.parametrize("language,prompt,not_saved,cleared,env", [
    ("en", "New Shodan key (Enter to remove): ", "persistence not confirmed", "vault deletion not confirmed", "still take priority"),
    ("pt", "Nova chave Shodan (Enter para remover): ", "persistência não confirmada", "exclusão no cofre não confirmada", "continuam tendo prioridade"),
    ("es", "Nueva clave de Shodan (Enter para eliminar): ", "persistencia no confirmada", "eliminación del almacén seguro no confirmada", "siguen teniendo prioridad"),
    ("ru", "Новый ключ Shodan (Enter — удалить): ", "сохранение не подтверждено", "удаление из хранилища не подтверждено", "имеют приоритет"),
])
def test_credential_menu_preserves_vault_status_and_hidden_values(monkeypatch, capsys, language, prompt, not_saved, cleared, env):
    from raveneye_pkg import menus

    config = {"language": language}
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus, "get_api_key", lambda name: "SYNTHETIC_OLD_SECRET")
    monkeypatch.setattr(menus, "get_google_cse_id", lambda: "SYNTHETIC_ID")
    answers = iter(["1"] * 5 + ["00"])
    keys = iter(["SYNTHETIC_NEW_SECRET"] * 3 + ["", ""])
    statuses = iter(["vault", "session_only", "vault_unconfirmed", "cleared", "clear_unconfirmed"])
    prompts = []
    writes = []
    def read_secret(message):
        prompts.append(message)
        return next(keys)
    def write_secret(provider, key):
        writes.append((provider, key))
        return next(statuses)
    monkeypatch.setattr("builtins.input", lambda message="": next(answers))
    monkeypatch.setattr(menus, "getpass", read_secret)
    monkeypatch.setattr(menus, "set_api_key", write_secret)
    menus.menu_api_keys()
    output = capsys.readouterr().out
    assert prompts == [prompt] * 5
    assert writes == [("shodan", "SYNTHETIC_NEW_SECRET")] * 3 + [("shodan", "")] * 2
    for message in (
        "Key saved in the system vault.",
        "Vault unavailable: key active only in this session.",
        "Vault failed; persistence not confirmed. Key active in this session.",
        "Key removed from the session and vault.",
        "Key removed from the session; vault deletion not confirmed.",
    ):
        assert i18n.translate(language, message) in output
    assert not_saved in output and cleared in output and env in output
    assert all(value not in output for value in ("SYNTHETIC_NEW_SECRET", "SYNTHETIC_OLD_SECRET", "SYNTHETIC_ID"))
    assert config == {"language": language}


@pytest.mark.parametrize("language,prompts,range_error,warning", [
    ("en", ["Value (1-999): ", "Interval (s): ", "New User-Agent (Enter to reset): ", "Depth (0-10): "], "Value outside the allowed range.", "[WARN] config op1: invalid input (ValueError)"),
    ("pt", ["Valor (1-999): ", "Intervalo (s): ", "Novo User-Agent (Enter p/ reset): ", "Profundidade (0-10): "], "Valor fora do intervalo permitido.", "[WARN] config op1: entrada inválida (ValueError)"),
    ("es", ["Valor (1-999): ", "Intervalo (s): ", "Nuevo User-Agent (Enter para restablecer): ", "Profundidad (0-10): "], "Valor fuera del intervalo permitido.", "[WARN] config op1: entrada no válida (ValueError)"),
    ("ru", ["Значение (1-999): ", "Интервал (с): ", "Новый User-Agent (Enter — сбросить): ", "Глубина (0-10): "], "Значение вне допустимого диапазона.", "[WARN] config op1: недопустимый ввод (ValueError)"),
])
def test_general_settings_inputs_preserve_bounds_and_localize(monkeypatch, capsys, language, prompts, range_error, warning):
    from raveneye_pkg import menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    config = dict(DEFAULT_CONFIG, language=language, max_pages=10, delay=1, user_agent="old", max_depth=3)
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    monkeypatch.setattr(menus, "USER_AGENTS", ["default"])
    warnings = []
    monkeypatch.setattr(menus, "vprint", lambda level, message: warnings.append((level, message)))
    answers = iter(["1", "999", "2", "0.5", "3", "", "4", "10", "4", "11", "1", "synthetic-invalid", "00"])
    seen = []
    def read(prompt=""):
        if prompt != "> ":
            seen.append(prompt)
        return next(answers)
    monkeypatch.setattr("builtins.input", read)
    menus.menu_config()
    output = capsys.readouterr().out
    assert seen == prompts + [prompts[3], prompts[0]]
    assert range_error in output
    assert warnings == [(2, warning)]
    assert "synthetic-invalid" not in output and "synthetic-invalid" not in str(warnings)
    assert config == dict(DEFAULT_CONFIG, language=language, max_pages=999, delay=0.5, user_agent="default", max_depth=10)


@pytest.mark.parametrize("language, warning", [
    ("en", "invalid input"),
    ("pt", "entrada inválida"),
    ("es", "entrada no válida"),
    ("ru", "недопустимый ввод"),
])
def test_local_report_and_verbosity_invalid_input_is_private(monkeypatch, capsys, language, warning):
    from raveneye_pkg import menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    config = dict(DEFAULT_CONFIG, language=language, report_link_limit=20, verbose=1)
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus.state, "VERBOSE_LEVEL", 1)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    monkeypatch.setattr(menus, "set_verbose", lambda value: pytest.fail("invalid input must not change verbosity"))
    messages = []
    monkeypatch.setattr(menus, "vprint", lambda level, message: messages.append((level, message)))
    answers = iter(["6", "SYNTHETIC_PRIVATE_INPUT", "7", "SYNTHETIC_PRIVATE_INPUT", "00"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    menus.menu_config()
    assert messages == [
        (2, f"[WARN] config op6: {warning} (ValueError)"),
        (2, f"[WARN] config op7: {warning} (ValueError)"),
    ]
    assert "SYNTHETIC_PRIVATE_INPUT" not in capsys.readouterr().out
    assert "SYNTHETIC_PRIVATE_INPUT" not in str(messages)
    assert config == dict(DEFAULT_CONFIG, language=language, report_link_limit=20, verbose=1)
    assert menus.state.VERBOSE_LEVEL == 1


@pytest.mark.parametrize("language,prompt", [
    ("en", "Scope file (one domain per line; Enter to remove): "),
    ("pt", "Arquivo de escopo (um domínio por linha; Enter para remover): "),
    ("es", "Archivo de alcance (un dominio por línea; Enter para eliminar): "),
    ("ru", "Файл области проверки (один домен на строку; Enter — удалить): "),
])
def test_scope_file_prompt_is_localized_without_changing_path_handling(monkeypatch, language, prompt):
    from raveneye_pkg import menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    config = dict(DEFAULT_CONFIG, language=language, scope_file="old.txt")
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    prompts = []
    def read(message=""):
        if message != "> ":
            prompts.append(message)
        return next(answers)
    monkeypatch.setattr("builtins.input", read)
    answers = iter(["13", "  local-fixture.txt  ", "00"])
    menus.menu_config()
    assert config == dict(DEFAULT_CONFIG, language=language, scope_file="local-fixture.txt")
    answers = iter(["13", "   ", "00"])
    menus.menu_config()
    assert config == dict(DEFAULT_CONFIG, language=language, scope_file="")
    assert prompts == [prompt, prompt]


@pytest.mark.parametrize("language,message", [
    ("en", "Manual unavailable for this context."),
    ("pt", "Manual não disponível para este contexto."),
    ("es", "Manual no disponible para este contexto."),
    ("ru", "Руководство недоступно для этого раздела."),
])
def test_missing_manual_is_localized_without_waiting_for_input(monkeypatch, capsys, language, message):
    from raveneye_pkg import menus

    monkeypatch.setattr(menus.state, "config", {"language": language})
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("unknown manual must return without input"))
    menus.show_manual("synthetic-unknown-context")
    assert message in capsys.readouterr().out


@pytest.mark.parametrize("bad,expected", [
    ("Missing dynamic value", "Localization placeholder mismatch"),
    ("\x1b{name}", "Localization terminal control"),
    ("{name}{name}", "Localization placeholder mismatch"),
])
def test_portable_smoke_rejects_bad_translation(monkeypatch, bad, expected):
    from scripts import check_native_backend as smoke

    monkeypatch.setitem(i18n.CATALOG, "Current language: {name}",
                        (bad, "Idioma: {name}", "Язык: {name}"))
    with pytest.raises(SystemExit, match=expected):
        smoke.check_localization()


@pytest.mark.parametrize("source", [
    '''CATALOG = {"Hello": ("a", "b", "c"), "Hello": ("d", "e", "f")}''',
    r'''CATALOG = {"Hello": ("a", "b", "c"), "\u0048ello": ("d", "e", "f")}''',
])
def test_portable_smoke_rejects_duplicate_catalog_keys(monkeypatch, tmp_path, source):
    from scripts import check_native_backend as smoke

    fixture = tmp_path / "i18n.py"
    fixture.write_text(source, encoding="utf-8")
    monkeypatch.setattr(i18n, "__file__", str(fixture))
    with pytest.raises(SystemExit, match="Duplicate localization key at line 1"):
        smoke.check_localization()


def test_portable_smoke_accepts_current_catalog_source():
    from scripts import check_native_backend as smoke

    smoke.check_localization()


@pytest.mark.parametrize("row,expected", [
    ("abc", "Localization row must be a tuple"),
    (["a", "b", "c"], "Localization row must be a tuple"),
    (("a", "b"), "Localization row must be a tuple"),
    (("a", None, "c"), "Localization row contains invalid"),
    (("a", "   ", "c"), "Localization row contains invalid"),
])
def test_portable_smoke_rejects_malformed_translation_rows(monkeypatch, row, expected):
    from scripts import check_native_backend as smoke

    monkeypatch.setitem(i18n.CATALOG, "Language", row)
    with pytest.raises(SystemExit, match=expected):
        smoke.check_localization()


@pytest.mark.parametrize("expression", ['_t("Back")', '_t("Back" if ready else "Manual")'])
def test_translation_reference_guard_accepts_literal_keys(expression):
    from scripts.check_native_backend import check_translation_references

    source = "def fixture():\n    return " + expression
    check_translation_references(source, "fixture", "_t", 0, {"Back": (), "Manual": ()})


@pytest.mark.parametrize("expression,expected", [
    ('_t("Unknown")', "Missing localization catalog entry"),
    ('_t("Back" if ready else "Unknown")', "Missing localization catalog entry"),
    ('_t(key)', "Localization key must be explicit"),
    ('_t()', "Localization key missing"),
    ('"Back"', "No translation calls"),
])
def test_translation_reference_guard_rejects_unchecked_keys(expression, expected):
    from scripts.check_native_backend import check_translation_references

    source = "def fixture():\n    return " + expression
    with pytest.raises(SystemExit, match=expected):
        check_translation_references(source, "fixture", "_t", 0, {"Back": ()})


def test_translation_reference_guard_accepts_language_argument():
    from scripts.check_native_backend import check_translation_references

    source = 'def fixture():\n    return translate(language, "Back")'
    check_translation_references(source, "fixture", "translate", 1, {"Back": ()})


def test_translation_reference_guard_rejects_missing_function():
    from scripts.check_native_backend import check_translation_references

    with pytest.raises(SystemExit, match="Localization function missing or ambiguous"):
        check_translation_references("pass", "fixture", "_t", 0, {})


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
def test_local_database_settings_retain_open_database_on_rejected_switch(monkeypatch, capsys, tmp_path, language):
    from raveneye_pkg import database, menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    monkeypatch.chdir(tmp_path)
    original = tmp_path / "private" / "original.db"
    rejected = tmp_path / "other" / "rejected.db"
    config = dict(DEFAULT_CONFIG, language=language, database_path=str(original))
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    monkeypatch.setattr(database, "_CONN", None)
    monkeypatch.setattr(database, "_CONN_PATH", None)
    try:
        database.initialize(config)
        answers = iter(["21", str(rejected), "00"])
        monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
        menus.menu_config()
        output = capsys.readouterr().out
        assert i18n.translate(language, "Previous database setting retained.") in output
        assert i18n.translate(language, "Database unavailable ({error}).").format(error="PermissionError") in output
        assert config["database_path"] == str(original)
        assert str(rejected) not in output
        assert not rejected.parent.exists()
        assert database.integrity_check()
    finally:
        database.close()


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru"])
def test_local_logging_preferences_retained_after_failure(monkeypatch, capsys, language):
    from raveneye_pkg import menus
    from raveneye_pkg.constants import DEFAULT_CONFIG

    config = dict(DEFAULT_CONFIG, language=language, log_file="old.log", log_level="WARNING")
    monkeypatch.setattr(menus.state, "config", config)
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "_configured_subdomain_wordlist_label", lambda: "fixture")
    calls = []
    def reject(path, level):
        calls.append((path, level))
        return False
    monkeypatch.setattr(menus, "_setup_logger", reject)
    answers = iter(["18", "synthetic-rejected.log", "19", "INFO", "00"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    menus.menu_config()
    output = capsys.readouterr().out
    assert calls == [("synthetic-rejected.log", "WARNING"), ("old.log", "INFO")]
    assert config["log_file"] == "old.log"
    assert config["log_level"] == "WARNING"
    assert output.count(i18n.translate(language, "Previous logging setting retained.")) == 2
    assert i18n.translate(language, "Logging reconfigured.") not in output
    assert "synthetic-rejected.log" not in output


@pytest.mark.parametrize("raw", ["{broken", "[]"])
def test_invalid_local_config_warning_uses_default_language(tmp_path, monkeypatch, capsys, raw):
    from raveneye_pkg import config_io

    path = tmp_path / "config.json"
    path.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    result = config_io.load_config()
    assert result["language"] == "en"
    assert capsys.readouterr().err == "[WARN] Invalid configuration; using defaults.\n"
    assert path.read_text(encoding="utf-8") == raw


@pytest.mark.parametrize("language, expected", [
    ("en", "Could not save the configuration."),
    ("pt", "Não foi possível salvar a configuração."),
    ("es", "No se pudo guardar la configuración."),
    ("ru", "Не удалось сохранить конфигурацию."),
    ("invalid", "Could not save the configuration."),
    (None, "Could not save the configuration."),
])
def test_failed_local_config_save_warning_is_localized(tmp_path, monkeypatch, capsys, language, expected):
    from raveneye_pkg import config_io

    path = tmp_path / "config.json"
    original = '{"fixture": "original"}'
    path.write_text(original, encoding="utf-8")
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    cfg = {"language": language, "fixture": object()}
    assert config_io.save_config(cfg) is False
    assert capsys.readouterr().err == "[WARN] save_config: " + expected + "\n"
    assert path.read_text(encoding="utf-8") == original
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("language,expected", [
    ("en", "Config: 'log_level' has an invalid type; using default."),
    ("pt", "Config: 'log_level' com tipo inválido; usando valor padrão."),
    ("es", "Config: 'log_level' tiene un tipo no válido; se usa el valor predeterminado."),
    ("ru", "Конфигурация: неверный тип 'log_level'; используется значение по умолчанию."),
    ("invalid", "Config: 'log_level' has an invalid type; using default."),
    (None, "Config: 'log_level' has an invalid type; using default."),
])
def test_invalid_local_setting_type_warning_is_localized(tmp_path, monkeypatch, capsys, language, expected):
    import json
    from raveneye_pkg import config_io
    from raveneye_pkg.constants import DEFAULT_CONFIG

    path = tmp_path / "config.json"
    # The invalid value precedes language to check independence of key order.
    cfg = {"log_level": ["synthetic-rejected-value"]}
    if language is not None:
        cfg["language"] = language
    raw = json.dumps(cfg)
    path.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    result = config_io.load_config()
    output = capsys.readouterr().out
    assert "[!] " + expected in output
    assert "synthetic-rejected-value" not in output
    assert result["log_level"] == DEFAULT_CONFIG["log_level"]
    assert result["language"] == i18n.normalize_language(language)
    assert path.read_text(encoding="utf-8") == raw


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru", "invalid", None])
def test_local_config_preservation_warnings_are_localized(tmp_path, monkeypatch, capsys, language):
    import json
    from raveneye_pkg import config_io

    path = tmp_path / "config.json"
    cfg = {"fixture": "synthetic-private-marker"}
    if language is not None:
        cfg["language"] = language
    raw = json.dumps(cfg)
    path.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    # Exercise warning paths with synthetic predicates, not real credentials.
    monkeypatch.setattr(config_io, "_has_legacy_keys", lambda _: True)
    monkeypatch.setattr(config_io, "_unsafe_url_settings", lambda _: True)
    config_io.load_config()
    expected = [
        "Invalid or potentially sensitive proxy/SearXNG URL in the old JSON; file preserved. Remove the data manually (docs/LOCAL_DATA.md).",
        "Configuration contains legacy credentials; file preserved. See docs/LOCAL_DATA.md for manual migration.",
    ]
    output = capsys.readouterr().err
    assert output == "".join("[WARN] " + i18n.translate(language, key) + "\n" for key in expected)
    assert "synthetic-private-marker" not in output
    assert config_io.save_config(cfg) is False
    output = capsys.readouterr().err
    assert output == "[WARN] " + i18n.translate(language, "Old configuration preserved; save blocked. See docs/LOCAL_DATA.md.") + "\n"
    assert "synthetic-private-marker" not in output
    assert path.read_text(encoding="utf-8") == raw
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("language", ["en", "pt", "es", "ru", "invalid", None])
def test_local_config_rejected_save_warning_is_localized(tmp_path, monkeypatch, capsys, language):
    from raveneye_pkg import config_io

    path = tmp_path / "config.json"
    monkeypatch.setattr(config_io, "CONFIG_FILE", str(path))
    monkeypatch.setattr(config_io, "_unsafe_url_settings", lambda _: True)
    assert config_io.save_config({"language": language, "fixture": "synthetic-private-marker"}) is False
    output = capsys.readouterr().err
    assert output == "[WARN] " + i18n.translate(language, "Save blocked: invalid or potentially sensitive proxy/SearXNG URL. Use a URL without credentials; see docs/LOCAL_DATA.md.") + "\n"
    assert "synthetic-private-marker" not in output
    assert not list(tmp_path.iterdir())
