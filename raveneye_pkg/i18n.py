"""Local UI translations. English is the default; no external translation service."""

LANGUAGE_NAMES = {"en": "English", "pt": "Português", "es": "Español", "ru": "Русский"}

# English source keys; translations in Portuguese, Spanish and Russian order.
CATALOG = {
    "Language": ("Idioma", "Idioma", "Язык"),
    "Current language: {name}": ("Idioma atual: {name}", "Idioma actual: {name}", "Текущий язык: {name}"),
    "Choose: ": ("Escolha: ", "Elige: ", "Выберите: "),
    "Back": ("Voltar", "Volver", "Назад"),
    "Invalid option.": ("Opção inválida.", "Opción no válida.", "Недопустимый вариант."),
    "Language changed to {name}. Use 32 to save.": ("Idioma alterado para {name}. Use 32 para salvar.", "Idioma cambiado a {name}. Usa 32 para guardar.", "Язык изменён на {name}. Нажмите 32 для сохранения."),
    "START": ("INICIAR", "INICIAR", "ЗАПУСК"),
    "SETTINGS": ("CONFIGURAÇÕES", "CONFIGURACIÓN", "НАСТРОЙКИ"),
    "CREDITS": ("CRÉDITOS", "CRÉDITOS", "АВТОРЫ"),
    "EXIT": ("SAIR", "SALIR", "ВЫХОД"),
    "RavenEye v{version} started.": ("RavenEye v{version} iniciado.", "RavenEye v{version} iniciado.", "RavenEye v{version} запущен."),
    "Embedded wordlist: {count} passwords": ("Wordlist embutida: {count} senhas", "Lista integrada: {count} contraseñas", "Встроенный словарь: {count} паролей"),
    "Google queries: {count} built in": ("Consultas Google: {count} integradas", "Consultas de Google: {count} integradas", "Встроенные запросы Google: {count}"),
    "Press Enter to return...": ("Pressione Enter para voltar...", "Pulsa Enter para volver...", "Нажмите Enter для возврата..."),
    "Exiting. Settings saved.": ("Encerrando. Configurações salvas.", "Saliendo. Configuración guardada.", "Выход. Настройки сохранены."),
    "Exiting without saving settings.": ("Encerrando sem salvar configurações.", "Saliendo sin guardar la configuración.", "Выход без сохранения настроек."),
    "GENERAL SETTINGS": ("CONFIGURAÇÕES GERAIS", "CONFIGURACIÓN GENERAL", "ОБЩИЕ НАСТРОЙКИ"),
    "Maximum pages": ("Máximo de páginas", "Máximo de páginas", "Максимум страниц"),
    "Request interval": ("Intervalo entre requisições", "Intervalo entre solicitudes", "Интервал запросов"),
    "Crawler depth": ("Profundidade do crawler", "Profundidad del rastreador", "Глубина обхода"),
    "Authentication attempts": ("Tentativas de autenticação", "Intentos de autenticación", "Попытки аутентификации"),
    "TXT link limit": ("Limite de links TXT", "Límite de enlaces TXT", "Лимит ссылок TXT"),
    "Verbosity (0-3)": ("Verbosidade (0-3)", "Detalle (0-3)", "Подробность (0-3)"),
    "NUKE depth": ("Profundidade NUKE", "Profundidad NUKE", "Глубина NUKE"),
    "Crawler workers": ("Workers do crawler", "Procesos del rastreador", "Рабочие задачи краулера"),
    "Wayback start year": ("Ano inicial do Wayback", "Año inicial de Wayback", "Начальный год Wayback"),
    "Scope file": ("Arquivo de escopo", "Archivo de alcance", "Файл области проверки"),
    "JS rendering": ("Renderização JS", "Renderizado JS", "Рендеринг JS"),
    "Variable headers": ("Headers variados", "Cabeceras variables", "Переменные заголовки"),
    "Custom queries file": ("Arquivo de consultas customizadas", "Archivo de consultas personalizadas", "Файл пользовательских запросов"),
    "Automatic search": ("Busca automática", "Búsqueda automática", "Автоматический поиск"),
    "Log file": ("Arquivo de log", "Archivo de registro", "Файл журнала"),
    "Log level": ("Nível do log", "Nivel de registro", "Уровень журнала"),
    "DNS limit": ("Limite DNS", "Límite DNS", "Лимит DNS"),
    "Local database": ("Banco local", "Base de datos local", "Локальная база данных"),
    "Scanner rate limit": ("Limite de taxa do scanner", "Límite de frecuencia del escáner", "Лимит частоты сканера"),
    "Scanner workers": ("Workers do scanner", "Procesos del escáner", "Рабочие задачи сканера"),
    "Scanner cache": ("Cache do scanner", "Caché del escáner", "Кэш сканера"),
    "Multiple targets": ("Múltiplos alvos", "Múltiples objetivos", "Несколько целей"),
    "SearXNG Docker URL": ("URL SearXNG Docker", "URL de SearXNG Docker", "URL SearXNG Docker"),
    "Attempts per account": ("Tentativas por conta", "Intentos por cuenta", "Попытки на учётную запись"),
    "Authentication interval": ("Intervalo de autenticação", "Intervalo de autenticación", "Интервал аутентификации"),
    "Dynamic SPA/XHR capture": ("Captura dinâmica SPA/XHR", "Captura dinámica SPA/XHR", "Динамический сбор SPA/XHR"),
    "Subdomain wordlist": ("Wordlist de subdomínios", "Lista de subdominios", "Словарь поддоменов"),
    "Configure API keys and IDs": ("Configurar chaves e IDs de API", "Configurar claves e ID de API", "Настроить ключи и ID API"),
    "Save settings": ("Salvar configurações", "Guardar configuración", "Сохранить настройки"),
    "Manual": ("Manual", "Manual", "Руководство"),
    "Settings saved to {path}": ("Configurações salvas em {path}", "Configuración guardada en {path}", "Настройки сохранены в {path}"),
    "Settings not saved; check the previous warning.": ("Configuração não salva; confira o aviso anterior.", "Configuración no guardada; revisa el aviso anterior.", "Настройки не сохранены; проверьте предыдущее предупреждение."),
    "configured (value hidden)": ("configurado (valor ocultado)", "configurado (valor oculto)", "настроено (значение скрыто)"),
    "configured URL (value hidden)": ("configurada (valor ocultado)", "configurada (valor oculto)", "настроено (URL скрыт)"),
    "none": ("nenhum", "ninguno", "нет"),
    "enabled": ("ativa", "activa", "включено"),
    "disabled": ("inativa", "inactiva", "выключено"),
    "headers enabled": ("ativos", "activas", "включены"),
    "headers disabled": ("inativos", "inactivas", "выключены"),
    "ENABLED": ("ATIVO", "ACTIVO", "ВКЛЮЧЕНО"),
    "DISABLED": ("INATIVO", "INACTIVO", "ВЫКЛЮЧЕНО"),
    "off": ("desativado", "desactivado", "выключено"),
    "local default": ("padrão local", "valor local predeterminado", "локальное значение по умолчанию"),
    "integrated check, separate interactive mode": ("verificação integrada, modo interativo separado", "verificación integrada, modo interactivo separado", "встроенная проверка, отдельный интерактивный режим"),
    "max.": ("máx.", "máx.", "макс."),
    "min.": ("mín.", "mín.", "мин."),
    "async crawler": ("crawler async", "rastreador asíncrono", "асинхронный краулер"),
    "Some legacy screens and prompts are still in Portuguese.": ("Algumas telas e perguntas antigas ainda estão em português.", "Algunas pantallas y preguntas antiguas aún están en portugués.", "Некоторые старые экраны и подсказки пока на португальском."),
}


def normalize_language(value: object) -> str:
    code = value.strip().lower() if isinstance(value, str) else ""
    return code if code in LANGUAGE_NAMES else "en"


def translate(language: object, key: str) -> str:
    code = normalize_language(language)
    row = CATALOG.get(key)
    if code == "en" or row is None:
        return key
    return row[("pt", "es", "ru").index(code)]


def choose_language(config: dict, read, write) -> bool:
    """Change only the in-memory preference; the normal save flow persists it."""
    current = normalize_language(config.get("language"))
    write(translate(current, "Current language: {name}").format(name=LANGUAGE_NAMES[current]))
    choices = {str(i): code for i, code in enumerate(LANGUAGE_NAMES, 1)}
    for number, code in choices.items():
        write(f"  {number} - {LANGUAGE_NAMES[code]}")
    write("  00 - " + translate(current, "Back"))
    choice = read(translate(current, "Choose: ")).strip()
    if choice == "00":
        return False
    if choice not in choices:
        write(translate(current, "Invalid option."))
        return False
    selected = choices[choice]
    config["language"] = selected
    write(translate(selected, "Language changed to {name}. Use 32 to save.").format(name=LANGUAGE_NAMES[selected]))
    return True
