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
    "MAIN HALL": ("SALÃO PRINCIPAL", "SALA PRINCIPAL", "ГЛАВНОЕ МЕНЮ"),
    "WEB CRAWLER MAPPING": ("WEB CRAWLER MAPEAMENTO", "MAPEO WEB", "КАРТИРОВАНИЕ ВЕБ-РЕСУРСОВ"),
    "OFFENSIVE WEB CRAWLER": ("WEB CRAWLER OFENSIVO", "RASTREADOR WEB OFENSIVO", "АКТИВНЫЙ ВЕБ-КРАУЛЕР"),
    "BRUTE FORCE": ("FORÇA BRUTA", "FUERZA BRUTA", "ПЕРЕБОР"),
    "LOG READER": ("LEITURA DE LOGS", "LECTOR DE REGISTROS", "ПРОСМОТР ЖУРНАЛОВ"),
    "BACK": ("VOLTAR", "VOLVER", "НАЗАД"),
    "Exit": ("Sair", "Salir", "Выход"),
    "MAIN REPORT (TXT)": ("RELATÓRIO PRINCIPAL (TXT)", "INFORME PRINCIPAL (TXT)", "ОСНОВНОЙ ОТЧЁТ (TXT)"),
    "NMAP — Ports and CVEs": ("NMAP — Portas e CVEs", "NMAP — Puertos y CVE", "NMAP — Порты и CVE"),
    "CSV — Findings": ("CSV — Achados", "CSV — Hallazgos", "CSV — Результаты"),
    "SUBDOMAINS (DNS brute force)": ("SUBDOMÍNIOS (força bruta DNS)", "SUBDOMINIOS (fuerza bruta DNS)", "ПОДДОМЕНЫ (перебор DNS)"),
    "WORDLIST — Crawled URLs": ("WORDLIST — URLs crawladas", "LISTA — URL rastreadas", "СЛОВАРЬ — Обработанные URL"),
    "SCAN EVENTS — JSONL": ("EVENTOS DO SCAN — JSONL", "EVENTOS DEL ESCANEO — JSONL", "СОБЫТИЯ СКАНИРОВАНИЯ — JSONL"),
    "STRUCTURED LOG (raveneye.log)": ("LOG ESTRUTURADO (raveneye.log)", "REGISTRO ESTRUCTURADO (raveneye.log)", "СТРУКТУРИРОВАННЫЙ ЖУРНАЛ (raveneye.log)"),
    "AUDIT — confirmed authorizations": ("AUDITORIA — autorizações confirmadas", "AUDITORÍA — autorizaciones confirmadas", "АУДИТ — подтверждённые разрешения"),
    "(and reports/ recursively)": ("(e reports/ recursivamente)", "(y reports/ de forma recursiva)", "(и reports/ рекурсивно)"),
    "Searching in: {path}": ("Buscando em: {path}", "Buscando en: {path}", "Поиск в: {path}"),
    "(no files found)": ("(nenhum arquivo encontrado)", "(no se encontraron archivos)", "(файлы не найдены)"),
    "guided export (file -> format -> destination)": ("exportação guiada (arquivo -> formato -> destino)", "exportación guiada (archivo -> formato -> destino)", "мастер экспорта (файл -> формат -> назначение)"),
    "file": ("arquivo", "archivo", "файл"),
    "Usage: {command} <file>; paths with spaces may be quoted.": ("Uso: {command} <arquivo>; caminhos com espaços podem ser informados entre aspas.", "Uso: {command} <archivo>; las rutas con espacios pueden ir entre comillas.", "Использование: {command} <файл>; пути с пробелами можно заключить в кавычки."),
    "Invalid path. Check quotes and try again.": ("Caminho inválido. Confira as aspas e tente novamente.", "Ruta no válida. Comprueba las comillas e inténtalo de nuevo.", "Недопустимый путь. Проверьте кавычки и повторите попытку."),
    "The file will be moved to .raveneye_trash/: {path}": ("O arquivo sera movido para .raveneye_trash/: {path}", "El archivo se moverá a .raveneye_trash/: {path}", "Файл будет перемещён в .raveneye_trash/: {path}"),
    "Type 'SIM' to confirm: ": ("Digite 'SIM' para confirmar: ", "Escribe 'SIM' para confirmar: ", "Введите 'SIM' для подтверждения: "),
    "Moved to: {path}": ("Movido para: {path}", "Movido a: {path}", "Перемещено в: {path}"),
    "Failed to move file ({error}).": ("Falha ao mover arquivo ({error}).", "No se pudo mover el archivo ({error}).", "Не удалось переместить файл ({error})."),
    "Log file not found.": ("Arquivo de log não encontrado.", "Archivo de registro no encontrado.", "Файл журнала не найден."),
    "Ctrl+C to stop.": ("Ctrl+C para parar.", "Ctrl+C para detener.", "Ctrl+C для остановки."),
    "stopped.": ("encerrado.", "detenido.", "остановлено."),
    "Number out of range (1–{count}).": ("Número fora do intervalo (1–{count}).", "Número fuera de rango (1–{count}).", "Число вне диапазона (1–{count})."),
    "Enter the file number, export, 99 for the manual or 00 to exit.": ("Digite o número do arquivo, export, 99 para o manual ou 00 para sair.", "Introduce el número de archivo, export, 99 para el manual o 00 para salir.", "Введите номер файла, export, 99 для справки или 00 для выхода."),
    "EXPORT REPORT": ("EXPORTAR RELATÓRIO", "EXPORTAR INFORME", "ЭКСПОРТ ОТЧЁТА"),
    "No report files found.": ("Nenhum arquivo de relatório encontrado.", "No se encontraron archivos de informe.", "Файлы отчётов не найдены."),
    "Select the file to export:": ("Selecione o arquivo que será exportado:", "Selecciona el archivo que quieres exportar:", "Выберите файл для экспорта:"),
    "File: ": ("Arquivo: ", "Archivo: ", "Файл: "),
    "Invalid file.": ("Arquivo inválido.", "Archivo no válido.", "Недопустимый файл."),
    "Press Enter to continue...": ("Pressione Enter para continuar...", "Pulsa Enter para continuar...", "Нажмите Enter для продолжения..."),
    "Selected file: {path}": ("Arquivo selecionado: {path}", "Archivo seleccionado: {path}", "Выбранный файл: {path}"),
    "Select the export format:": ("Selecione o formato de exportação:", "Selecciona el formato de exportación:", "Выберите формат экспорта:"),
    "Format: ": ("Formato: ", "Formato: ", "Формат: "),
    "Invalid format.": ("Formato inválido.", "Formato no válido.", "Недопустимый формат."),
    "CONFIRM EXPORT": ("CONFIRMAR EXPORTAÇÃO", "CONFIRMAR EXPORTACIÓN", "ПОДТВЕРЖДЕНИЕ ЭКСПОРТА"),
    "Source file : {path}": ("Arquivo de origem : {path}", "Archivo de origen : {path}", "Исходный файл : {path}"),
    "Selected format : {format}": ("Formato escolhido : {format}", "Formato elegido : {format}", "Выбранный формат : {format}"),
    "Destination file [{name}]: ": ("Arquivo de destino [{name}]: ", "Archivo de destino [{name}]: ", "Файл назначения [{name}]: "),
    "Summary:": ("Resumo:", "Resumen:", "Сводка:"),
    "Source : {path}": ("Origem : {path}", "Origen : {path}", "Источник : {path}"),
    "Output : {path}": ("Saída  : {path}", "Salida : {path}", "Вывод : {path}"),
    "Export cancelled.": ("Exportação cancelada.", "Exportación cancelada.", "Экспорт отменён."),
    "Exported successfully: {path}": ("Exportado com sucesso: {path}", "Exportado correctamente: {path}", "Успешно экспортировано: {path}"),
    "PDF validation: %PDF signature confirmed.": ("Validacao PDF: assinatura %PDF confirmada.", "Validación PDF: firma %PDF confirmada.", "Проверка PDF: сигнатура %PDF подтверждена."),
    "Export failed ({error}).": ("Falha na exportação ({error}).", "Error de exportación ({error}).", "Ошибка экспорта ({error})."),
    "{count} lines | Enter a command or 'sair'": ("{count} linhas | Digite um comando ou 'sair'", "{count} líneas | Introduce un comando o 'sair'", "Строк: {count} | Введите команду или 'sair'"),
    "Error opening file ({error}).": ("Erro ao abrir arquivo ({error}).", "Error al abrir el archivo ({error}).", "Ошибка открытия файла ({error})."),
    "pattern": ("padrão", "patrón", "шаблон"),
    "Export formats: CSV | JSONL | PDF": ("Exportação: CSV | JSONL | PDF", "Formatos de exportación: CSV | JSONL | PDF", "Форматы экспорта: CSV | JSONL | PDF"),
    "Invalid pattern. Use only permitted letters, numbers and symbols.": ("Padrão inválido. Use apenas letras, números e símbolos permitidos.", "Patrón no válido. Usa solo letras, números y símbolos permitidos.", "Недопустимый шаблон. Используйте только разрешённые буквы, цифры и символы."),
    "{count} results:": ("{count} resultados:", "{count} resultados:", "Результатов: {count}:"),
    "Invalid regular expression.": ("Expressão regular inválida.", "Expresión regular no válida.", "Недопустимое регулярное выражение."),
    "Pager unavailable.": ("Paginação indisponível.", "Visor de páginas no disponible.", "Программа постраничного просмотра недоступна."),
    "Type 'SIM' to move this file to .raveneye_trash/: ": ("Digite 'SIM' para mover este arquivo para .raveneye_trash/: ", "Escribe 'SIM' para mover este archivo a .raveneye_trash/: ", "Введите 'SIM', чтобы переместить файл в .raveneye_trash/: "),
    "Exported to: {path}": ("Exportado para: {path}", "Exportado a: {path}", "Экспортировано в: {path}"),
    "Available formats:": ("Formatos disponiveis:", "Formatos disponibles:", "Доступные форматы:"),
    "Quick usage: export <category> <file.csv|file.jsonl|file.pdf>": ("Uso rápido: export <categoria> <arquivo.csv|arquivo.jsonl|arquivo.pdf>", "Uso rápido: export <categoría> <archivo.csv|archivo.jsonl|archivo.pdf>", "Быстрая справка: export <категория> <файл.csv|файл.jsonl|файл.pdf>"),
    "Unknown command. Use grep, head, tail, less, clear, delete, watch, export, 99 or 00.": ("Comando não reconhecido. Use grep, head, tail, less, clear, delete, watch, export, 99 ou 00.", "Comando no reconocido. Usa grep, head, tail, less, clear, delete, watch, export, 99 o 00.", "Неизвестная команда. Используйте grep, head, tail, less, clear, delete, watch, export, 99 или 00."),
    "Link limit: ": ("Limite links: ", "Límite de enlaces: ", "Лимит ссылок: "),
    "Verbosity level (0-3): ": ("Nível de verbosidade (0-3): ", "Nivel de detalle (0-3): ", "Уровень подробности (0-3): "),
    "Log file (Enter to disable): ": ("Arquivo de log (Enter p/ desativar): ", "Archivo de registro (Enter para desactivar): ", "Файл журнала (Enter — отключить): "),
    "Logging reconfigured.": ("Log reconfigurado.", "Registro reconfigurado.", "Журналирование перенастроено."),
    "Logging disabled.": ("Log desativado.", "Registro desactivado.", "Журналирование отключено."),
    "Log level (DEBUG/INFO/WARNING/ERROR): ": ("Nível do log (DEBUG/INFO/WARNING/ERROR): ", "Nivel de registro (DEBUG/INFO/WARNING/ERROR): ", "Уровень журнала (DEBUG/INFO/WARNING/ERROR): "),
    "Invalid level.": ("Nível inválido.", "Nivel no válido.", "Недопустимый уровень."),
    "SQLite database path (Enter = default): ": ("Caminho do banco SQLite (Enter = padrão): ", "Ruta de la base SQLite (Enter = predeterminada): ", "Путь к базе SQLite (Enter — по умолчанию): "),
    "Database verified: {path}": ("Banco verificado: {path}", "Base de datos verificada: {path}", "База данных проверена: {path}"),
    "Database unavailable ({error}).": ("banco indisponível ({error}).", "Base de datos no disponible ({error}).", "База данных недоступна ({error})."),
    "[ERROR]": ("[ERRO]", "[ERROR]", "[ОШИБКА]"),
    "MAIN MENU": ("MENU PRINCIPAL", "MENÚ PRINCIPAL", "ГЛАВНОЕ МЕНЮ"),
    "EXPORT": ("EXPORTAÇÃO", "EXPORTACIÓN", "ЭКСПОРТ"),
    "LOG VIEWER": ("LEITOR DE LOGS", "LECTOR DE REGISTROS", "ПРОСМОТР ЖУРНАЛОВ"),
    "1 opens the modules; 2 opens Settings; 3 shows Credits.\n00 exits after saving settings.\n": ("1 inicia os módulos; 2 abre Configurações; 3 mostra Créditos.\n00 encerra após salvar as configurações.\n", "1 abre los módulos; 2 abre Configuración; 3 muestra los créditos.\n00 sale después de guardar la configuración.\n", "1 открывает модули; 2 открывает настройки; 3 показывает авторов.\n00 завершает работу после сохранения настроек.\n"),
    "Select a report, choose CSV, JSONL or PDF, and enter the destination.\nWriting requires explicit confirmation. 99 opens this manual; 00 returns.\n": ("Selecione um relatório, escolha CSV, JSONL ou PDF e indique o destino.\nA gravação exige confirmação explícita. 99 abre este manual; 00 volta.\n", "Selecciona un informe, elige CSV, JSONL o PDF e indica el destino.\nLa escritura requiere confirmación explícita. 99 abre este manual; 00 vuelve.\n", "Выберите отчёт, формат CSV, JSONL или PDF и укажите путь назначения.\nЗапись требует явного подтверждения. 99 открывает справку; 00 возвращает назад.\n"),
    "Enter the file number to open it; export starts the guided flow;\ndelete <file> moves it to the RavenEye trash after SIM confirmation;\nwatch <file> follows the file. In the viewer: grep, head, tail, less,\nclear, delete, watch and export. 99 opens the manual; 00 returns.\n": ("Digite o número do arquivo para abrir; export inicia o fluxo guiado;\ndelete <arquivo> move para a lixeira RavenEye após confirmação SIM;\nwatch <arquivo> acompanha o arquivo. No leitor: grep, head, tail, less,\nclear, delete, watch e export. 99 manual; 00 volta.\n", "Introduce el número de archivo para abrirlo; export inicia el flujo guiado;\ndelete <archivo> lo mueve a la papelera de RavenEye tras confirmar con SIM;\nwatch <archivo> sigue el archivo. En el lector: grep, head, tail, less,\nclear, delete, watch y export. 99 abre el manual; 00 vuelve.\n", "Введите номер файла, чтобы открыть его; export запускает пошаговый экспорт;\ndelete <файл> перемещает его в корзину RavenEye после подтверждения SIM;\nwatch <файл> отслеживает файл. В просмотрщике: grep, head, tail, less,\nclear, delete, watch и export. 99 открывает справку; 00 возвращает назад.\n"),
    "API KEYS": ("CHAVES DE API", "CLAVES DE API", "КЛЮЧИ API"),
    "Configure the credentials and identifiers used by integrations.\nSecret values are not displayed; only their configured status is shown.\nEntered keys are stored in the native vault when available; without a vault, only in the session.\n9 saves only non-secret settings; 99 opens this manual; 00 returns.\n": ("Configure as credenciais e identificadores usados pelas integrações.\nOs valores secretos não são exibidos; apenas seu estado configurado.\nChaves inseridas são armazenadas no cofre nativo quando disponível; sem cofre, só na sessão.\n9 salva apenas configurações não secretas; 99 abre este manual; 00 volta.\n", "Configura las credenciales e identificadores utilizados por las integraciones.\nLos valores secretos no se muestran; solo se indica si están configurados.\nLas claves introducidas se guardan en el almacén seguro nativo cuando está disponible; sin él, solo en la sesión.\n9 guarda únicamente los ajustes no secretos; 99 abre este manual; 00 vuelve.\n", "Настройте учётные данные и идентификаторы для интеграций.\nСекретные значения не отображаются; показывается только статус настройки.\nВведённые ключи хранятся в системном защищённом хранилище, если оно доступно; иначе только в текущем сеансе.\n9 сохраняет только несекретные настройки; 99 открывает справку; 00 возвращает назад.\n"),
    "Choose 33 to change the language. Use 32 to save the preference.": ("Escolha 33 para alterar o idioma. Use 32 para salvar a preferência.", "Elige 33 para cambiar el idioma. Usa 32 para guardar la preferencia.", "Выберите 33, чтобы изменить язык. Нажмите 32 для сохранения настройки."),
    "Some legacy screens and prompts may remain in Portuguese.": ("Algumas telas e perguntas antigas podem permanecer em português.", "Algunas pantallas y preguntas antiguas pueden seguir en portugués.", "Некоторые старые экраны и подсказки могут оставаться на португальском."),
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
