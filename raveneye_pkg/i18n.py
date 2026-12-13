"""Local UI translations. Portuguese is the default; no external translation service."""

import json
from pathlib import Path

from .constants import CONFIG_FILE

LANGUAGE_NAMES = {"en": "English", "pt": "Português", "es": "Español", "ru": "Русский"}

# English source keys; translations in Portuguese, Spanish and Russian order.
CATALOG = {
    "Watch a local log until interrupted.": ("Acompanha um log local até a interrupção.", "Sigue un registro local hasta que se interrumpa.", "Чтение локального журнала до остановки."),
    "Move a log to .raveneye_trash without permanently deleting it.": ("Move um log para .raveneye_trash sem exclusão permanente.", "Mueve un registro a .raveneye_trash sin borrarlo definitivamente.", "Перемещение журнала в .raveneye_trash без окончательного удаления."),
    "Export records from a JSONL category to CSV, JSONL or PDF.": ("Exporta registros de uma categoria JSONL para CSV, JSONL ou PDF.", "Exporta registros de una categoría JSONL a CSV, JSONL o PDF.", "Экспорт записей категории JSONL в CSV, JSONL или PDF."),
    "Display the installed version.": ("Mostra a versão instalada.", "Muestra la versión instalada.", "Показать установленную версию."),
    "RavenEye 6.6.6 — authorized assessments and local logs.": ("RavenEye 6.6.6 — avaliações autorizadas e logs locais.", "RavenEye 6.6.6 — evaluaciones autorizadas y registros locales.", "RavenEye 6.6.6 — разрешённые проверки и локальные журналы."),
    "I see you": ("eu vejo você", "te veo", "я тебя вижу"),
    "Invalid line count.": ("Quantidade de linhas inválida.", "Número de líneas no válido.", "Неверное количество строк."),
    "RESPONSE": ("RESPOSTA", "RESPUESTA", "ОТВЕТ"),
    "SEARCH": ("BUSCA", "BÚSQUEDA", "ПОИСК"),
    "low": ("baixa", "baja", "низкая"),
    "medium": ("média", "media", "средняя"),
    "high": ("alta", "alta", "высокая"),
    "[target omitted]": ("[alvo omitido]", "[objetivo omitido]", "[цель скрыта]"),
    "{pages} pages | {endpoints} endpoints": ("{pages} páginas | {endpoints} endpoints", "{pages} páginas | {endpoints} endpoints", "страниц: {pages} | конечных точек: {endpoints}"),
    "{count} responses": ("{count} respostas", "{count} respuestas", "ответов: {count}"),
    "{queries} queries | {raw} raw responses | {unique} unique results": ("{queries} consultas | {raw} respostas brutas | {unique} resultados únicos", "{queries} consultas | {raw} respuestas sin procesar | {unique} resultados únicos", "запросов: {queries} | ответов: {raw} | уникальных результатов: {unique}"),
    "{files} JS files | {routes} dynamic JS routes": ("{files} arquivos JS | {routes} rotas JS dinâmicas", "{files} archivos JS | {routes} rutas JS dinámicas", "файлов JS: {files} | динамических маршрутов JS: {routes}"),
    "{requests} requests | {errors} errors": ("{requests} requisições | {errors} erros", "{requests} solicitudes | {errors} errores", "запросов: {requests} | ошибок: {errors}"),
    "examples: {endpoints} endpoints / {js} JS / {routes} dynamic routes": ("exemplos: {endpoints} endpoints / {js} JS / {routes} rotas dinâmicas", "ejemplos: {endpoints} endpoints / {js} JS / {routes} rutas dinámicas", "примеры: конечных точек {endpoints} / JS {js} / динамических маршрутов {routes}"),
    "Cannot read {path}. The original file will be preserved.": ("Não foi possível ler {path}. O arquivo original será preservado.", "No se pudo leer {path}. Se conservará el archivo original.", "Не удалось прочитать {path}. Исходный файл останется без изменений."),
    "Invalid type for {key}. Using the default.": ("Tipo inválido para {key}. Usando o valor padrão.", "Tipo no válido para {key}. Se usará el valor predeterminado.", "Неверный тип для {key}. Используется значение по умолчанию."),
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
    "The file will be moved to .raveneye_trash/: {path}": ("O arquivo será movido para .raveneye_trash/: {path}", "El archivo se moverá a .raveneye_trash/: {path}", "Файл будет перемещён в .raveneye_trash/: {path}"),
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
    "PDF validation: %PDF signature confirmed.": ("Validação PDF: assinatura %PDF confirmada.", "Validación PDF: firma %PDF confirmada.", "Проверка PDF: сигнатура %PDF подтверждена."),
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
    "Available formats:": ("Formatos disponíveis:", "Formatos disponibles:", "Доступные форматы:"),
    "Quick usage: export <category> <file.csv|file.jsonl|file.pdf>": ("Uso rápido: export <categoria> <arquivo.csv|arquivo.jsonl|arquivo.pdf>", "Uso rápido: export <categoría> <archivo.csv|archivo.jsonl|archivo.pdf>", "Быстрая справка: export <категория> <файл.csv|файл.jsonl|файл.pdf>"),
    "Unknown command. Use grep, head, tail, less, clear, delete, watch, export, 99 or 00.": ("Comando não reconhecido. Use grep, head, tail, less, clear, delete, watch, export, 99 ou 00.", "Comando no reconocido. Usa grep, head, tail, less, clear, delete, watch, export, 99 o 00.", "Неизвестная команда. Используйте grep, head, tail, less, clear, delete, watch, export, 99 или 00."),
    "Link limit: ": ("Limite de links: ", "Límite de enlaces: ", "Лимит ссылок: "),
    "Verbosity level (0-3): ": ("Nível de verbosidade (0-3): ", "Nivel de detalle (0-3): ", "Уровень подробности (0-3): "),
    "Log file (Enter to disable): ": ("Arquivo de log (Enter para desativar): ", "Archivo de registro (Enter para desactivar): ", "Файл журнала (Enter — отключить): "),
    "Config: '{key}' has an invalid type; using default.": ("Config: '{key}' com tipo inválido; usando valor padrão.", "Config: '{key}' tiene un tipo no válido; se usa el valor predeterminado.", "Конфигурация: неверный тип '{key}'; используется значение по умолчанию."),
    "Invalid configuration; using defaults.": ("Configuração inválida; usando valores padrão.", "Configuración no válida; usando valores predeterminados.", "Некорректная конфигурация; используются значения по умолчанию."),
    "Could not save the configuration.": ("Não foi possível salvar a configuração.", "No se pudo guardar la configuración.", "Не удалось сохранить конфигурацию."),
    "Non-private or unsafe .env; not loaded.": (".env não privado ou inseguro; não carregado.", ".env no privado o inseguro; no se ha cargado.", "Небезопасный файл .env или недостаточно ограниченные права доступа; файл не загружен."),
    "Could not write the private log.": ("Não foi possível gravar o log privado.", "No se pudo escribir en el registro privado.", "Не удалось записать данные в приватный журнал."),
    "Could not open the private log.": ("Não foi possível abrir o log privado.", "No se pudo abrir el registro privado.", "Не удалось открыть приватный журнал."),
    "Previous logging setting retained.": ("Configuração anterior do log mantida.", "Se conserva la configuración anterior del registro.", "Предыдущая настройка журналирования сохранена."),
    "Logging reconfigured.": ("Log reconfigurado.", "Registro reconfigurado.", "Журналирование перенастроено."),
    "Logging disabled.": ("Log desativado.", "Registro desactivado.", "Журналирование отключено."),
    "Log level (DEBUG/INFO/WARNING/ERROR): ": ("Nível do log (DEBUG/INFO/WARNING/ERROR): ", "Nivel de registro (DEBUG/INFO/WARNING/ERROR): ", "Уровень журнала (DEBUG/INFO/WARNING/ERROR): "),
    "Invalid level.": ("Nível inválido.", "Nivel no válido.", "Недопустимый уровень."),
    "SQLite database path (Enter = default): ": ("Caminho do banco SQLite (Enter = padrão): ", "Ruta de la base SQLite (Enter = predeterminada): ", "Путь к базе SQLite (Enter — по умолчанию): "),
    "Database verified: {path}": ("Banco verificado: {path}", "Base de datos verificada: {path}", "База данных проверена: {path}"),
    "Previous database setting retained.": ("Configuração anterior do banco mantida.", "Se conserva la configuración anterior de la base de datos.", "Предыдущая настройка базы данных сохранена."),
    "Database unavailable ({error}).": ("banco indisponível ({error}).", "Base de datos no disponible ({error}).", "База данных недоступна ({error})."),
    "[ERROR]": ("[ERRO]", "[ERROR]", "[ОШИБКА]"),
    "MAIN MENU": ("MENU PRINCIPAL", "MENÚ PRINCIPAL", "ГЛАВНОЕ МЕНЮ"),
    "EXPORT": ("EXPORTAÇÃO", "EXPORTACIÓN", "ЭКСПОРТ"),
    "LOG VIEWER": ("LEITOR DE LOGS", "LECTOR DE REGISTROS", "ПРОСМОТР ЖУРНАЛОВ"),
    "1 opens the modules; 2 opens Settings; 3 shows Credits.\n00 attempts to save settings and exits.\nCheck the final message to confirm whether settings were saved.\n": ("1 inicia os módulos; 2 abre Configurações; 3 mostra Créditos.\n00 tenta salvar as configurações e encerra.\nConfira a mensagem final para confirmar se foram salvas.\n", "1 abre los módulos; 2 abre Configuración; 3 muestra los créditos.\n00 intenta guardar la configuración y sale.\nComprueba el mensaje final para confirmar si se guardó.\n", "1 открывает модули; 2 открывает настройки; 3 показывает авторов.\n00 пытается сохранить настройки и завершает работу.\nПроверьте итоговое сообщение, чтобы узнать, сохранены ли настройки.\n"),
    "Select a report, choose CSV, JSONL or PDF, and enter the destination.\nWriting requires explicit confirmation. 99 opens this manual; 00 returns.\n": ("Selecione um relatório, escolha CSV, JSONL ou PDF e indique o destino.\nA gravação exige confirmação explícita. 99 abre este manual; 00 volta.\n", "Selecciona un informe, elige CSV, JSONL o PDF e indica el destino.\nLa escritura requiere confirmación explícita. 99 abre este manual; 00 vuelve.\n", "Выберите отчёт, формат CSV, JSONL или PDF и укажите путь назначения.\nЗапись требует явного подтверждения. 99 открывает справку; 00 возвращает назад.\n"),
    "Enter the file number to open it; export starts the guided flow;\ndelete <file> moves it to the RavenEye trash after SIM confirmation;\nwatch <file> follows the file. In the viewer: grep, head, tail, less,\nclear, delete, watch and export. 99 opens the manual; 00 returns.\n": ("Digite o número do arquivo para abrir; export inicia o fluxo guiado;\ndelete <arquivo> move para a lixeira RavenEye após confirmação SIM;\nwatch <arquivo> acompanha o arquivo. No leitor: grep, head, tail, less,\nclear, delete, watch e export. 99 manual; 00 volta.\n", "Introduce el número de archivo para abrirlo; export inicia el flujo guiado;\ndelete <archivo> lo mueve a la papelera de RavenEye tras confirmar con SIM;\nwatch <archivo> sigue el archivo. En el lector: grep, head, tail, less,\nclear, delete, watch y export. 99 abre el manual; 00 vuelve.\n", "Введите номер файла, чтобы открыть его; export запускает пошаговый экспорт;\ndelete <файл> перемещает его в корзину RavenEye после подтверждения SIM;\nwatch <файл> отслеживает файл. В просмотрщике: grep, head, tail, less,\nclear, delete, watch и export. 99 открывает справку; 00 возвращает назад.\n"),
    "API KEYS": ("CHAVES DE API", "CLAVES DE API", "КЛЮЧИ API"),
    "Choose 33 to change the language. Use 32 to save the preference.": ("Escolha 33 para alterar o idioma. Use 32 para salvar a preferência.", "Elige 33 para cambiar el idioma. Usa 32 para guardar la preferencia.", "Выберите 33, чтобы изменить язык. Нажмите 32 для сохранения настройки."),
    "Some legacy screens and prompts may remain in Portuguese.": ("Algumas telas e perguntas antigas podem permanecer em português.", "Algunas pantallas y preguntas antiguas pueden seguir en portugués.", "Некоторые старые экраны и подсказки могут оставаться на португальском."),
    "Status: {status}": ("Status: {status}", "Estado: {status}", "Статус: {status}"),
    "INCOMPLETE": ("INCOMPLETO", "INCOMPLETO", "НЕПОЛНЫЙ"),
    "incompatible": ("incompatível", "incompatible", "несовместим"),
    "Environment: {platform} | {mode}": ("Ambiente: {platform} | {mode}", "Entorno: {platform} | {mode}", "Среда: {platform} | {mode}"),
    "system": ("sistema", "sistema", "система"),
    "Runtime dependencies: OK": ("Dependências runtime: OK", "Dependencias de ejecución: OK", "Зависимости среды выполнения: OK"),
    "Missing dependencies: {names}": ("Dependências ausentes: {names}", "Dependencias ausentes: {names}", "Отсутствующие зависимости: {names}"),
    "MISSING": ("AUSENTE", "AUSENTE", "ОТСУТСТВУЕТ"),
    "System Chromium: {path}": ("Chromium do sistema: {path}", "Chromium del sistema: {path}", "Системный Chromium: {path}"),
    "Chromium headless: executable found": ("Chromium headless: executável encontrado", "Chromium headless: ejecutable encontrado", "Chromium headless: исполняемый файл найден"),
    "Chromium headless: NOT STARTED, but required by configuration": ("Chromium headless: NÃO INICIADO, mas exigido pela configuração", "Chromium headless: NO INICIADO, pero requerido por la configuración", "Chromium headless: НЕ ЗАПУЩЕН, но требуется настройками"),
    "Headless diagnostic: {diagnostic}": ("Diagnóstico headless: {diagnostic}", "Diagnóstico headless: {diagnostic}", "Диагностика headless: {diagnostic}"),
    "Chromium headless: optional and unavailable; static crawler remains available": ("Chromium headless: opcional e indisponível; crawler estático permanece disponível", "Chromium headless: opcional y no disponible; el rastreador estático sigue disponible", "Chromium headless: необязателен и недоступен; статический краулер остаётся доступным"),
    "Current directory writable: {status}": ("Diretório atual gravável: {status}", "Directorio actual escribible: {status}", "Текущий каталог доступен для записи: {status}"),
    "Database parent writable: {status}": ("Diretório pai do banco gravável: {status}", "Directorio padre de la base de datos escribible: {status}", "Родительский каталог базы данных доступен для записи: {status}"),
    "Database path ready: {status}": ("Caminho do banco pronto: {status}", "Ruta de la base de datos preparada: {status}", "Путь к базе данных готов: {status}"),
    "NO": ("NÃO", "NO", "НЕТ"),
    "Browser cache: {paths}": ("Cache de browsers: {paths}", "Caché de navegadores: {paths}", "Кэш браузеров: {paths}"),
    "configured": ("configurada", "configurada", "настроено"),
    "empty": ("vazia", "vacía", "не задано"),
    "Censys organization": ("Organização Censys", "Organización Censys", "Организация Censys"),
    "Non-secret settings saved to {path}.": ("Configurações não secretas salvas em {path}.", "Ajustes no secretos guardados en {path}.", "Несекретные настройки сохранены в {path}."),
    "New {provider} key (Enter to remove): ": ("Nova chave {provider} (Enter para remover): ", "Nueva clave de {provider} (Enter para eliminar): ", "Новый ключ {provider} (Enter — удалить): "),
    "Censys Personal Access Token (Enter to remove): ": ("Personal Access Token Censys (Enter para remover): ", "Token de acceso personal de Censys (Enter para eliminar): ", "Персональный токен доступа Censys (Enter — удалить): "),
    "Secret input unavailable; no changes made.": ("Entrada secreta indisponível; nenhuma alteração feita.", "Entrada secreta no disponible; no se realizaron cambios.", "Скрытый ввод недоступен; изменения не внесены."),
    "Environment variables, when set, still take priority.": ("Variáveis de ambiente, quando definidas, continuam tendo prioridade.", "Las variables de entorno, cuando están definidas, siguen teniendo prioridad.", "Заданные переменные окружения по-прежнему имеют приоритет."),
    "Google CSE ID (Search Engine ID, Enter to remove): ": ("Google CSE ID (Search Engine ID, Enter para remover): ", "Google CSE ID (ID del buscador, Enter para eliminar): ", "Google CSE ID (ID поисковой системы, Enter — удалить): "),
    "Google CSE ID updated. Use 9 to save.": ("Google CSE ID atualizado. Use 9 para salvar.", "Google CSE ID actualizado. Usa 9 para guardar.", "Google CSE ID обновлён. Нажмите 9 для сохранения."),
    "Optional Censys Organization ID (Enter to remove): ": ("Organization ID Censys opcional (Enter para remover): ", "ID de organización de Censys opcional (Enter para eliminar): ", "Необязательный ID организации Censys (Enter — удалить): "),
    "Censys organization updated. Use 9 to save.": ("Organização Censys atualizada. Use 9 para salvar.", "Organización Censys actualizada. Usa 9 para guardar.", "Организация Censys обновлена. Нажмите 9 для сохранения."),
    "Value (1-999): ": ("Valor (1-999): ", "Valor (1-999): ", "Значение (1-999): "),
    "Interval (s): ": ("Intervalo (s): ", "Intervalo (s): ", "Интервал (с): "),
    "New User-Agent (Enter to reset): ": ("Novo User-Agent (Enter p/ reset): ", "Nuevo User-Agent (Enter para restablecer): ", "Новый User-Agent (Enter — сбросить): "),
    "Depth (0-10): ": ("Profundidade (0-10): ", "Profundidad (0-10): ", "Глубина (0-10): "),
    "Value outside the allowed range.": ("Valor fora do intervalo permitido.", "Valor fuera del intervalo permitido.", "Значение вне допустимого диапазона."),
    "[WARN] config op{option}: invalid input ({error})": ("[WARN] config op{option}: entrada inválida ({error})", "[WARN] config op{option}: entrada no válida ({error})", "[WARN] config op{option}: недопустимый ввод ({error})"),
    "Scope file (one domain per line; Enter to remove): ": ("Arquivo de escopo (um domínio por linha; Enter para remover): ", "Archivo de alcance (un dominio por línea; Enter para eliminar): ", "Файл области проверки (один домен на строку; Enter — удалить): "),
    "Manual unavailable for this context.": ("Manual não disponível para este contexto.", "Manual no disponible para este contexto.", "Руководство недоступно для этого раздела."),
    "NMAP — Ports": ("NMAP — Portas", "NMAP — Puertos", "NMAP — Порты"),
    "CSV — Records": ("CSV — Registros", "CSV — Registros", "CSV — Записи"),
    "Administrative privileges required": ("Requer privilégios administrativos", "Requiere permisos de administrador", "Необходимы права администратора"),
    "unavailable in this session": ("indisponível nesta sessão", "no disponible en esta sesión", "недоступно в этом сеансе"),
    "Unavailable. This process has no administrative privileges.": ("Indisponível. Este processo está sem privilégios administrativos.", "No disponible. Este proceso no tiene permisos de administrador.", "Недоступно. У процесса нет прав администратора."),
    "Keys are hidden on screen. Use 9 to save, 00 to return. Saved keys are encoded, not encrypted.": ("As chaves salvas ficam ocultas na tela. Use 9 para salvar ou 00 para voltar. As chaves são gravadas em Base64, sem criptografia.", "Las claves guardadas se ocultan en pantalla. Usa 9 para guardar o 00 para volver. Se almacenan en Base64 sin cifrado.", "Сохранённые ключи скрыты на экране. Нажмите 9 для сохранения или 00 для возврата. Ключи хранятся в Base64 без шифрования."),
    "Key updated. Use 9 to save.": ("Chave atualizada. Use 9 para salvar.", "Clave actualizada. Usa 9 para guardar.", "Ключ обновлён. Нажмите 9 для сохранения."),

    "Open the interactive menu without arguments.": ("Sem argumentos, abre o menu interativo.", "Sin argumentos, abre el menú interactivo.", "Без аргументов открывается интерактивное меню."),
    "Local reports": ("Relatórios locais", "Informes locales", "Локальные отчёты"),
    "Existing JSON report": ("Relatório JSON existente", "Informe JSON existente", "Существующий отчёт JSON"),
    "Report format": ("Formato do relatório", "Formato del informe", "Формат отчёта"),
    "Output file": ("Arquivo de saída", "Archivo de salida", "Выходной файл"),
    "List formats": ("Listar formatos", "Mostrar formatos", "Показать форматы"),
    "Check the local database": ("Verificar o banco local", "Comprobar la base de datos local", "Проверить локальную базу данных"),
    "Integrity check": ("Verificar integridade", "Verificar integridad", "Проверить целостность"),
    "Local logs": ("Logs locais", "Registros locales", "Локальные журналы"),
    "Local diagnostics": ("Diagnóstico local", "Diagnóstico local", "Локальная диагностика"),
    "Show JSON": ("Exibir JSON", "Mostrar JSON", "Показать JSON"),
    "FILE": ("ARQUIVO", "ARCHIVO", "ФАЙЛ"),
    "NAME": ("NOME", "NOMBRE", "ИМЯ"),
    "COMMAND": ("COMANDO", "COMANDO", "КОМАНДА"),
    "Select a log action.": ("Escolha uma ação para o log.", "Selecciona una acción para el registro.", "Выберите действие с журналом."),
    "Missing --category or --output.": ("Falta --category ou --output.", "Falta --category o --output.", "Не указан параметр --category или --output."),
    "Could not read or write the file ({error}).": ("Falha ao ler ou gravar o arquivo ({error}).", "Error al leer o escribir el archivo ({error}).", "Не удалось прочитать или записать файл ({error})."),
    "The credits have changed. Restore the original raveneye_pkg/credits.py to continue.": ("Créditos alterados. Restaure o arquivo raveneye_pkg/credits.py original para continuar.", "Los créditos han cambiado. Restaura el archivo raveneye_pkg/credits.py original para continuar.", "Данные об авторах изменены. Восстановите исходный файл raveneye_pkg/credits.py для продолжения."),
    "End of input.": ("Fim da entrada.", "Fin de la entrada.", "Ввод завершён."),
}


def saved_language() -> str:
    """Read only the locale for commands that must work before dependencies load."""
    try:
        path = Path(CONFIG_FILE)
        if path.is_file() and not path.is_symlink():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return normalize_language(data.get("language"))
    except (OSError, ValueError, RecursionError):
        pass
    return "pt"


def normalize_language(value: object) -> str:
    code = value.strip().lower() if isinstance(value, str) else ""
    return code if code in LANGUAGE_NAMES else "pt"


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
