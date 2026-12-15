# Raven Eye 6.6.6

[Português](#português) · [English](#english) · [Español](#español) · [Русский](#русский)

## Português

Os números de 1 a 8 no salão principal continuam os mesmos. Os índices
retirados das configurações ficam livres para preservar os outros atalhos.
Use 2 → 33 para escolher o idioma e 32 para salvar.

O menu de mapeamento perdeu as opções 8 e 9. A opção 8 do salão principal
continua disponível para consultas personalizadas. As 88 consultas embutidas
foram removidas. Arquivos de consulta do usuário permanecem intactos.

A conversão de arquivos antigos ignora as pontuações das respostas de busca.
O JSON preserva o horário original em `meta.timestamp` e registra a duração
em `summary.duration_seconds`. O leitor aceita o formato anterior.

A instalação usa pastas XDG. Se você já tem dados na pasta de trabalho, use `RAVENEYE_PORTABLE=1` nessa pasta para continuar com os caminhos anteriores. A atualização não move arquivos automaticamente.
Os dados de uma instalação anterior e os relatórios históricos ficam intactos.
Um banco novo contém apenas a tabela de metadados locais.

Os relatórios JSON usam `meta`, `summary` e `data`. O CSV agora se chama
`<base>_report.csv` e contém as colunas `categoria`, `alvo` e `detalhe`.
Os [eventos JSONL](docs/scan-event-log-v1.md#português) conservam as chaves em inglês.

O lançador continua em `RavenEye.py`. Os módulos de interface e configuração
ficam em `raveneye_pkg/`, o leitor em `raveneye/cli/` e a função de ocultação
de dados de URL em `raveneye/core/urls.py`. O caminho antigo dessa função
continua disponível para os módulos existentes.

Ao exportar um log, escolha um arquivo de destino novo. Se o nome já estiver em uso, o arquivo existente será preservado. Os PDFs gerados pelo menu usam o idioma da sessão.

## English

The main menu keeps shortcuts 1 through 8. Removed settings leave gaps so other shortcuts stay the same. Select **2 → 33** for the language and **32** to save.

Options 8 and 9 were removed from the mapping menu. Option 8 in the main menu still accepts custom queries. The 88 built-in queries were removed. Your own query files are preserved.

Converting an older report discards search result scores. The reader accepts the previous format. JSON reports use `meta`, `summary` and `data`. The original timestamp is stored in `meta.timestamp` and the duration in `summary.duration_seconds`. The CSV file is now named `<base>_report.csv`. The columns are `categoria`, `alvo` and `detalhe`. [JSONL events](docs/scan-event-log-v1.md#english) retain their English keys.

Installed copies use XDG directories. To keep using data from an older working directory, set `RAVENEYE_PORTABLE=1` in that directory. Upgrades leave your files in place. Existing data and past reports are preserved. A new database contains only the local metadata table. Choose a new filename when exporting a log. Existing files are preserved. PDFs generated from the menu use the current session language.

The launcher is still `RavenEye.py`. Interface and settings modules live in `raveneye_pkg/`, the log viewer in `raveneye/cli/` and URL redaction in `raveneye/core/urls.py`. Existing modules can still import the function from its previous location.

## Español

El menú principal conserva los números del 1 al 8. Los números de las opciones eliminadas de la configuración quedan libres para mantener los demás atajos. Elige **2 → 33** para cambiar el idioma y **32** para guardar.

Se eliminaron las opciones 8 y 9 del menú de mapeo. La opción 8 del menú principal sigue disponible para consultas personalizadas. Se retiraron las 88 consultas integradas. Tus archivos de consultas se conservan.

El lector acepta el formato anterior. La conversión de informes antiguos descarta las puntuaciones de los resultados de búsqueda. Los informes JSON usan `meta`, `summary` y `data`. Se conservan la fecha y hora originales en `meta.timestamp` y la duración en `summary.duration_seconds`. El CSV ahora se llama `<base>_report.csv` y contiene las columnas `categoria`, `alvo` y `detalhe`. Los [eventos JSONL](docs/scan-event-log-v1.md#español) mantienen las claves en inglés.

La aplicación instalada usa directorios XDG. Para seguir usando datos del directorio de trabajo anterior, define `RAVENEYE_PORTABLE=1` en ese directorio. La actualización conserva los archivos en su ubicación original. Se conservan los datos y los informes anteriores. Una base de datos nueva solo contiene la tabla de metadatos locales. Elige un nombre nuevo al exportar registros. Los archivos existentes se conservan. Los PDF generados desde el menú usan el idioma de la sesión.

El punto de entrada sigue siendo `RavenEye.py`. La interfaz y la configuración están en `raveneye_pkg/`, el lector en `raveneye/cli/` y la función que oculta datos privados de las URL en `raveneye/core/urls.py`. Los módulos existentes pueden seguir importando la función desde su ubicación anterior.

## Русский

В главном меню сохранилась нумерация пунктов от 1 до 8. Номера удалённых настроек остались свободными, чтобы сохранить привычные сочетания. Для выбора языка откройте **2 → 33**, для сохранения нажмите **32**.

Из меню составления карты удалены пункты 8 и 9. Пункт 8 главного меню по-прежнему принимает пользовательские запросы. Все 88 встроенных запросов удалены. Файлы запросов пользователя сохранены.

Программа читает отчёты предыдущего формата. При преобразовании старых отчётов оценки результатов поиска отбрасываются. Отчёты JSON состоят из разделов `meta`, `summary` и `data`. Исходные дата и время сохраняются в `meta.timestamp`, длительность — в `summary.duration_seconds`. Имя файла CSV изменилось на `<base>_report.csv`. Названия столбцов — `categoria`, `alvo` и `detalhe`. В [событиях JSONL](docs/scan-event-log-v1.md#русский) ключи остаются на английском языке.

Установленная программа использует каталоги XDG. Чтобы продолжить работу с данными в прежнем рабочем каталоге, задайте в нём `RAVENEYE_PORTABLE=1`. При обновлении файлы остаются на месте. Данные прежней установки и старые отчёты сохраняются. Новая база содержит только таблицу локальных метаданных. Для экспорта журнала выберите новое имя файла. Существующие файлы сохраняются. Для создания PDF через меню используется язык текущего сеанса.

Программа по-прежнему запускается через `RavenEye.py`. Файлы интерфейса и настроек находятся в `raveneye_pkg/`, просмотрщик журналов — в `raveneye/cli/`, а функция скрытия конфиденциальных данных в URL — в `raveneye/core/urls.py`. Старый путь импорта этой функции по-прежнему доступен.
