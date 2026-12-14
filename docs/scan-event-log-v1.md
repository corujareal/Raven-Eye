# Raven Eye · JSONL 1.0

[Português](#português) · [English](#english) · [Español](#español) · [Русский](#русский)

## English

Each line in `<base>_events.jsonl` is a UTF-8 JSON object. The fields are
`schema_version`, `timestamp` (UTC), `target`, `scan_id` (nullable), `event` and
`data`. The event names and keys stay the same across languages.

| Event | Data |
| --- | --- |
| `scan.summary` | Duration, totals and provider status |
| `crawl.summary` | Requests, pages, duplicates, errors and bounded URL samples |
| `search.summary` | Provider and result counts |
| `search.response` | Filtered result with a title, link and snippet |
| `integration.status` | Provider, status and optional HTTP status |

The reader hides malformed JSONL records. If an export stops, check the reported line in the source file. If the last record is still being written, wait for it to finish and retry. No partial file is saved.

The menu reads local logs from the current directory and `reports/`.
The export filters `crawler`, `search` and `api` select the corresponding
event groups. Review the contents before sharing a file. Host names, paths
and third-party text can still identify a project.

## Português

Cada linha de `<base>_events.jsonl` contém um objeto JSON em UTF-8. Os campos são `schema_version`, `timestamp` (UTC), `target`, `scan_id` (pode ser nulo), `event` e `data`. Os nomes dos eventos e das chaves independem do idioma.

| Evento | Conteúdo |
| --- | --- |
| `scan.summary` | Duração, totais e estado do provedor |
| `crawl.summary` | Requisições, páginas, duplicatas, erros e uma amostra limitada de URLs |
| `search.summary` | Provedor e contagem de resultados |
| `search.response` | Resultado filtrado com título, link e trecho |
| `integration.status` | Provedor, estado e código HTTP quando disponível |

O leitor oculta registros JSONL inválidos. Se a exportação parar, confira a linha indicada no arquivo de origem. Se o último registro ainda estiver sendo gravado, aguarde o fim da gravação e tente novamente. Nenhum arquivo parcial é salvo.

O menu lê logs locais do diretório atual e de `reports/`. Os filtros de exportação `crawler`, `search` e `api` selecionam os grupos de eventos correspondentes. Revise os arquivos antes de compartilhá-los. Nomes de hosts, caminhos e textos de terceiros podem identificar o projeto.

## Español

Cada línea de `<base>_events.jsonl` contiene un objeto JSON en UTF-8. Los campos son `schema_version`, `timestamp` (UTC), `target`, `scan_id` (puede ser nulo), `event` y `data`. Los nombres de los eventos y las claves se mantienen en todos los idiomas.

| Evento | Contenido |
| --- | --- |
| `scan.summary` | Duración, totales y estado del proveedor |
| `crawl.summary` | Solicitudes, páginas, duplicados, errores y una muestra limitada de URL |
| `search.summary` | Proveedor y recuento de resultados |
| `search.response` | Resultado filtrado con título, enlace y fragmento |
| `integration.status` | Proveedor, estado y código HTTP opcional |

El lector oculta los registros JSONL no válidos. Si la exportación se detiene, revisa la línea indicada en el archivo de origen. Si el último registro aún se está escribiendo, espera a que termine y vuelve a intentarlo. No se guarda ningún archivo parcial.

El menú lee registros del directorio actual y de `reports/`. Los filtros de exportación `crawler`, `search` y `api` seleccionan los grupos de eventos correspondientes. Revisa los archivos antes de compartirlos. Los nombres de host, las rutas y los textos de terceros pueden identificar el proyecto.

## Русский

Каждая строка файла `<base>_events.jsonl` содержит объект JSON в кодировке UTF-8. Поля — `schema_version`, `timestamp` (UTC), `target`, `scan_id` (может быть равен null), `event` и `data`. Названия событий и ключей одинаковы для всех языков.

| Событие | Данные |
| --- | --- |
| `scan.summary` | Длительность, итоговые значения и статус поставщика |
| `crawl.summary` | Запросы, страницы, дубликаты, ошибки и ограниченная выборка URL |
| `search.summary` | Поставщик и количество результатов |
| `search.response` | Результат после фильтрации с заголовком, ссылкой и фрагментом текста |
| `integration.status` | Поставщик, статус и код HTTP при наличии |

Программа скрывает некорректные записи JSONL. Если экспорт прервался, проверьте указанную строку в исходном файле. Если последняя запись ещё не завершена, дождитесь её окончания и повторите попытку. Программа не сохраняет неполный файл.

Из меню можно читать журналы в текущем каталоге и в `reports/`. Фильтры экспорта `crawler`, `search` и `api` выбирают соответствующие группы событий. Проверяйте файлы перед отправкой. Имена хостов, пути и сторонние тексты могут раскрыть название проекта.
