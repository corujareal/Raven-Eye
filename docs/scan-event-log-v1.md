# Local event log · schema 1.0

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

The menu reads local logs from the current directory and `reports/`.
The export filters `crawler`, `search` and `api` select the corresponding
event groups. Review the contents before sharing a file. Host names, paths
and third-party text can still identify a project.
