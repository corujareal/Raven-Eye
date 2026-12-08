# Language settings (V7 development)

English is the default interface language. Open Settings (2), then Language (33). Choose English (1), Português (2), Español (3), or Русский (4). The selection takes effect immediately on localized screens; use option 32 or the normal exit flow to persist it. Option 00 cancels selection. Invalid or missing language codes fall back to English.

Localization covers the main menu, general settings display, language selector, main hall, log reader navigation, and guided export. The log viewer interface (including local errors and format help) is also localized. Local settings prompts for logging, SQLite, report link limits and verbosity are also localized. The main menu, general settings, guided export, log viewer and credential-management manuals are localized. The settings manual lists options 1–33 and explains language selection and saving. Log contents, legacy module menus, other editing prompts and manuals, installer messages and some diagnostics retain their original language. Full localization is tracked as remaining V7 work. Numeric menu choices, command tokens, structured data and authorization requirements are unchanged. Translations are local and require no network service.

Command tokens (`delete`, `watch`, `export`) and the exact `SIM` confirmation token are intentionally unchanged in every language. Only the surrounding instructions are translated. Report formats and contents are not changed by the language preference.

The viewer's existing `sair` and `00` exit commands are unchanged. Displayed log records and redaction rules are independent of language.

Doctor text output supports all four languages. Use `raven doctor --language pt` (or `en`, `es`, `ru`). The bootstrap diagnostic deliberately defaults to English without loading saved settings or credentials, so it remains usable on incomplete installations. JSON keys and values are not translated; Python support status now matches the declared 3.11–3.14 range. Dependency names, paths and underlying diagnostics are not translated. Text output neutralizes control and bidi formatting characters using the existing terminal-safety policy, preserving printable text and the report's own line breaks. The underlying result and JSON output remain unchanged. Other CLI help, installer and Termux-specific messages may still be in Portuguese.

The API credential submenu now localizes labels, hidden-value status, input prompts, all five vault outcomes, and non-secret settings save feedback in EN/PT/ES/RU. Provider identifiers and menu numbers remain unchanged. The secure-input warning still prevents a write when hidden input is unavailable; the underlying credential storage and environment priority are unchanged. Lower-level vault/configuration warnings may retain their original language.

General settings options 1–4 now localize editing prompts and their existing validation messages. Numeric bounds, defaults, menu numbering, and exception-detail privacy are unchanged. Other editing prompts remain pending.

The offline translation regression suite checks placeholder names, multiplicity, conversions and format specifications against English, and renders every catalog entry in each language with synthetic values. Intentional manual line breaks are allowed; terminal control and bidi formatting characters covered by the existing terminal-safety policy are not. These checks do not certify translation quality or coverage of untranslated screens.

Invalid-input warnings for local report link limits (6) and verbosity (7) now follow the selected language. Only the exception class is reported; rejected values do not change configuration.

The scope-file editing prompt (13) and unavailable-manual message now follow the selected language. Existing path handling and authorization checks are unchanged.

The dependency-free native portability smoke now also checks the translation catalog in both Python and Rust backend modes. This extends catalog checks to the configured portability matrix without installing the full application dependencies.

The standalone Termux smoke script accepts `python scripts/termux_smoke.py --language en|pt|es|ru` (select one code). It defaults to English, uses the same localized Doctor report, and retains exit status 0 for a complete runtime or 1 for an incomplete runtime. Help and invalid arguments do not run the diagnostic; invalid arguments exit with status 2. The redundant fixed Portuguese Termux warning was removed in favor of the actual reported headless status. Argument-parser help remains in English. This does not certify installation on a real Termux device.

The portability smoke additionally parses the source catalog before validating its rendered strings. It rejects duplicate English keys (including equivalent escaped literals), non-literal keys, and missing or multiple top-level catalog dictionary assignments, instead of relying exclusively on the already-loaded dictionary. The catalog is expected to remain a single literal in `i18n.py`.

The portability smoke explicitly requires each translation row to be a tuple of three nonblank strings. Malformed containers, missing values and whitespace-only translations fail with a diagnostic before formatting. This is a catalog integrity check, not a translation-quality assessment.

Doctor text output also displays the existing database-parent writability check in all four languages. This is a diagnostic hint, not a guarantee of database access or successful initialization. The JSON field names and overall readiness criteria are unchanged. The read-only probe checks write and search permissions on the nearest existing directory, rejects non-directory ancestors and dangling symlinks, and never creates directories. It remains a diagnostic hint rather than a guarantee of successful database initialization.

Doctor identifies standard Python virtual environments using the running interpreter’s `sys.prefix != sys.base_prefix`, not the activation variable `VIRTUAL_ENV`. Direct invocation without activation and stale activation variables are handled correctly. This does not detect every alternative environment manager; JSON field names, translations and readiness criteria remain unchanged.

The standalone Termux smoke also accepts `-j` or `--json` to print the same local diagnostic dictionary as ASCII-escaped JSON. Language selection changes text output only; the exit-status contract is unchanged. The script does not write an evidence file itself. Raw JSON can contain local paths and underlying diagnostics: review and redact it before sharing. Escaping characters is not secret redaction, and JSON output does not certify native Android acceptance.

For reduced diagnostic evidence, the standalone script supports `--shareable-json`. It is mutually exclusive with `-j`/`--json`. Schema version 1 includes only explicitly selected boolean readiness, environment, rendering, browser and filesystem statuses; missing or non-boolean statuses become JSON null. It omits free-form strings, paths, detailed dependencies, executable inventories and unknown keys. Existing raw JSON and text output are unchanged. This is data minimization, not guaranteed anonymity: review even reduced reports before sharing. The exit code continues to reflect the original local check; the report does not certify real platform acceptance.
