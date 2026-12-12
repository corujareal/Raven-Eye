# Language settings (V7 development)

## Current release scope

The language selector supports English (default), Portuguese, Spanish and Russian for the localized surfaces listed below. This is partial interface localization, not a fully translated application. The current platform scope is Kali Linux, Debian and Ubuntu first; Arch/EndeavourOS remains in maintenance scope and macOS is experimental. Android/Termux support is discontinued. The historical Termux diagnostic notes below document retained code, not a supported installation path or a V7 acceptance requirement. See [installer acceptance](V7_INSTALLER_ACCEPTANCE.md).

### Localization release acceptance

At [fadb937](https://github.com/corujareal/Raven-Eye/commit/fadb937054465fba5813f72b70fc5c46bd72fdc4), a static review of the 207 literal catalog rows found no duplicate keys or differences in literal replacement-field tokens across the 621 non-English translations. The [full offline regression](https://github.com/corujareal/Raven-Eye/actions/runs/48902340641) passed on Python 3.11–3.13. The [native smoke matrix](https://github.com/corujareal/Raven-Eye/actions/runs/48900144876) passed on d7139d21 in both backend modes across all five jobs; the comparison to fadb937 changed release documentation only. These are structural checks, not a native-speaker review or visual acceptance.

The remaining surfaces are general settings editing prompts, non-localized context manuals, CLI help, installer/uninstaller diagnostics, credits integrity warnings and legacy module text. The maintainer accepts this partial localization scope for the first beta; the remaining surfaces are deferred, not declared translated. Keep English fallback, unchanged numeric options, command tokens, structured keys, official credits, and safety warnings. Narrow terminal rendering and independent linguistic review remain open; the beta scope is accepted without claiming complete translation. No new localization service or network access is required.


English is the default interface language. Open Settings (2), then Language (33). Choose English (1), Português (2), Español (3), or Русский (4). The selection takes effect immediately on localized screens; use option 32 or the normal exit flow to attempt to persist it; check the resulting save status. Option 00 cancels selection. Invalid or missing language codes fall back to English.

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

For reduced diagnostic evidence, the standalone script supports `--shareable-json`. It is mutually exclusive with `-j`/`--json`. Schema version 1 includes only explicitly selected boolean readiness, environment, rendering, browser and filesystem statuses; missing or non-boolean statuses become JSON null. It omits free-form strings, paths, detailed dependencies, executable inventories and unknown keys. Existing raw JSON and text output are unchanged. This is data minimization, not guaranteed anonymity: review even reduced reports before sharing. For valid diagnostics, the exit code continues to reflect the original local check. A missing or malformed readiness flag returns null and exit code 1 in reduced mode; malformed sections yield null for each selected status, without copying their content. Full JSON and text modes retain their existing contract. The report does not certify real platform acceptance.

The native portability smoke now also checks explicit translation references in general settings, the credential settings menu, Doctor rendering and the language selector against the catalog. Both branches of conditional string keys are checked. Missing keys or unsupported dynamic references in these selected functions fail the smoke check instead of silently falling back to English. This is a static guard for existing translation calls, not a measure of translation completeness or linguistic quality; untranslated legacy strings and other functions remain outside this check.

Changing the local SQLite path (option 21) now updates the in-memory setting only after initialization succeeds. Rejected switches retain the previous setting and report that outcome in all four languages, without printing the rejected path or exception detail in the failure message. This protects the preference; it does not promise transactional rollback of filesystem or database changes during a failed initialization. Existing private-path checks and normal save behavior are unchanged.

On first opening the legacy SQLite database, the connection and path are now registered globally only after successful initialization and commit. A failed new connection is closed, leaving the application free to retry another private local path; files are not deleted. Schema statements already executed can still persist, so this is connection-state recovery, not a promise of atomic migrations or full filesystem rollback. Existing open-connection behavior and private-path checks are unchanged.

Local logging settings (18 and 19) now retain their previous preferences when opening or configuring a replacement private log fails. The existing handler is kept until a replacement has been configured successfully. Failure feedback in the settings menu and the lower-level generic private-log setup warning are localized in all four languages. The warning remains explicit on stderr, preserves its [WARN] prefix, and defaults to English when the language preference is missing or invalid. Explicitly disabling logging still closes the handlers. This is a local configuration recovery check, not a guarantee of subsequent disk writes or transactional recovery from errors during handler shutdown.

After explicit log disable or a failed initial log setup with no existing handler, the legacy logger uses a no-output handler to prevent implicit stderr fallback. Explicit configuration warnings and normal console output remain unchanged. Successful reconfiguration replaces this handler with the private file handler. This does not change other loggers or guarantee privacy before logger setup.

The translation-reference portability guard also checks the explicit private-log setup warning in `_setup_logger`. The synthetic rejected-destination test checks its exact text in four languages and English fallback for missing/invalid preferences. No changes to file handling, diagnostic visibility, or logging policy are made by this localization change.


## Localization acceptance inventory

Source inspection at [12c2635](https://github.com/corujareal/Raven-Eye/commit/12c2635195129f170006f059305094ea2ec74980) (2026-12-08). This inventory is bounded to the listed surfaces; it is not an exhaustive extraction of every user-visible string or a linguistic review. "Covered" means an existing localization path is documented and present in source, not that every displayed message has been certified.

| Surface | Source | Observed coverage | Remaining acceptance |
| --- | --- | --- | --- |
| Main menu and main hall | `raveneye_pkg/menus.py` | Covered | Review wording in all four languages |
| General settings | `raveneye_pkg/menus.py` | Partial: translated display and selected prompts; some validation and editing messages remain Portuguese | Review remaining local settings messages |
| Language selector | `raveneye_pkg/i18n.py` | Covered | Review choices, cancellation and saved preference |
| Log viewer and guided export | `raveneye_pkg/menus.py`, `raveneye/cli/log_viewer.py` | Covered interface; existing log and report content intentionally unchanged | Review local navigation and error wording |
| Credential settings | `raveneye_pkg/menus.py`, `raveneye_pkg/config_io.py` | Covered menu and generic vault-read failure warning | Review wording and native vault acceptance without exposing credential values |
| Configuration loading and saving | `raveneye_pkg/config_io.py` | Explicit configuration, environment rejection and vault-read warning text uses the catalog | Review warning visibility and language during startup |
| Local Doctor | `raveneye_pkg/doctor.py` | Covered text renderer; machine-readable output unchanged | Review four languages and fallback |
| Termux diagnostic (historical) | `scripts/termux_smoke.py` | Partial: localized report, English argument-parser help | Retained for traceability; outside current Android/Termux release acceptance |
| Local log setup and write warning | `raveneye_pkg/state.py`, `raveneye/core/logger.py` | Covered explicit setup-failure and generic write-failure warnings | Verify language fallback and unchanged warning visibility |
| CLI help | `raveneye/cli/main.py` | Partial: Portuguese help strings remain | Review local maintenance help |
| Installer, launcher, uninstaller | `installer/install.sh`, `installer/raven`, `installer/uninstall.sh` | Portuguese diagnostics remain | Review safety messages in an independent installer-language scope |
| Context manuals | `raveneye_pkg/menus.py` | Partial: principal, export, logs, API settings and general settings covered; other contexts retain legacy text | Document remaining contexts |
| Credits | `raveneye_pkg/credits.py` | Integrity warnings remain Portuguese | Preserve official credits and integrity enforcement |
| Legacy module interfaces | `raveneye_pkg/menus.py` and legacy modules | Not comprehensively localized | Record limitation; no functional changes in this inventory |

### Acceptance checklist

- [ ] Confirm the current language and English fallback in each covered local interface.
- [ ] Review translation quality and consistent terminology in EN/PT/ES/RU, including narrow terminal layouts.
- [ ] Confirm explicit safety warnings remain visible and do not print secrets or rejected input.
- [ ] Preserve numeric choices, command tokens, machine-readable keys, official credits and existing authorization requirements.
- [ ] Record any deferred surfaces explicitly and obtain maintainer approval of the release scope.
- [ ] Verify regression and native smoke on the exact final candidate SHA.

No row above claims native installation acceptance, full language support or new functionality. Language acceptance and real platform acceptance are distinct release gates.

Generic configuration failure diagnostics now use the language catalog. A malformed or non-object JSON file uses the default English preference because its language cannot be recovered safely. Save failures use the normalized requested language. The existing stderr prefixes, rejection rules, preservation of the original file, and temporary-file cleanup are unchanged. Eight synthetic regression cases cover malformed input and failed saves with EN/PT/ES/RU and invalid or missing language preferences. Other configuration warnings remain pending.

Known configuration fields with an invalid type now produce a localized warning independently of JSON key order. The warning names the known field, never its rejected value; the existing default substitution and original-file preservation remain unchanged. Six synthetic cases cover the four languages and invalid or missing language preferences. Other explicit configuration safety warnings remain untranslated.

The four explicit legacy-configuration preservation and rejected-save warnings now use EN/PT/ES/RU with English fallback. The warning prefix, stderr destination, manual migration reference, original-file preservation and save rejection rules are unchanged. Twelve synthetic cases exercise these warning paths with mocked safety predicates; they do not replace validation tests for those predicates. Startup `.env` and credential-vault warnings remain outside this change.

The previous warning localization caused 48 stale Portuguese-text assertions to fail. The test-only correction at [d9d7a93](https://github.com/corujareal/Raven-Eye/commit/d9d7a937222c9a1ac471eabd78ab3afb22a91d77) retained all file-preservation and confidentiality assertions. [All six regression jobs passed](https://github.com/corujareal/Raven-Eye/actions/runs/48099108686), with 1,101 passed, 3 skipped and 9 warnings in the full Python 3.12 suite. Eight additional integration cases now exercise the real local configuration predicates in all four languages with synthetic files, exact warning expectations, unchanged bytes/inode/mode and no exposed fixture value. Their CI results are not yet established. No production behavior was changed by these tests.

If importing or running Doctor raises an ordinary exception, reduced diagnostic mode now emits the existing schema with unknown statuses (null) and exits 1 instead of exposing exception text and a traceback. Full JSON and text modes retain their existing exception behavior for local debugging; user interrupts are not swallowed. Seven synthetic regression cases cover these boundaries. This only handles exceptions at the import/probe boundary: output already emitted by dependencies, interpreter-level failures, and externally collected stderr are not sanitized by this mode. Review the entire evidence before sharing.

The two remaining fixed Portuguese warning messages in config_io.py (.env rejection and vault-read failure) now use the existing in-memory language preference, with English fallback before a preference is loaded. Rejection, read-only behavior, warning deduplication and credential handling are unchanged. Twelve synthetic cases exercise the warning paths and fallback without real environment credentials or vault access. The catalog-reference smoke covers both functions. The inventory rows above reflect these text changes; this is not full interface localization or native vault acceptance. New CI results are pending.

The private rotating log's generic write/format failure warning now uses a catalog message selected at logger setup, with English fallback. A directly constructed handler defaults to English. An already configured handler retains its warning language until logger reconfiguration. The warning remains on stderr and does not include the record, arguments, path or exception details. File handling and logging policy are unchanged. Six synthetic formatting-failure cases verify the exact warning and absence of raw fixture content. This is not a complete audit of log sinks; CI on the new revision is pending.


### Validated localization checkpoint — 919051e

The historical pending-CI notes above describe the time of each change.
[919051e](https://github.com/corujareal/Raven-Eye/commit/919051e5f4ae0b2e30eea6d6f5d45fd6adade255) subsequently passed
[regression 6/6](https://github.com/corujareal/Raven-Eye/actions/runs/48203723725)
(1,134 passed, 3 skipped, 9 warnings in the full Python 3.12 job),
[native portability 5/5](https://github.com/corujareal/Raven-Eye/actions/runs/48203723760),
[dependency audit](https://github.com/corujareal/Raven-Eye/actions/runs/48203723836) and
[secret history audit](https://github.com/corujareal/Raven-Eye/actions/runs/48203723736).
The earlier configuration, diagnostic and log-warning tests are included
in this baseline. The three skips reflect an unavailable optional extension
in that regression job. No claim is made that skipped tests executed.

The inventory still requires linguistic and narrow-terminal review, explicit
acceptance of deferred surfaces, and validation of the final candidate.
Installer diagnostics, CLI help, remaining legacy interfaces and credits
warnings are not declared fully localized. This checkpoint does not close
COR-16 or COR-18 and does not authorize release.

The main-menu and credential manuals clarify in all four languages that exit attempts to save settings and that failed vault operations leave persistence unconfirmed. The existing eight language-specific manual tests now check this wording. No storage logic, command tokens or exit status changed. Native vault acceptance remains separate.
