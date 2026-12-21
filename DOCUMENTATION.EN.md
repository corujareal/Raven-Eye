[← Raven Eye](README.EN.md)

# Raven Eye 6.6.6 · Documentation

## Installation and diagnostics

Use Python 3.11 through 3.14. From the source directory, run `sh installer/install.sh --dry-run` to check paths and dependencies. The user installer is `sh installer/install.sh`. System packages and the global command may require approval. A global command does not guarantee administrative privileges.

| Command | Result |
| --- | --- |
| `raven` | Open the main menu |
| `raven --version` | Show the version |
| `raven doctor` | Check the local environment |
| `raven doctor --json` | Show diagnostics as JSON |
| `raven database --integrity` | Check the local database |
| `raven report --version` | List output formats |

In `raven doctor --json`, `filesystem.database_path_ready` indicates whether the configured path appears usable. The diagnostic creates no directories. To check an existing database, use `raven database --integrity`. It opens SQLite in read-only mode and returns `integrity=OK` on success. A missing, empty or unreadable file returns `integrity=FAILED` without creating or reinitializing the database. The database check only requires the Python standard library with SQLite support.

The main menu and `doctor` show the effective user ID when the system provides it. The JSON field `environment.effective_uid` identifies the account running the process. `filesystem.settings_readable` indicates whether the settings could be loaded or defaults used for a missing file. When this is true, `filesystem.log_path_ready` estimates whether the log can be written and rotated. A value of `null` means logging is off. These checks leave permissions unchanged.

The installer preview reports when it will preserve an existing system command. Both preview and installation check the launcher marker and any existing `raven.home` file. They leave unrecognized commands, linked files and references to other installations in place. An installer running as an administrator and a version check cannot establish which account will run a later session.

On Linux, when `sha256sum` is available, the preview recognizes an unmodified copy of the optional `raven-system` adapter from December 2026. This adapter runs the entire application as the original user, even under `sudo`. If the personal launcher is missing, startup stops before Python runs. The notice identifies the file at the global destination. It cannot establish which file the system selected in another session.

The installer and launcher messages default to English. Set `RAVENEYE_LANG` to `en`, `pt`, `es` or `ru` to select a language for setup, updates and recovery. Messages from the operating system and external tools use their own language settings. Preview in English with `RAVENEYE_LANG=en sh installer/install.sh --dry-run`.

Use absolute paths without symbolic links, repeated slashes or a trailing slash. The installer preserves Git checkouts and refuses a `raven.home` file without a matching command. If the check fails, review the destinations before retrying.

If an update fails or receives `TERM` before it finishes, the installer tries to restore the previous files, including the inventory used for removal. If recovery fails, keep the backup named in the message. Sudden power loss or `SIGKILL` prevents automatic recovery.

## Language and preferences

Open **2 → 33**. Choose **1** for English, **2** for Portuguese, **3** for Spanish or **4** for Russian. **00** cancels. Press **32** to save. A normal exit also attempts to save and reports the result. Help, version output, diagnostics, the log viewer and PDFs use your choice immediately in the same session. A new process uses the saved preference. The `doctor` command checks paths stored on disk even when the session displays results in a different language. Commands and structured file keys remain stable.

If another session changes or deletes the settings file, Raven Eye cancels the save. Unsaved changes last only until you exit. Restart the program to load the current settings, then reapply any changes you still want. If another session is saving, wait for it to finish before trying again.

Raven Eye preserves a read-only settings file. The `filesystem.settings_path_ready` field in `raven doctor --json` estimates whether the file and its directory allow saving. The check leaves both untouched. If the new private file would lack owner read or write permission, the save fails and the previous settings stay in place. The source ZIP and installer exclude temporary settings files.

In **2 → 31**, the terminal hides API keys as you type. If hidden input is unavailable, the current key remains unchanged. Pressing Enter in an empty field clears the preference. Use **9** to save. Environment variables still take priority.

## Reports and logs

In **1 → 6**, type `export` to select the source, format and destination. To convert a saved Raven Eye JSON report to HTML, run `raven report result.json -f html -o summary.html`. Choose a new output file. Conversion runs offline. The reader accepts `grep`, `head`, `tail`, `watch` and `delete`. Entering the exact confirmation `SIM` moves a file to `.raveneye_trash/`.

To preview, convert or export a report or log, choose a regular file owned by your account without symbolic links or extra hard links. If the source changes during reading, the operation stops. Retry with a stable copy. Text logs can include JSON records. The reader hides malformed JSON fields and masks sensitive values in recognized records.

Use `watch` to follow an active log. The reader reports an error if the file is missing at startup. During rotation it waits for the replacement file. In text logs the reader hides lines with invalid UTF-8. An export stops at the first affected line and reports its number without publishing a partial file.

The trash directory must belong to your account and be accessible only to you. Raven Eye rejects files with multiple hard links and paths containing symbolic links. When moving a file between filesystems, it first verifies that the copy is complete and the original is unchanged.

Choose a new filename when exporting logs to CSV, JSONL or PDF. Raven Eye preserves existing files and restricts access to the new file to its owner. PDFs generated from the menu use the current language, even before you save your settings. Copying an existing PDF preserves its contents.

TXT, HTML, Markdown and PDF headings use the current session language or the saved preference. CSV columns and JSON keys stay consistent across languages. Russian requires a local font with Cyrillic glyphs, such as DejaVu Sans or Noto Sans, in regular and bold. The renderer works offline.

## Local data

The installed app stores `raven_eye_config.json` in `~/.config/raveneye/`, `raveneye.db` and `reports/` in `~/.local/share/raveneye/` and the log in `~/.local/state/raveneye/`. Absolute `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME` values override the corresponding base directories. Source checkouts use the working directory. Saved keys use Base64 encoding without encryption. Prefer [environment variables](docs/api-integrations.md).

When a directory depends on `HOME`, the app requires an absolute path. If the variable is unset, it checks the account’s home directory. An empty or relative value prevents access to paths that depend on it. Check `filesystem.invalid_home` in `raven doctor --json` for this condition.

Use separate paths for settings, the database and the log. Reserve the SQLite suffixes `-wal`, `-shm` and `-journal` and the log backups `.1`, `.2` and `.3`. If `filesystem.storage_paths_conflict` is `true`, correct the paths before writing. A value of `null` means the comparison could not be completed.

Reserve `.env` for environment variables. In `raven doctor --json`, `filesystem.log_files_private` is `false` if the log or any backup allows group or other access. A value of `null` means logging is off, no files exist or the check failed. The diagnostic leaves permissions unchanged. Opening the log restricts access to the account’s files without granting the owner additional permissions.

Rotation uses hard links in the same directory. If the log is replaced or a backup changes during the session, the application reports the error and stops the affected write or rotation. Check the files before restarting. If a second failure prevents recovery, keep any `.raveneye-rotation-*.log` file to recover the history.

To keep using data from an older working directory, set `RAVENEYE_PORTABLE=1` in that directory. Upgrades leave your files in place.

In `raven doctor --json`, `filesystem.database_files_private` is `false` if the database or any companion file grants permissions to the group or other users. It is `null` when there are no files to check or their permissions cannot be verified. Neither the diagnostic nor the integrity check changes permissions. Before opening an older database for writing, RavenEye verifies a private copy and restricts exposed files to their owner (`0600`). It never changes ownership or grants missing permissions.

The SQLite check uses a private temporary copy of the database and WAL. Allow space for both files. The check can fail if the database changes during the copy or needs recovery. Uninstall preserves modified and untracked files. Without an inventory the directory is kept.

Preview removal with `sh installer/uninstall.sh --dry-run`. Remove the user installation with `sh installer/uninstall.sh`.

The preview checks the inventory when present. Removal stops if the inventory is invalid, a control file has extra links, or an existing `raven.home` does not contain exactly one line matching the installation directory. Check the paths and back up your data before trying again.

The uninstaller reads the saved language when Python 3 is available. To override it, use `RAVENEYE_LANG=en sh installer/uninstall.sh --dry-run`. It preserves Git checkouts and directories without a valid installation marker.

[JSONL events](docs/scan-event-log-v1.md#english) · [Upgrade notes](MIGRATION.md#english)
