# Local credentials and data retention (v7 draft)

## Credentials

The six API keys (Shodan, VirusTotal, Google CSE, Censys, Netlas, LeakIX) are resolved from exported environment variables first, explicitly entered session values second, and a native system credential vault third. The Google CSE engine ID and Censys organization ID are identifiers, not API secrets, and remain settings. Existing private regular single-link .env files may be read without override; RavenEye never creates or modifies them. Prefer environment injection from a trusted secret manager rather than a plaintext .env. Environment values may be inherited by child processes and are not an encrypted vault.

The menu uses hidden input; an explicit entry immediately tries the native vault via Python keyring. Linux Secret Service/KWallet, macOS Keychain and Windows Credential Locker are the only selected backend families; unavailable/locked/failing backends never fall back to a file. Without a vault, values remain in session memory, and a failed store or removal is reported as unconfirmed (the backend could have partially succeeded). An empty entry clears the session and requests deletion from the available vault; it does not unset external environment variables. Vault entries use service RavenEye and provider name. Remove or inspect entries via the operating system's credential manager, or revoke/rotate the key at its provider. No zeroization guarantee for Python memory.

## Manual migration from Base64/plaintext JSON

Old raven_eye_config.json containing any recognized nonempty credential is preserved byte for byte; the old keys are not automatically used or copied to the vault, and saving settings is blocked. Do not send the file or its contents to anyone. With RavenEye closed, move the original to a private, owner-only directory you control (preserve it as a backup); create a separate cleaned configuration containing only non-secret settings, or start with defaults. Re-enter or rotate keys through the menu or provide environment variables. Verify integrations separately under authorization. Delete the old backup yourself only after checking that it is no longer needed, and revoke old keys if exposure is suspected. The application does not migrate, overwrite or delete the original automatically. Unknown custom fields are not an audited secret schema; remove secrets from them manually too.

## Retention and deletion

- Reports and PDF copies: retained until the user removes them; PDF index keeps up to 200 entries but older PDF files are not deleted by the index.
- SQLite data: retained until the user removes the database and associated journal/WAL/SHM files after closing the application and backing up needed history.
- Logs: existing rotation policy of 5 MiB and three backups applies to the legacy logger; other logs may grow until manually removed.
- Trash: explicit SIM moves regular owned single-link files into .raveneye_trash (or selected trash directory). Unique names preserve files; no automatic purge. Restore by manually moving a selected file back, or permanently remove the selected item using the file manager after checking its name.
- Config and vault: retained until explicitly replaced or removed by the user; no automatic deletion of legacy data.

Dedicated trash, report roots/PDF publication and database directories are created privately and checked before use. On POSIX existing directories must be owned by the effective user with mode 0700; no silent chmod of existing directories. Symlinks/non-directory components and unsafe writable ancestors are refused. Review ownership and permissions yourself (e.g. inspect with ls -ld) and choose a trusted private real directory before retrying. Do not run with elevated privileges merely to bypass this check. Ordinary explicitly selected export/log files still rely on their private file guards and trusted parent directories; other runtime/cache directories need separate review. Checks assume no concurrent hostile path mutation, not a filesystem sandbox. Existing files are not retroactively made private or scrubbed by this change. Windows ACLs and real native vaults are not certified by Linux mock tests.

This draft adds no automatic retention expiry or purge; existing log rotation remains unchanged. Manual deletion is not guaranteed secure erasure on SSDs/backups.
