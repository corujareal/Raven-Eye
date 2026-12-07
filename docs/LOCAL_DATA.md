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


## SQLite and local cache inventory (v7)

All file-backed SQLite entrypoints inspected at the base revision: legacy
raveneye_pkg/database.py (default data/raveneye.db); modular
database/repository.py (default raveneye.db), database/async_repository.py
(stdlib and aiosqlite), database/db.py (both drivers), database/migrator.py
(explicit path), and the crawler's temporary SQLite spool. Each open now
validates a private parent directory and regular single-link files, including
existing -wal, -shm and -journal. POSIX requires effective-user ownership and
mode 0600; existing files are never chmodded. A new database is exclusively
created with mode 0600 before SQLite opens it. Orphan sidecars block creation.
The legacy open connection cannot silently switch paths; close it first.
No filesystem guard eliminates all same-user races. SQLite controls journal
recovery and transaction lifetimes; do not atomically replace a live DB.

Disk retention inventory:
- fingerprint_cache: fingerprints, product/version, JSON payload, timestamp.
- cve_cache: cache key, product/version, JSON payload, timestamp.
- exploitdb_cache: cache key, JSON payload, timestamp.
- scan_cache: cache key, JSON payload, expiry. Existing expiry-on-read logic
  unchanged; do not assume TTL is secure erasure.
- SQLite scan/finding history and evidence: persistent operational records,
  not disposable caches. JSON payloads can contain sensitive local data;
  the storage layer does not guarantee field-level redaction.
- Temporary frontier: canonical URLs and overflow queue metadata in SQLite
  inside a private per-instance temp directory. Existing close-time removal
  of the spool remains; the empty directory is then removed. A crash may
  leave files behind. No discovery, scheduling or deduplication changes.
- Materialized bundled wordlists: local copies of bundled lists under the
  configured wordlist root (RAVENEYE_DATA_DIR, XDG_DATA_HOME, or the default
  user-data location); now use private directory/file checks and atomic
  writes. Imported user wordlists/manifest are separate persistent assets,
  not disposable caches; their storage audit remains separate.
- DNS LRU and content deduplication indexes are in memory. Browser binaries
  installed by dependencies and authenticated progress checkpoints are
  separate dependency/runtime assets, not the four database caches.
  No checkpoint, browser or attack behavior changed.

Manual removal: stop RavenEye and ensure all connections are closed. Back
up the database with its consistent recovery state before any deletion.
Use a trusted local SQLite administration tool to remove only chosen cache
table rows if preserving history. Do not separately delete a WAL/journal
from a live or uncleanly shut-down database; it may hold committed data.
If the entire database and history are unwanted, remove its reviewed file
set manually after backup and clean closure. Review stale
raveneye-frontier-* temporary directories only after confirming that no
instance is using them. Materialized builtin copies can be removed manually
after closing the application; do not delete imported lists or manifests by
mistake. Existing permissions need explicit owner review; no automatic
chmod, migration, move, or purge of preexisting data was added.
Windows ACLs, macOS/Termux behavior and hostile concurrent path changes
remain unverified. No real vault integration is part of this pass.


## Local maintenance disclosure review

At baseline 749e1ed, selected/full CI was green; existing tests cover
known API keys, JSON/URL query redaction, JS secret omission in primary
reports/events, private output permissions, and rotating logger metadata
and exception omission. The legacy pager bypassed sanitized lines by
opening the original file, maintenance menu exceptions included raw
exception strings, proxy/SearXNG settings displayed raw URL values, the
release-audit writer used unsanitized historical findings, and migration
errors exposed SQLite error text. The source rollback directory was
created with the caller's default umask while copying old files unchanged.

The pager now receives only sanitized text (and LESSSECURE=1); local
maintenance errors use operation/type rather than exception content;
proxy and SearXNG menu values are masked. Historical release audit uses
the existing report sanitizer; structured redaction recognizes common
camelCase aliases and contextual JS secret values in older JSON/JSONL.
Migration errors omit the underlying exception in the rendered traceback.
Installer source rollback directory is created with mode 0700, preserving
old file content and permissions within it. No automatic backup
redaction/deletion or migration of real credentials.

Residual limitations: old files and backups intentionally retain their
contents; do not share them. Raw PDF-to-PDF copy preserves source bytes,
not a sanitized export. Historical proxy/SearXNG settings may contain credentials; see the
persistence-only policy below. Free text, multiline
unlabeled records, credentials in arbitrary URL paths, unknown custom
fields, and secrets in file names are not reliably identified. Separate
Nmap/search-specific report text, direct PDF renderer exceptions, external
tool output and other runtime sinks are not fully field-audited here.
Existing vendor/browser backup directories inherit their old permissions;
source backups now have a private enclosing directory, not encryption.
No real vault, privileged Linux installation or native Termux test in
this pass. The tests use synthetic values and temporary files.


## Proxy and SearXNG URL persistence

The shared legacy save_config writer handles menu configuration, API-menu
save, and exit-time saves; CLI proxy overrides also pass through this
writer if saved. The modular RavenConfig loader has no writer for these
fields. No connection code changed.

Only empty values or explicit absolute URLs with supported schemes,
valid authority and port, no userinfo, and no known authentication query
fields may be written. Benign named query parameters and ordinary paths
are preserved verbatim. Percent-encoded query names are decoded before
classification; ambiguous encoding, whitespace, malformed authority,
fragments, semicolon query separators and malformed query fields are
refused, not silently rewritten. ASCII host syntax is required; use
Punycode for international domain names. URLs with an ambiguous or
unsupported format must be corrected manually before saving.

If the existing JSON contains an unsafe URL, loading warns without
printing it and the entire original file is protected from overwrite,
even when the proposed new settings are safe. Existing runtime loading
behavior is unchanged. To migrate, close RavenEye, keep any backup in
a private directory, use a trusted local editor to remove userinfo and
authentication parameters from the two settings (or replace them with
empty/credential-free URLs), and reopen. Rotate exposed credentials if
necessary and remove old backups manually when no longer needed. No
automatic stripping, migration, deletion, or new network mode.

This is not generic secret discovery: credentials embedded in ordinary
path segments, benign-looking parameter values or unknown field names
cannot reliably be recognized. Never put secrets in those locations.
No real credentials or network connections are used in these tests.
