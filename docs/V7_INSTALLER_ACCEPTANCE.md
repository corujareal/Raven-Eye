# Installer and uninstaller defensive acceptance

Current release acceptance scope: Kali Linux, Debian and Ubuntu first; Arch/EndeavourOS remains in maintenance scope and macOS remains experimental. Android/Termux support is discontinued by maintainer decision. Historical Termux implementation and evidence below are retained for traceability, not active release requirements. This scope update changes documentation only; no runtime behavior or legacy uninstall safeguards are changed.

## Beta classification — 12 December 2026

The maintainer accepts classifying Debian and Ubuntu as not manually validated on the current beta candidate rather than presenting them as certified platforms. Keep both as priority acceptance targets. Prior Kali and EndeavourOS manual results apply to the recorded revisions only; macOS remains experimental. This scope decision does not turn NOT RUN into PASS or waive unresolved defects. No new native installation test is claimed.

## Paths and retention

Current Debian-family browser policy: prefer existing Chromium; otherwise attempt the unprivileged Playwright browser download without `--with-deps`. Missing system libraries are a separate maintainer/user operation; a failed local browser fixture leaves headless optional. Historical APT evidence below is not validation of this revised path.

Current installer policy: no privileged global launcher is created or updated. Existing global files are left untouched; the legacy uninstall path remains separate. Earlier wrapper creation evidence below is historical. This reduces automatic privileged exposure but does not remediate existing global wrappers or certify privileged execution.

- Linux defaults: ~/.local/bin/raven and raven.home; ~/.local/share/raveneye; optional /usr/local/bin/raven and raven.home. Termux: $PREFIX/bin and $PREFIX/share/raveneye, no global sudo wrapper.
- The installer creates temporary archive and dependency lists in TMPDIR, a lock in the library, staging/backup directories in the library and launcher directories, and a private installed-path inventory. Python dependencies and browser artifacts are managed trees; distribution archive roots are allowlisted; configuration, database, runtime logs and known runtime root directories are excluded. Existing runtime data is not enrolled in the inventory.
- A reinstall can replace managed code/dependencies; user settings, reports, databases and logs outside those managed code paths are not replaced. Unexpected paths in managed dependency/browser trees or collisions with untracked staged paths block a modern reinstall. Old installations without inventory cannot establish historic ownership of arbitrary managed files. Back up legacy installations and review custom data before upgrading.
- Uninstall refuses known runtime data, links, special files, unknown root/nested paths and installations without an inventory. It does not silently delete or migrate user data. An old installation or unrecognized __pycache__ content can require manual review before removal; conventional inventoried-source CPython cache artifacts are accepted. The path inventory records names, not content digests: modified installed files with the same names are not distinguished from managed files.
- Rollback attempts restore old source, marker, launcher, browser and vendor trees; if a restoration fails, it retains recovery backups/lock. Global wrapper updates stage both files and restore previous copies on a failed swap. Global setup is optional; its failure does not cancel a completed user install. System package managers/pip may have their own writes, caches and side effects; no transaction covers system packages. --all preflights both destinations but does not provide a cross-filesystem atomic removal.
- Guards are conservative, not a sandbox against hostile concurrent path mutation, mount points, or a user editing the inventory/marker; existing user-owned code executed through a sudo wrapper is not a new trust boundary and is not certified by these tests.

## Historical native Termux acceptance procedure (retired — not a release gate)

Use a disposable Android/Termux instance; do not use a personal installation. Obtain the exact revision and dependencies before testing; do not invoke Raven's interactive or offensive modules. Run the installer with disposable absolute RAVENEYE_BIN_DIR and RAVENEYE_LIB_DIR, and check the default prefix with --dry-run. Use synthetic runtime data and an outside sentinel; record their SHA-256 digests before and after reinstall and refused uninstall. Verify clean uninstall in a separate clean installation, and use a deliberately failing local package/Python stub to test a partial failure without downloading or executing Raven. Preserve the fixture files; do not remove them to force a successful uninstall. Record Android/Termux version, uname, shell and exact commit, results and diagnostics. Linux shell tests with mocked pkg/Python/sudo do not certify Bionic, real Termux packages or Android storage semantics.

Real Linux desktop package installation, real privileged wrapper setup and real credential vault remain separate acceptance gates. Android/Termux is NOT APPLICABLE to V7 release acceptance. The preceding procedure is historical and should not be resumed. The automated suite uses temporary synthetic paths and stubs; no live targets are required.

## Regression found during local EndeavourOS use

The installed launcher used to generate CPython bytecode outside the recorded inventory, blocking ordinary uninstall. The launcher and installer now suppress implicit bytecode writes. The inventory preflight accepts only conventional CPython cache names associated with an existing inventoried Python source under raveneye, raveneye_pkg or _vendor, and retains link/special-file guards. It is a filename/source relationship check, not bytecode authentication; unknown files, even inside caches, still block removal with a specific path. Known runtime subdirectories under installer/ are excluded from source traversal and archives. Running the installer through sudo is refused before mutation; use the ordinary user entrypoint. Existing install/runtime data remain protected; DNS failures still require local network recovery. New regression fixtures use temporary directories and do not certify actual privileged Linux or native Termux.

## Evidence at fe6cf7d

[Regression CI](https://github.com/corujareal/Raven-Eye/actions/runs/47929038568) completed all six jobs successfully on Python 3.11–3.13; 70 installer cases were collected per version and selected/full suites passed. The fixtures explicitly exercise generated caches, unknown/unsafe files, runtime data, failed pip preservation and rollback. Maintainer-provided EndeavourOS output at this revision showed successful uninstall dry-runs both as the ordinary user and through sudo, selecting the same user paths and reporting no mutation. Actual local removal and native Termux/vault acceptance are not established by that output.


## Priority platform matrix (new candidate)

| Platform | Native installer acceptance |
| --- | --- |
| Kali Linux | 11/11 manual user-level checks reported at `be67595`; revalidate changes as applicable |
| Debian | NOT RUN on new candidate |
| Ubuntu | NOT RUN on new candidate; historical CI does not establish native installation |
| EndeavourOS | Historical 17/17 user-level checklist reported at `22aec9a`; revalidate changes as applicable |
| macOS | Experimental; historical native smoke only |
| Android/Termux | NOT APPLICABLE — discontinued |

Use a separate disposable instance per distribution. Retain prior user data, do not bypass inventory guards, and do not execute user-owned code as root. No live-target activity is needed. A new documentation revision does not inherit test approval.

## Maintainer acceptance checkpoint: Kali rolling 2026.3

The maintainer completed the 11-step user-level checklist on x86_64, CPython 3.14.8, exact revision `be67595708d5c406baf8ee16c0334084e8526798`: diagnostic, fresh install, dependencies/Chromium, launcher/Doctor in a private working directory, interface and EN/PT persistence, synthetic SQLite (0600 and symlink rejection), isolated Python parity, optional Rust parity in a separate venv, reinstall with matching synthetic hashes, dependency failure before activation (eight matching SHA-256 digests), and refusal of unknown data followed by clean user uninstall after manual fixture backup.

These results apply only to that revision and test scope. The native extension is not integrated into the default launcher. Real post-activation rollback, native vault fallback and privileged wrapper removal were not established. The installer used Playwright's Ubuntu fallback on Kali and repeated a download; the initial APT invocation updated ten system packages. Isolated vendor imports passed 12/12, while the normal launcher still imported a system OpenSSL module. The follow-up staged dependency probe uses isolated Python for desktop as well as the historical Android path; it does not yet isolate the normal launcher or certify every runtime import. Debian and Ubuntu manual acceptance remains not run. The maintainer accepts deferring separate VM checklists for the merge; this is not a platform certification or release authorization.

## Native platform acceptance record (blank template)

Use one record per exact commit, OS and architecture. All rows start as
**NOT RUN**; a fixture result must not be copied into a native result.
Perform installation tests only in disposable environments with synthetic
data and no production credentials. Review the installer before executing it.
Never share raw configuration, logs, database contents, or credential values.

| Environment field | Value |
| --- | --- |
| Candidate commit SHA | NOT RECORDED |
| OS/distribution and version | NOT RECORDED |
| Architecture and Python version | NOT RECORDED |
| Shell version | NOT RECORDED |
| Backend actually loaded (Python or Rust) | NOT RECORDED |
| Disposable install and data paths | NOT RECORDED (use redacted aliases) |
| Tester and date | NOT RECORDED |

| Acceptance gate | Expected evidence | Result |
| --- | --- | --- |
| Installer dry-run | Intended paths, no writes to sentinel or fixture data | NOT RUN |
| Clean user installation | Successful exit, launcher present, expected version | NOT RUN |
| Local Doctor | Exit status and reviewed, minimized report; distinguish optional from required checks | NOT RUN |
| Python-only local smoke | Successful exit; explicitly identify fallback | NOT RUN |
| Optional Rust local smoke | Wheel builds/imports on this actual platform; native parity passes, or record unavailable | NOT RUN |
| Reinstall with synthetic data | Before/after SHA-256 digests match for retained files and outside sentinel | NOT RUN |
| Uninstall refusal with unknown data | Refusal, named reason, unchanged digests | NOT RUN |
| Clean uninstall on separate fixture | Managed files removed, outside sentinel unchanged | NOT RUN |
| Failed installation rollback | Prior fixture data and managed files remain consistent | NOT RUN |
| Native vault lifecycle (where applicable) | Synthetic credential store/read/remove and unavailable-vault behavior; no secret values in evidence | NOT RUN |
| Privileged wrapper (Linux only, where applicable) | Separate disposable test; real permissions and removal verified | NOT RUN |

Record each gate as PASS, FAIL, BLOCKED, or NOT APPLICABLE with an explanation
and sanitized evidence reference. A blocked or not-run required gate remains
open. Optional Rust unavailability is not proof of native parity. Do not mark
Android acceptance from a Linux ARM runner or desktop acceptance from a
mocked package manager. Do not use personal installations, real credentials,
or live-target features to complete this record.

Compare the completed record against the release draft before proposing a
release. This blank template is documentation, not evidence that any gate
has been executed.

### Reduced Doctor evidence

From the reviewed source checkout, use `python scripts/termux_smoke.py --shareable-json` to obtain the minimized local status summary and record its exit code. This report omits free-form diagnostics and paths; review it before sharing and record exact platform/version details separately using redacted aliases. A null status means unknown, not PASS. A successful exit describes Doctor readiness only and does not establish native installation, vault or Rust acceptance. Do not attach raw diagnostic JSON or unreviewed logs.


### Reduced Doctor failure acceptance

| Acceptance gate | Expected evidence | Result |
| --- | --- | --- |
| Ordinary diagnostic import/probe exception | In an isolated fixture with a synthetic exception marker, reduced mode returns its fixed schema with unknown statuses and exit 1; exception text and traceback absent | NOT RUN |
| Complete local diagnostic | Existing exception behavior retained for local debugging; do not share full output | NOT RUN |

Use only synthetic failure fixtures, not a damaged personal installation.
Reduced mode does not sanitize output already emitted by dependencies or
interpreter-level failures. Review stdout and stderr separately before
sharing any evidence. Never attach raw exception text or private paths.

### Local storage and log recovery acceptance

Use only temporary synthetic data and a separate disposable installation.
These checks complement the installer gates; they do not require running
network-facing modules. Record one result per actual candidate SHA and
platform. All rows remain NOT RUN until executed.

| Acceptance gate | Expected evidence | Result |
| --- | --- | --- |
| Rejected SQLite preference | Previous database preference and accessibility retained; no rejected-path details in the failure message | NOT RUN |
| Failed first SQLite initialization | Candidate connection closed; synthetic file retained; another private local database can be initialized | NOT RUN |
| SQLite data preservation | Synthetic metadata remains readable; integrity check on the successful retry | NOT RUN |
| Rejected log destination | Previously configured private handler and preference retained; synthetic subsequent log entry reaches the original file | NOT RUN |
| Rejected log level reconfiguration | Previous level retained; no false success message | NOT RUN |
| Explicit log disable | Previous file handler closed; no further writes to that file and no implicit stderr fallback for a synthetic logger record | NOT RUN |

Do not attach raw logs, database contents or paths. Use synthetic markers,
sanitized status and redacted aliases. Record the Python and SQLite versions
separately. Do not require byte-for-byte equality of open or migrated SQLite
files: schema updates and sidecars may legitimately change. This recovery
check does not certify rollback of every DDL statement, future disk writes,
or concurrent handler replacement. A successful fixture run is not a native
acceptance result.

### Automated baseline reference

On 2026-12-08, commit [91f98fd](https://github.com/corujareal/Raven-Eye/commit/91f98fd69d906e27e68465674d128530d2880e70) passed all four CI workflows, including [six regression jobs](https://github.com/corujareal/Raven-Eye/actions/runs/48042090751) and [five native portability jobs](https://github.com/corujareal/Raven-Eye/actions/runs/48042090768). The full Python 3.12 suite recorded 1,057 passed, 3 skipped and 9 warnings. Linux aarch64 and macOS x86_64 logs explicitly confirm both Python and Rust smoke modes.

This is a historical automated baseline only. It does not fill any native acceptance row above. Each native record must refer to the actual candidate SHA and environment tested; a later code change requires reassessing affected gates. Keep required gates open until the corresponding sanitized evidence is recorded. See [V7_RELEASE_DRAFT.md](V7_RELEASE_DRAFT.md) for release decisions.


### Subsequent automated baseline — 32b23d6

[Exact tested revision](https://github.com/corujareal/Raven-Eye/commit/32b23d6f6eff9d29417003c427f64e6d3cbf6741): [regression](https://github.com/corujareal/Raven-Eye/actions/runs/48196474404) 6/6 jobs, [full offline Python 3.12](https://github.com/corujareal/Raven-Eye/actions/runs/48196474404/job/147937495802) 1,116 passed, 3 skipped, 9 warnings (38.56 s); [portability](https://github.com/corujareal/Raven-Eye/actions/runs/48196474342) 5/5; [dependency audit](https://github.com/corujareal/Raven-Eye/actions/runs/48196474546) and [secret history audit](https://github.com/corujareal/Raven-Eye/actions/runs/48196474578) succeeded. The three skipped cases require the optional native extension not installed in that offline job. These results do not fill any native acceptance row. This document revision is not the tested SHA.

### Subsequent automated baseline — c7d889c

The exact tested revision is [c7d889c](https://github.com/corujareal/Raven-Eye/commit/c7d889cd46a8b2af90deecb6cc6fff53b8513314). The [full offline Python 3.12 job](https://github.com/corujareal/Raven-Eye/actions/runs/48220085351/job/148017732590) recorded 1,145 passed, 3 skipped and 5 warnings in 35.15 seconds. The PR's [regression](https://github.com/corujareal/Raven-Eye/actions/runs/48220093639), [native portability](https://github.com/corujareal/Raven-Eye/actions/runs/48220093873), [dependency audit](https://github.com/corujareal/Raven-Eye/actions/runs/48220093711) and [secret history audit](https://github.com/corujareal/Raven-Eye/actions/runs/48220093596) workflows passed. The native smoke matrix comprises Ubuntu x86_64/ARM64 and macOS ARM64/Intel. No downloadable artifacts were returned by the portability workflow artifact listing; a build log is not an artifact inspection.

### Recording native acceptance evidence

For each manual gate, record the exact tested SHA, platform, result, observed exit status (when applicable), expected versus observed behavior and a sanitized evidence reference. Record the fixture and outside sentinel as aliases, never absolute personal paths. Use synthetic data only. For retained ordinary fixture files, compare digests before and after the operation; for SQLite, verify logical data preservation and integrity as described above. For vault checks, record only the selected backend and lifecycle outcomes, never stored values. Distinguish application failures from unavailable test infrastructure. A skipped, blocked or unknown required gate is not a pass. Do not copy automated results into the manual matrix.

All native acceptance rows remain NOT RUN at this checkpoint. This documentation revision does not inherit the CI result of the tested revision.


## Native test follow-up — candidate a8c3b3c

Maintainer evidence: EndeavourOS clean install/removal succeeded; Kali legacy
inventory and browser directory permissions require review; Termux stopped
twice during pydantic-core build-dependency preparation, including a retry
with reduced build parallelism. The signal cause is not established by the
available memory snapshot. Do not retry the same candidate or assume DNS.
The Python dependency set and actual Android compatibility remain unverified.

Defensive follow-up: do not invoke staged Playwright Python through sudo/doas;
let its own dependency installer request OS-package privileges. Existing
root-owned files are not automatically chmod/chowned. Removal now checks
directory permissions before deletion and keeps the launcher if recursive
library deletion fails. This is a conservative preflight, not transactional
deletion: ACLs, sticky directories, mounts, concurrent mutation and I/O
errors may still cause partial library removal. A failed pip invocation
reports its observed status instead of attributing every failure to DNS.
Retest with synthetic fixtures and a disposable native account; do not
override inventory checks or change ownership of existing user data.


## Runtime dependency separation and legacy inventory

Normal installation excludes the development dependencies declared in the
Poetry dev group (pytest, pytest-asyncio, coverage, testcontainers). The
runtime dependency set remains unchanged, and the development dependencies
remain declared for source-based CI. This reduces unnecessary installations
but does not demonstrate that pydantic-core builds on Android.

An existing managed tree missing its inventory entries is still rejected.
The message now explicitly advises preservation and a separate disposable
destination or reviewed backup rather than editing the inventory. No
automatic adoption, deletion, permission changes or data migration occurs.
Tests cover the default dependency list, Termux dependency list and
non-destructive refusal of an incomplete legacy inventory.


## Read-only SQLite destination diagnosis

Doctor retains the existing database-parent writability hint and adds
database_path_ready. Overall readiness requires both, along with the prior
checks. The new status checks existing private directory/file policy,
ordinary access, ambiguous paths, symlinks and orphan sidecars without
creating or opening a database. It is an advisory check, not an integrity
test or guarantee against concurrent filesystem changes. The default path
is unchanged; existing data is not moved, deleted or chmodded. A writable
but non-private existing data directory must be reviewed by its owner.
The reduced Doctor JSON schema is now version 2: it adds only the
boolean/null database_path_ready field, with no paths or exception text.
Termux Doctor no longer requires Linux-only uvloop when the Termux
environment is detected, matching the installer selection. Native Android
behavior remains subject to real acceptance testing.


## Historical Termux dependency probe — 7b798d4 (2026-12-10; retired scope)

Maintainer-reported Android ARM64 / CPython 3.14.10 evidence: clean native
pydantic-core 2.50.5 build with Maturin 1.16.0, targeting Python Android API
24 rather than device API 36; wheel installation and validation succeeded.
Pydantic 2.14.4 and pydantic-settings 2.16.4 integration passed. The official
Termux cryptography 51.0.1 package passed a synthetic Fernet round trip.
An experimental virtual environment with system site packages passed pip check
and all 34 runtime import probes, with AsyncSSH DSA deprecation warnings.
These are dependency probes, not a RavenEye install or native Rust engine test.

The actual installer still failed during cryptography build dependency
preparation (status 137), after accepting the locally built pydantic-core
wheel; the active install was not replaced. SIGKILL cause remains unknown.
The installer uses the interpreter API where available and defaults to one
build job for Cargo, Make and CMake on Termux only. Explicit parallelism
settings are respected. Older interpreters without the API probe keep their
existing Android API environment. This does not avoid PEP 517 build isolation,
install the Python Maturin backend or reuse system packages automatically.
Do not retry the same full installation solely because of this change.

Keep the vendor tree self-contained until a separately reviewed approach to
native system packages has validated dependency resolution, provenance,
launcher behavior, inventory, reinstall, uninstall and rollback. Do not copy
an arbitrary system site-packages tree, change package ownership, globally
turn off build isolation, or relabel an incompatible wheel. The disposable
Android installation was BLOCKED at that checkpoint; it is now NOT APPLICABLE to the V7 release scope.


### Isolated Termux dependency validation

The staged runtime import probe on Termux now starts Python with isolated
mode, no site initialization and no bytecode writes, then adds only the
staged vendor directory to its import search path alongside the standard
library. The probe explicitly checks Beautiful Soup, pydantic-core and
cryptography's Fernet import as well as the existing runtime list. An empty
or incomplete candidate must fail before the active source and vendor swap,
even when the caller has an ambient PYTHONPATH. Desktop import behavior and
launcher behavior are unchanged. This is a staged import check, not a full
transitive metadata audit or a guarantee of hermetic execution at runtime.
It does not resolve the native build failure or enable system-package reuse.


## Termux discontinuation — 2026-12-11

Historical maintainer evidence: a subsequent native Cryptography 51.0.1 wheel build succeeded for CPython 3.14 ABI3, Android API 24 ARM64 in 4m04s. Isolated wheel import and complete installation were not demonstrated. Do not resume Android build or acceptance work as a release requirement. Keep legacy user-data protection and diagnostics intact until a separately reviewed retirement/migration plan is implemented. No automatic deletion of previous installations or test artifacts.
