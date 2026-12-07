# Raven Eye 7.0.0 — See Beyond the Surface

Status: draft foundation. This branch is not a completed release.

## Changes in this patch
- Preserve existing ASCII art and replace the old motto in inspected branding surfaces.
- Save the local JSON configuration atomically with private temporary-file permissions; reject duplicate keys, non-finite constants, and non-object roots.
- Correct pretty-printed JSON document conversion and guard JSONL category exports against non-object records.
- Add optional local Rust terminal-control sanitization with Python fallback and offline regression fixtures.
- Reject ambiguous installer/uninstaller directory spellings before filesystem mutations.

## Release gates
- Run offline Python regression tests and compile/test the native extension.
- Review installer and uninstaller across supported environments; preserve rollback and user files.
- Finish dependency and source inventory review, including references to the retired vulnerability scanner.
- Validate scope enforcement and error handling; do not silently turn search results into active targets.
- Verify report compatibility and explicitly distinguish incomplete or invalid data from valid empty results.
- Review and remove obsolete scanner entrypoints and dependencies without breaking legacy report reading.
- Keep the existing public version until release gates pass. No performance or false-positive/negative guarantees.

## Second review pass

- Source review scope: local configuration, logging/redaction, JSON/JSONL export, native text processing and CI. No live third-party tests.
- Prior commit 2b4060a: GitHub Actions confirmed 53 passed/1 skipped on Python 3.11 before native installation; 12 passed after compiling and installing the native wheel. Dependency and secret-history workflows succeeded.
- Reject duplicate keys, overflow and non-finite values in structured inputs. An explicit missing modular config now fails instead of silently using defaults. Invalid report exports fail before writing output; category exports warn when records are skipped. This intentionally rejects mislabeled plain text files with .json/.jsonl suffixes.
- Strip URL userinfo, query values and fragments from logs; parse structured messages before text redaction.
- CI matrix covers Python 3.11–3.13, syntax checks, selected offline regressions and Rust wheel build/import. This is not yet a full suite or cross-platform certification.
- Scanner removal, CLI overhaul, network-module review and performance benchmarks remain open. No version release or universal reliability claim.

## Third review pass — retire legacy scanner entrypoints

Prior head 59fee06 passed 72 Python tests and 28 native-installed tests on each of Python 3.11, 3.12 and 3.13 (one native-only skip per pre-install run). Dependency and secret-history audits also passed.

This patch removes the standalone legacy scanner menu option and the NUKE/C4 scanner variants, rejects retired CLI modes before configuration initialization, removes the crawler's legacy scanner integration (including its additional Nmap call), and retains the original ASCII art. The legacy runner is a compatibility tombstone. Historical report fields and the scanner implementation files remain for now; modular passive scanner commands and internal APIs have not yet been retired. No new or enhanced network capability is introduced. Existing full suite expectations and docs must be reconciled before release. New offline regression fixtures are included in CI; results for this head must be checked before merging.

## Fourth review pass — modular scanner entrypoints

Previous head 8d066b5: logs showed 78 passed/1 skipped before native install and 28 passed after installation in each Python 3.11–3.13 environment. Dependency and secret-history audits succeeded; regression workflow was still in progress at the time of the initial check.

This change retires modular Click scan/inspect/full-scan entrypoints and the scanner-dependent full/full-scan argparse paths and orchestrator methods. Commands return explicit failure rather than a successful empty vulnerability report. Compatibility help/options and historical report parsers remain. Offline tests verify no config initialization, network orchestration or output creation via retired routes. Existing crawler code is not enhanced. Internal scanner implementation and shared evidence helpers remain in source; further dependency mapping and full-suite reconciliation are outstanding. New CI results must be checked before release.

## Fifth review pass — physical removal of legacy scanner

Previous head ad4a482: all three workflows succeeded. Each Python 3.11–3.13 environment passed 88 selected tests with one native-only skip and four warnings; 28 passed after building/installing the native wheel.

The legacy implementation `raveneye_pkg/vuln_scanner.py` is deleted, along with two test files dedicated exclusively to its removed internals (legacy scanner safety and CSRF form classification). Three legacy-specific tests in the mixed core test file are removed; unrelated database, network, release, and menu tests remain and enter the CI selection. The old scanner authorization tests are replaced by retirement assertions and direct shared scope-file tests. A new import absence test protects the deletion. Original scanner tests remain accessible in Git history, and no existing modular scanner safety tests are disabled. The README and installer message are updated to avoid advertising retired commands. The modular scanner package still exists, including shared evidence functions used by reports; no claim of complete removal. CI and full-suite reconciliation are still pending for this head. ASCII assets unchanged.

## Sixth review pass — correct regression failures and remove scanner pipeline

Head ba85bd1 failed on all three Python environments with 116 passed, 2 failed, 1 skipped per environment; native compilation was not reached. Both failures were test expectations: an outdated installer message and an autouse SQLite fixture that pre-created files in the menu test directory. Fix the assertion and isolate the menu's working directory; do not skip these tests. Dependency and secret-history audits succeeded.

Delete the modular scanner pipeline implementation, preserve repository persistence, scope guard, direct SSRF rejection and historical report tests, and replace pipeline-specific tests with an absence/import regression. No network request is made by the direct private-destination rejection test. Older scanner-only tests remain accessible in Git history. Shared evidence/formatting and other modular components remain in place; full removal and full-suite verification are not claimed. New tests are pending CI; no release or merge.

## Seventh review pass — historical report compatibility

Prior head 999ddd8 passed all workflows: 133 selected Python tests (1 native-only skip, 4 warnings) and 28 native-installed tests per environment, on Python 3.11–3.13.

Source review confirmed duplicated TXT/HTML historical findings blocks. Remove the identical rendering blocks, not underlying records. Malformed legacy finding lists now retain valid entries and produce an explicit incomplete-report warning in TXT/HTML. Escape HTML target, endpoint, subdomain and severity text, and add a restrictive CSP as defense in depth; this is not a comprehensive HTML escaping audit. Add fixture tests for these cases and a full-suite collection gate; collecting tests is not executing them. Modular scanner helpers still remain. No network operations enhanced or live targets tested. Latest CI and full-suite execution remain release gates.

## Eighth review pass — private atomic exports

Previous head 3a6522c passed all workflows, including full-suite collection and 136 selected Python tests (1 skip, 4 warnings) plus 28 native-installed tests per Python 3.11–3.13 environment. This is not full-suite execution.

Source review confirmed direct writes to selected export paths and PDF convenience copies before successful rendering/validation. Stage CSV, JSONL, generated PDFs, PDF copies and the convenience index in private sibling files; replace the destination only on success. Reject direct symbolic-link destinations and input/output aliases. Validate PDF signatures before replacement (not complete PDF structure validation). JSONL output is written row-wise instead of assembling the complete serialized output string; rows are still held in memory. Individual convenience files are atomic, not an all-files transaction. These protections assume a trusted destination directory, not a filesystem sandbox. Existing PDF publication remains a local convenience feature. Added offline tests for failure preservation, permissions, source aliases and symbolic links. New CI pending, no live target testing or release.


## Ninth review pass — installer/uninstaller local data safety

Head 5e856ab passed all workflows, with 150 selected tests (1 skip, 4 warnings) and 28 native-installed tests per Python 3.11–3.13 environment.

Source review identified three issues: the archive did not exclude .git, only final destination symlinks were checked, and recursive uninstall could erase known runtime data inside the install tree or remove a directory with an installer lock. Both archive branches now exclude .git. Install/uninstall reject symlink components in destination paths, and user uninstall blocks if recognized runtime paths or an installation lock are present. User data is not automatically moved or deleted. Existing users with symlinked home paths must specify a real absolute path; this conservative compatibility change is intentional. The checks do not protect against concurrent hostile directory mutations, or guarantee recognition of arbitrary files stored under arbitrary names or nested in code directories. New offline regression fixtures are included in existing CI selection. No changes to network features, ASCII art or released version. Latest tests pending.


## Tenth review pass — local log viewer and cancellation

Head 55c4a3e: all three matrix jobs completed successfully, each with 160 selected Python tests (1 skip, 4 warnings) and 28 native-installed tests. Dependency and secret-history audits succeeded.

The prior live log viewer decoded and displayed incomplete records, which could bypass structured secret redaction, and read the complete unread file into memory. Read bounded binary chunks, buffer only complete newline-terminated records up to 1 MiB, omit oversized/invalid UTF-8 or malformed structured records, and discard incomplete buffered data when rotation or observed truncation occurs. Reject nonregular files using a nonblocking open and descriptor check. Plain text still uses heuristic redaction, not a guarantee of zero secrets. Rotation detection cannot detect every truncate-and-regrow race between polls. The interactive entrypoint exits on EOF without automatically saving pending config, and Ctrl-C at the process boundary exits 130. Add local fixtures and expand CI coverage. No scanning behavior, ASCII assets or release version changed. New CI pending; full suite execution remains outstanding.

## Eleventh review pass — local CLI error handling and bootstrap regression

Head eb62ae0 failed the selected test suite in every Python 3.11–3.13 environment: 173 passed, 1 failed, 1 skipped, 4 warnings. The failing EOF fixture imported the entrypoint while the test Colorama stub had no module spec. Restrict command-specific bootstrap help/doctor handling to direct execution and avoid unnecessary dependency probing. Preserve the existing EOF regression and set argv before import. Dependency and secret-history audits succeeded; native compilation was not reached.

Add explicit nonzero errors for expected local log read, export and deletion failures rather than printing raw exception details. Modular log-watch interruption returns 130, and displayed modular output paths disable Rich markup and strip terminal control characters. Add offline CLI error/cancellation fixtures. No network behavior, ASCII assets or release version changed. New tests are pending; full-suite execution and other release gates remain outstanding.


## Twelfth review pass — measurable hybrid validation

Head 1b808c6 passed all three workflows. Each Python 3.11–3.13 environment passed 183 selected tests (1 skip, 4 warnings), and 28 native-installed tests. Colorama bootstrap regression is resolved in that matrix.

Add an offline microbenchmark comparing Python reference and public hybrid terminal-sanitization wrapper after native release-wheel installation. It checks output equality before measuring short ASCII and two mixed Unicode input sizes, alternates timing order and records medians, raw samples and runtime environment. Add exhaustive Unicode scalar parity and explicit native-installed surrogate fallback regression tests. Expand selected CI with local database, report and mocked browser runtime fixtures. Benchmark results are not yet available for this commit; no whole-application speedup claim, complete suite execution or platform certification. No network scanning behavior changed or external targets tested. Full-suite isolation, remaining scanner dependency cleanup and release gates are outstanding.


## Consolidated defensive review — source fixes and isolated validation

Reviewed head 2ccc63a: dependency audit and secret-history audit ended with startup_failure (runs 47900430171 and 47900296217, no jobs); no security-regression run was returned. Previous head 1b808c6 passed 183 selected and 28 native-installed tests per Python 3.11–3.13 environment. Local clone unavailable because GitHub DNS resolution failed. No benchmark medians or full-suite results can be attributed to 2ccc63a.

Source-backed findings: active environment-only API keys could be copied into saved JSON from state globals; the shared local logger could broadcast records to multiple paths and used default file permissions; YAML allowed duplicate mapping keys and falsey nonmapping roots; evidence-column migration lacked explicit transaction; CSV exported formula-like text unescaped. Changes restrict saved credentials to the passed config, isolate logger destinations, require single-link regular log files and private POSIX permissions, extend heuristic redaction, reject ambiguous YAML and nonfinite configuration values, transact evidence-column additions, neutralize formula-like CSV cells. Added synthetic regressions. Base64 remains obfuscation, not encryption; existing saved keys are not automatically deleted or rotated. Other log writers and report formats are not comprehensively audited; CSV neutralization is viewer-dependent. Migrations of initial schemas, concurrent hostile filesystem changes, arbitrary nested user data and full dependency lock/audit remain release gates.

Selected, collection, native-parity and benchmark CI steps now use a fresh tracked-source copy, clean HOME/environment, a Linux network namespace with only loopback, dropped privileges and no fallback to non-isolated execution. Separate full-suite matrix reports its own status; external service or Docker-dependent cases may fail and must be classified rather than hidden. Dependency installation is separate from test execution. No real credentials, external target tests or network capability changes. CI must actually run before asserting any new result. PR stays draft, no merge/release/version bump.


## CI recovery — 098d576 evidence and compatibility test corrections

Run 47902779506 (pull_request, 098d576) executed six jobs successfully through setup; the earlier startup_failure run 47901077587 remains historical, and its root cause is not available. No permission change or check suppression was made. Both dependency audit 47902779171 and secret-history audit 47902779079 passed on 098d576. Each Python 3.11–3.13 regression job passed 217 tests, 3 native-only skips, 4 warnings, then 31 passed after native installation. Each full offline job reported 459 passed, 3 failed, 3 native-only skips, 9 warnings. All 13 maintenance cases passed. The network namespace wrapper completed on runners; this is not a full filesystem sandbox.

The 3 full-suite failures were stale assertions: menu text compared without accounting for SGR colors, scanner integration expected despite explicit retirement, and a root-mode source marker still included a retired choice. Normalize SGR only in the text assertion; replace obsolete source-string assertions with local behavior tests for scanner retirement and rejected old/unprivileged choices. No application or offensive module changes. No tests removed or skipped. The new revision requires independent CI validation.

Native benchmark (microseconds per call, Python / hybrid; Linux x86_64 hosted runners, five samples):

| Python | ASCII | 4096 chars | 262144 chars |
|---|---|---|---|
| 3.11.18 | 5.340 / 0.216 | 487.100 / 13.936 | 26725.878 / 627.979 |
| 3.12.16 | 5.334 / 0.220 | 515.539 / 16.747 | 26956.596 / 703.601 |
| 3.13.18 | 8.383 / 0.300 | 787.474 / 18.129 | 42075.783 / 740.019 |

Exhaustive Unicode scalar parity and native-installed surrogate fallback passed. Microbenchmark speedups 24.296–56.858x apply only to terminal sanitization, not whole-tool performance. Remaining release gates: current-head full suite and audits, native dependency lock/audit, platform installation validation, residual data/security review. Keep PR draft; no merge or release.

Follow-up: retain the original privilege-order test name with an explicit mocked event-order check. A simulated privileged choice checks effective UID before target/consent; the unprivileged mode does not request that check. Both choices deny consent, with enumeration and execution replaced by fail-fast mocks and no files written. The separate rejected-choice fixture remains. No sudo, real target, application code or workflow changes. CI results for this revision must be confirmed independently.


## Legacy export and rotating log hardening

Baseline dac9e6b: run 47904808695 passed all six jobs. Full suite 463 passed/3 native-only skips/9 warnings per Python 3.11–3.13 environment; selected 217 passed/3 skips, native 31 passed per environment. These are baseline results, not results for this change.

Inventory in raveneye_pkg/reports.py: save_report (TXT), save_report_json, save_report_html, save_report_markdown, save_report_csv, save_wordlist, save_endpoints, save_dorks_file, save_nmap_file, save_release_audit, save_scan_events (JSONL). Route writes through existing private_output without changing serialization. Reject final symlink, hard-linked and nonregular destinations before staging and again before replacing; keep previous file on failure. Existing PDF paths continue using the same helper. Existing legacy best-effort writers report failures without raw exception text. The caller must choose a trusted parent directory; this is not race-proof against hostile concurrent directory mutations or an all-files transaction.

Legacy logger now uses PrivateRotatingFileHandler: same five-MiB/three-backup rotation and timestamp/level/message format; private 0600 POSIX descriptor creation, single-link regular-file checks, NOFOLLOW/NONBLOCK where available, preflight backup chain before rotation, existing file permissions tightened, no root propagation, previous handlers closed. Only timestamp, level and sanitized message persist; arbitrary extra metadata, exception detail and stack text are omitted. Formatting/IO diagnostics do not echo raw arguments. Structured arguments are redacted before interpolation. Heuristics cannot identify arbitrary unlabeled secrets, novel encodings, credentials embedded in URL paths or unknown field names; do not log secrets at source. Old file contents are not retroactively sanitized. One process and trusted directory required; not cross-process rotation locking or Windows ACL certification. New local fixture coverage selected and full offline CI pending. No attack-module changes or release.

## Credential and retention pass

Baseline 9b794f6 passed 532 full-suite tests (3 native-only skips) per Python 3.11–3.13 environment. Replace new Base64 persistence with native keyring selection and explicit session fallback; existing credential-bearing JSON is preserved and blocks saves until manual migration. Existing private .env is read-only. Add directory ownership/mode/link checks for trash, report roots/PDF and SQLite parent directories. Document retention and manual removal in docs/LOCAL_DATA.md. Native vault tests are synthetic; no real backend or Windows ACL validation. Current CI pending; no offensive functionality or version change.

Follow-up to fdcfef4: run 47908508660 selected suites each 315 passed/2 failed/3 skipped; full suites each 548 passed/3 failed/3 skipped. All failures were dependency inventory consistency assertions for the new keyring dependency (installer manifest and doctor mapping). Native step did not run. Added matching installer requirement and smoke import, doctor mapping and README credential policy; retained all existing assertions. The live state alias also honors exported environment precedence. New CI must be confirmed at the new SHA.


## SQLite and cache storage pass

Baseline 81adaa3: all six jobs passed (551 full, 317 selected, 31 native
tests per Python 3.11–3.13 environment; native-only skips before installation).
Map six SQLite modules and guard all connection sites through private
path preparation, including all three sidecars, exclusive private file
creation and refusal of orphan sidecars. Do not chmod existing databases
or replace live databases. Keep legacy connection path explicit. Temporary
frontier storage uses a private instance directory without changing
crawler logic. Bundled wordlist materialization uses shared private
directory and atomic output guards; user-imported assets/checkpoints
remain separately scoped. See docs/LOCAL_DATA.md for cache inventory,
retention and manual cleanup. Synthetic storage regressions added to
selected and full isolated CI. New results pending. No new automatic
purge or offensive feature changes.

## Native dependency lock and audit

Baseline ba650e8 generated a fresh 20-dependency resolution in each native
build. Bootstrap commit 4752760 generated the actual standalone native
Cargo.lock with Cargo 1.100.1 in [run 47911383900](https://github.com/corujareal/Raven-Eye/actions/runs/47911383900/job/146949468042)
on 2026-12-07 UTC. SHA256 reported by generator:
3e403002c8fff5dc81babaddb57951292565e75d6146fd449eef09619455cf91.
One direct dependency (PyO3 0.23.5), 19 transitive dependencies from crates.io;
no new runtime features or Rust source changes. The lockfile uses registry
checksums; CI enforces locked resolution, offline compilation after fetching,
and an unchanged tracked lockfile. Maturin 1.16.0 and cargo-audit 0.22.2 pinned.
Rust audit fails on vulnerabilities or warnings; no advisory exemptions.
Temporary generation workflow removed after extracting its output. Native
target build artifacts excluded from local source archives and installer
copy; Cargo.lock remains included. Audit/build results pending at this
revision. No byte-for-byte reproducibility or platform certification claimed.


### RustSec findings and narrow remediation

Actual audit at 8c5c256 on 2026-12-07 20:30:13 UTC using cargo-audit
0.22.2 loaded 1627 advisories and scanned 21 entries, failing with
RUSTSEC-2026-0177 (PyO3 closure Sync bound; fixed >=0.29.0) and
RUSTSEC-2025-0020 (PyString conversion buffer overflow; fixed >=0.24.1).
Evidence: https://github.com/corujareal/Raven-Eye/actions/runs/47911676134/job/146950524145.
The sanitizer does not directly invoke these named APIs; reachability
is not established, but the dependency gate remains mandatory.
Updated only PyO3's manifest requirement from 0.23 to 0.29.
The temporary resolver job reported 0.29.3, despite the command requesting
--precise 0.29.0; retain the actual emitted lock rather than claiming
0.29.0 or manually fabricating the resolution. Verify it independently
through cargo fetch/build --locked and RustSec audit.
Resolver: https://github.com/corujareal/Raven-Eye/actions/runs/47912315061/job/146952807824.
New lock: 14 external crates (1 direct, 13 transitive), 6 fewer than the
previous lock. SHA256: edacb10eef482b537af18d424b2e4e26b8d75f2be499eb6ccde39b591e8cfdbd.
No advisory ignores, no Rust sanitizer source change. Fresh CI pending;
do not infer a successful audit or build from the previous revision.
