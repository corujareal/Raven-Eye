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
