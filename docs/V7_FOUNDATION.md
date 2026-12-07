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
