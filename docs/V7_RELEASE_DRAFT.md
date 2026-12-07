# Raven Eye 7.0.0 — draft release notes (unpublished)

**See Beyond the Surface.** Existing ASCII illustrations retained.

## Proposed changes
- Optional Rust/PyO3 terminal sanitizer with Python fallback; Unicode parity and synthetic microbenchmark.
- Retire dedicated legacy scanner and modular scan pipeline/CLI; historical reports remain readable. Remaining scanner helpers not fully removed.
- Harden local JSON/YAML handling, secret handling, log viewing, report export and CLI cancellation/error paths.
- Private staged export files, PDF signature checks, CSV formula neutralization and safer installer/uninstaller paths.
- Protect known runtime data from accidental uninstall; retain existing data rather than automatically deleting or moving it.
- Serialize evidence-column migration and expand local regression coverage.

## Release gates — not ready
- Selected and full-suite CI must execute on the current head; classify all failures/skips, including external-service-dependent tests.
- Native parity and fallback must pass; record benchmark medians per workload and environment without whole-program extrapolation.
- Resolve and audit Python and Rust dependencies, including a reproducible Cargo.lock; confirm current secret-history audit.
- Review remaining credential storage/retention, all log/report writers and migration rollback/backup; verify actual Linux/Termux and supported platforms.
- Confirm removal/compatibility boundaries, preserve ASCII art and motto, and review version metadata before a separate release decision.

No publication, merge or version bump authorized by this draft. No external target testing performed.
