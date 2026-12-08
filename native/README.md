# Optional Rust backend (v7 groundwork)

This is an experimental, local-only PyO3 extension for terminal text sanitization.
The existing Python implementation remains the default fallback. No network
operation, scanner or crawler is implemented by the native extension.

To experiment in an isolated development virtual environment with Rust and
Maturin installed:

    maturin develop --manifest-path native/Cargo.toml --locked
    python -m pytest tests/core/test_v7_local_data.py

No installer or end-user dependency on Cargo is introduced. This standalone
crate has its own committed native/Cargo.lock (no parent workspace).
Build wheels explicitly with the lockfile:
    
    cargo fetch --locked --manifest-path native/Cargo.toml
    maturin build --manifest-path native/Cargo.toml --locked --offline --release
    cargo audit --file native/Cargo.lock --deny warnings

CI pins Maturin 1.16.0, fetches the locked crates before building offline in
fresh Cargo cache/target directories, checks the lockfile is unchanged, and
audits the entire lockfile with pinned cargo-audit 0.22.2 (no ignored advisories).
The Poetry Python wheel remains Python-only. Updating dependencies is an
explicit maintenance operation; review the lockfile diff and rerun audit,
build and parity tests. Locked dependency versions are not proof of
byte-for-byte reproducible binaries. Platform validation including Termux
remains separate.


## Repeatable local benchmark

After installing a release-mode wheel, run from the repository root:

    python -m scripts.benchmark_terminal

The script compares the Python reference and the public hybrid wrapper on
eight synthetic workloads: the original short ASCII and mixed Unicode
(4 Ki and 256 Ki characters), plus clean ASCII (4 Ki and 256 Ki), dirty ASCII
(4 Ki), clean Unicode (4 Ki), and dense control characters (4 Ki). It checks equality first, alternates measurement
order, and reports five raw samples plus medians, speedup and environment
metadata as JSON. GitHub Actions records the output after building the
native wheel. Timing is informational rather than a fixed pass/fail
threshold because shared CI runners vary. No whole-program, crawler or
network performance inference is justified by this microbenchmark.
