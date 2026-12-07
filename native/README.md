# Optional Rust backend (v7 groundwork)

This is an experimental, local-only PyO3 extension for terminal text sanitization.
The existing Python implementation remains the default fallback. No network
operation, scanner or crawler is implemented by the native extension.

To experiment in an isolated development virtual environment with Rust and
Maturin installed:

    maturin develop --manifest-path native/Cargo.toml
    python -m pytest tests/core/test_v7_local_data.py

No installer or end-user dependency on Cargo is introduced. Before shipping
native wheels, pin and audit dependencies, generate the Cargo lockfile, verify
platform support (including Termux), and benchmark against the Python fallback.
No speedup is claimed until measured.


## Repeatable local benchmark

After installing a release-mode wheel, run from the repository root:

    python -m scripts.benchmark_terminal

The script compares the Python reference and the public hybrid wrapper on
synthetic short ASCII, 4 Ki-character mixed Unicode and 256 Ki-character
mixed Unicode workloads. It checks equality first, alternates measurement
order, and reports five raw samples plus medians, speedup and environment
metadata as JSON. GitHub Actions records the output after building the
native wheel. Timing is informational rather than a fixed pass/fail
threshold because shared CI runners vary. No whole-program, crawler or
network performance inference is justified by this microbenchmark.
