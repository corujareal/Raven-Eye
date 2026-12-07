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
