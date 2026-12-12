<div align="center">

## Select your language // Selecione seu idioma

[![English](../assets/readme-lang/en.svg)](README.EN.md) [![Português](../assets/readme-lang/pt.svg)](README.PT-BR.md)

<img src="../assets/nightwatch-raven.svg" width="880" alt="Raven Eye">

[![GPL-3.0-only](../assets/readme-lang/license.svg)](LICENSE)

[Project / Projeto](../README.md)

</div>

![English edition](../assets/readme-lang/entry-en.svg)

# Optional Rust backend (v7 groundwork)

This is an experimental, local-only PyO3 extension for terminal text sanitization
and CSV formula-risk classification.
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

## Adaptive dispatch

The public wrapper routes exact Python strings containing only ASCII and at
least 4096 characters to the Python reference, even if the native wheel is
installed. Shorter inputs and Unicode retain native-first dispatch, including
the existing surrogate fallback. This threshold is provisional: the Linux CI
baseline at commit 35929df showed the Python reference faster for 4 Ki and
256 Ki clean ASCII and 4 Ki dirty ASCII across Python 3.11–3.13. It is not a
universal hardware or interpreter crossover measurement. Both paths use the
same sanitization policy. Direct native parity checks still exercise Rust.

## Portable local-data smoke check

From the repository root, in an isolated Python environment without the native
wheel, run:

    python -m scripts.check_native_backend python

After building and installing the optional wheel as described above, run:

    python -m scripts.check_native_backend rust

Both modes validate strict JSON parsing, atomic output publication and rollback,
cleanup of temporary files, and POSIX file permissions and link rejection where
applicable. Native mode additionally checks actual backend dispatch around the
4096-character threshold and Unicode surrogate fallback. All fixtures are local
and temporary; no credentials, targets or third-party Python packages are used
by the check. A successful smoke check is not full installation acceptance.

Native portability CI at c21a9f8 passed on Ubuntu/Python 3.14 and
macOS/Python 3.13 and 3.14 (run 47964879381), including the expanded CSV
policy and Unicode scalar parity checks. Its Python-only mode was exercised in an isolated copy of the
relevant modules on Debian 13, x86_64, CPython 3.13.5, including optimized mode;
no full application install or native Rust build was performed there. Arch,
Termux and other distributions need separate native acceptance. Record OS,
architecture, Python version, commit and result when running these checks.

## Experimental CSV predicate

The optional wheel exposes `spreadsheet_formula_risk(text)` as a candidate
for local CSV protection. It matches the existing Python policy, including
Python-specific whitespace U+001C–U+001F. The production CSV exporters still
use the shared Python guard; the Rust predicate is not automatically dispatched.
The portability smoke check compares all Unicode scalar prefixes and literal
fixtures. The existing terminal benchmark records five additional candidate
workloads independently of the terminal results. No acceleration claim or
change to production dispatch is made before parity and timing evidence.
The predicate accepts Rust UTF-8 strings; Python-only surrogate handling remains
in the Python guard. These are local synthetic checks, not a guarantee of how
all spreadsheet applications interpret CSV files.

### CSV predicate baseline and serialization benchmark

Linux CI at commit c21a9f8 (run 47964879326) recorded the following
Python-reference time / Rust-candidate time ratios. Values above 1 favor Rust.

| Workload | Python 3.11 | Python 3.12 | Python 3.13 |
| --- | ---: | ---: | ---: |
| Short plain | 2.566 | 2.923 | 1.557 |
| Short formula | 2.399 | 2.733 | 1.444 |
| Unicode prefix | 1.507 | 1.115 | 2.379 |
| ASCII prefix | 0.524 | 0.650 | 0.673 |
| Long plain | 2.394 | 2.705 | 1.478 |

These are direct predicate measurements, not CSV-export speedups. Keep the
Python production guard until measurements justify a dispatch change.
The benchmark now additionally measures in-memory CSV serialization with the
Python guard and a candidate Rust adapter (including type checks and Unicode
fallback). It checks identical output before timing, alternates order, and
records five samples for each of three synthetic workloads. File I/O, report
parsing and redaction are not included. No credentials or network targets are
used. Shared runner timings are informational, not release gates.

### Serialization result and production decision

At commit 3493cc8, [security regression CI](https://github.com/corujareal/Raven-Eye/actions/runs/47965500729) reported Python-guard / Rust-adapter time ratios:

| Workload | Python 3.11 | Python 3.12 | Python 3.13 |
| --- | ---: | ---: | ---: |
| Short cells | 1.176 | 1.231 | 0.996 |
| Mixed cells | 1.301 | 1.395 | 1.022 |
| Long prefixes | 1.026 | 1.062 | 1.043 |

The candidate passed parity checks but does not provide a compelling,
consistent serialization improvement across the supported interpreters.
The production Python CSV guard remains unchanged; the native predicate
is experimental. Do not equate these synthetic timings with end-to-end
report export or use them to justify mandatory Rust installation.
Revisit only with representative workloads, actual exported-report timing,
and native/fallback equivalence on target platforms. No new dependency
or deployment requirement is introduced.

Both portability smoke modes now render the EN/PT/ES/RU catalog, compare placeholder multiplicity and formatting, and reject terminal control characters covered by the existing sanitization policy. The workflow also runs on changes to the catalog or its package initialization. This is a local rendering check, not full CLI localization or platform installation acceptance.

### Expanded architecture matrix

The portability workflow additionally schedules Ubuntu 24.04 ARM64 and macOS 15 Intel with Python 3.13. These jobs retain the same pinned actions, lockfile-based offline wheel build after dependency fetch, and Python/native parity checks. Results must be recorded only after CI succeeds. Linux ARM64 is not Android/Termux acceptance: the operating system, C library, packaging and runtime differ. macOS Intel native smoke does not certify the full installer or application.

Runner labels: [GitHub-hosted runners reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).


### Separate Python and optional native packaging

The root pyproject.toml deliberately selects poetry.core.masonry.api for the
Python package, and native/Cargo.toml describes the separate raveneye_native
extension. Maturin 1.16.0 can build the optional extension explicitly using
the manifest path documented above. Its warning that the root build-backend
is not maturin describes the ordinary Python package build path; it is not
by itself a failed explicit wheel build. Do not change the root build backend
merely to silence this warning.

At [919051e](https://github.com/corujareal/Raven-Eye/commit/919051e5f4ae0b2e30eea6d6f5d45fd6adade255), the
[macOS ARM64 / CPython 3.14 job](https://github.com/corujareal/Raven-Eye/actions/runs/48203723760/job/147962242797)
reported this warning, built raveneye_native-0.1.0-cp314-cp314-macosx_11_0_arm64.whl,
and passed both Python and Rust smoke modes. All five jobs in that portability
workflow passed. This is evidence for the explicit development build, not
evidence that a public native wheel has been released, that ordinary Python
installation builds Rust, or that all platform installers have passed.
No change to the Python package, native manifest or deployment requirements
is made by this documentation clarification.

Reference: [Maturin 1.16.0 distribution guide](https://github.com/pyo3/maturin/blob/v1.16.0/guide/src/distribution.md).

### Native wheel legal metadata

The standalone native project has its own `pyproject.toml`, using Maturin
and the version from Cargo.toml. The root Python project still uses Poetry.
The native LICENSE and NOTICE are exact copies of the repository-root
files; update them together. The release package inspection workflow checks
the embedded copies against the root files and checks the native wheel
name, version and license expression. This does not certify third-party
attribution, binary redistribution or corresponding-source obligations.

Reference: [PEP 639](https://peps.python.org/pep-0639/).

The [third-party license inventory](THIRD_PARTY_LICENSES/NOTICE.md) maps locked crates to their exact preserved texts. CI compares inventory and hashes against resolved Cargo sources and checks inclusion in the native wheel. Update inventory and texts together when the lockfile changes. This is not a complete redistribution compliance review.
