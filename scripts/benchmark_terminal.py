"""Reproducible, offline comparison of terminal sanitization backends.

Run after installing the release-mode native wheel:
    python -m scripts.benchmark_terminal
"""
from __future__ import annotations

import json
import platform
import statistics
import timeit

from raveneye.core import terminal_safety
from scripts.benchmark_csv import measure_csv_serialization


def _repeat_to_length(sample, length):
    return (sample * (length // len(sample) + 1))[:length]


def workloads():
    samples = {
        "short_ascii": "RavenEye local fixture: completed successfully",
        "mixed_unicode": "Relatório • 日本語 • 🦉\x1b[0m\u202e\u2069 ",
        "long_mixed": "Printable local report\tOlá 🦉\x00\x7f\u061c\u202d\n",
    }
    return [
        ("short_ascii", samples["short_ascii"], 5000),
        ("mixed_4k", (samples["mixed_unicode"] * (4096 // len(samples["mixed_unicode"]) + 1))[:4096], 200),
        ("mixed_256k", (samples["long_mixed"] * (262144 // len(samples["long_mixed"]) + 1))[:262144], 4),
        ("ascii_clean_4k", _repeat_to_length(samples["short_ascii"], 4096), 200),
        ("ascii_clean_256k", _repeat_to_length(samples["short_ascii"], 262144), 4),
        ("ascii_dirty_4k", _repeat_to_length("local\tlog\x1b[0m\x7f\n", 4096), 200),
        ("unicode_clean_4k", _repeat_to_length("Relatório • 日本語 • 🦉 ", 4096), 200),
        ("controls_dense_4k", _repeat_to_length("\x00\x1b\x7f\x85\u061c\u202e\u2069", 4096), 200),
    ]


def measure(text, number, repeats=5):
    python_fn = terminal_safety._python_strip
    hybrid_fn = terminal_safety.strip_terminal_controls
    if terminal_safety._native_strip is None:
        raise RuntimeError("Native backend unavailable: install the release-mode wheel first.")
    expected = python_fn(text)
    if hybrid_fn(text) != expected:
        raise RuntimeError("Backend output mismatch; refusing to benchmark.")
    timings = {"python": [], "hybrid": []}
    functions = {"python": python_fn, "hybrid": hybrid_fn}
    for repeat in range(repeats):
        order = ("python", "hybrid") if repeat % 2 == 0 else ("hybrid", "python")
        for name in order:
            fn = functions[name]
            elapsed = timeit.timeit(lambda: fn(text), number=number)
            timings[name].append(elapsed / number)
    p = statistics.median(timings["python"])
    h = statistics.median(timings["hybrid"])
    return {
        "characters": len(text),
        "utf8_bytes": len(text.encode("utf-8")),
        "iterations_per_sample": number,
        "repeats": repeats,
        "python_median_us": round(p * 1e6, 3),
        "hybrid_median_us": round(h * 1e6, 3),
        "speedup": round(p / h, 3),
        "python_samples_us": [round(t * 1e6, 3) for t in timings["python"]],
        "hybrid_samples_us": [round(t * 1e6, 3) for t in timings["hybrid"]],
    }


def measure_spreadsheet_candidate():
    from raveneye.core.spreadsheet_safety import formula_risk
    from raveneye_native import spreadsheet_formula_risk

    cases = (
        ("short_plain", "ordinary local value", 5000),
        ("short_formula", "=1+1", 5000),
        ("unicode_prefix", "\u2003" * 4096 + "=", 200),
        ("ascii_prefix", " " * 4096 + "=", 200),
        ("long_plain", "é" * 4096, 200),
    )
    results = {}
    for name, sample, number in cases:
        if spreadsheet_formula_risk(sample) != formula_risk(sample):
            raise RuntimeError("CSV candidate mismatch; refusing to benchmark.")
        timings = {"python": [], "rust": []}
        functions = {"python": formula_risk, "rust": spreadsheet_formula_risk}
        for repeat in range(5):
            order = ("python", "rust") if repeat % 2 == 0 else ("rust", "python")
            for backend in order:
                fn = functions[backend]
                elapsed = timeit.timeit(lambda: fn(sample), number=number)
                timings[backend].append(elapsed / number)
        p = statistics.median(timings["python"])
        r = statistics.median(timings["rust"])
        results[name] = {
            "characters": len(sample),
            "python_median_us": round(p * 1e6, 3),
            "rust_median_us": round(r * 1e6, 3),
            "speedup": round(p / r, 3),
            "python_samples_us": [round(t * 1e6, 3) for t in timings["python"]],
            "rust_samples_us": [round(t * 1e6, 3) for t in timings["rust"]],
            "iterations_per_sample": number,
        }
    return results


def main():
    result = {
        "scope": "terminal sanitization and experimental CSV predicate and serialization; synthetic local text",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "results": {name: measure(text, number) for name, text, number in workloads()},
        "spreadsheet_candidate": measure_spreadsheet_candidate(),
        "csv_serialization_candidate": measure_csv_serialization(),
    }
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
