"""Offline in-memory CSV serialization benchmark; no production dispatch changes."""
from __future__ import annotations

import csv
import io
import statistics
import timeit

from raveneye.core.spreadsheet_safety import spreadsheet_cell


def render_rows(rows, guard):
    with io.StringIO(newline="") as output:
        writer = csv.writer(output)
        writer.writerows([guard(value) for value in row] for row in rows)
        return output.getvalue()


def compare_outputs(rows, candidate):
    expected = render_rows(rows, spreadsheet_cell)
    if render_rows(rows, candidate) != expected:
        raise RuntimeError("CSV output mismatch; refusing to benchmark.")
    return expected


def candidate_guard(predicate):
    def guard(value):
        if type(value) is not str:
            return spreadsheet_cell(value)
        try:
            return "'" + value if predicate(value) else value
        except UnicodeError:
            return spreadsheet_cell(value)
    return guard


def measure_csv_serialization():
    from raveneye_native import spreadsheet_formula_risk

    candidate = candidate_guard(spreadsheet_formula_risk)
    workloads = {
        "short_cells": [("local", "plain", 7, None)] * 1000,
        "mixed_cells": [("Relatório", "a,b", "=1+1", "line\nnext", -2)] * 1000,
        "long_prefixes": [(" " * 4096 + "=", "\u2003" * 4096 + "=", "é" * 4096)] * 100,
    }
    results = {}
    for name, rows in workloads.items():
        output = compare_outputs(rows, candidate)
        functions = {"python": spreadsheet_cell, "candidate": candidate}
        timings = {key: [] for key in functions}
        number = 5
        for repeat in range(5):
            order = ("python", "candidate") if repeat % 2 == 0 else ("candidate", "python")
            for backend in order:
                elapsed = timeit.timeit(lambda: render_rows(rows, functions[backend]), number=number)
                timings[backend].append(elapsed / number)
        p = statistics.median(timings["python"])
        c = statistics.median(timings["candidate"])
        results[name] = {
            "rows": len(rows),
            "output_bytes": len(output.encode("utf-8")),
            "iterations_per_sample": number,
            "python_median_ms": round(p * 1000, 3),
            "candidate_median_ms": round(c * 1000, 3),
            "speedup": round(p / c, 3),
            "python_samples_ms": [round(t * 1000, 3) for t in timings["python"]],
            "candidate_samples_ms": [round(t * 1000, 3) for t in timings["candidate"]],
        }
    return results
