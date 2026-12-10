import csv
import io

import pytest

from raveneye.reports.csv import render


@pytest.mark.parametrize("value, expected", [
    ("=1+1", "'=1+1"),
    ("  +1", "'  +1"),
    ("\u00a0-1", "'\u00a0-1"),
    ("\x1c@value", "'\x1c@value"),
    ("\tplain", "'\tplain"),
    ("\rplain", "'\rplain"),
    ("\nplain", "'\nplain"),
    ("normal", "normal"),
    ("  ordinary", "  ordinary"),
    ("'=1", "'=1"),
    ("", ""),
])
def test_local_csv_report_neutralizes_formula_cells(value, expected):
    report = render([{
        "name": value, "url": "https://example.test", "confidence_score": -2,
        "remediation": value, "evidence": value,
        "evidence_metadata": {"observed_at": value, "request": {"sha256": value}},
    }])
    row = next(csv.DictReader(io.StringIO(report)))
    for field in ("name", "remediation", "evidence", "observed_at", "request_sha256"):
        assert row[field] == expected
    assert row["confidence_score"] == "-2"
