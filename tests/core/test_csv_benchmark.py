import pytest
from scripts.benchmark_csv import render_rows, compare_outputs
from raveneye.core.spreadsheet_safety import spreadsheet_cell


def test_render_rows_preserves_csv_escaping_and_numeric_cells():
    rows = [('=1+1', 'a,b', 'line\nnext', -2, None)]
    assert render_rows(rows, spreadsheet_cell) == "'=1+1,\"a,b\",\"line\nnext\",-2,\r\n"


def test_compare_outputs_rejects_missing_protection():
    with pytest.raises(RuntimeError, match='CSV output mismatch'):
        compare_outputs([('=1+1',)], lambda value: value)


def test_compare_outputs_accepts_identical_policy():
    result = compare_outputs([('=1+1', 'plain', -2)], spreadsheet_cell)
    assert result == "'=1+1,plain,-2\r\n"


def test_candidate_guard_preserves_surrogates_and_non_string_values():
    from scripts.benchmark_csv import candidate_guard
    from raveneye.core.spreadsheet_safety import formula_risk

    def utf8_predicate(value):
        value.encode("utf-8")
        return formula_risk(value)

    guard = candidate_guard(utf8_predicate)
    assert guard("=\ud800") == "'=\ud800"
    assert guard("plain\ud800") == "plain\ud800"
    assert guard(-2) == -2
    assert guard(None) is None
    assert guard("=1+1") == "'=1+1"
