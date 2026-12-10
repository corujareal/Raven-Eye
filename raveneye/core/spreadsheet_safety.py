"""Local CSV formula neutralization for untrusted text cells."""
from __future__ import annotations


def formula_risk(value: str) -> bool:
    """Match the established export policy without interpreting formulas."""
    stripped = value.lstrip()
    return value.startswith(("\t", "\r", "\n")) or stripped.startswith(("=", "+", "-", "@"))


def spreadsheet_cell(value):
    """Prefix risky strings with an apostrophe; preserve non-string values."""
    if isinstance(value, str) and formula_risk(value):
        return "'" + value
    return value
