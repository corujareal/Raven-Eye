"""Strict JSON parsing for local configuration and report ingestion."""
from __future__ import annotations

import json
import math
from typing import Any


def _reject_constant(_value: str):
    raise ValueError("Non-finite JSON number")


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("JSON number out of range")
    return result


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def loads(raw: str) -> Any:
    """Reject ambiguous objects and non-finite numeric values."""
    try:
        return json.loads(raw, parse_constant=_reject_constant,
                          parse_float=_finite_float, object_pairs_hook=_unique_object)
    except RecursionError:
        raise ValueError("JSON nesting exceeds parser limit") from None
