"""Strict decoding for user-provided local settings, reports and logs."""
from __future__ import annotations

import json
import math


def _object(pairs):
    result = {}
    for name, item in pairs:
        if name in result:
            raise ValueError("Duplicate JSON field")
        result[name] = item
    return result


def _finite(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("Non-finite JSON number")
    return number


def _check_strings(value):
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, child in value.items():
            key.encode("utf-8")
            _check_strings(child)
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)


def loads(text: str):
    try:
        result = json.loads(text, object_pairs_hook=_object, parse_float=_finite, parse_constant=_finite)
        # An escaped lone surrogate is legal to the Python decoder but cannot
        # be written to UTF-8. Check it before publishing any output.
        if "\\u" in text or not text.isascii():
            _check_strings(result)
        return result
    except RecursionError:
        raise ValueError("JSON nesting limit exceeded") from None
