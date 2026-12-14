"""Shared decoding rules for imported local reports and event logs."""
from __future__ import annotations

from contextlib import contextmanager
import datetime
import os
from pathlib import Path
import tempfile

from raveneye.core.logger import redact_data


@contextmanager
def new_export(output: Path):
    """Publish only a complete, private file, without replacing another writer."""
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        staged = Path(folder) / ("report" + output.suffix)
        yield staged
        staged.chmod(0o600)
        os.link(staged, output)


def finite_number(value: object, default: float = 0.0) -> float:
    try:
        number = float(value or 0)
    except (TypeError, ValueError, OverflowError):
        return default
    return round(number, 3) if 0 <= number < float("inf") else default


def report_time(report: dict) -> str:
    """Preserve ISO timestamps on conversion, excluding arbitrary input text."""
    value = report.get("timestamp")
    if isinstance(value, str):
        try:
            return datetime.datetime.fromisoformat(value).isoformat()
        except ValueError:
            pass
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def read_saved_report(document: object) -> dict | None:
    """Recognize flat and wrapped reports without treating an event as a report."""
    if not isinstance(document, dict) or "event" in document:
        return None
    payload = document.get("data") if "meta" in document and "data" in document else document
    markers = {"crawler", "google_dorks_results", "asset_intelligence", "subdomains", "target"}
    if not isinstance(payload, dict) or "event" in payload or markers.isdisjoint(payload):
        return None
    data = payload.copy()
    if payload is not document:
        if isinstance(document.get("meta"), dict):
            data.setdefault("timestamp", document["meta"].get("timestamp"))
        if isinstance(document.get("summary"), dict):
            data.setdefault("elapsed", document["summary"].get("duration_seconds"))
    data["timestamp"] = report_time(data)
    data["elapsed"] = finite_number(data.get("elapsed"))
    # Imported documents cannot ask the renderer to load local attachments.
    for key in ("images", "screenshots", "screenshot_paths", "evidence_images"):
        data.pop(key, None)
    return data


_SEARCH_FIELDS = {
    "search.response": ("titulo", "link", "snippet", "provider", "engines"),
    "search.summary": (
        "provider", "dorks_executados", "total_bruto", "total_em_escopo",
        "total_fora_de_escopo", "total_duplicados", "total_payload_echoes_omitidos",
        "total_interessantes", "erros",
    ),
}


def search_fields(event: str, data: dict) -> dict:
    """Keep the same fields on initial export and on conversion of older logs."""
    return {k: data[k] for k in _SEARCH_FIELDS[event] if k in data and data[k] not in (None, "", [], {})}


def redact_event(row: dict) -> dict:
    event = row.get("event")
    if isinstance(event, str) and event in _SEARCH_FIELDS and isinstance(row.get("data"), dict):
        row = {**row, "data": search_fields(event, row["data"])}
    return redact_data(row)
