"""Shared decoding rules for imported local reports and event logs."""
from __future__ import annotations

from contextlib import contextmanager
import datetime
import os
from pathlib import Path
import tempfile

from raveneye.core.logger import redact_data
from raveneye.core.private_files import check_parent, prepare_parent, private_open


@contextmanager
def new_export(output: Path):
    """Publish only a complete, private file, without replacing another writer."""
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    prepare_parent(output)
    parent = output.parent.stat()
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        staged = Path(folder) / ("report" + output.suffix)
        yield staged
        check_parent(output)
        with private_open(staged, "rb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
            directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                if not os.path.samestat(parent, os.fstat(directory)) or not os.path.samestat(
                        staged.lstat(), os.fstat(stream.fileno())):
                    raise PermissionError("Output changed during export")
                os.link(staged, output.name, dst_dir_fd=directory, follow_symlinks=False)
            finally:
                os.close(directory)


@contextmanager
def new_text_file(output: str | Path, *, newline: str | None = None):
    """Close the writer before publication, including on interruption."""
    with new_export(Path(output)) as staged:
        with staged.open("x", encoding="utf-8", newline=newline) as stream:
            yield stream


def write_text_file(output: str | Path, text: str) -> None:
    with new_text_file(output) as stream:
        stream.write(text)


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
