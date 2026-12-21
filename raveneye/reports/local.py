"""Shared decoding rules for imported local reports and event logs."""
from __future__ import annotations

from contextlib import contextmanager
import datetime
import io
import os
from pathlib import Path
import shutil
import tempfile

from raveneye.core.logger import redact_data
from raveneye.core.private_files import check_destination, check_parent, file_version, prepare_parent, private_open
from raveneye_pkg.i18n import LocalDisplayError, current_language, translate


class _InputAccessError(LocalDisplayError, PermissionError):
    """Keep file access errors catchable without displaying a private path."""


@contextmanager
def report_input(path: Path, *, language=None, binary=False, errors="strict"):
    """Read one verified file. Finish this check before publishing the output."""
    try:
        raw = private_open(path, "rb")
    except PermissionError:
        raise _InputAccessError(translate(
            current_language(language),
            "Choose a readable file owned by your account without symbolic or extra hard links.",
        )) from None
    with raw:
        before = file_version(os.fstat(raw.fileno()))
        if binary:
            yield raw
        else:
            with io.TextIOWrapper(raw, encoding="utf-8-sig", errors=errors) as text:
                yield text
        try:
            after = file_version(check_destination(path, writing=False))
        except OSError:
            after = None
        if before != after:
            raise _InputAccessError(translate(
                current_language(language), "The source file changed while reading. Try again.",
            ))


def copy_pdf_input(source: Path, staged: Path, *, language=None) -> bool:
    """Check the signature and copy bytes from the same open descriptor."""
    with report_input(source, language=language, binary=True) as reader:
        header = reader.read(4)
        if header != b"%PDF":
            return False
        with private_open(staged, "xb") as writer:
            writer.write(header)
            shutil.copyfileobj(reader, writer)
    return True


def export_staging(directory: Path) -> tempfile.TemporaryDirectory:
    """Keep partial reports outside the source archive, including in subdirectories."""
    return tempfile.TemporaryDirectory(dir=directory, prefix=".raveneye-export-")


@contextmanager
def new_export(output: Path):
    """Publish only a complete, private file, without replacing another writer."""
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    prepare_parent(output)
    parent = output.parent.stat()
    with export_staging(output.parent) as folder:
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


def field_text(value: object, missing: str) -> str:
    """Keep one line of text for a report label, never a container's repr."""
    text = value.strip() if isinstance(value, str) else ""
    if not text or text.casefold() == "n/a" or len(text.splitlines()) != 1:
        return missing
    return text


def target_labels(report: dict, missing: str) -> tuple[str, str]:
    """Use the same safe domain and IP labels in the document and its title."""
    target = report.get("target")
    domain = target.get("domain") if isinstance(target, dict) else target
    ip = target.get("ip") if isinstance(target, dict) else None
    return field_text(domain, missing), field_text(ip, "") or field_text(report.get("ip"), missing)


def status_labels(item: dict, unknown: str) -> tuple[str, str, str]:
    """A missing status is a UI label. Do not print objects supplied as text."""
    status = item.get("status")
    label = str(status) if type(status) is int else field_text(status, unknown)
    if label.casefold() == "unknown":
        label = unknown
    http = item.get("http_status")
    code = str(http) if type(http) is int else field_text(http, "")
    if not (code.isascii() and code.isdecimal() and len(code) == 3):
        code = ""
    message = item.get("message")
    note = " ".join(message[:240].splitlines()) if isinstance(message, str) else ""
    return label, code, note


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
            # Older wrapped reports may keep the identity only in metadata.
            # Do not merge two different targets or import arbitrary metadata.
            target = document["meta"].get("target")
            if "target" not in data and isinstance(target, dict):
                identity = {key: text for key in ("domain", "ip")
                            if (text := field_text(target.get(key), ""))}
                if identity:
                    data["target"] = identity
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
