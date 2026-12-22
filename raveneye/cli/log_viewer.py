from __future__ import annotations
import asyncio
from contextlib import closing
import csv
import errno
from hashlib import sha256
import json
import os
import pathlib
import re
import shutil
import signal
import threading
from datetime import datetime, timezone
from uuid import uuid4
from raveneye_pkg.i18n import LocalDisplayError, current_language, translate
from raveneye_pkg.local_settings import expand_local_path
from raveneye.core import json_safety
from raveneye.core.private_files import check_destination, file_version, prepare_parent, private_open
from raveneye.core.logger import redact_data, redact_text
from raveneye.reports.local import copy_pdf_input, new_export, read_saved_report, redact_event, report_input


# Preserve undecodable bytes until we can reject just the affected record.
# Replacing them with U+FFFD could turn a sensitive key into an unknown one.
_INVALID_UTF8 = re.compile(r"[\udc80-\udcff]")
_JSON_FIELD = re.compile(r'\s*"(?:[^"\\]|\\.)*"\s*:')


def _invalid_encoding(language, number):
    message = translate(current_language(language), "Invalid UTF-8 at line {line}. Export cancelled.")
    return LocalDisplayError(message.format(line=number))


def _parse_record(line: str):
    if not line.isascii() and _INVALID_UTF8.search(line):
        raise ValueError("Invalid UTF-8")
    return json_safety.loads(line)


# C0/C1 controls, bidi marks, embeddings, overrides and isolates.
_TERMINAL_CONTROLS = dict.fromkeys((
    *range(32), *range(127, 160), 0x061C, 0x200E, 0x200F,
    *range(0x202A, 0x202F), *range(0x2066, 0x206A),
), " ")


def _terminal_text(raw: str) -> str:
    return raw.translate(_TERMINAL_CONTROLS)


def _plain_notes(raw: str) -> bool:
    """Legacy notes are unstructured throughout. Never expose mixed records."""
    if any(char in raw for char in '{}[]"') or _INVALID_UTF8.search(raw):
        return False
    for line in raw.splitlines():
        if line.strip():
            try:
                _parse_record(line)
            except json.JSONDecodeError:
                continue
            except ValueError:
                return False
            return False
    return True


def _safe_log_line(line: str, *, language: str | None = None, jsonl: bool = False,
                   summarize: bool = True) -> str:
    if language is None:
        language = current_language(fallback="pt")
    try:
        value = _parse_record(line)
        return _display_record(value, language=language, summarize=summarize)
    except (ValueError, RecursionError):
        if not jsonl and _INVALID_UTF8.search(line):
            return translate(language, "[Invalid UTF-8. Line hidden.]") + "\n"
        if (jsonl and line.strip()) or line.lstrip().startswith(("{", "[{")) or _JSON_FIELD.match(line):
            return translate(language, "[Invalid JSONL record hidden]") + "\n"
        return _terminal_text(redact_text(line.rstrip("\r\n"))) + "\n"


def _display_record(value, *, language: str, indent: int | None = None, summarize: bool = True) -> str:
    def t(key):
        return translate(language, key)

    value = redact_event(value) if isinstance(value, dict) else redact_data(value)

    def terminal_safe(raw):
        if isinstance(raw, str):
            return _terminal_text(raw)
        if isinstance(raw, list):
            return [terminal_safe(item) for item in raw]
        if isinstance(raw, dict):
            return {terminal_safe(str(key)): terminal_safe(item) for key, item in raw.items()}
        return raw

    value = terminal_safe(value)
    event = value.get("event") if isinstance(value, dict) else None
    data = value.get("data", {}) if isinstance(value, dict) else {}
    if summarize and isinstance(event, str) and isinstance(data, dict) and value.get("schema_version") == "1.0":
        timestamp = str(value.get("timestamp", ""))[:19].replace("T", " ")
        target = str(value.get("target", t("[target omitted]")))

        def compact(raw, limit: int = 320) -> str:
            text = _terminal_text(str(raw or ""))
            return " ".join(text.split())[:limit]

        if event == "scan.summary":
            dorks = data.get("dork_search", {})
            if not isinstance(dorks, dict):
                dorks = {}
            pages = data.get("pages_crawled", 0)
            endpoints = data.get("endpoints", 0)
            summary = t("{pages} pages | {endpoints} endpoints").format(pages=pages, endpoints=endpoints)
            responses = t("{count} responses").format(count=dorks.get("unique_results", 0))
            provider = dorks.get("provider") or t("off")
            message = f"{t('SCAN')} {compact(target, 260)} | {summary} | {t('Queries')} {compact(provider, 80)}: {responses}"
        elif event == "search.summary":
            summary = t("{queries} queries | {raw} raw responses | {unique} unique results").format(
                queries=data.get("dorks_executados", 0), raw=data.get("total_bruto", 0),
                unique=data.get("total_interessantes", 0),
            )
            message = f"{t('SEARCH')} {compact(data.get('provider'), 80)} | {summary}"
        elif event == "search.response":
            message = (f"{t('RESPONSE')} {compact(data.get('provider'), 80)} "
                       f"{compact(data.get('titulo'), 180)} | {compact(data.get('link'), 220)} | "
                       f"{compact(data.get('snippet'), 320)}")
        elif event == "crawl.summary":
            js_urls = data.get("javascript_urls", [])
            endpoint_urls = data.get("endpoint_urls", [])
            route_templates = data.get("javascript_route_template_examples", [])
            js_count = len(js_urls) if isinstance(js_urls, list) else 0
            endpoint_count = len(endpoint_urls) if isinstance(endpoint_urls, list) else 0
            route_template_examples = len(route_templates) if isinstance(route_templates, list) else 0
            message = " | ".join((
                t("CRAWL"),
                t("{pages} pages | {endpoints} endpoints").format(
                    pages=data.get("pages", 0), endpoints=data.get("endpoints", 0)),
                t("{files} JS files | {routes} dynamic JS routes").format(
                    files=data.get("javascript_files", 0), routes=data.get("javascript_route_templates", 0)),
                t("{requests} requests | {errors} errors").format(
                    requests=data.get("requests", 0), errors=data.get("errors", 0)),
                t("examples: {endpoints} endpoints / {js} JS / {routes} dynamic routes").format(
                    endpoints=endpoint_count, js=js_count, routes=route_template_examples),
            ))
        elif event == "integration.status":
            status = f" HTTP {data['http_status']}" if isinstance(data.get("http_status"), int) else ""
            message = f"API {compact(data.get('provider'), 80)}: {compact(data.get('status'), 60)}{status} {compact(data.get('message'), 160)}"
        else:
            message = json.dumps(value, ensure_ascii=False)
        return f"{timestamp} | {message}\n"
    return json.dumps(value, ensure_ascii=False, indent=indent) + "\n"


def _read_document(raw: str, language: str | None):
    """Recognize complete JSON, including older line-delimited .json files."""
    try:
        return json_safety.loads(raw)
    except json.JSONDecodeError:
        if _plain_notes(raw):
            return None
        try:
            return [json_safety.loads(line) for line in raw.split("\n") if line.strip()]
        except ValueError:
            pass
    except ValueError:
        pass
    raise LocalDisplayError(translate(
        current_language(language), "The JSON file is incomplete or invalid."
    )) from None


def read_log_lines(path: pathlib.Path, *, language: str) -> list[str]:
    """Redact complete JSON documents before splitting them for the pager."""
    jsonl = path.suffix.lower() == ".jsonl"
    with report_input(path, language=language, errors="surrogateescape") as stream:
        if path.suffix.lower() == ".json":
            document = _read_document(stream.read(), language)
            if document is not None:
                return _display_record(document, language=language, indent=2).splitlines()
            stream.seek(0)
        if jsonl:
            # Only legacy plain-text files need a second pass.
            for line in stream:
                if line.strip() and not _plain_notes(line):
                    break
            else:
                jsonl = False
            stream.seek(0)
        return [_safe_log_line(line, language=language, jsonl=jsonl).rstrip("\n") for line in stream]


def _matches_category(row: dict, category: str) -> bool:
    wanted = category.strip().casefold()
    if not wanted:
        return True
    event = str(row.get("event", "")).casefold()
    if wanted in {"dork", "dorks", "search", "busca"}:
        return event.startswith("search.") or wanted in str(row.get("category", "")).casefold()
    if wanted in {"api", "apis", "integration", "integrations"}:
        return event == "integration.status" or wanted in str(row.get("category", "")).casefold()
    if wanted in {"crawl", "crawler"}:
        return event.startswith("crawl.") or event.startswith("javascript.") or wanted in str(row.get("category", "")).casefold()
    return any(wanted in str(row.get(key, "")).casefold() for key in ("category", "event", "logger"))


def _pdf_report_from_events(rows: list[dict], fallback_target: str) -> dict:
    """Build a local report without inventing events for unstructured rows."""
    if not any(row.get("schema_version") == "1.0" for row in rows):
        return {"records": rows}

    summary_row = next((row for row in rows if row.get("event") == "scan.summary"), {})
    summary = summary_row.get("data", {}) if isinstance(summary_row.get("data"), dict) else {}
    target = str(summary_row.get("target") or next((row.get("target") for row in rows if row.get("target")), fallback_target))
    search_summary = next((row.get("data", {}) for row in rows if row.get("event") == "search.summary" and isinstance(row.get("data"), dict)), {})
    search_responses = [row.get("data", {}) for row in rows if row.get("event") == "search.response" and isinstance(row.get("data"), dict)]
    report = {
        "target": {"domain": target},
        "timestamp": summary_row.get("timestamp"),
        "surface": {
            "urls": summary.get("pages_crawled", 0),
            "endpoints": summary.get("endpoints", 0),
            "subdomains": 0,
        },
    }
    crawl_summary = next((row.get("data", {}) for row in rows if row.get("event") == "crawl.summary" and isinstance(row.get("data"), dict)), {})
    if crawl_summary:
        report["surface"] = {
            "urls": crawl_summary.get("pages", 0),
            "endpoints": crawl_summary.get("endpoints", 0),
            "javascript_files": crawl_summary.get("javascript_files", 0),
            "javascript_route_templates": crawl_summary.get("javascript_route_templates", 0),
            "crawl_errors": crawl_summary.get("errors", 0),
            "subdomains": 0,
        }
        raw_templates = crawl_summary.get("javascript_route_template_examples", [])
        report["javascript_route_templates"] = [
            value for value in raw_templates if isinstance(value, str)
        ][:50] if isinstance(raw_templates, list) else []
    if search_summary or search_responses:
        report["google_dorks_results"] = {
            "provider": search_summary.get("provider", "SearXNG local (Docker)"),
            "dorks_executados": search_summary.get("dorks_executados", 0),
            "total_bruto": search_summary.get("total_bruto", 0),
            "total_em_escopo": search_summary.get("total_em_escopo", 0),
            "total_interessantes": len(search_responses),
            "interessantes": search_responses,
        }
    api_results = {}
    for row in rows:
        if row.get("event") != "integration.status" or not isinstance(row.get("data"), dict):
            continue
        data = row["data"]
        api_results[str(data.get("provider", "unknown"))] = {
            "status": data.get("status", "unknown"),
            "http_status": data.get("http_status"),
            "message": data.get("message", ""),
        }
    if api_results:
        report["asset_intelligence"] = api_results
    return report


def run_watch(path: str, *, language: str | None = None) -> None:
    """Let Ctrl+C interrupt only this reader, then restore the caller's handler."""
    main_thread = threading.current_thread() is threading.main_thread()
    if main_thread:
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        asyncio.run(watch(path, language=language))
    except PermissionError:
        raise LocalDisplayError(translate(
            current_language(language), "Permission denied when opening the log file."
        )) from None
    except FileNotFoundError:
        raise LocalDisplayError(translate(
            current_language(language), "The log file is missing or unreadable."
        )) from None
    finally:
        if main_thread:
            signal.signal(signal.SIGINT, previous)


def _watch_lines(stream, checkpoint, *, language, jsonl):
    # Truncating and rewriting a file between polls may keep the inode and
    # increase the size. Never resume partway through a new sensitive field.
    window = 4096
    tail = bytearray()
    position = 0
    if checkpoint is not None:
        offset, length, digest = checkpoint
        stream.seek(offset - length)
        sample = stream.read(length)
        if len(sample) == length and sha256(sample).digest() == digest:
            position = offset
            tail.extend(sample)
        else:
            stream.seek(0)

    for raw in stream:
        if not jsonl and not raw.endswith(b"\n"):
            break  # Wait for the rest of the field, including split UTF-8.
        line = raw.decode("utf-8-sig", errors="surrogateescape")
        if not raw.endswith(b"\n"):
            try:
                _parse_record(line)
            except ValueError:
                break
        # A complete final JSON record can be displayed before its newline.
        delimiter = jsonl and bool(tail) and not tail.endswith(b"\n") and raw in (b"\n", b"\r\n")
        if not delimiter:
            print(_safe_log_line(line, language=language, jsonl=jsonl), end="")
        position = stream.tell()
        tail.extend(raw[-window:])
        if len(tail) > 2 * window:
            del tail[:-window]

    if position:
        # Retain only a bounded fingerprint between polls, never raw log data.
        return position, min(len(tail), window), sha256(tail[-window:]).digest()
    return None


async def watch(path: str, interval: float = .5, *, language: str | None = None):
    """Tail a log safely, including truncation/rotation detection."""
    if interval <= 0:
        raise ValueError("interval must be > 0")
    language = current_language(language)
    p = pathlib.Path(path)
    checkpoint = None
    previous = None
    opened = False
    suffix = p.suffix.lower()
    while True:
        try:
            with private_open(p, "rb") as stream:
                opened = True
                stat = os.fstat(stream.fileno())
                current = file_version(stat)
                if current != previous:
                    if suffix == ".json":
                        # Rewritten snapshots may keep their size. Never print a
                        # partially written document as unstructured text.
                        try:
                            document = json_safety.loads(stream.read().decode("utf-8-sig"))
                        except ValueError:
                            pass
                        else:
                            print(_display_record(document, language=language, indent=2), end="")
                    else:
                        if previous and (current[:2] != previous[:2] or stat.st_size < previous[2]):
                            checkpoint = None
                        checkpoint = _watch_lines(stream, checkpoint, language=language,
                                                  jsonl=suffix == ".jsonl")
                    previous = current
        except FileNotFoundError:
            if not opened:
                raise  # A missing initial path is not a rotation gap.
            previous = None
            checkpoint = None
        await asyncio.sleep(interval)


class _MoveCancelled(LocalDisplayError, PermissionError):
    """Preserve the refusal contract for callers while explaining the cancellation."""


def safe_delete(path: str, trash: str = '.raveneye_trash', confirmation: str = ''):
    """Move a confirmed regular file into a private, non-symlink trash folder."""
    if confirmation != 'SIM':
        raise _MoveCancelled(translate(current_language(), "Cancelled. The file was not moved."))
    src = expand_local_path(path)
    trash_dir = expand_local_path(trash)
    if src.is_dir() and not src.is_symlink():
        raise IsADirectoryError(src)
    original = check_destination(src)
    if original is None:
        raise FileNotFoundError(src)
    if trash_dir.resolve() in src.resolve().parents:
        raise PermissionError("Refusing to move a file already in the trash")
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    dst = trash_dir / f'{stamp}_{uuid4().hex}_{src.name}'
    prepare_parent(dst)
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    source_dir = os.open(src.parent, flags)
    try:
        target_dir = os.open(trash_dir, flags)
        try:
            private = os.fstat(target_dir)
            if private.st_uid != original.st_uid or private.st_mode & 0o077:
                raise PermissionError("Expected a private trash directory")
            _move_to_trash(src, dst, source_dir, target_dir, original)
        finally:
            os.close(target_dir)
    finally:
        os.close(source_dir)
    return dst


def _move_to_trash(src: pathlib.Path, dst: pathlib.Path, source_dir: int, target_dir: int,
                   original: os.stat_result) -> None:
    def source_stat():
        return os.stat(src.name, dir_fd=source_dir, follow_symlinks=False)

    def verify_copy():
        if file_version(source_stat()) != file_version(original):
            raise PermissionError("Source changed during copy")

    # A same-device link keeps concurrent writes on the same inode and cannot
    # overwrite an existing trash entry. Keep both directories open throughout.
    try:
        os.link(src.name, dst.name, src_dir_fd=source_dir, dst_dir_fd=target_dir,
                follow_symlinks=False)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        # A cross-device move must publish a complete snapshot before unlinking.
        with new_export(dst) as staged:
            with private_open(src, "rb") as reader, staged.open("xb") as writer:
                shutil.copyfileobj(reader, writer)
            verify_copy()
            if staged.stat().st_size != original.st_size:
                raise OSError("Incomplete copy")
            copy = staged.lstat()
        if not os.path.samestat(copy, os.stat(dst.name, dir_fd=target_dir, follow_symlinks=False)):
            raise PermissionError("Trash location changed")
        verify_copy()
        os.unlink(src.name, dir_fd=source_dir)
        return

    linked = os.stat(dst.name, dir_fd=target_dir, follow_symlinks=False)
    if not os.path.samestat(original, linked) or not os.path.samestat(original, source_stat()):
        raise PermissionError("Source changed during move")
    try:
        os.unlink(src.name, dir_fd=source_dir)
    except OSError:
        # Undo only our link, and only if the original still exists.
        current = os.stat(dst.name, dir_fd=target_dir, follow_symlinks=False)
        if os.path.samestat(original, current) and os.path.samestat(original, source_stat()):
            os.unlink(dst.name, dir_fd=target_dir)
        raise


EXPORT_FORMATS = {
    "1": ("csv", ".csv"),
    "2": ("jsonl", ".jsonl"),
    "3": ("pdf", ".pdf"),
}

def format_menu(*, heading: str | None = None) -> None:
    print(translate(current_language(), "Available formats:") if heading is None else heading)
    print("  1 - CSV   (.csv)")
    print("  2 - JSONL (.jsonl)")
    print("  3 - PDF   (.pdf)")


def _write_csv(out: pathlib.Path, rows: list[dict]) -> None:
    from raveneye_pkg.reports import _csv_safe_cell
    keys = sorted({key for row in rows for key in row}) or ["content"]
    with out.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow([_csv_safe_cell(key) for key in keys])
        for row in rows:
            writer.writerow([_csv_safe_cell(row.get(key, "")) for key in keys])


class _ExportInputError(LocalDisplayError, ValueError):
    """Keep ValueError compatibility with callers validating local files."""

    def __init__(self, language: str | None, key: str):
        super().__init__(translate(current_language(language), key))


def _export_destination(src: pathlib.Path, output, requested: str, language: str | None):
    if requested not in {"csv", "jsonl", "pdf"}:
        raise _ExportInputError(language, "Choose CSV, JSONL or PDF.")
    suffix = "." + requested
    out = expand_local_path(output)
    if out.suffix.lower() != suffix:
        out = out.with_suffix(suffix)
    if out.is_symlink() or (out.exists() and out.samefile(src)):
        raise _ExportInputError(language, "Choose a new output file distinct from the source.")
    if out.exists():
        raise FileExistsError(out)
    return out


def _write_export(out, requested, rows, *, report=None, language=None):
    """Share the same publication and privacy rules across both log interfaces."""
    with new_export(out) as staged:
        if requested == "csv":
            _write_csv(staged, rows)
        elif requested == "jsonl":
            with staged.open("w", encoding="utf-8") as stream:
                for row in rows:
                    stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
        else:
            from raveneye.reports.pdf import render_pdf
            if report is None:
                fallback = translate(current_language(language), "[target omitted]")
                report = _pdf_report_from_events(rows, fallback)
            report.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
            render_pdf(report, str(staged), language=language)
            with staged.open("rb") as stream:
                if stream.read(4) != b"%PDF":
                    raise _ExportInputError(language, "The PDF signature is missing.")
    if requested == "pdf":
        from raveneye_pkg.reports import _publish_pdf_for_easy_access
        try:
            _publish_pdf_for_easy_access(str(out))
        except OSError as exc:
            message = translate(current_language(language),
                                "The PDF was saved to {path}, but the extra copy could not be updated.")
            raise LocalDisplayError(message.format(path=out)) from exc
    return out


def _export_records(lines, language, *, strict: bool):
    """Reject partial JSONL exports. Mixed .log files can also contain plain text."""
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            value = _parse_record(line)
        except (ValueError, RecursionError):
            if strict:
                message = translate(current_language(language), "Invalid JSONL record at line {line}. Export cancelled.")
                raise LocalDisplayError(message.format(line=number)) from None
            if _INVALID_UTF8.search(line):
                raise _invalid_encoding(language, number) from None
            continue
        yield value


def export_category(path: str, category: str, output: str, fmt: str | None = None, *, language=None):
    """Export matching JSONL events to an explicitly selected format.

    The format is never guessed as a fallback. If *fmt* is omitted, the output
    extension is accepted only when it is one of the supported formats. When
    suffix is missing, the selected format determines it.
    This prevents accidentally creating an extensionless text file when the
    user intended a PDF.
    """
    src = pathlib.Path(path)
    if not src.is_file():
        raise FileNotFoundError(src)
    requested = (fmt or pathlib.Path(output).suffix.lstrip(".")).lower()
    aliases = {"md": "markdown", "json": "jsonl", "jsonlines": "jsonl"}
    requested = aliases.get(requested, requested)
    out = _export_destination(src, output, requested, language)
    with closing(_input_rows(src, language, category=category)) as rows:
        return _write_export(out, requested, rows if requested == "jsonl" else list(rows),
                             language=language)


def _input_rows(src, language, *, category=None):
    # Exhaustion checks the source while the JSONL output is still staged.
    with report_input(src, language=language, errors="surrogateescape") as stream:
        if category is None:
            if src.suffix.lower() == ".jsonl":
                yield from _jsonl_rows(stream, language)
            else:
                yield from _text_rows(stream, current_language(language))
            return
        records = _export_records(stream, language, strict=src.suffix.lower() == ".jsonl")
        for obj in records:
            if isinstance(obj, dict) and _matches_category(obj, category):
                yield redact_event(obj)


def _text_rows(stream, language):
    """Read physical lines and retain the full record when text contains JSON."""
    for number, line in enumerate(stream, 1):
        if _INVALID_UTF8.search(line):
            raise _invalid_encoding(language, number)
        line = line.rstrip("\r\n")
        if line.lstrip().startswith(("{", "[", '"')):
            content = _safe_log_line(line, language=language, summarize=False).rstrip("\n")
        else:
            content = redact_text(line)
        yield {"line": number, "content": content}


def _jsonl_rows(stream, language):
    """Stream valid records. Accept only wholly unstructured legacy notes."""
    seen = False
    try:
        for obj in _export_records(stream, language, strict=True):
            seen = True
            yield _export_row(obj)
    except LocalDisplayError:
        if seen:
            raise
        stream.seek(0)
        if not all(_plain_notes(line) for line in stream):
            raise
        stream.seek(0)
        for i, line in enumerate(stream, 1):
            yield {"line": i, "content": redact_text(line.rstrip("\r\n"))}


def export_report_file(path: str, output: str, fmt: str, *, language=None):
    """Exporta um arquivo de relatorio existente para CSV, JSONL ou PDF.

    Diferente de ``export_category``, esta funcao trabalha sobre o arquivo
    selecionado pelo usuario e nao pressupoe que ele seja um log JSONL.
    """
    src = pathlib.Path(path)
    if not src.is_file():
        raise FileNotFoundError(src)
    requested = str(fmt).lower()
    out = _export_destination(src, output, requested, language)
    if src.suffix.lower() == ".pdf":
        if requested == "pdf":
            with new_export(out) as staged:
                if not copy_pdf_input(src, staged, language=language):
                    raise _ExportInputError(language, "The PDF signature is missing.")
            return out
        raise _ExportInputError(language, "A PDF can only be copied to another PDF.")

    if src.suffix.lower() in {".jsonl", ".log", ".txt"}:
        with closing(_input_rows(src, language)) as records:
            return _write_export(out, requested, records if requested == "jsonl" else list(records),
                                 language=language)

    with report_input(src, language=language, errors="surrogateescape") as stream:
        raw = stream.read()
    damaged = _INVALID_UTF8.search(raw)
    if damaged and src.suffix.lower() != ".json":
        raise _invalid_encoding(language, raw.count("\n", 0, damaged.start()) + 1)
    rows = []
    saved_report = None
    if src.suffix.lower() == ".json":
        document = _read_document(raw, language)
        if document is not None:
            payload = read_saved_report(document)
            if payload is not None and isinstance(payload.get("target"), dict):
                from raveneye_pkg.reports import _safe_report_for_export
                saved_report = _safe_report_for_export(payload)
                rows = [saved_report]
            else:
                records = document if isinstance(document, list) else [document]
                rows = [_export_row(obj) for obj in records]
                if not rows:
                    rows = [{"value": []}]
    if not rows:
        rows = [{"line": i, "content": redact_text(line)} for i, line in enumerate(raw.splitlines(), 1)]
    return _write_export(out, requested, rows, report=saved_report, language=language)


def _export_row(obj) -> dict:
    return redact_event(obj) if isinstance(obj, dict) else {"value": redact_data(obj)}
