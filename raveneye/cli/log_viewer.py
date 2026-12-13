from __future__ import annotations
import asyncio, pathlib, shutil, time, json, csv
import unicodedata
from datetime import datetime, timezone
from uuid import uuid4
from raveneye_pkg.i18n import translate
from raveneye.core.logger import redact_data, redact_text


def _safe_log_line(line: str, *, language: str = "pt") -> str:
    def t(key):
        return translate(language, key)

    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return "".join(" " if unicodedata.category(char) == "Cc" else char for char in redact_text(line.rstrip("\r\n"))) + "\n"
    value = redact_data(value)

    def terminal_safe(raw):
        if isinstance(raw, str):
            return "".join(" " if unicodedata.category(char) == "Cc" else char for char in raw)
        if isinstance(raw, list):
            return [terminal_safe(item) for item in raw]
        if isinstance(raw, dict):
            return {terminal_safe(str(key)): terminal_safe(item) for key, item in raw.items()}
        return raw

    value = terminal_safe(value)
    event = value.get("event") if isinstance(value, dict) else None
    data = value.get("data", {}) if isinstance(value, dict) else {}
    if isinstance(event, str) and isinstance(data, dict) and value.get("schema_version") == "1.0":
        timestamp = str(value.get("timestamp", ""))[:19].replace("T", " ")
        target = str(value.get("target", t("[target omitted]")))

        def compact(raw, limit: int = 320) -> str:
            text = "".join(" " if unicodedata.category(char) == "Cc" else char for char in str(raw or ""))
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
            message = f"SCAN {compact(target, 260)} | {summary} | dorks {provider}: {responses}"
        elif event == "search.summary":
            summary = t("{queries} queries | {raw} raw responses | {unique} unique results").format(
                queries=data.get("dorks_executados", 0), raw=data.get("total_bruto", 0),
                unique=data.get("total_interessantes", 0),
            )
            message = f"{t('SEARCH')} {compact(data.get('provider'), 80)} | {summary}"
        elif event == "search.response":
            raw = compact(data.get("confidence", "baixa"), 60)
            confidence = {"baixa": t("low"), "média": t("medium"), "alta": t("high")}.get(raw, raw)
            message = (f"{t('RESPONSE')} {compact(data.get('provider'), 80)} [{confidence}] "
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
                "CRAWL",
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
    return json.dumps(value, ensure_ascii=False) + "\n"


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
        return {"target": {"domain": fallback_target}, "records": rows}

    summary_row = next((row for row in rows if row.get("event") == "scan.summary"), {})
    summary = summary_row.get("data", {}) if isinstance(summary_row.get("data"), dict) else {}
    target = str(summary_row.get("target") or next((row.get("target") for row in rows if row.get("target")), fallback_target))
    search_summary = next((row.get("data", {}) for row in rows if row.get("event") == "search.summary"), {})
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


async def watch(path: str, interval: float = .5, *, language: str = "pt"):
    """Tail a log safely, including truncation/rotation detection."""
    if interval <= 0:
        raise ValueError("interval must be > 0")
    p = pathlib.Path(path)
    pos = 0
    inode = None
    while True:
        try:
            stat = p.stat()
        except FileNotFoundError:
            await asyncio.sleep(interval)
            continue
        current_inode = getattr(stat, "st_ino", None)
        if inode is not None and (current_inode != inode or stat.st_size < pos):
            pos = 0
        inode = current_inode
        with p.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(pos)
            data = f.read()
            pos = f.tell()
        if data:
            print("".join(_safe_log_line(line, language=language) for line in data.splitlines(keepends=True)), end="")
        await asyncio.sleep(interval)

def safe_delete(path: str, trash: str = '.raveneye_trash', confirmation: str = ''):
    """Move a confirmed regular file into a private, non-symlink trash folder."""
    if confirmation != 'SIM':
        raise PermissionError('Confirmation must be exactly SIM')
    src = pathlib.Path(path).expanduser()
    trash_dir = pathlib.Path(trash).expanduser()
    if not src.exists():
        raise FileNotFoundError(src)
    if src.is_symlink():
        raise PermissionError(f'Refusing to move a symbolic link: {src}')
    if not src.is_file():
        raise IsADirectoryError(src)
    if trash_dir.is_symlink():
        raise PermissionError(f'Refusing to use a symbolic link as trash: {trash_dir}')
    src_resolved = src.resolve()
    trash_resolved = trash_dir.resolve()
    if src_resolved == trash_resolved or trash_resolved in src_resolved.parents:
        raise PermissionError('Refusing to delete from the RavenEye trash directory')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    trash_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dst = trash_dir / f'{stamp}_{uuid4().hex}_{src.name}'
    shutil.move(str(src), str(dst))
    return dst

EXPORT_FORMATS = {
    "1": ("csv", ".csv"),
    "2": ("jsonl", ".jsonl"),
    "3": ("pdf", ".pdf"),
}

def format_menu(*, heading: str = "Formatos disponíveis:") -> None:
    print(heading)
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


def export_category(path: str, category: str, output: str, fmt: str | None = None):
    """Export matching JSONL events to an explicitly selected format.

    The format is never guessed as a fallback. If *fmt* is omitted, the output
    extension is accepted only when it is one of the supported formats. When
    a supported extension is missing, ``.pdf`` is appended only if fmt=pdf.
    This prevents accidentally creating an extensionless text file when the
    user intended a PDF.
    """
    src = pathlib.Path(path)
    if not src.is_file():
        raise FileNotFoundError(src)
    rows = []
    with src.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and _matches_category(obj, category):
                rows.append(redact_data(obj))

    requested = (fmt or pathlib.Path(output).suffix.lstrip(".")).lower()
    aliases = {"md": "markdown", "json": "jsonl", "jsonlines": "jsonl"}
    requested = aliases.get(requested, requested)
    if requested not in {"csv", "jsonl", "pdf"}:
        raise ValueError("Formato invalido. Use CSV, JSONL ou PDF.")

    out = pathlib.Path(output)
    if not out.suffix:
        out = out.with_suffix("." + requested)
    elif out.suffix.lower() != "." + requested:
        # Never silently write PDF bytes into a .txt/.log file.
        out = out.with_suffix("." + requested)
    if out.is_symlink() or (out.exists() and out.samefile(src)):
        raise ValueError("Invalid output path")
    out.parent.mkdir(parents=True, exist_ok=True)

    if requested == "csv":
        _write_csv(out, rows)
    elif requested == "pdf":
        from raveneye.reports.pdf import render_pdf
        report = _pdf_report_from_events(rows, src.name)
        report.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        render_pdf(report, str(out))
        if not out.is_file() or out.stat().st_size == 0 or out.read_bytes()[:4] != b"%PDF":
            raise IOError("O gerador nao produziu um PDF valido.")
        from raveneye_pkg.reports import _publish_pdf_for_easy_access
        _publish_pdf_for_easy_access(str(out))
    else:
        out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    return out



def export_report_file(path: str, output: str, fmt: str):
    """Exporta um arquivo de relatorio existente para CSV, JSONL ou PDF.

    Diferente de ``export_category``, esta funcao trabalha sobre o arquivo
    selecionado pelo usuario e nao pressupoe que ele seja um log JSONL.
    """
    src = pathlib.Path(path)
    if not src.is_file():
        raise FileNotFoundError(src)
    requested = str(fmt).lower()
    if requested not in {"csv", "jsonl", "pdf"}:
        raise ValueError("Formato invalido. Use CSV, JSONL ou PDF.")
    suffix = "." + requested
    out = pathlib.Path(output)
    if out.suffix.lower() != suffix:
        out = out.with_suffix(suffix) if out.suffix else out.with_name(out.name + suffix)
    if out.is_symlink() or (out.exists() and out.samefile(src)):
        raise ValueError("Invalid output path")
    out.parent.mkdir(parents=True, exist_ok=True)

    if src.suffix.lower() == ".pdf":
        if requested == "pdf":
            with src.open("rb") as stream:
                if stream.read(4) != b"%PDF":
                    raise ValueError("Invalid PDF")
            shutil.copy2(src, out)
            return out
        raise ValueError("Conversao direta de PDF para CSV/JSONL nao e suportada; use o PDF como origem apenas para exportacao PDF.")

    raw = src.read_text(encoding="utf-8", errors="replace")
    rows = []
    saved_report = None
    if src.suffix.lower() == ".json":
        try:
            parsed_report = json.loads(raw)
        except json.JSONDecodeError:
            parsed_report = None
        if isinstance(parsed_report, dict) and isinstance(parsed_report.get("meta"), dict) and isinstance(parsed_report.get("data"), dict):
            parsed_report = parsed_report["data"]
        report_markers = {"crawler", "google_dorks_results", "asset_intelligence", "subdomains", "target"}
        if isinstance(parsed_report, dict) and "event" not in parsed_report and report_markers.intersection(parsed_report):
            from raveneye_pkg.reports import _safe_report_for_export
            saved_report = _safe_report_for_export(parsed_report)
            for key in ("images", "screenshots", "screenshot_paths"):
                saved_report.pop(key, None)
    if saved_report is not None:
        rows = [saved_report]
    elif src.suffix.lower() in {".json", ".jsonl"}:
        for line in raw.splitlines():
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(redact_data(obj))
                else:
                    rows.append({"value": redact_data(obj)})
            except json.JSONDecodeError:
                continue
    if not rows:
        rows = [{"line": i, "content": redact_text(line)} for i, line in enumerate(raw.splitlines(), 1)]

    if requested == "csv":
        _write_csv(out, rows)
    elif requested == "jsonl":
        out.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    else:
        from raveneye.reports.pdf import render_pdf
        if saved_report is not None:
            report = saved_report
        else:
            report = _pdf_report_from_events(rows[:1000], src.name)
        report.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        render_pdf(report, str(out))
        if not out.is_file() or out.stat().st_size == 0 or out.read_bytes()[:4] != b"%PDF":
            raise IOError("O gerador nao produziu um PDF valido.")
        from raveneye_pkg.reports import _publish_pdf_for_easy_access
        _publish_pdf_for_easy_access(str(out))
    return out
