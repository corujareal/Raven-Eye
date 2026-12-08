from __future__ import annotations
import asyncio, pathlib, shutil, time, json, csv
import os
import stat
from raveneye.core.terminal_safety import strip_terminal_controls
from raveneye.core.json_safety import loads as strict_json_loads
from raveneye.core.private_output import private_output, reject_output_alias, validate_pdf_header
import warnings
from datetime import datetime, timezone
from uuid import uuid4
from raveneye.core.logger import redact_data, redact_text


def _safe_log_line(line: str) -> str:
    try:
        value = strict_json_loads(line)
    except ValueError:
        if line.lstrip().startswith(("{", "[")):
            return "[Registro JSON inválido omitido]\n"
        return strip_terminal_controls(redact_text(line.rstrip("\r\n"))) + "\n"
    value = redact_data(value)

    def terminal_safe(raw):
        if isinstance(raw, str):
            return strip_terminal_controls(raw)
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
        target = str(value.get("target", "[target omitted]"))

        def compact(raw, limit: int = 320) -> str:
            text = strip_terminal_controls(str(raw or ""))
            return " ".join(text.split())[:limit]

        if event == "scan.summary":
            vulnerability_counts = data.get("vulnerability_findings", {})
            by_stage = vulnerability_counts.get("by_stage", {}) if isinstance(vulnerability_counts, dict) else {}
            dorks = data.get("dork_search", {})
            if not isinstance(by_stage, dict):
                by_stage = {}
            if not isinstance(dorks, dict):
                dorks = {}
            pages = data.get("pages_crawled", 0)
            endpoints = data.get("endpoints", 0)
            message = (f"SCAN {compact(target, 260)} | {pages} páginas | {endpoints} endpoints | "
                       f"{by_stage.get('CONFIRMED', 0)} confirmados / {by_stage.get('PROBABLE', 0)} prováveis / "
                       f"{by_stage.get('POSSIBLE', 0)} possíveis | dorks {dorks.get('provider', 'off')}: "
                       f"{dorks.get('unique_results', 0)} respostas")
        elif event in {"vulnerability.confirmed", "vulnerability.candidate"}:
            message = (f"VULNERABILIDADE {data.get('stage', 'POSSIBLE')} [{data.get('severity', 'INFO')}] "
                       f"{compact(data.get('name'), 180)} | {compact(data.get('url'), 220)}")
        elif event == "search.summary":
            message = (f"BUSCA {compact(data.get('provider'), 80)} | {data.get('dorks_executados', 0)} consultas | "
                       f"{data.get('total_bruto', 0)} respostas brutas | {data.get('total_interessantes', 0)} resultados únicos")
        elif event == "search.response":
            message = (f"RESPOSTA {compact(data.get('provider'), 80)} [{data.get('confidence', 'baixa')}] "
                       f"{compact(data.get('titulo'), 180)} | {compact(data.get('link'), 220)} | "
                       f"{compact(data.get('snippet'), 320)}")
        elif event == "crawl.summary":
            js_urls = data.get("javascript_urls", [])
            endpoint_urls = data.get("endpoint_urls", [])
            route_templates = data.get("javascript_route_template_examples", [])
            js_count = len(js_urls) if isinstance(js_urls, list) else 0
            endpoint_count = len(endpoint_urls) if isinstance(endpoint_urls, list) else 0
            route_template_examples = len(route_templates) if isinstance(route_templates, list) else 0
            message = (f"CRAWL | {data.get('pages', 0)} páginas | {data.get('endpoints', 0)} endpoints | "
                       f"{data.get('javascript_files', 0)} arquivos JS | "
                       f"{data.get('javascript_route_templates', 0)} rotas JS dinâmicas | "
                       f"{data.get('javascript_secret_candidates', 0)} candidatos JS | {data.get('requests', 0)} requisições | "
                       f"{data.get('errors', 0)} erros | exemplos: {endpoint_count} endpoints / {js_count} JS / "
                       f"{route_template_examples} rotas dinâmicas")
        elif event == "surface.hint":
            message = (f"INDÍCIO DE ROTA [{compact(data.get('category'), 100)}] "
                       f"{compact(data.get('url'), 220)} | não verificado")
        elif event == "javascript.secret_hint":
            message = (f"CANDIDATO A SEGREDO EM JS [{compact(data.get('type'), 100)}] "
                       f"{compact(data.get('url'), 220)} | valor ocultado")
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
    if wanted in {"scanner", "vulnerability", "vulnerabilities"}:
        return event.startswith("vulnerability.") or event == "surface.hint" or wanted in str(row.get("category", "")).casefold()
    if wanted in {"dork", "dorks", "search", "busca"}:
        return event.startswith("search.") or wanted in str(row.get("category", "")).casefold()
    if wanted in {"api", "apis", "integration", "integrations"}:
        return event == "integration.status" or wanted in str(row.get("category", "")).casefold()
    if wanted in {"crawl", "crawler"}:
        return event.startswith("crawl.") or event.startswith("javascript.") or wanted in str(row.get("category", "")).casefold()
    return any(wanted in str(row.get(key, "")).casefold() for key in ("category", "severity", "event", "logger"))


def _pdf_report_from_events(rows: list[dict], fallback_target: str) -> dict:
    """Keep scan/search/API telemetry out of the PDF's vulnerability findings."""
    structured = any(isinstance(row.get("event"), str) and isinstance(row.get("data"), dict) for row in rows)
    if not structured:
        findings = [{
            "name": row.get("event") or row.get("category") or "Log event",
            "severity": str(row.get("severity", "INFO")).upper(),
            "confidence": row.get("confidence", "INFO"),
            "stage": row.get("stage", "POSSIBLE"),
            "url": row.get("url", ""),
            "description": json.dumps(row, ensure_ascii=False)[:1200],
        } for row in rows]
        return {"target": {"domain": fallback_target}, "findings": findings}

    summary_row = next((row for row in rows if row.get("event") == "scan.summary"), {})
    summary = summary_row.get("data", {}) if isinstance(summary_row.get("data"), dict) else {}
    target = str(summary_row.get("target") or next((row.get("target") for row in rows if row.get("target")), fallback_target))
    findings = []
    for row in rows:
        event = row.get("event")
        data = row.get("data", {})
        if event not in {"vulnerability.confirmed", "vulnerability.candidate"} or not isinstance(data, dict):
            continue
        findings.append({
            "name": data.get("name", data.get("id", "Finding")),
            "severity": data.get("severity", "INFO"),
            "confidence": data.get("confidence", "LOW"),
            "stage": data.get("stage", "POSSIBLE"),
            "confidence_score": data.get("confidence_score", 0),
            "url": data.get("url", ""),
            "cwe": data.get("cwe", ""),
            "cve": data.get("cve", ""),
            "description": json.dumps(data.get("evidence", {}), ensure_ascii=False)[:1200],
        })

    search_summary = next((row.get("data", {}) for row in rows if row.get("event") == "search.summary"), {})
    search_responses = [row.get("data", {}) for row in rows if row.get("event") == "search.response" and isinstance(row.get("data"), dict)]
    report = {
        "target": {"domain": target},
        "findings": findings,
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
    report["surface_hints"] = [
        row.get("data", {}) for row in rows
        if row.get("event") == "surface.hint" and isinstance(row.get("data"), dict)
    ]
    report["javascript_secrets"] = [
        row.get("data", {}) for row in rows
        if row.get("event") == "javascript.secret_hint" and isinstance(row.get("data"), dict)
    ]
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


_LOG_CHUNK_BYTES = 64 * 1024
_MAX_LOG_RECORD_BYTES = 1024 * 1024


class _LogRecordBuffer:
    """Assemble complete LF-delimited records before decoding/redaction."""

    def __init__(self):
        self.pending = bytearray()
        self.discarding = False

    def feed(self, chunk: bytes):
        for index, part in enumerate(chunk.split(b"\n")):
            if index:
                if self.discarding:
                    yield "[Registro de log excede o limite; omitido]\n"
                else:
                    try:
                        decoded = self.pending.decode("utf-8", errors="strict")
                    except UnicodeError:
                        yield "[Registro UTF-8 inválido omitido]\n"
                    else:
                        yield _safe_log_line(decoded)
                self.pending.clear()
                self.discarding = False
            if not self.discarding:
                if len(self.pending) + len(part) > _MAX_LOG_RECORD_BYTES:
                    self.pending.clear()
                    self.discarding = True
                else:
                    self.pending.extend(part)


async def watch(path: str, interval: float = .5):
    """Tail complete records, resetting partial data after rotation/truncation."""
    if interval <= 0:
        raise ValueError("interval must be > 0")
    p = pathlib.Path(path)
    pos = 0
    identity = None
    records = _LogRecordBuffer()
    while True:
        try:
            # Open nonblocking so an accidental FIFO cannot freeze the UI.
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            identity = None
            pos = 0
            records = _LogRecordBuffer()
            await asyncio.sleep(interval)
            continue
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("O leitor de logs requer um arquivo regular.")
            current = (info.st_dev, info.st_ino)
            if identity != current or info.st_size < pos:
                pos = 0
                records = _LogRecordBuffer()
            identity = current
            stream.seek(pos)
            chunk = stream.read(_LOG_CHUNK_BYTES)
            pos = stream.tell()
        for rendered in records.feed(chunk):
            print(rendered, end="", flush=True)
        # Yield to the event loop even while processing a large existing log.
        await asyncio.sleep(0 if len(chunk) == _LOG_CHUNK_BYTES else interval)


def safe_delete(path: str, trash: str = '.raveneye_trash', confirmation: str = ''):
    from raveneye.core.retention import ensure_private_directory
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
    info = src.lstat()
    if info.st_nlink != 1 or (os.name == 'posix' and info.st_uid != os.geteuid()):
        raise PermissionError('Arquivo com links adicionais ou proprietário diferente; remoção recusada.')
    if trash_dir.is_symlink():
        raise PermissionError(f'Refusing to use a symbolic link as trash: {trash_dir}')
    src_resolved = src.resolve()
    trash_resolved = trash_dir.resolve()
    if src_resolved == trash_resolved or trash_resolved in src_resolved.parents:
        raise PermissionError('Refusing to delete from the RavenEye trash directory')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    ensure_private_directory(trash_dir)
    dst = trash_dir / f'{stamp}_{uuid4().hex}_{src.name}'
    shutil.move(str(src), str(dst))
    return dst

def _spreadsheet_cell(value):
    """Prevent formula interpretation of untrusted text in CSV viewers."""
    if isinstance(value, str):
        stripped = value.lstrip()
        if (value.startswith(("\t", "\r", "\n")) or
                stripped.startswith(("=", "+", "-", "@"))):
            return "'" + value
    return value


EXPORT_FORMATS = {
    "1": ("csv", ".csv"),
    "2": ("jsonl", ".jsonl"),
    "3": ("pdf", ".pdf"),
}

def format_menu(*, heading: str = "Formatos disponiveis:") -> None:
    print(heading)
    print("  1 - CSV   (.csv)")
    print("  2 - JSONL (.jsonl)")
    print("  3 - PDF   (.pdf)")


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
    invalid = 0

    def iter_rows():
        nonlocal invalid
        with src.open(encoding="utf-8", errors="strict") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    obj = strict_json_loads(line)
                except ValueError:
                    invalid += 1
                    continue
                if not isinstance(obj, dict):
                    invalid += 1
                    continue
                if _matches_category(obj, category):
                    yield redact_data(obj)

    def warn_invalid():
        if invalid:
            warnings.warn(f"JSONL incompleto: {invalid} registro(s) inválido(s) ignorado(s).", RuntimeWarning, stacklevel=3)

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
    reject_output_alias(src, out)

    if requested == "jsonl":
        with private_output(out) as staged:
            with staged.open("w", encoding="utf-8") as stream:
                for row in iter_rows():
                    stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
            # A warning promoted to an error must abort publication.
            warn_invalid()
        return out

    rows = list(iter_rows())
    warn_invalid()
    if requested == "csv":
        keys = sorted({k for r in rows for k in r}) or ["category"]
        with private_output(out) as staged:
            with staged.open("w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow([_spreadsheet_cell(key) for key in keys])
                for row in rows:
                    w.writerow([_spreadsheet_cell(row.get(key, "")) for key in keys])
    elif requested == "pdf":
        from raveneye.reports.pdf import render_pdf
        report = _pdf_report_from_events(rows, src.name)
        report.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        with private_output(out) as staged:
            render_pdf(report, str(staged))
            validate_pdf_header(staged)
        from raveneye_pkg.reports import _publish_pdf_for_easy_access
        _publish_pdf_for_easy_access(str(out))
    return out



def _iter_jsonl_rows(lines):
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            obj = strict_json_loads(line)
        except ValueError:
            raise ValueError(f"Relatório JSONL inválido na linha {number}; exportação cancelada.") from None
        yield redact_data(obj) if isinstance(obj, dict) else {"value": redact_data(obj)}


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
    reject_output_alias(src, out)

    if src.suffix.lower() == ".pdf":
        if requested == "pdf":
            with private_output(out) as staged:
                shutil.copyfile(src, staged)
                validate_pdf_header(staged)
            return out
        raise ValueError("Conversao direta de PDF para CSV/JSONL nao e suportada; use o PDF como origem apenas para exportacao PDF.")

    # Stream JSONL-to-JSONL without retaining the whole source or parsed rows.
    # Preserve the previous splitlines() boundaries and line numbers.
    if src.suffix.lower() == ".jsonl" and requested == "jsonl":
        with private_output(out) as staged:
            with src.open("r", encoding="utf-8", errors="strict") as source, staged.open("w", encoding="utf-8") as stream:
                lines = (line for physical in source for line in physical.splitlines())
                for row in _iter_jsonl_rows(lines):
                    stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
        return out

    structured = src.suffix.lower() in {".json", ".jsonl"}
    raw = src.read_text(encoding="utf-8", errors="strict" if structured else "replace")
    rows = []
    full_scan_report = None
    parsed_document = False
    if src.suffix.lower() == ".json":
        try:
            parsed_report = strict_json_loads(raw)
            parsed_document = True
        except ValueError:
            raise ValueError("Relatório JSON inválido; exportação cancelada.") from None
        report_markers = {"vulnerability_scan", "crawler", "google_dorks_results", "findings", "vulnerabilities", "asset_intelligence", "subdomains"}
        if isinstance(parsed_report, dict) and "event" not in parsed_report and report_markers.intersection(parsed_report):
            full_scan_report = parsed_report
    if parsed_document:
        # JSON documents must be parsed as a whole; line-wise parsing loses
        # nested objects and arrays in pretty-printed reports.
        values = parsed_report if isinstance(parsed_report, list) else [parsed_report]
        rows = [redact_data(obj) if isinstance(obj, dict) else {"value": redact_data(obj)} for obj in values]
    elif src.suffix.lower() == ".jsonl":
        rows = list(_iter_jsonl_rows(raw.splitlines()))
    if not rows and not structured:
        rows = [{"line": i, "content": redact_text(line)} for i, line in enumerate(raw.splitlines(), 1)]

    if requested == "csv":
        keys = sorted({k for row in rows for k in row}) or ["content"]
        with private_output(out) as staged:
            with staged.open("w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow([_spreadsheet_cell(key) for key in keys])
                for row in rows:
                    writer.writerow([_spreadsheet_cell(row.get(key, "")) for key in keys])
    elif requested == "jsonl":
        with private_output(out) as staged:
            with staged.open("w", encoding="utf-8") as stream:
                for row in rows:
                    stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
    else:
        from raveneye.reports.pdf import render_pdf
        if full_scan_report is not None:
            from raveneye.reports.dork_results import sanitize_dork_results
            safe_report = dict(full_scan_report)
            safe_dorks = sanitize_dork_results(full_scan_report)
            safe_report.pop("google_dorks", None)
            safe_report.pop("dorks", None)
            raw_js_secrets = safe_report.get("secrets_js", [])
            if isinstance(raw_js_secrets, list):
                safe_report["secrets_js"] = [
                    {**item, "valor": "[REDACTED]"} if isinstance(item, dict) and "valor" in item else item
                    for item in raw_js_secrets
                ]
            if safe_dorks:
                safe_report["google_dorks_results"] = safe_dorks
            else:
                safe_report.pop("google_dorks_results", None)
            report = redact_data(safe_report)
        else:
            report = _pdf_report_from_events(rows[:1000], src.name)
        report.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        with private_output(out) as staged:
            render_pdf(report, str(staged))
            validate_pdf_header(staged)
        from raveneye_pkg.reports import _publish_pdf_for_easy_access
        _publish_pdf_for_easy_access(str(out))
    return out
