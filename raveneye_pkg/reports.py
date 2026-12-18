from __future__ import annotations

"""Geracao de relatorios em TXT, JSON, HTML, Markdown e CSV."""


import csv
from functools import partial
from html import escape
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
from raveneye.core import json_safety
from raveneye.core.private_files import check_destination, file_version, prepare_parent, private_open
from raveneye_pkg.local_settings import expand_local_path, report_directory
from raveneye.reports.local import (
    copy_pdf_input, finite_number as _finite_number, new_export, new_text_file, read_saved_report, report_input,
    report_time as _report_time, search_fields, write_text_file,
    field_text, status_labels, target_labels,
)
from raveneye_pkg.terminal import Fore, Style
from raveneye_pkg import state
from raveneye_pkg.i18n import LocalDisplayError, current_language, translate
from raveneye_pkg.state import vprint
from raveneye_pkg.constants import TOOL_NAME, TOOL_VERSION


def _saved(kind: str, path: str) -> None:
    if not state.QUIET_MODE:
        message = translate(current_language(), "{kind} saved to {path}")
        vprint(1, message.format(kind=kind, path=path))


def _save_error(kind: str, exc: Exception) -> str:
    if isinstance(exc, LocalDisplayError):
        return str(exc)
    template = translate(current_language(), "Could not save {kind} ({error}).")
    return template.format(kind=kind, error=type(exc).__name__)


def _dork_results_for_export(report: dict) -> dict | None:
    """Whitelist response fields so generated query strings never reach reports."""
    from raveneye.reports.dork_results import sanitize_dork_results

    return sanitize_dork_results(report)


def _safe_dork_report(report: dict) -> dict:
    """Export only supported sections and sanitized search responses."""
    allowed = {
        "target", "start_time", "elapsed", "mode", "scan_id", "timestamp",
        "ping", "ping_ip_real", "real_ip", "tech", "subdomains", "whois",
        "archive", "asset_intelligence", "parameters", "virustotal",
        "crawler", "http_enumeration", "surface", "javascript_route_templates",
        "endpoints", "urls", "screenshots", "images", "screenshot_paths",
    }
    safe = {key: value for key, value in report.items() if key in allowed}
    # Legacy JSON may contain retired analyses nested under the crawler.
    if isinstance(safe.get("crawler"), dict):
        fields = {
            "pages", "unique", "list", "endpoints", "all_urls", "file_urls", "js_urls",
            "js_route_templates", "robots", "duplicate_urls", "soft_fail_filtered", "metrics",
        }
        safe["crawler"] = {k: v for k, v in safe["crawler"].items() if k in fields}
    for provider, fields in (
        ("nmap", ("portas", "os", "status", "erro")),
        ("shodan", ("ip", "org", "os", "portas", "erro")),
    ):
        data = report.get(provider)
        if isinstance(data, dict):
            safe[provider] = {key: data[key] for key in fields if key in data}
    raw_dorks = report.get("google_dorks")
    if isinstance(raw_dorks, (list, tuple)):
        safe["google_dorks_count"] = len(raw_dorks)
    else:
        safe["google_dorks_count"] = _bounded_int(report.get("google_dorks_count", 0))
    safe.pop("google_dorks", None)
    exported = _dork_results_for_export(report)
    if exported is not None:
        safe["google_dorks_results"] = exported
    else:
        safe.pop("google_dorks_results", None)
    return safe


def _safe_report_for_export(report: dict) -> dict:
    """Redact query values, secrets, and credentials from every report format."""
    from raveneye.core.logger import redact_data

    return redact_data(_safe_dork_report(report))


def _event_target(report: dict) -> str:
    """Return only an authority for scan telemetry; paths and queries are private."""
    target = report.get("target", {})
    raw = target.get("domain", "") if isinstance(target, dict) else target
    raw = str(raw or "").strip()
    try:
        if "://" in raw:
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                return "[target omitted]"
            scheme = parsed.scheme.lower()
            host = parsed.hostname.rstrip(".").lower()
            port = parsed.port
            default = 443 if scheme == "https" else 80
            authority = f"[{host}]" if ":" in host else host
            if port and port != default:
                authority += f":{port}"
            return f"{scheme}://{authority}"
        candidate = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if candidate and all(char.isalnum() or char in ".-:[]" for char in candidate):
            return candidate.lower().rstrip(".")[:260]
    except ValueError:
        pass
    return "[target omitted]"


def _duration(report: dict) -> str:
    minutes, seconds = divmod(int(_finite_number(report.get("elapsed"))), 60)
    return f"{minutes}m{seconds:02d}s"


def _bounded_int(value: object, default: int = 0, maximum: int = 10_000_000) -> int:
    try:
        return max(0, min(maximum, int(value or 0)))
    except (TypeError, ValueError, OverflowError):
        return default


def _scan_event_records(report: dict) -> list[dict]:
    """Create versioned, secret-minimal per-run telemetry and result events."""
    from raveneye.core.urls import sanitize_url
    from raveneye.core.logger import redact_text

    target = _event_target(report)
    crawl = report.get("crawler", {}) if isinstance(report.get("crawler", {}), dict) else {}
    records: list[dict] = []
    common = {
        "schema_version": "1.0",
        "target": target,
        "scan_id": report.get("scan_id"),
    }

    def append(event: str, data: dict) -> None:
        records.append({
            **common,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
            "data": data,
        })

    dork_results = _dork_results_for_export(report)
    api_results = report.get("asset_intelligence", {})
    if not isinstance(api_results, dict):
        api_results = {}
    summary = {
        "mode": str(report.get("mode", "crawl"))[:80],
        "duration_seconds": _finite_number(report.get("elapsed", 0)),
        "pages_crawled": len(crawl.get("list", []) or []),
        "endpoints": len(crawl.get("endpoints", []) or []),
        "javascript_files": len(crawl.get("js_urls", []) or []),
        "javascript_route_templates": len(crawl.get("js_route_templates", []) or []),
        "duplicate_pages": len(crawl.get("duplicate_urls", []) or []),
        "soft_404_filtered": _bounded_int(crawl.get("soft_fail_filtered", 0)),
        "dork_search": {
            "provider": dork_results.get("provider", "not configured") if dork_results else "not configured",
            "queries_executed": dork_results.get("dorks_executados", 0) if dork_results else 0,
            "raw_responses": dork_results.get("total_bruto", 0) if dork_results else 0,
            "in_scope_responses": dork_results.get("total_em_escopo", 0) if dork_results else 0,
            "unique_results": dork_results.get("total_interessantes", 0) if dork_results else 0,
            "duplicates": dork_results.get("total_duplicados", 0) if dork_results else 0,
            "out_of_scope_dropped": dork_results.get("total_fora_de_escopo", 0) if dork_results else 0,
            "payload_echoes_dropped": dork_results.get("total_payload_echoes_omitidos", 0) if dork_results else 0,
            "notices": dork_results.get("erros", []) if dork_results else [],
        },
        "api_integrations": {
            str(provider)[:40]: {
                "status": str(result.get("status", "unknown"))[:40],
                "http_status": result.get("http_status") if isinstance(result.get("http_status"), int) else None,
            }
            for provider, result in api_results.items() if isinstance(result, dict)
        },
    }
    append("scan.summary", summary)

    if crawl:
        metrics = crawl.get("metrics", {}) if isinstance(crawl.get("metrics", {}), dict) else {}
        raw_js_urls = crawl.get("js_urls", [])
        raw_endpoints = crawl.get("endpoints", [])
        raw_route_templates = crawl.get("js_route_templates", [])
        js_urls = [sanitize_url(value) for value in raw_js_urls if isinstance(value, str)] if isinstance(raw_js_urls, list) else []
        endpoints = [sanitize_url(value) for value in raw_endpoints if isinstance(value, str)] if isinstance(raw_endpoints, list) else []
        route_templates = [sanitize_url(value) for value in raw_route_templates if isinstance(value, str)] if isinstance(raw_route_templates, list) else []
        append("crawl.summary", {
            "pages": len(crawl.get("list", []) or []),
            "requests": _bounded_int(metrics.get("requests", 0)),
            "errors": _bounded_int(metrics.get("errors", 0)),
            "endpoints": len(raw_endpoints) if isinstance(raw_endpoints, list) else 0,
            "javascript_files": len(raw_js_urls) if isinstance(raw_js_urls, list) else 0,
            "javascript_route_templates": len(raw_route_templates) if isinstance(raw_route_templates, list) else 0,
            "duplicate_pages": len(crawl.get("duplicate_urls", []) or []),
            "soft_404_filtered": _bounded_int(crawl.get("soft_fail_filtered", 0)),
            "javascript_urls": list(dict.fromkeys(value for value in js_urls if value))[:50],
            "endpoint_urls": list(dict.fromkeys(value for value in endpoints if value))[:50],
            "javascript_route_template_examples": list(dict.fromkeys(value for value in route_templates if value))[:50],
        })

    if dork_results:
        append("search.summary", search_fields("search.summary", dork_results))
        for item in dork_results.get("interessantes", []):
            append("search.response", search_fields("search.response", item))

    for provider, result in api_results.items():
        if not isinstance(result, dict):
            continue
        append("integration.status", {
            "provider": str(provider)[:40],
            "status": str(result.get("status", "unknown"))[:40],
            "http_status": result.get("http_status") if isinstance(result.get("http_status"), int) else None,
            "message": redact_text(str(result.get("message", "")))[:240],
        })
    return records


def save_scan_events(report: dict, filename: str) -> None:
    """Write per-scan JSONL atomically with owner-only permissions where supported."""
    with new_text_file(filename) as stream:
        for record in _scan_event_records(report):
            json.dump(record, stream, ensure_ascii=False, allow_nan=False, default=str)
            stream.write("\n")


def _report_link(value: object) -> str:
    """Return a link only for credential-free HTTP(S) URLs."""
    try:
        parsed = urlsplit(str(value or ""))
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname and not parsed.username and not parsed.password:
            return str(value)
    except ValueError:
        pass
    return ""


def _markdown_dork_text(value: object, limit: int = 500) -> str:
    """Render already filtered search response text."""
    from raveneye.core.logger import redact_text

    return _markdown_escape(redact_text(value)[:limit])


def _markdown_escape(value: object) -> str:
    """Escape plain text before inserting it into a Markdown report."""
    text = escape(str(value or ""))
    for marker in ("\\", "`", "*", "_", "[", "]", "!", "(", ")", "#", "+", "-", "|", ">"):
        text = text.replace(marker, "\\" + marker)
    return text


def _csv_safe_cell(value: object) -> str:
    """Prevent search-controlled text from being interpreted as a spreadsheet formula."""
    text = "" if value is None else str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


# ==================================================================
# FUNÇÕES — Relatório TXT (BUG FIX: nmap e google hacking garantidos)
# ==================================================================
def save_report(report: dict, filename: str, link_limit: int) -> None:
    """Salva relatório completo em formato TXT."""
    report = _safe_report_for_export(report)
    crawl = report.get("crawler", {})
    language = current_language()
    tr = partial(translate, language)
    missing = tr("No data")
    domain, ip = target_labels(report, missing)
    now = _report_time(report)

    subdomains = report.get("subdomains", [])

    try:
        with new_text_file(filename) as f:
            f.write("=" * 90 + "\n")
            f.write(f"              RAVEN EYE v{TOOL_VERSION} - {tr('Final report').upper()}\n")
            f.write("=" * 90 + "\n")
            f.write(f"{tr('Date')}: {now}\n")
            f.write(f"{tr('Duration')}: {_duration(report)}\n")
            f.write("=" * 90 + "\n\n")

            f.write(f"[ {tr('Executive summary').upper()} ]\n")
            f.write(f"{tr('Pages')}: {len(crawl.get('list', []))} | ")
            f.write(f"{tr('Endpoints')}: {len(crawl.get('endpoints', []))} | ")
            f.write(f"{tr('Files')}: {len(crawl.get('file_urls', []))}\n")
            f.write(f"{tr('Subdomains')}: {len(subdomains)}\n")
            f.write(
                f"{tr('Duplicate pages')}: {len(crawl.get('duplicate_urls', []))} | "
                f"{tr('Filtered soft 404s')}: {crawl.get('soft_fail_filtered', 0)}\n\n"
            )

            f.write(f"[ {tr('Target').upper()} ]\n")
            f.write(f"{tr('Domain')}: {domain}\n")
            f.write(f"IP: {ip}\n")
            ping = report.get("ping")
            f.write(f"{tr('Ping')}: {tr('No data') if ping in (None, '') else ping}\n\n")

            real_ip = report.get("real_ip", {})
            if real_ip.get("dominio_atras_de_cdn"):
                f.write("[ IP REAL POR TRAS DO CDN/WAF ]\n")
                f.write(f"CDN detectado: {real_ip.get('cdn_detectado', 'N/A')} "
                        f"(ranges: {real_ip.get('fonte_ranges', 'N/A')})\n")
                candidatos = real_ip.get("candidatos", [])
                if candidatos:
                    f.write(f"Candidatos a IP de origem real ({len(candidatos)}):\n")
                    for c in candidatos:
                        f.write(f"  {c['ip']}  <- {c['subdominio']}\n")
                        f.write(f"    Motivo: {c['motivo']}\n")
                    ping_real = report.get("ping_ip_real")
                    if ping_real:
                        f.write(f"\n  Ping direto no candidato principal ({ping_real['ip']}, "
                                f"via {ping_real['origem']}): {ping_real['resultado']}\n")
                    f.write("  IMPORTANTE: confirme manualmente antes de reportar/testar contra\n")
                    f.write("  esse IP — o site pode nao servir o mesmo conteudo, e testar direto\n")
                    f.write("  a origem pode estar fora do escopo do programa de bug bounty.\n")
                else:
                    f.write("Nenhum candidato a IP real encontrado (subdominios conhecidos\n")
                    f.write("tambem estao atras do CDN, e nao ha IP declarado no SPF).\n")
                f.write("\n")

            tech = report.get("tech", {})
            f.write(f"[ {tr('Detected technologies').upper()} ]\n")
            f.write(f"{tr('Server')}: {tech.get('servidor', tr('Unknown'))}\n")
            f.write(f"{tr('Languages')}: {', '.join(tech.get('linguagens') or []) or tr('No data')}\n")
            f.write(f"CMS: {tech.get('cms') or tr('Not detected')}\n")
            f.write(f"{tr('Frameworks')}: {', '.join(tech.get('frameworks') or []) or tr('Not detected')}\n")
            f.write(f"WAF: {tech.get('waf') or tr('Not detected')}\n")
            f.write(f"CDN: {tech.get('cdn') or tr('Not detected')}\n\n")

            if "whois" in report and isinstance(report["whois"], dict):
                w = report["whois"]
                f.write("[ WHOIS ]\n")
                if w.get("erro"):
                    f.write(f"  {tr('[ERROR]')} {field_text(w['erro'], missing)}\n\n")
                else:
                    for label, key in (
                        (tr("Registrar"), "registrador"), (tr("Created on"), "criacao"),
                        (tr("Expires on"), "expiracao"), (tr("Name servers"), "name_servers"),
                        (tr("Contact email"), "email_contato"),
                    ):
                        value = w.get(key)
                        if isinstance(value, list):
                            value = ", ".join(filter(None, (field_text(item, "") for item in value)))
                        f.write(f"{label}: {field_text(value, missing)}\n")
                    f.write("\n")

            if "archive" in report and isinstance(report["archive"], dict):
                if report["archive"].get("status") == "ok":
                    f.write("[ WAYBACK ]\n")
                    f.write(f"{tr('Archived page')}: {field_text(report['archive'].get('url'), missing)}\n")
                    stamp = report["archive"].get("timestamp")
                    date = str(stamp) if type(stamp) is int else field_text(stamp, missing)
                    f.write(f"{tr('Date')}: {date}\n\n")

            # Nmap
            nmap_data = report.get("nmap")
            if isinstance(nmap_data, dict):
                f.write("[ NMAP ]\n")
                f.write(f"Status: {nmap_data.get('status', 'N/A')}\n")
                if nmap_data.get("erro"):
                    f.write(f"  ERRO: {nmap_data['erro']}\n")
                portas = nmap_data.get("portas", [])
                if portas:
                    f.write(f"  Portas abertas ({len(portas)}):\n")
                    for svc in portas:
                        f.write(f"    {svc}\n")
                else:
                    f.write("  Nenhuma porta aberta detectada (filtradas ou host down)\n")
                if nmap_data.get("os"):
                    f.write(f"  SO Detectado: {nmap_data['os']}\n")
                f.write("\n")
            elif isinstance(nmap_data, str):
                # Retrocompatibilidade
                f.write(f"[ NMAP ]\n  {nmap_data}\n\n")

            if "shodan" in report and isinstance(report["shodan"], dict):
                s = report["shodan"]
                f.write("[ SHODAN ]\n")
                if s.get("erro"):
                    f.write(f"  ERRO: {s['erro']}\n\n")
                else:
                    f.write(f"IP: {s.get('ip', 'N/A')}\n")
                    f.write(f"Org: {s.get('org', 'N/A')}\n")
                    f.write(f"OS: {s.get('os', 'N/A')}\n")
                    f.write(f"Portas: {', '.join(map(str, s.get('portas', [])))}\n")
                    f.write("\n")

            asset_intelligence = report.get("asset_intelligence", {})
            if isinstance(asset_intelligence, dict) and asset_intelligence:
                f.write(f"[ {tr('API data').upper()} ]\n")
                provider_labels = {
                    "censys": "Censys",
                    "netlas": "Netlas",
                    "leakix": "LeakIX",
                }
                for provider, item in asset_intelligence.items():
                    if not isinstance(item, dict):
                        continue
                    label = provider_labels.get(str(provider).lower(), str(provider)[:40])
                    status, code, message = status_labels(item, tr("Unknown"))
                    suffix = f" | HTTP {code}" if code else ""
                    f.write(f"  {label}: {status[:40]}{suffix}\n")
                    if message:
                        f.write(f"    {tr('Details')}: {message}\n")
                    data = item.get("data")
                    if not isinstance(data, dict):
                        continue
                    # The integration returns compact provider summaries only;
                    # render known fields explicitly to avoid leaking banners.
                    for key in ("ip", "organization", "asn", "service_count", "ports",
                                "domains", "dns_names", "software", "services_count"):
                        if key not in data or data[key] in (None, "", [], {}):
                            continue
                        value = data[key]
                        if isinstance(value, list):
                            value = ", ".join(str(part)[:100] for part in value[:20])
                            if len(data[key]) > 20:
                                value += f" … (+{len(data[key]) - 20})"
                        f.write(f"    {key}: {str(value)[:500]}\n")
                f.write("\n")

            # Persist results only. Search queries may contain sensitive payloads.
            dorks_count = report.get("google_dorks_count", 0)
            f.write(f"[ {tr('Search results').upper()} | {tr('Queries')}: {dorks_count} | {tr('Query text omitted')} ]\n")
            gdr = _dork_results_for_export(report)
            if gdr:
                summary = tr("{queries} queries | {raw} raw responses | {unique} unique results").format(
                    queries=gdr.get("dorks_executados", 0), raw=gdr.get("total_bruto", 0),
                    unique=gdr.get("total_interessantes", 0),
                )
                f.write(f"{tr('Source')}: {gdr.get('provider', 'N/A')} | {summary}\n")
                for item in gdr.get("interessantes", []):
                    f.write(f"  {item.get('titulo', '')}\n")
                    f.write(f"    {item.get('link', '')}\n")
                    if item.get("snippet"):
                        f.write(f"    {item['snippet'][:300]}\n")
                    f.write("\n")
                if gdr.get("erros"):
                    f.write(f"  {tr('Warnings')}: {'; '.join(gdr['erros'][:3])}\n")
                f.write("\n")

            if subdomains:
                f.write(f"[ {tr('Subdomains').upper()} (crt.sh) ] ({len(subdomains)})\n")
                for sub in subdomains[:100]:
                    f.write(f"  {sub}\n")
                f.write("\n")

            robots = crawl.get("robots", {})
            if robots:
                f.write("[ ROBOTS.TXT / SITEMAP ]\n")
                disallowed = robots.get("robots_disallowed", [])
                if disallowed:
                    f.write(f"  Disallow ({len(disallowed)} paths):\n")
                    for u in disallowed[:50]:
                        f.write(f"    {u}\n")
                sitemaps = robots.get("sitemap_urls", [])
                if sitemaps:
                    f.write(f"  Sitemaps: {', '.join(sitemaps[:5])}\n")
                f.write("\n")

            params = report.get("parameters", {})
            if params:
                f.write(f"[ {tr('URL parameters').upper()} ]\n")
                for param, urls_list in list(params.items())[:50]:
                    f.write(f"  {param} ({len(urls_list)} URLs)\n")
                    for pu in urls_list[:3]:
                        f.write(f"    {pu}\n")
                f.write("\n")

            duplicate_urls = crawl.get("duplicate_urls", [])
            if duplicate_urls:
                f.write(f"[ {tr('Duplicate pages').upper()} ] ({len(duplicate_urls)})\n")
                f.write("  " + tr("The following pages have identical content.") + "\n")
                for d in duplicate_urls[:30]:
                    f.write(f"  {d['url']}\n    (= {d['duplicado_de']})\n")
                f.write("\n")

            endpoints = crawl.get("endpoints", [])
            f.write(f"[ {tr('Endpoints').upper()} ] ({len(endpoints)})\n")
            for ep in sorted(endpoints)[:link_limit]:
                f.write(f"  {ep}\n")
            f.write("\n")

            file_urls = crawl.get("file_urls", [])
            if file_urls:
                f.write(f"[ {tr('Files').upper()} ]\n")
                for fu in file_urls:
                    f.write(f"  {fu}\n")
                f.write("\n")

            pages = crawl.get("list", [])
            f.write(f"[ {tr('Links').upper()} ] ({len(pages)})\n")
            if pages:
                groups: dict = {}
                for p in pages:
                    groups.setdefault(p.get("class", tr("Unclassified")), []).append(p)
                for cat, lst in groups.items():
                    f.write(f"\n  > {cat} ({len(lst)}):\n")
                    for idx, p in enumerate(lst[:link_limit], 1):
                        dup_tag = f" [{tr('Duplicate').upper()}]" if p.get("duplicado") else ""
                        f.write(f"     {idx}. {p['url']}{dup_tag}\n")
                        if p.get("title"):
                            f.write(f"        {tr('Title')}: {p['title'][:80]}\n")
                    if len(lst) > link_limit:
                        f.write(f"        {tr('Additional links')}: {len(lst) - link_limit}\n")
            else:
                f.write("  " + tr("No pages recorded.") + "\n")

            f.write("\n" + "=" * 90 + "\n")
    except (IOError, PermissionError) as e:
        print(Fore.RED + _save_error("TXT", e) + Style.RESET_ALL, file=sys.stderr)
        raise


def _save_url_list(values, filename: str, label: str) -> bool:
    """Report success for the current export only."""
    try:
        write_text_file(filename, "\n".join(sorted(values)))
    except OSError as exc:
        print(_save_error(label, exc), file=sys.stderr)
        return False
    _saved(label, filename)
    return True


def save_wordlist(report: dict, filename: str) -> bool:
    """Save the URLs from an existing report."""
    urls = _safe_report_for_export(report).get("crawler", {}).get("all_urls", [])
    return _save_url_list(urls, filename, "URLs")


def save_endpoints(report: dict, filename: str) -> bool:
    endpoints = _safe_report_for_export(report).get("crawler", {}).get("endpoints", [])
    return _save_url_list(endpoints, filename, translate(current_language(), "Endpoints"))


def save_dorks_file(report: dict, filename: str) -> bool:
    """Salva respostas de buscas automatizadas sem payloads de consulta.
    
    BUG FIX: garante que logs do Google Hacking apareçam no leitor de logs.
    """
    dorks_count = report.get("google_dorks_count", len(report.get("google_dorks", []) or []))
    domain = report.get("target", {}).get("domain", "alvo")
    gdr = _dork_results_for_export(report)
    lines = [
        f"# RavenEye automated search results — {domain}",
        f"# Gerado em: {datetime.datetime.now().isoformat()}",
        f"# Consultas possíveis: {dorks_count}; conteúdo das consultas omitido",
        f"# Fonte: {gdr.get('provider', 'nenhuma busca automática') if gdr else 'nenhuma busca automática'}",
        f"# Consultas executadas: {gdr.get('dorks_executados', 0) if gdr else 0}",
        f"# Respostas brutas: {gdr.get('total_bruto', 0) if gdr else 0}",
        f"# Resultados únicos em escopo: {gdr.get('total_interessantes', 0) if gdr else 0}",
        f"# Respostas fora de escopo descartadas: {gdr.get('total_fora_de_escopo', 0) if gdr else 0}",
        f"# Duplicatas removidas: {gdr.get('total_duplicados', 0) if gdr else 0}",
        f"# Respostas que repetiam uma consulta e foram omitidas: {gdr.get('total_payload_echoes_omitidos', 0) if gdr else 0}",
        "",
    ]
    if gdr:
        for item in gdr.get("interessantes", []):
            lines.append(f"{item.get('titulo', '')}")
            lines.append(f"  {item.get('link', '')}")
            if item.get("snippet"):
                lines.append(f"  {item['snippet'][:300]}")
            lines.append("")
        if gdr.get("erros"):
            lines.append("Avisos: " + "; ".join(gdr["erros"][:3]))

    try:
        abs_path = str(Path(filename).resolve())
        write_text_file(filename, "\n".join(lines))
        _saved(translate(current_language(), "Search results"), abs_path)
    except OSError as exc:
        print(Fore.RED + _save_error(translate(current_language(), "Search results"), exc) + Style.RESET_ALL, file=sys.stderr)
        return False
    return True


def save_nmap_file(report: dict, filename: str) -> bool:
    """Salva arquivo separado do resultado Nmap para o leitor de logs.
    
    BUG FIX: garante que logs do Nmap apareçam no leitor de logs.
    """
    nmap_data = report.get("nmap")
    domain = report.get("target", {}).get("domain", "alvo")
    ip = report.get("target", {}).get("ip", "N/A")

    lines = [
        f"# RavenEye Nmap Report — {domain} ({ip})",
        f"# Gerado em: {datetime.datetime.now().isoformat()}",
        "",
    ]

    if isinstance(nmap_data, dict):
        lines.append(f"Status: {nmap_data.get('status', 'N/A')}")
        if nmap_data.get("erro"):
            lines.append(f"ERRO: {nmap_data['erro']}")
        portas = nmap_data.get("portas", [])
        lines.append(f"\n## PORTAS ABERTAS ({len(portas)})")
        if portas:
            for svc in portas:
                lines.append(f"  {svc}")
        else:
            lines.append("  Nenhuma porta aberta detectada")

        os_info = nmap_data.get("os", "")
        if os_info:
            lines.append(f"\n## SISTEMA OPERACIONAL\n  {os_info}")

    elif isinstance(nmap_data, str):
        lines.append(f"Resultado: {nmap_data}")
    else:
        lines.append("Nmap nao executado nesta varredura.")

    try:
        abs_path = str(Path(filename).resolve())
        write_text_file(filename, "\n".join(lines))
        _saved("Nmap", abs_path)
    except OSError as exc:
        print(Fore.RED + _save_error("Nmap", exc) + Style.RESET_ALL, file=sys.stderr)
        return False
    return True


# ==================================================================
# FUNÇÕES — Relatório JSON
# ==================================================================
def save_report_json(report: dict, filename: str) -> None:
    """Salva relatório estruturado em JSON."""
    report = _safe_report_for_export(report)

    crawl = report.get("crawler", {})
    output = {
        "meta": {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "timestamp": _report_time(report),
            "target": report.get("target", {}),
        },
        "summary": {
            "duration_seconds": _finite_number(report.get("elapsed")),
            "pages_crawled": len(crawl.get("list", [])),
            "endpoints": len(crawl.get("endpoints", [])),
            "subdomains": len(report.get("subdomains", [])),
            "google_dorks": report.get("google_dorks_count", 0),
        },
        "data": {
            k: v for k, v in report.items()
            if k not in ("start_time", "elapsed")
        },
    }
    try:
        with new_text_file(filename) as stream:
            json.dump(output, stream, indent=2, ensure_ascii=False, allow_nan=False, default=str)
        _saved("JSON", filename)
    except (IOError, PermissionError) as e:
        vprint(2, "[WARN] " + _save_error("JSON", e))
        raise


# ==================================================================
# FUNÇÕES — Relatório HTML
# ==================================================================
def save_report_html(report: dict, filename: str) -> None:
    """Salva relatório HTML independente."""
    report = _safe_report_for_export(report)
    crawl = report.get("crawler", {})
    language = current_language()
    tr = partial(translate, language)
    domain, ip = target_labels(report, tr("No data"))
    now = _report_time(report)

    def section(title: str, content: str, color: str = "#388bfd") -> str:
        return f"""
<details open>
<summary style="color:{color};font-size:16px;font-weight:bold;cursor:pointer;padding:8px 0">{title}</summary>
<div style="padding:8px 16px">{content}</div>
</details>
<hr style="border-color:#21262d">
"""

    html_parts = [f"""<!DOCTYPE html>
<html lang="{'pt-BR' if language == 'pt' else language}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RavenEye {tr('Security report')} — {escape(domain)}</title>
<style>
  body {{ background:#0d1117; color:#e6edf3; font-family:'Courier New',monospace; margin:0; padding:20px; }}
  a {{ color:#58a6ff; }}
  table {{ border-collapse:collapse; width:100%; }}
  th {{ background:#161b22; padding:8px; text-align:left; }}
  td {{ padding:6px 8px; border-bottom:1px solid #21262d; }}
  tr:hover {{ background:#161b22; }}
  h1 {{ color:#58a6ff; border-bottom:2px solid #21262d; padding-bottom:8px; }}
  h2 {{ color:#8b949e; font-size:13px; }}
  pre {{ background:#161b22; padding:12px; border-radius:6px; overflow-x:auto; font-size:12px; }}
  code {{ color:#f0883e; }}
  details summary {{ list-style:none; }}
  details summary::before {{ content:"[+] "; }}
  details[open] summary::before {{ content:"[-] "; }}
</style>
</head>
<body>
<h1>RavenEye v{TOOL_VERSION} — {tr('Security report')}</h1>
<h2>{tr('Target')}: {escape(domain)} | IP: {escape(ip)} | {now} | {tr('Duration')}: {_duration(report)}</h2>
"""]

    subdomains = report.get("subdomains", [])
    dorks_count = report.get("google_dorks_count", 0)

    summary_html = f"""
<table>
<tr><th>{tr('Metric')}</th><th>{tr('Value')}</th></tr>
<tr><td>{tr('Pages')}</td><td>{len(crawl.get('list',[]))}</td></tr>
<tr><td>{tr('Endpoints')}</td><td>{len(crawl.get('endpoints',[]))}</td></tr>
<tr><td>{tr('Subdomains')}</td><td>{len(subdomains)}</td></tr>
<tr><td>{tr('Queries')}</td><td>{dorks_count}</td></tr>
</table>"""
    html_parts.append(section(tr("Executive summary"), summary_html, "#58a6ff"))

    real_ip = report.get("real_ip", {})
    if real_ip.get("dominio_atras_de_cdn"):
        candidatos = real_ip.get("candidatos", [])
        ri_html = f"<p>CDN detectado: <b>{escape(str(real_ip.get('cdn_detectado', 'N/A')))}</b> (ranges: {escape(str(real_ip.get('fonte_ranges', 'N/A')))})</p>"
        if candidatos:
            ri_html += "<table><tr><th>IP candidato</th><th>Origem</th><th>Motivo</th></tr>"
            for c in candidatos:
                ri_html += f"<tr><td><code>{escape(str(c['ip']))}</code></td><td>{escape(str(c['subdominio']))}</td><td>{escape(str(c['motivo']))}</td></tr>"
            ri_html += "</table>"
            ping_real = report.get("ping_ip_real")
            if ping_real:
                ri_html += f"<p>Ping direto no candidato principal (<code>{escape(str(ping_real['ip']))}</code>): {escape(str(ping_real['resultado']))}</p>"
            ri_html += ("<p style='color:#d29922'>⚠ Confirme manualmente antes de reportar/testar contra esse IP — "
                        "pode estar fora do escopo do programa de bug bounty.</p>")
        else:
            ri_html += "<p>Nenhum candidato a IP real encontrado.</p>"
        html_parts.append(section("IP Real por tras do CDN/WAF", ri_html, "#d29922"))

    # Nmap
    nmap_data = report.get("nmap")
    if isinstance(nmap_data, dict):
        nmap_html = f"<p>Status: {escape(str(nmap_data.get('status', 'N/A')))}</p>"
        if nmap_data.get("erro"):
            nmap_html += f"<p style='color:#da3633'>ERRO: {escape(str(nmap_data['erro']))}</p>"
        portas = nmap_data.get("portas", [])
        if portas:
            nmap_html += "<table><tr><th>Porta/Protocolo</th></tr>"
            for svc in portas:
                nmap_html += f"<tr><td><code>{escape(str(svc))}</code></td></tr>"
            nmap_html += "</table>"
        else:
            nmap_html += "<p>Nenhuma porta aberta detectada</p>"
        html_parts.append(section(f"Nmap ({len(portas)} portas)", nmap_html, "#3fb950"))

    asset_intelligence = report.get("asset_intelligence", {})
    if isinstance(asset_intelligence, dict) and asset_intelligence:
        rows = []
        provider_labels = {"censys": "Censys", "netlas": "Netlas", "leakix": "LeakIX"}
        data_keys = (
            "ip", "organization", "asn", "service_count", "ports", "domains",
            "dns_names", "software", "services_count",
        )
        for provider, item in asset_intelligence.items():
            if not isinstance(item, dict):
                continue
            label = provider_labels.get(str(provider).lower(), str(provider)[:40])
            status, code, message = status_labels(item, tr("Unknown"))
            status_value = status[:40] + (f" (HTTP {code})" if code else "")
            details = []
            if message:
                details.append(message)
            data = item.get("data")
            if isinstance(data, dict):
                for key in data_keys:
                    value = data.get(key)
                    if value in (None, "", [], {}):
                        continue
                    if isinstance(value, list):
                        extra_count = max(0, len(value) - 20)
                        value = ", ".join(str(part)[:100] for part in value[:20])
                        if extra_count:
                            value += f" … (+{extra_count})"
                    details.append(f"{key}: {str(value)[:500]}")
            rows.append(
                f"<tr><td>{escape(label)}</td><td>{escape(status_value)}</td>"
                f"<td>{escape('; '.join(details))}</td></tr>"
            )
        if rows:
            intelligence_html = (
                f"<table><tr><th>{tr('Provider')}</th><th>{tr('Status')}</th><th>{tr('Details')}</th></tr>"
                + "".join(rows) + "</table>"
            )
            html_parts.append(section(tr("API data"), intelligence_html, "#58a6ff"))

    # Query payloads are intentionally excluded; only sanitized responses remain.
    gdr = _dork_results_for_export(report)
    if gdr:
        summary = tr("{queries} queries | {raw} raw responses | {unique} unique results").format(
            queries=gdr.get("dorks_executados", 0), raw=gdr.get("total_bruto", 0),
            unique=gdr.get("total_interessantes", 0),
        )
        gd_html = (f"<p>{tr('Source')}: {escape(str(gdr.get('provider', 'N/A')))} | {escape(summary)}</p>"
                   f"<table><tr><th>{tr('Response')}</th></tr>")
        for item in gdr.get("interessantes", [])[:50]:
            title = escape(str(item.get("titulo", "")))
            link = escape(_report_link(item.get("link")), quote=True)
            snippet = escape(str(item.get("snippet", "")))
            gd_html += (f"<tr><td>{title}<br><a href='{link}' rel='noreferrer noopener'>{link}</a><br>{snippet}</td></tr>")
        gd_html += "</table>"
        html_parts.append(section(tr("Search results"), gd_html, "#d29922"))

    endpoints = crawl.get("endpoints", [])
    ep_html = f"<p>{tr('Endpoints')}: {len(endpoints)}</p><pre>" + "\n".join(escape(str(v)) for v in sorted(endpoints)[:200]) + "</pre>"
    html_parts.append(section(tr("Endpoints"), ep_html))

    if subdomains:
        sub_html = "<pre>" + "\n".join(escape(str(v)) for v in subdomains[:200]) + "</pre>"
        html_parts.append(section(f"{tr('Subdomains')} ({len(subdomains)})", sub_html))

    html_parts.append("</body></html>")
    try:
        write_text_file(filename, "".join(html_parts))
        _saved("HTML", filename)
    except (IOError, PermissionError) as e:
        vprint(2, "[WARN] " + _save_error("HTML", e))
        raise


# ==================================================================
# FUNÇÕES — Salvar todos os relatórios (BUG FIX: dorks e nmap sempre salvos)
# ==================================================================
def save_report_markdown(report: dict, filename: str) -> None:
    """Salva relatório resumido em Markdown (ideal para GitHub/GitLab/Notion)."""
    report = _safe_report_for_export(report)
    crawl = report.get("crawler", {})
    tr = partial(translate, current_language())
    domain, ip = target_labels(report, tr("No data"))
    now = _report_time(report)
    lines = [
        f"# RavenEye v{TOOL_VERSION} — {tr('Security report')}",
        "",
        f"**{tr('Target')}:** {_markdown_escape(domain)} ({_markdown_escape(ip)})  ",
        f"**{tr('Date')}:** {now}  ",
        f"**{tr('Duration')}:** {_duration(report)}",
        "",
        "## " + tr("Executive summary"),
        "",
        f"- {tr('Pages')}: {len(crawl.get('list', []))}",
        f"- {tr('Endpoints')}: {len(crawl.get('endpoints', []))}",
        f"- {tr('Subdomains')}: {len(report.get('subdomains', []))}",
        f"- {tr('Queries')}: {report.get('google_dorks_count', 0)}",
        "",
    ]

    dork_results = _dork_results_for_export(report)
    if dork_results:
        lines.extend(["## " + tr("Search results"), "", f"{tr('Source')}: {_markdown_dork_text(dork_results.get('provider', 'N/A'), 160)} ({tr('Query text omitted')})", ""])
        for item in dork_results.get("interessantes", [])[:50]:
            title = _markdown_dork_text(item.get("titulo", ""), 240)
            lines.append(f"- {title}")
            safe_link = _report_link(item.get("link"))
            if safe_link:
                lines.append(f"  - <{safe_link}>")
            if item.get("snippet"):
                lines.append(f"  - {_markdown_dork_text(item['snippet'], 300)}")
        lines.append("")

    asset_intelligence = report.get("asset_intelligence", {})
    if isinstance(asset_intelligence, dict) and asset_intelligence:
        provider_labels = {"censys": "Censys", "netlas": "Netlas", "leakix": "LeakIX"}
        lines.extend(["## " + tr("API data"), ""])
        for provider, item in asset_intelligence.items():
            if not isinstance(item, dict):
                continue
            label = provider_labels.get(str(provider).lower(), str(provider)[:40])
            status, code, message = status_labels(item, tr("Unknown"))
            status = status[:40] + (f" (HTTP {code})" if code else "")
            lines.append(f"- **{_markdown_escape(label)}:** `{_markdown_escape(status)}`")
            if message:
                lines.append(f"  - {_markdown_escape(message)}")
            data = item.get("data")
            if isinstance(data, dict):
                for key in ("ip", "organization", "asn", "service_count", "ports",
                            "domains", "dns_names", "software", "services_count"):
                    value = data.get(key)
                    if value in (None, "", [], {}):
                        continue
                    if isinstance(value, list):
                        extra_count = max(0, len(value) - 20)
                        value = ", ".join(str(part)[:100] for part in value[:20])
                        if extra_count:
                            value += f" … (+{extra_count})"
                    lines.append(f"  - `{_markdown_escape(key)}`: {_markdown_escape(str(value)[:500])}")
        lines.append("")

    lines.append("## " + tr("Subdomains") + " (crt.sh)")
    lines.append("")
    subs = report.get("subdomains", [])
    if subs:
        for s in subs[:100]:
            lines.append(f"- {_markdown_escape(s)}")
    else:
        lines.append("_" + tr("No subdomains recorded.") + "_")

    try:
        write_text_file(filename, "\n".join(lines))
        _saved("Markdown", filename)
    except (IOError, PermissionError) as e:
        vprint(2, "[WARN] " + _save_error("Markdown", e))
        raise


def save_report_csv(report: dict, filename: str) -> None:
    """Exporta os registros disponíveis sem interpretar fórmulas."""
    report = _safe_report_for_export(report)
    rows = [["categoria", "alvo", "detalhe"]]
    for page in report.get("crawler", {}).get("list", []):
        if isinstance(page, dict):
            rows.append(["URL", page.get("url", ""), page.get("title", "")])
    for domain in report.get("subdomains", []):
        rows.append(["Subdominio (crt.sh)", domain, ""])
    results = _dork_results_for_export(report) or {}
    for item in results.get("interessantes", []):
        rows.append(["Busca automatizada — respostas", item.get("link", ""),
                     f"{item.get('titulo', '')} — {item.get('snippet', '')[:300]}"])

    try:
        with new_text_file(filename, newline="") as f:
            csv.writer(f).writerows([[_csv_safe_cell(cell) for cell in row] for row in rows])
        _saved("CSV", filename)
    except (IOError, PermissionError) as e:
        vprint(2, "[WARN] " + _save_error("CSV", e))
        raise


def _publish_pdf_for_easy_access(filename: str, target_dir: str | None = None) -> str:
    """Publica uma cópia do PDF em um diretório central de fácil acesso.

    Mantém o PDF original junto ao scan e cria uma cópia estável em
    ``reports/PDF``. Também atualiza ``LATEST.pdf`` e um índice textual.
    """
    src = Path(filename).expanduser().absolute()
    if check_destination(src, writing=False) is None:
        raise FileNotFoundError(src)
    directory = Path(target_dir) if target_dir is not None else report_directory() / "PDF"
    dest_dir = directory.expanduser().absolute()
    prepare_parent(dest_dir / "LATEST.pdf")
    dest = dest_dir / src.name
    latest = dest_dir / "LATEST.pdf"
    index = dest_dir / "INDEX.txt"
    if dest == index or any(p.is_symlink() or (p.exists() and not p.is_file())
                            for p in (dest, latest, index)):
        raise PermissionError("Invalid PDF destination")

    # The index is read back into a new file. Reject indirect inputs before
    # publishing either copy, even when the linked file is owned by this user.
    previous_index = check_destination(index)

    with tempfile.TemporaryDirectory(dir=dest_dir) as folder:
        staging = Path(folder)
        temporary = staging / "copy.pdf"
        if not copy_pdf_input(src, temporary):
            raise IOError(translate(current_language(), "The PDF signature is missing."))
        # Use the same verified bytes for the named copy and LATEST.
        if src != dest:
            for number in range(1000):
                name = src.name if not number else f"{src.stem}-{number}{src.suffix}"
                dest = dest_dir / name
                if dest == latest:
                    continue
                try:
                    with new_export(dest) as staged:
                        shutil.copyfile(temporary, staged)
                except FileExistsError:
                    continue
                break
            else:
                raise FileExistsError(dest)

        entry = f"{datetime.datetime.now().astimezone().isoformat(timespec='seconds')} | {dest.name}"
        lines = [entry]
        if previous_index is not None:
            with private_open(index, "rb") as stream:
                for raw in stream:
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if line.strip() and not line.endswith(f"| {dest.name}"):
                        lines.append(line)
                    if len(lines) == 200:
                        break
        staged_index = staging / "index.txt"
        staged_index.write_text("\n".join(lines) + "\n", encoding="utf-8")
        staged_index.chmod(0o600)
        if file_version(check_destination(index)) != file_version(previous_index):
            raise PermissionError("PDF index changed during publication")
        if src != latest:
            os.replace(temporary, latest)

        os.replace(staged_index, index)
    return str(dest)


def save_report_pdf(report: dict, filename: str) -> str:
    """Gera o relatório PDF e publica uma cópia em ``reports/PDF`` para fácil acesso."""
    try:
        from raveneye.reports.pdf import render_pdf
        render_pdf(_safe_report_for_export(report), filename, language=current_language())
        easy_path = _publish_pdf_for_easy_access(filename)
        _saved("PDF", filename)
        return easy_path
    except Exception as e:
        vprint(2, "[WARN] " + _save_error("PDF", e))
        raise


def convert_report(source: str, destination: str, fmt: str) -> Path:
    """Convert a saved local JSON report without running any network modules."""
    source_path = expand_local_path(source)
    output = expand_local_path(destination)
    suffix = "." + ("md" if fmt == "markdown" else fmt)
    if output.suffix.lower() != suffix:
        output = output.with_suffix(suffix)
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    with report_input(source_path) as stream:
        data = read_saved_report(json_safety.loads(stream.read()))
    if data is None or not isinstance(data.get("target"), dict):
        raise ValueError("Expected a RavenEye report")
    with new_export(output) as staged:
        try:
            if fmt == "txt":
                save_report(data, str(staged), state.config.get("report_link_limit", 200))
            elif fmt == "pdf":
                from raveneye.reports.pdf import render_pdf
                render_pdf(_safe_report_for_export(data), str(staged), language=current_language())
            else:
                writers = {"json": save_report_json, "csv": save_report_csv,
                           "markdown": save_report_markdown, "html": save_report_html}
                writers[fmt](data, str(staged))
        except (KeyError, IndexError, AttributeError, ArithmeticError) as exc:
            raise ValueError("Invalid report data") from exc
        if not staged.is_file() or not staged.stat().st_size:
            raise OSError("Empty output")
    return output


def save_all_reports(report: dict, base: str) -> None:
    """List outputs produced by this run, even if an optional export failed."""
    from raveneye_pkg.config_io import _safe_domain_filename

    tr = partial(translate, current_language())
    files: list[tuple[str, str]] = []

    def failed(kind: str, exc: Exception) -> None:
        message = _save_error(kind, exc)
        if state.QUIET_MODE:
            print(message, file=sys.stderr)
        else:
            print(Fore.YELLOW + "[!] " + message + Style.RESET_ALL)

    events = base + "_events.jsonl"
    try:
        save_scan_events(report, events)
    except Exception as exc:
        failed("JSONL", exc)
    else:
        files.append((tr("Events"), events))

    text_file = base + ".txt"
    save_report(report, text_file, state.config.get("report_link_limit", 200))
    files.append((tr("Report"), text_file))
    for label, suffix, writer in (
        ("URLs", "_wordlist.txt", save_wordlist),
        (tr("Endpoints"), "_endpoints.txt", save_endpoints),
        ("JSON", "_report.json", save_report_json),
        ("HTML", "_report.html", save_report_html),
        ("Markdown", "_report.md", save_report_markdown),
        ("CSV", "_report.csv", save_report_csv),
    ):
        path = base + suffix
        if writer(report, path) is not False:
            files.append((label, path))

    try:
        pdf_copy = save_report_pdf(report, base + "_report.pdf")
    except Exception as exc:
        failed("PDF", exc)
    else:
        if pdf_copy:
            files.append((tr("PDF copy"), pdf_copy))
            if not state.QUIET_MODE:
                files.append((tr("Latest PDF"), str(Path(pdf_copy).with_name("LATEST.pdf"))))

    directory = Path(base).parent
    domain = _safe_domain_filename(str(report.get("target", {}).get("domain") or "alvo"))
    stamp = int(time.time())
    responses = str(directory / f"RavenEye_dorks_{domain}_{stamp}.txt")
    if save_dorks_file(report, responses):
        files.append((tr("Search results"), responses))
    if report.get("nmap") is not None:
        nmap_file = str(directory / f"RavenEye_nmap_{domain}_{stamp}.txt")
        if save_nmap_file(report, nmap_file):
            files.append(("Nmap", nmap_file))

    if not state.QUIET_MODE:
        print(Fore.GREEN + "\n[OK] " + tr("Completed in {duration}").format(duration=_duration(report)) + Style.RESET_ALL)
        print(Fore.CYAN + "[DIR] " + tr("Files saved in {path}").format(path=directory.resolve()) + Style.RESET_ALL)
    for label, path in files:
        if Path(path).is_file():
            print(path if state.QUIET_MODE else Fore.GREEN + f"  {label:<16} {path}" + Style.RESET_ALL)
    if not state.QUIET_MODE:
        _offer_open_report(text_file)


def _offer_open_report(txt_path: str) -> None:
    """Preview sanitized text, without passing a report path to a shell or pager."""
    from raveneye.cli.log_viewer import _safe_log_line

    language = current_language()
    tr = partial(translate, language)
    yes = {"pt": "s", "es": "s", "ru": "д", "en": "y"}
    try:
        choice = input("\n" + tr("Open the report now? [y/N] ")).strip().casefold()
        if choice != yes[language]:
            return
        with report_input(Path(txt_path), language=language, errors="surrogateescape") as stream:
            content = "".join(_safe_log_line(line, language=language) for line in stream)
        if shutil.which("less"):
            subprocess.run(["less"], input=content, text=True, check=True,
                           env={**os.environ, "LESSSECURE": "1"})
        else:
            print(content, end="")
    except EOFError:
        return
    except LocalDisplayError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(tr("Could not display the report ({error}).").format(error=type(exc).__name__), file=sys.stderr)
