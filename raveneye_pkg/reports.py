from __future__ import annotations

"""Geracao de relatorios em TXT, JSON, HTML, Markdown e CSV."""


import csv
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
from raveneye_pkg.terminal import Fore, Style
from raveneye_pkg import state
from raveneye_pkg.state import vprint
from raveneye_pkg.constants import TOOL_NAME, TOOL_VERSION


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


def _finite_number(value: object, default: float = 0.0) -> float:
    try:
        number = float(value or 0)
    except (TypeError, ValueError, OverflowError):
        return default
    return round(number, 3) if 0 <= number < float("inf") else default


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
        append("search.summary", {
            key: dork_results.get(key)
            for key in (
                "provider", "dorks_executados", "total_bruto", "total_em_escopo",
                "total_fora_de_escopo", "total_duplicados", "total_payload_echoes_omitidos",
                "total_interessantes", "confidence_counts", "erros",
            )
        })
        for item in dork_results.get("interessantes", []):
            append("search.response", {
                key: item.get(key)
                for key in ("titulo", "link", "snippet", "provider", "engines", "motivo", "confidence", "score", "evidencias")
                if item.get(key) not in (None, "", [], {})
            })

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
    out = Path(filename)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(record, ensure_ascii=False, default=str) + "\n" for record in _scan_event_records(report)).encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=out.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.chmod(temp_path, 0o600)
        except (AttributeError, NotImplementedError, OSError):
            pass
        os.replace(temp_path, out)
        try:
            os.chmod(out, 0o600)
        except (AttributeError, NotImplementedError, OSError):
            pass
    finally:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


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
    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


# ==================================================================
# FUNÇÕES — Relatório TXT (BUG FIX: nmap e google hacking garantidos)
# ==================================================================
def save_report(report: dict, filename: str, link_limit: int) -> None:
    """Salva relatório completo em formato TXT."""
    report = _safe_report_for_export(report)
    t = report.get("target", {})
    crawl = report.get("crawler", {})
    elapsed = report.get("elapsed", 0)
    now = datetime.datetime.now().isoformat()

    subdomains = report.get("subdomains", [])

    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write("=" * 90 + "\n")
            f.write(f"              RAVEN EYE v{TOOL_VERSION} - RELATORIO FINAL\n")
            f.write("=" * 90 + "\n")
            f.write(f"Data/Hora: {now}\n")
            f.write(f"Duracao:   {int(elapsed // 60)}m{int(elapsed % 60)}s\n")
            f.write("=" * 90 + "\n\n")

            f.write("[ RESUMO EXECUTIVO ]\n")
            f.write(f"Paginas crawladas: {len(crawl.get('list', []))} | ")
            f.write(f"Endpoints unicos: {len(crawl.get('endpoints', []))} | ")
            f.write(f"Arquivos: {len(crawl.get('file_urls', []))}\n")
            f.write(f"Subdominios: {len(subdomains)}\n")
            f.write(
                f"Paginas duplicadas (mesmo conteudo): {len(crawl.get('duplicate_urls', []))} | "
                f"Soft-404 filtrados: {crawl.get('soft_fail_filtered', 0)} | "
                f"Parametros interessantes: {len(crawl.get('interesting_params', []))}\n\n"
            )

            f.write("[ ALVO ]\n")
            f.write(f"Dominio: {t.get('domain', 'N/A')}\n")
            f.write(f"IP: {t.get('ip', 'N/A')}\n")
            f.write(f"Ping: {report.get('ping', 'N/A')}\n\n")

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
            f.write("[ TECNOLOGIA ]\n")
            f.write(f"Servidor: {tech.get('servidor', 'Desconhecido')}\n")
            f.write(f"Linguagens: {', '.join(tech.get('linguagens', []))}\n")
            f.write(f"CMS: {tech.get('cms') or 'Nao detectado'}\n")
            f.write(f"Frameworks: {', '.join(tech.get('frameworks', [])) or 'Nao detectado'}\n")
            f.write(f"WAF: {tech.get('waf') or 'Nao detectado'}\n")
            f.write(f"CDN: {tech.get('cdn') or 'Nao detectado'}\n\n")

            if "whois" in report and isinstance(report["whois"], dict):
                w = report["whois"]
                f.write("[ WHOIS ]\n")
                if w.get("erro"):
                    f.write(f"  ERRO: {w['erro']}\n\n")
                else:
                    f.write(f"Registrador: {w.get('registrador', 'N/A')}\n")
                    f.write(f"Criacao: {w.get('criacao', 'N/A')}\n")
                    f.write(f"Expiracao: {w.get('expiracao', 'N/A')}\n")
                    f.write(f"NS: {w.get('name_servers', 'N/A')}\n")
                    f.write(f"Email contato: {w.get('email_contato', 'N/A')}\n\n")

            if "archive" in report and isinstance(report["archive"], dict):
                if report["archive"].get("status") == "ok":
                    f.write("[ WAYBACK ]\n")
                    f.write(f"Snapshot: {report['archive'].get('url', 'N/A')}\n")
                    f.write(f"Data: {report['archive'].get('timestamp', 'N/A')}\n\n")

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
                f.write("[ INTELIGENCIA DE ATIVOS — APIs ]\n")
                provider_labels = {
                    "censys": "Censys",
                    "netlas": "Netlas",
                    "leakix": "LeakIX",
                }
                for provider, item in asset_intelligence.items():
                    if not isinstance(item, dict):
                        continue
                    label = provider_labels.get(str(provider).lower(), str(provider)[:40])
                    status = str(item.get("status", "unknown"))[:40]
                    http_status = item.get("http_status")
                    suffix = f" | HTTP {http_status}" if isinstance(http_status, int) else ""
                    f.write(f"  {label}: {status}{suffix}\n")
                    message = str(item.get("message", "") or "").replace("\n", " ")[:240]
                    if message:
                        f.write(f"    Detalhe: {message}\n")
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
            f.write(f"[ BUSCA AUTOMATIZADA ({dorks_count} consultas possíveis; consultas omitidas) ]\n")
            gdr = _dork_results_for_export(report)
            if gdr:
                f.write(f"Fonte: {gdr.get('provider', 'N/A')} | {gdr.get('total_interessantes', 0)} resultados em escopo de {gdr.get('total_bruto', 0)} respostas brutas\n")
                for item in gdr.get("interessantes", []):
                    f.write(f"  [{item.get('confidence', 'baixa')} / {item.get('motivo', 'N/A')}] {item.get('titulo', '')}\n")
                    f.write(f"    {item.get('link', '')}\n")
                    if item.get("snippet"):
                        f.write(f"    {item['snippet'][:300]}\n")
                    f.write("\n")
                if gdr.get("erros"):
                    f.write(f"  Avisos: {'; '.join(gdr['erros'][:3])}\n")
                f.write("\n")

            if subdomains:
                f.write(f"[ SUBDOMINIOS (crt.sh) ] ({len(subdomains)} encontrados)\n")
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
                f.write("[ PARAMETROS ENCONTRADOS ]\n")
                for param, urls_list in list(params.items())[:50]:
                    f.write(f"  {param} ({len(urls_list)} URLs)\n")
                    for pu in urls_list[:3]:
                        f.write(f"    {pu}\n")
                f.write("\n")

            interesting_params = crawl.get("interesting_params", [])
            if interesting_params:
                f.write(f"[ PARAMETROS INTERESSANTES (probing baseline-aware) ] ({len(interesting_params)})\n")
                f.write("  Parametros cuja resposta realmente mudou (refletiu o marcador ou\n")
                f.write("  divergiu do baseline) — diferente de so testar wordlist as cegas.\n")
                for ip in interesting_params[:50]:
                    marca = "REFLETIDO" if ip.get("refletido") else "resposta diferente"
                    f.write(f"  [{marca}] {ip['param']}: {ip['url']}\n")
                f.write("\n")

            duplicate_urls = crawl.get("duplicate_urls", [])
            if duplicate_urls:
                f.write(f"[ PAGINAS DUPLICADAS (mesmo conteudo) ] ({len(duplicate_urls)})\n")
                f.write("  Paginas que retornaram exatamente o mesmo conteudo de outra URL ja\n")
                f.write("  vista — util para identificar redirects genericos/catch-all.\n")
                for d in duplicate_urls[:30]:
                    f.write(f"  {d['url']}\n    (= {d['duplicado_de']})\n")
                f.write("\n")

            endpoints = crawl.get("endpoints", [])
            f.write(f"[ ENDPOINTS ENCONTRADOS ] ({len(endpoints)} caminhos)\n")
            for ep in sorted(endpoints)[:link_limit]:
                f.write(f"  {ep}\n")
            f.write("\n")

            file_urls = crawl.get("file_urls", [])
            if file_urls:
                f.write("[ ARQUIVOS ENCONTRADOS ]\n")
                for fu in file_urls:
                    f.write(f"  {fu}\n")
                f.write("\n")

            pages = crawl.get("list", [])
            f.write(f"[ LINKS CRAWLADOS ] ({len(pages)} paginas)\n")
            if pages:
                groups: dict = {}
                for p in pages:
                    groups.setdefault(p.get("class", "Sem classificacao"), []).append(p)
                for cat, lst in groups.items():
                    f.write(f"\n  > {cat} ({len(lst)}):\n")
                    for idx, p in enumerate(lst[:link_limit], 1):
                        dup_tag = " [DUPLICADO]" if p.get("duplicado") else ""
                        f.write(f"     {idx}. {p['url']}{dup_tag}\n")
                        if p.get("title"):
                            f.write(f"        Titulo: {p['title'][:80]}\n")
                    if len(lst) > link_limit:
                        f.write(f"        ... e mais {len(lst) - link_limit} links\n")
            else:
                f.write("  NENHUMA PAGINA CRAWLADA!\n")

            f.write("\n" + "=" * 90 + "\n")
    except (IOError, PermissionError) as e:
        print(Fore.RED + f"[ERRO] save_report: {e}" + Style.RESET_ALL, file=sys.stderr)
        raise


def save_wordlist(report: dict, filename: str) -> None:
    """Salva wordlist de todas as URLs encontradas."""
    report = _safe_report_for_export(report)
    urls = report.get("crawler", {}).get("all_urls", [])
    try:
        Path(filename).write_text("\n".join(sorted(urls)), encoding="utf-8")
        vprint(1, f"Wordlist salva: {filename} ({len(urls)} URLs)")
    except (IOError, PermissionError) as e:
        vprint(2, f"[WARN] save_wordlist: {e}")


def save_endpoints(report: dict, filename: str) -> None:
    """Salva lista de endpoints encontrados."""
    report = _safe_report_for_export(report)
    endpoints = report.get("crawler", {}).get("endpoints", [])
    try:
        Path(filename).write_text("\n".join(sorted(endpoints)), encoding="utf-8")
        vprint(1, f"Endpoints salvos: {filename} ({len(endpoints)} caminhos)")
    except (IOError, PermissionError) as e:
        vprint(2, f"[WARN] save_endpoints: {e}")


def save_dorks_file(report: dict, filename: str) -> None:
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
            lines.append(f"[{item.get('confidence', 'baixa')} / {item.get('motivo', 'N/A')}] {item.get('titulo', '')}")
            lines.append(f"  {item.get('link', '')}")
            if item.get("snippet"):
                lines.append(f"  {item['snippet'][:300]}")
            lines.append("")
        if gdr.get("erros"):
            lines.append("Avisos: " + "; ".join(gdr["erros"][:3]))

    try:
        abs_path = str(Path(filename).resolve())
        Path(filename).write_text("\n".join(lines), encoding="utf-8")
        print(Fore.GREEN + f"[+] Respostas salvas: {abs_path} ({gdr.get('total_interessantes', 0) if gdr else 0} resultados)" + Style.RESET_ALL)
    except (IOError, PermissionError) as e:
        print(Fore.RED + f"[ERRO] save_dorks_file: {e}" + Style.RESET_ALL, file=sys.stderr)


def save_nmap_file(report: dict, filename: str) -> None:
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
        Path(filename).write_text("\n".join(lines), encoding="utf-8")
        print(Fore.GREEN + f"[+] Nmap salvo: {abs_path}" + Style.RESET_ALL)
    except (IOError, PermissionError) as e:
        print(Fore.RED + f"[ERRO] save_nmap_file: {e}" + Style.RESET_ALL, file=sys.stderr)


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
            "timestamp": datetime.datetime.now().isoformat(),
            "target": report.get("target", {}),
        },
        "summary": {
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
        Path(filename).write_text(
            json.dumps(output, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8"
        )
        vprint(1, f"JSON salvo: {filename}")
    except (IOError, PermissionError) as e:
        vprint(2, f"[WARN] save_report_json: {e}")
        raise


# ==================================================================
# FUNÇÕES — Relatório HTML
# ==================================================================
def save_report_html(report: dict, filename: str) -> None:
    """Salva relatório HTML independente."""
    report = _safe_report_for_export(report)
    t = report.get("target", {})
    crawl = report.get("crawler", {})
    elapsed = report.get("elapsed", 0)
    now = datetime.datetime.now().isoformat()

    def section(title: str, content: str, color: str = "#388bfd") -> str:
        return f"""
<details open>
<summary style="color:{color};font-size:16px;font-weight:bold;cursor:pointer;padding:8px 0">{title}</summary>
<div style="padding:8px 16px">{content}</div>
</details>
<hr style="border-color:#21262d">
"""

    html_parts = [f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RavenEye Report — {escape(str(t.get('domain', 'N/A')))}</title>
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
<h1>RavenEye v{TOOL_VERSION} — Relatorio de Seguranca</h1>
<h2>Alvo: {escape(str(t.get('domain','N/A')))} | IP: {escape(str(t.get('ip','N/A')))} | {now} | Duracao: {int(elapsed//60)}m{int(elapsed%60)}s</h2>
"""]

    subdomains = report.get("subdomains", [])
    dorks_count = report.get("google_dorks_count", 0)

    summary_html = f"""
<table>
<tr><th>Metrica</th><th>Valor</th></tr>
<tr><td>Paginas crawladas</td><td>{len(crawl.get('list',[]))}</td></tr>
<tr><td>Endpoints unicos</td><td>{len(crawl.get('endpoints',[]))}</td></tr>
<tr><td>Subdominios</td><td>{len(subdomains)}</td></tr>
<tr><td>Google Dorks gerados</td><td>{dorks_count}</td></tr>
</table>"""
    html_parts.append(section("Resumo Executivo", summary_html, "#58a6ff"))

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
            status = str(item.get("status", "unknown"))[:40]
            status_value = f"{status} (HTTP {item['http_status']})" if isinstance(item.get("http_status"), int) else status
            details = []
            message = str(item.get("message", "") or "").replace("\n", " ")[:240]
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
                "<table><tr><th>Provedor</th><th>Status</th><th>Resumo</th></tr>"
                + "".join(rows) + "</table>"
            )
            html_parts.append(section("Inteligência de ativos — APIs", intelligence_html, "#58a6ff"))

    # Query payloads are intentionally excluded; only sanitized responses remain.
    gdr = _dork_results_for_export(report)
    if gdr:
        gd_html = (f"<p>Fonte: {escape(str(gdr.get('provider', 'N/A')))}; "
                   f"{gdr.get('total_interessantes', 0)} respostas em escopo de {gdr.get('total_bruto', 0)} brutas "
                   f"({gdr.get('dorks_executados', 0)} consultas; payloads omitidos)</p>")
        gd_html += "<table><tr><th>Confiança</th><th>Tipo</th><th>Título e resposta</th></tr>"
        for item in gdr.get("interessantes", [])[:50]:
            title = escape(str(item.get("titulo", "")))
            link = escape(_report_link(item.get("link")), quote=True)
            snippet = escape(str(item.get("snippet", "")))
            reason = escape(str(item.get("motivo", "N/A")))
            confidence = escape(str(item.get("confidence", "baixa")))
            gd_html += (f"<tr><td>{confidence}</td><td><code>{reason}</code></td>"
                        f"<td>{title}<br><a href='{link}' rel='noreferrer noopener'>{link}</a><br>{snippet}</td></tr>")
        gd_html += "</table>"
        html_parts.append(section("Busca automatizada — respostas", gd_html, "#d29922"))

    endpoints = crawl.get("endpoints", [])
    ep_html = f"<p>{len(endpoints)} endpoints encontrados</p><pre>" + "\n".join(escape(str(v)) for v in sorted(endpoints)[:200]) + "</pre>"
    html_parts.append(section("Endpoints", ep_html))

    if subdomains:
        sub_html = "<pre>" + "\n".join(escape(str(v)) for v in subdomains[:200]) + "</pre>"
        html_parts.append(section(f"Subdominios ({len(subdomains)})", sub_html))

    html_parts.append("</body></html>")
    try:
        Path(filename).write_text("".join(html_parts), encoding="utf-8")
        vprint(1, f"HTML salvo: {filename}")
    except (IOError, PermissionError) as e:
        vprint(2, f"[WARN] save_report_html: {e}")
        raise


# ==================================================================
# FUNÇÕES — Salvar todos os relatórios (BUG FIX: dorks e nmap sempre salvos)
# ==================================================================
def save_report_markdown(report: dict, filename: str) -> None:
    """Salva relatório resumido em Markdown (ideal para GitHub/GitLab/Notion)."""
    report = _safe_report_for_export(report)
    t = report.get("target", {})
    crawl = report.get("crawler", {})
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"# RavenEye v{TOOL_VERSION} — Relatório de Segurança",
        "",
        f"**Alvo:** {_markdown_escape(t.get('domain', 'N/A'))} ({_markdown_escape(t.get('ip', 'N/A'))})  ",
        f"**Data:** {now}",
        "",
        "## 📊 Resumo",
        "",
        f"- Páginas crawladas: {len(crawl.get('list', []))}",
        f"- Endpoints únicos: {len(crawl.get('endpoints', []))}",
        f"- Subdomínios: {len(report.get('subdomains', []))}",
        f"- Google Dorks gerados: {report.get('google_dorks_count', 0)}",
        "",
    ]

    dork_results = _dork_results_for_export(report)
    if dork_results:
        lines.extend(["## Respostas da busca automatizada", "", f"Fonte: {_markdown_dork_text(dork_results.get('provider', 'N/A'), 160)} (payloads das consultas omitidos)", ""])
        for item in dork_results.get("interessantes", [])[:50]:
            confidence = _markdown_dork_text(item.get("confidence", "baixa"), 32)
            reason = _markdown_dork_text(item.get("motivo", "N/A"), 160)
            title = _markdown_dork_text(item.get("titulo", ""), 240)
            lines.append(f"- {confidence} / {reason}: {title}")
            safe_link = _report_link(item.get("link"))
            if safe_link:
                lines.append(f"  - <{safe_link}>")
            if item.get("snippet"):
                lines.append(f"  - {_markdown_dork_text(item['snippet'], 300)}")
        lines.append("")

    asset_intelligence = report.get("asset_intelligence", {})
    if isinstance(asset_intelligence, dict) and asset_intelligence:
        provider_labels = {"censys": "Censys", "netlas": "Netlas", "leakix": "LeakIX"}
        lines.extend(["## Inteligência de ativos — APIs", ""])
        for provider, item in asset_intelligence.items():
            if not isinstance(item, dict):
                continue
            label = provider_labels.get(str(provider).lower(), str(provider)[:40])
            status = str(item.get("status", "unknown"))[:40]
            if isinstance(item.get("http_status"), int):
                status += f" (HTTP {item['http_status']})"
            lines.append(f"- **{_markdown_escape(label)}:** `{_markdown_escape(status)}`")
            message = str(item.get("message", "") or "").replace("\n", " ")[:240]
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

    lines.append("## 🕵️ Subdomínios (crt.sh)")
    lines.append("")
    subs = report.get("subdomains", [])
    if subs:
        for s in subs[:100]:
            lines.append(f"- {_markdown_escape(s)}")
    else:
        lines.append("_Nenhum subdomínio encontrado._")

    try:
        Path(filename).write_text("\n".join(lines), encoding="utf-8")
        vprint(1, f"Markdown salvo: {filename}")
    except (IOError, PermissionError) as e:
        vprint(2, f"[WARN] save_report_markdown: {e}")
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
        with open(filename, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows([[_csv_safe_cell(cell) for cell in row] for row in rows])
        vprint(1, f"CSV salvo: {filename} ({len(rows) - 1} registros)")
    except (IOError, PermissionError) as e:
        vprint(2, f"[WARN] save_report_csv: {e}")
        raise


def _publish_pdf_for_easy_access(filename: str, target_dir: str = "reports/PDF") -> str:
    """Publica uma cópia do PDF em um diretório central de fácil acesso.

    Mantém o PDF original junto ao scan e cria uma cópia estável em
    ``reports/PDF``. Também atualiza ``LATEST.pdf`` e um índice textual.
    """
    src = Path(filename).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(src)
    with src.open("rb") as stream:
        if stream.read(4) != b"%PDF":
            raise IOError(f"PDF inválido ou vazio: {src}")
    dest_dir = Path(target_dir).expanduser().absolute()
    if dest_dir.resolve() != dest_dir:
        raise PermissionError("Invalid PDF directory")
    dest_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = dest_dir / src.name
    latest = dest_dir / "LATEST.pdf"
    index = dest_dir / "INDEX.txt"
    if dest == index or any(p.is_symlink() or (p.exists() and not p.is_file())
                            for p in (dest, latest, index)):
        raise PermissionError("Invalid PDF destination")

    # Stage private copies on the same filesystem. Replacing a file never
    # truncates another name for that file, including existing hard links.
    with tempfile.TemporaryDirectory(dir=dest_dir) as folder:
        staging = Path(folder)
        for path in dict.fromkeys((dest, latest)):
            if src == path:
                continue
            temporary = staging / "copy.pdf"
            shutil.copyfile(src, temporary)
            temporary.chmod(0o600)
            os.replace(temporary, path)

        entry = f"{datetime.datetime.now().astimezone().isoformat(timespec='seconds')} | {dest.name}"
        lines = [entry]
        if index.is_file():
            with index.open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    line = line.rstrip("\n")
                    if line.strip() and not line.endswith(f"| {dest.name}"):
                        lines.append(line)
                    if len(lines) == 200:
                        break
        staged_index = staging / "index.txt"
        staged_index.write_text("\n".join(lines) + "\n", encoding="utf-8")
        staged_index.chmod(0o600)
        os.replace(staged_index, index)
    return str(dest)


def save_report_pdf(report: dict, filename: str) -> None:
    """Gera o relatório PDF e publica uma cópia em ``reports/PDF`` para fácil acesso."""
    try:
        from raveneye.reports.pdf import render_pdf
        render_pdf(_safe_report_for_export(report), filename)
        easy_path = _publish_pdf_for_easy_access(filename)
        vprint(1, f"PDF salvo: {filename}")
        vprint(1, f"PDF de fácil acesso: {easy_path}")
    except Exception as e:
        vprint(2, f"[WARN] save_report_pdf: {e}")
        raise


def convert_report(source: str, destination: str, fmt: str) -> Path:
    """Convert a saved local JSON report without running any network modules."""
    source_path = Path(source).expanduser()
    output = Path(destination).expanduser()
    suffix = "." + ("md" if fmt == "markdown" else fmt)
    if output.suffix.lower() != suffix:
        output = output.with_suffix(suffix)
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    data = json.loads(source_path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "meta" in data:
        data = data.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("target"), dict):
        raise ValueError("Expected a RavenEye report")
    # Imported documents cannot request local attachments.
    for key in ("images", "screenshots", "screenshot_paths"):
        data.pop(key, None)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        staged = Path(folder) / ("report" + suffix)
        try:
            if fmt == "txt":
                save_report(data, str(staged), state.config.get("report_link_limit", 200))
            elif fmt == "pdf":
                from raveneye.reports.pdf import render_pdf
                render_pdf(_safe_report_for_export(data), str(staged))
            else:
                writers = {"json": save_report_json, "csv": save_report_csv,
                           "markdown": save_report_markdown, "html": save_report_html}
                writers[fmt](data, str(staged))
        except (KeyError, IndexError, AttributeError, ArithmeticError) as exc:
            raise ValueError("Invalid report data") from exc
        if not staged.is_file() or not staged.stat().st_size:
            raise OSError("Empty output")
        staged.chmod(0o600)
        os.link(staged, output)
    return output


def save_all_reports(report: dict, base: str) -> None:
    """Salva TXT, JSON, HTML, Markdown, CSV, wordlist, endpoints, dorks e nmap
    — todos no MESMO diretorio de 'base', para nao espalhar arquivos de um
    mesmo scan em lugares diferentes."""
    events_fname = base + "_events.jsonl"
    try:
        # Persist the primary scan log before optional exporters such as PDF.
        save_scan_events(report, events_fname)
    except Exception as exc:
        vprint(2, f"[WARN] save_scan_events: {type(exc).__name__}")
    save_report(report, base + ".txt", state.config.get("report_link_limit", 200))
    save_wordlist(report, base + "_wordlist.txt")
    save_endpoints(report, base + "_endpoints.txt")
    save_report_json(report, base + "_report.json")
    save_report_html(report, base + "_report.html")
    save_report_markdown(report, base + "_report.md")
    save_report_csv(report, base + "_report.csv")
    main_pdf = base + "_report.pdf"
    try:
        save_report_pdf(report, main_pdf)
    except Exception as exc:
        vprint(2, f"[WARN] PDF indisponível: {type(exc).__name__}")
        if not state.QUIET_MODE:
            print(Fore.YELLOW + f"[!] PDF não gerado ({type(exc).__name__}); os demais relatórios serão salvos." + Style.RESET_ALL)
    easy_pdf_candidate = Path.cwd() / "reports" / "PDF" / Path(main_pdf).name
    if easy_pdf_candidate.is_file():
        easy_pdf = str(easy_pdf_candidate.resolve())
    elif Path(main_pdf).is_file():
        easy_pdf = str(Path(main_pdf).resolve())
    else:
        easy_pdf = ""

    # BUG FIX: dorks e nmap agora salvos no mesmo diretorio de 'base' (antes
    # iam parar soltos no diretorio atual, fora de reports/<dominio>_<ts>/)
    out_dir = Path(base).parent
    domain = report.get("target", {}).get("domain", "alvo").replace(".", "_")
    dorks_fname = str(out_dir / f"RavenEye_dorks_{domain}_{int(time.time())}.txt")
    save_dorks_file(report, dorks_fname)

    if report.get("nmap") is not None:
        nmap_fname = str(out_dir / f"RavenEye_nmap_{domain}_{int(time.time())}.txt")
        save_nmap_file(report, nmap_fname)
    else:
        nmap_fname = None

    elapsed = report.get("elapsed", 0)
    cwd = str(out_dir.resolve())
    if state.QUIET_MODE:
        generated_paths = [f"{base}.txt", f"{base}_report.json", f"{base}_report.html",
                           f"{base}_report.md", f"{base}_report.csv", f"{base}_wordlist.txt",
                           f"{base}_endpoints.txt", dorks_fname]
        if easy_pdf:
            generated_paths.append(easy_pdf)
        if Path(events_fname).is_file():
            generated_paths.append(events_fname)
        if nmap_fname:
            generated_paths.append(nmap_fname)
        for p in generated_paths:
            print(p)
    else:
        print(Fore.GREEN + f"\n[OK] Concluido em {int(elapsed//60)}m{int(elapsed%60)}s" + Style.RESET_ALL)
        print(Fore.CYAN + f"[DIR] Arquivos salvos em: {cwd}" + Style.RESET_ALL)
        if easy_pdf:
            print(Fore.MAGENTA + f"[PDF] Acesso rápido: {easy_pdf}" + Style.RESET_ALL)
            print(Fore.MAGENTA + f"[PDF] Sempre o mais recente: {Path(easy_pdf).parent / 'LATEST.pdf'}" + Style.RESET_ALL)
        print(Fore.GREEN + f"  Relatorio : {base}.txt" + Style.RESET_ALL)
        print(Fore.GREEN + f"  JSON      : {base}_report.json" + Style.RESET_ALL)
        print(Fore.GREEN + f"  HTML      : {base}_report.html" + Style.RESET_ALL)
        print(Fore.GREEN + f"  Markdown  : {base}_report.md" + Style.RESET_ALL)
        print(Fore.GREEN + f"  CSV       : {base}_report.csv" + Style.RESET_ALL)
        print(Fore.GREEN + f"  Wordlist  : {base}_wordlist.txt" + Style.RESET_ALL)
        print(Fore.GREEN + f"  Endpoints : {base}_endpoints.txt" + Style.RESET_ALL)
        print(Fore.GREEN + f"  Dorks     : {dorks_fname}" + Style.RESET_ALL)
        if Path(events_fname).is_file():
            print(Fore.GREEN + f"  Eventos   : {events_fname}" + Style.RESET_ALL)
        if nmap_fname:
            print(Fore.GREEN + f"  Nmap      : {nmap_fname}" + Style.RESET_ALL)
        _offer_open_report(base + ".txt")


def _offer_open_report(txt_path: str) -> None:
    """Oferece abrir o relatório TXT ao terminar."""
    try:
        choice = input("\nDeseja visualizar o relatorio agora? (s/N): ").strip().lower()
        if choice == "s":
            pager = "less" if shutil.which("less") else "cat"
            subprocess.run([pager, txt_path])
    except Exception as e:
        vprint(2, f"[WARN] _offer_open_report: {e}")
