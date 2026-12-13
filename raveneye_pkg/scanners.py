from __future__ import annotations

"""Consultas de metadados de rede e serviços externos."""


import base64
import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
import os
import re
import secrets
import html
import xml.etree.ElementTree as ET
import shutil
import socket
import subprocess
import threading
import time
from contextlib import suppress
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlencode, urljoin, urlparse
from urllib.parse import urlsplit, urlunsplit
import requests
from raveneye_pkg.terminal import Fore, Style
from raveneye_pkg import state
from raveneye_pkg.state import vprint
from raveneye.network.domains import host_matches_rule
from raveneye_pkg.network import (
    _is_valid_host, _resolve_safe_ip, get_proxies, get_random_headers,
    request_url, resolve_host,
)
from raveneye_pkg.constants import (
    SUBDOMAIN_WORDLIST, _DORK_INTERESTING_KEYWORDS,
    CLOUDFLARE_IPV4_RANGES, CLOUDFLARE_IPV6_RANGES,
)


from raveneye_pkg.state import (
    SHODAN_AVAILABLE, WHOIS_AVAILABLE, DNSPYTHON_AVAILABLE,
)
if SHODAN_AVAILABLE:
    import shodan
if WHOIS_AVAILABLE:
    import whois
if DNSPYTHON_AVAILABLE:
    import dns.resolver


def _safe_log_url(url: str) -> str:
    """Keep the endpoint and query keys while omitting values and userinfo."""
    try:
        parsed = urlsplit(str(url))
        if not parsed.scheme or not parsed.hostname:
            return "<URL omitida>"
        host = parsed.hostname.lower()
        authority_host = f"[{host}]" if ":" in host else host
        port = parsed.port
        netloc = authority_host if port is None else f"{authority_host}:{port}"
        safe_query = urlencode([(key, "[redacted]") for key, _ in parse_qsl(parsed.query, keep_blank_values=True)])
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", safe_query, ""))
    except (TypeError, ValueError):
        return "<URL omitida>"


def get_whois(domain: str) -> dict:
    """Consulta WHOIS do domínio. Sempre retorna dict (chave 'erro' vazia em caso de sucesso)."""
    if not WHOIS_AVAILABLE:
        return {"erro": "whois nao instalado (pip install python-whois)"}
    try:
        w = whois.whois(domain)
        email = getattr(w, "emails", None)
        if isinstance(email, list):
            email = ", ".join(email)
        return {
            "dominio": w.domain_name if w.domain_name else domain,
            "registrador": w.registrar or "N/A",
            "criacao": str(w.creation_date) if w.creation_date else "N/A",
            "expiracao": str(w.expiration_date) if w.expiration_date else "N/A",
            "name_servers": w.name_servers if w.name_servers else "N/A",
            "email_contato": email or "N/A",
            "erro": "",
        }
    except Exception as e:
        vprint(2, f"[WARN] get_whois: {e}")
        return {"erro": str(e)}


# ==================================================================
# FUNÇÕES — Wayback Machine
# ==================================================================
def get_archive_snapshot(url: str) -> dict:
    """Obtém snapshot do Wayback Machine via HTTP."""
    try:
        r = state._SESSION.get(
            f"http://archive.org/wayback/available?url={url}",
            timeout=15, headers=get_random_headers(), proxies=get_proxies()
        )
        if r.status_code == 200:
            data = r.json()
            snap = data.get("archived_snapshots", {}).get("closest")
            if snap:
                return {"url": snap["url"], "timestamp": snap["timestamp"], "status": "ok"}
    except Exception as e:
        vprint(2, f"[WARN] get_archive_snapshot: {e}")
    return {"status": "nenhum"}


def get_wayback_urls(domain: str, limit: int = 500, from_year: int = 2020) -> list[str]:
    """Obtém URLs históricas do Wayback CDX API com streaming."""
    urls: list[str] = []
    try:
        api_url = (
            f"http://web.archive.org/cdx/search/cdx?url={domain}/*"
            f"&output=text&collapse=urlkey&fl=original"
            f"&from={from_year}0101&limit={limit}"
        )
        r = state._SESSION.get(api_url, timeout=30, stream=True,
                         headers=get_random_headers(), proxies=get_proxies())
        if r.status_code == 200:
            for line in r.iter_lines(decode_unicode=True):
                line = line.strip()
                if line and line.startswith(("http://", "https://")):
                    urls.append(line)
                if len(urls) >= limit:
                    break
    except Exception as e:
        vprint(2, f"[WARN] get_wayback_urls: {e}")
    return urls


# ==================================================================
# FUNÇÕES — Shodan
# ==================================================================
def get_shodan_info(ip: str, api_key: str) -> dict:
    """Consulta informações do IP no Shodan. Sempre retorna dict (chave 'erro' vazia em caso de sucesso)."""
    if not SHODAN_AVAILABLE or not api_key:
        return {"erro": "Shodan indisponivel (sem chave ou modulo)"}
    try:
        api = shodan.Shodan(api_key)
        host = api.host(ip)
        return {
            "ip": host["ip_str"],
            "org": host.get("org", "N/A"),
            "os": host.get("os", "N/A"),
            "hostnames": host.get("hostnames", []),
            "portas": sorted(host.get("ports", [])),
            "erro": "",
        }
    except Exception as e:
        vprint(2, f"[WARN] get_shodan_info: {e}")
        return {"erro": str(e)}


# ==================================================================
# FUNÇÕES — Nmap (BUG FIX: resultado sempre registrado)
# ==================================================================
def _find_nmap() -> str | None:
    """Encontra o executável do Nmap."""
    for cmd in ("nmap", "/data/data/com.termux/files/usr/bin/nmap"):
        try:
            subprocess.run([cmd, "--version"], capture_output=True, check=True, timeout=5)
            return cmd
        except Exception:
            continue
    return None


def _parse_nmap_xml(xml_text: str) -> dict | None:
    """Faz parsing estruturado da saida XML do Nmap (-oX -), muito mais
    confiavel do que aplicar regex em cima do texto formatado para humanos
    (que muda de layout entre versoes do nmap e scripts NSE). Retorna None
    se o XML nao puder ser interpretado, para o chamador cair no fallback
    por regex em cima do texto bruto.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        vprint(2, f"[WARN] _parse_nmap_xml: XML invalido ({e})")
        return None

    services: list[str] = []
    os_info = ""

    for host in root.findall("host"):
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                portid = port.get("portid", "?")
                protocol = port.get("protocol", "tcp")
                svc_el = port.find("service")
                name = svc_el.get("name", "") if svc_el is not None else ""
                product = svc_el.get("product", "") if svc_el is not None else ""
                version = svc_el.get("version", "") if svc_el is not None else ""
                extra = " ".join(p for p in (product, version) if p)
                svc = f"{portid}/{protocol} - {name}"
                if extra:
                    svc += f" ({extra})"
                services.append(svc)
                print(Fore.WHITE + f"      {svc}" + Style.RESET_ALL)

        os_el = host.find("os")
        if os_el is not None:
            osmatch = os_el.find("osmatch")
            if osmatch is not None:
                os_info = osmatch.get("name", "")

    return {
        "portas": services,
        "os": os_info,
    }


def get_nmap(target_ip: str, root_mode: bool = False) -> dict:
    """Executa varredura Nmap com -D RND:5 para evasão.

    Usa saida XML estruturada (-oX -) e faz parsing via xml.etree, com
    fallback para o parsing por regex em texto bruto caso o XML venha
    malformado por algum motivo (ex: nmap interrompido no meio da escrita).
    """
    nmap_cmd = _find_nmap()
    if not nmap_cmd:
        return {"portas": [], "os": "", "erro": "Nmap nao encontrado no sistema",
                "raw": "", "status": "ERRO"}
    if not _is_valid_host(target_ip):
        return {"portas": [], "os": "", "erro": "IP/host invalido",
                "raw": "", "status": "ERRO"}
    if root_mode and os.geteuid() != 0:
        return {"portas": [], "os": "", "erro": "Modo root requer sudo",
                "raw": "", "status": "ERRO"}
    try:
        if root_mode:
            cmd = [
                nmap_cmd, "-sS", "-O", "-p-", "-T4", "--open",
                "--min-rate", "500", "--host-timeout", "70s", "-D", "RND:5",
                "-oX", "-", target_ip
            ]
        else:
            cmd = [
                nmap_cmd, "-sT", "-sV", "-T4", "--open",
                "--min-rate", "300", "--host-timeout", "45s", "-D", "RND:5",
                "-oX", "-", target_ip
            ]
        print(Fore.YELLOW + f"  [+] Nmap em {target_ip}: {' '.join(cmd)}" + Style.RESET_ALL)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            stdout, stderr = proc.communicate(timeout=150 if root_mode else 75)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            return {"portas": [], "os": "", "erro": "Timeout no Nmap",
                    "raw": stdout or "", "status": "TIMEOUT"}

        # Aceita output mesmo com returncode != 0 (nmap pode retornar 1 em alguns casos normais)
        if proc.returncode != 0 and not stdout.strip():
            return {"portas": [], "os": "", "erro": f"Erro Nmap: {stderr.strip()[:200]}",
                    "raw": stderr, "status": "ERRO"}

        output = stdout
        parsed = _parse_nmap_xml(output)
        if parsed is None:
            # Fallback: parsing por regex no texto bruto (formato antigo)
            vprint(1, "[!] XML do Nmap invalido, usando fallback por regex")
            services: list[str] = []
            for line in output.splitlines():
                m = re.match(r"^(\d+/(?:tcp|udp))\s+open\s+(\S+)\s*(.*)$", line)
                if m:
                    svc = f"{m.group(1)} - {m.group(2)}"
                    if m.group(3):
                        svc += f" ({m.group(3).strip()})"
                    services.append(svc)
                    print(Fore.WHITE + f"      {svc}" + Style.RESET_ALL)
            os_info = ""
            if root_mode:
                os_m = re.search(r"OS details: (.+)", output)
                if os_m:
                    os_info = os_m.group(1)
            parsed = {"portas": services, "os": os_info}

        print(Fore.GREEN + f"  [+] Nmap concluído. {len(parsed['portas'])} portas abertas." + Style.RESET_ALL)
        return {
            "portas": parsed["portas"],
            "os": parsed["os"],
            "status": "OK",
            "erro": ""
        }
    except Exception as e:
        vprint(2, f"[WARN] get_nmap: {e}")
        return {"portas": [], "os": "", "erro": str(e),
                "raw": "", "status": "ERRO"}


# ==================================================================
# FUNÇÕES — Detecção de tecnologia
# ==================================================================
def get_tech(url: str, requester=None) -> dict:
    """Detecta tecnologias em 3 camadas: headers, HTML, cookies."""
    result: dict = {
        "servidor": "Desconhecido", "linguagens": [],
        "cms": None, "frameworks": [], "waf": None, "cdn": None
    }
    try:
        get = requester or state._SESSION.get
        r = get(url, headers=get_random_headers(), timeout=10,
                         allow_redirects=True, proxies=get_proxies())
        headers = r.headers
        body = r.text[:50000]

        server = headers.get("Server", "")
        if server:
            result["servidor"] = server
        xp = headers.get("X-Powered-By", "")
        if "PHP" in xp:
            result["linguagens"].append("PHP")
        if "ASP.NET" in headers.get("X-AspNet-Version", "") or "ASP.NET" in xp:
            result["linguagens"].append("ASP.NET")
        if "Python" in xp or "Django" in xp or "Flask" in xp:
            result["linguagens"].append("Python")
        if "Node" in xp or "Express" in xp:
            result["linguagens"].append("Node.js")
        if "Ruby" in xp:
            result["linguagens"].append("Ruby")
        if "Java" in xp or "Tomcat" in server:
            result["linguagens"].append("Java")
        if "CF-Ray" in headers:
            result["waf"] = "Cloudflare"
            result["cdn"] = "Cloudflare"
        elif "X-Sucuri-ID" in headers:
            result["waf"] = "Sucuri"
        elif any(h.startswith("X-Akamai") for h in headers):
            result["cdn"] = "Akamai"
        elif "X-Cache" in headers:
            result["cdn"] = "CDN generico"
        if "X-Varnish" in headers:
            result["cdn"] = "Varnish"

        if "wp-content/" in body or "wp-includes/" in body or "wp-json/" in body:
            result["cms"] = "WordPress"
        elif "Drupal.settings" in body or "/sites/default/files/" in body:
            result["cms"] = "Drupal"
        elif "/components/com_" in body and "Joomla" in body:
            result["cms"] = "Joomla"
        elif "Mage.Cookies" in body or "/skin/frontend/" in body:
            result["cms"] = "Magento"
        elif "prestashop" in body.lower():
            result["cms"] = "PrestaShop"
        elif "catalog/view/theme" in body:
            result["cms"] = "OpenCart"
        if "_next/" in body or "__NEXT_DATA__" in body:
            result["frameworks"].append("Next.js")
        elif "data-reactroot" in body or "__REACT_DEVTOOLS_GLOBAL_HOOK__" in body:
            result["frameworks"].append("React")
        if "__vue__" in body or "data-v-" in body:
            result["frameworks"].append("Vue.js")
        if "ng-version" in body or "_nghost-" in body:
            result["frameworks"].append("Angular")
        if "csrf-param" in body and "authenticity_token" in body:
            result["frameworks"].append("Ruby on Rails")
        if "csrfmiddlewaretoken" in body and "django" in body.lower():
            result["frameworks"].append("Django")
        if "laravel_session" in str(r.cookies):
            result["frameworks"].append("Laravel")

        if not result["linguagens"]:
            result["linguagens"].append("Nao detectado")
    except Exception as e:
        vprint(2, f"[WARN] get_tech {_safe_log_url(url)}: {type(e).__name__}")
    return result


# ==================================================================
# FUNÇÕES — Google Dorks (EXPANDIDO ~85 dorks)
# ==================================================================
def load_custom_dorks() -> list[str]:
    """Carrega dorks customizados de um arquivo texto (um por linha), se configurado
    em 'Configuracoes' > 'Arquivo de dorks customizados'. Placeholders {domain} no
    arquivo sao substituidos pelo dominio alvo no momento do uso."""
    path = state.config.get("custom_dorks_file", "")
    if not path:
        return []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
        return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]
    except Exception as e:
        vprint(2, f"[WARN] load_custom_dorks: {e}")
        return []


def google_dork_search(domain: str) -> list[str]:
    """Gera lista expandida de Google Dorks (built-in + customizados via config)."""
    custom = [d.replace("{domain}", domain) if "{domain}" in d else f"site:{domain} {d}"
              for d in load_custom_dorks()]
    return custom + [
        # ── Arquivos sensíveis ──────────────────────────────────────
        f"site:{domain} filetype:pdf",
        f"site:{domain} filetype:xls OR filetype:xlsx OR filetype:csv",
        f"site:{domain} filetype:doc OR filetype:docx",
        f"site:{domain} ext:env OR ext:sql OR ext:bak OR ext:old OR ext:backup",
        f"site:{domain} ext:log OR ext:conf OR ext:cfg OR ext:ini OR ext:yaml OR ext:yml",
        f"site:{domain} ext:xml OR ext:json OR ext:txt inurl:password OR inurl:secret",
        f"site:{domain} filetype:php inurl:config OR inurl:setup OR inurl:install",
        f"site:{domain} filetype:asp OR filetype:aspx inurl:admin",
        f"site:{domain} filetype:sh OR filetype:bash OR filetype:py",
        f'site:{domain} ext:pem OR ext:key OR ext:crt OR ext:p12 OR ext:pfx',
        f'site:{domain} filetype:sql "INSERT INTO" OR "CREATE TABLE"',
        f'site:{domain} filetype:txt inurl:robots OR inurl:security OR inurl:sitemap',
        # ── Admin / Painel ──────────────────────────────────────────
        f"site:{domain} inurl:admin OR inurl:administrator OR inurl:dashboard",
        f"site:{domain} inurl:login OR inurl:signin OR inurl:auth OR inurl:sso",
        f"site:{domain} inurl:wp-content OR inurl:wp-admin OR inurl:wp-login",
        f'site:{domain} intitle:"phpMyAdmin" OR inurl:phpmyadmin',
        f"site:{domain} inurl:cpanel OR inurl:webmail OR inurl:plesk OR inurl:whm",
        f"site:{domain} inurl:panel OR inurl:controlpanel OR inurl:manage",
        f'site:{domain} intitle:"Admin" OR intitle:"Login" OR intitle:"Dashboard"',
        f"site:{domain} inurl:adminer OR inurl:dbadmin OR inurl:database",
        f'site:{domain} inurl:admin inurl:login',
        f'site:{domain} intitle:"control panel" OR intitle:"admin panel"',
        # ── API / GraphQL / Swagger ─────────────────────────────────
        f"site:{domain} inurl:api OR inurl:v1 OR inurl:v2 OR inurl:v3",
        f"site:{domain} inurl:swagger OR inurl:graphql OR inurl:api-docs",
        f"site:{domain} inurl:openapi OR inurl:redoc OR inurl:api/swagger.json",
        f'site:{domain} inurl:rest OR inurl:restapi OR inurl:jsonapi',
        f'site:{domain} inurl:api/users OR inurl:api/admin OR inurl:api/token',
        f'site:{domain} inurl:.json OR inurl:.xml inurl:api',
        f'site:{domain} inurl:graphql/console OR inurl:graphiql',
        # ── Debug / Dev / Staging ───────────────────────────────────
        f"site:{domain} inurl:debug OR inurl:test OR inurl:dev OR inurl:staging",
        f"site:{domain} inurl:beta OR inurl:uat OR inurl:qa OR inurl:preprod",
        f'site:{domain} intitle:"test" OR intitle:"debug" OR intitle:"development"',
        f'site:{domain} inurl:phpinfo OR inurl:info.php OR inurl:php-info',
        f'site:{domain} "phpinfo()" OR "php info" OR "PHP Version"',
        f'site:{domain} inurl:server-status OR inurl:server-info',
        # ── Credenciais / Secrets ───────────────────────────────────
        f'site:{domain} "DB_PASSWORD" OR "DB_USER" OR "API_KEY" OR "SECRET_KEY"',
        f'site:{domain} "password" filetype:txt OR filetype:log',
        f'site:{domain} "username" OR "password" filetype:env',
        f'site:{domain} "access_token" OR "refresh_token" OR "client_secret"',
        f'site:{domain} "aws_access_key_id" OR "aws_secret_access_key"',
        f'site:{domain} "-----BEGIN RSA PRIVATE KEY-----"',
        f'site:{domain} "Authorization: Bearer" OR "token:" filetype:log',
        f'site:{domain} inurl:config filetype:yml OR filetype:yaml',
        f'site:{domain} "mysql_connect" OR "mysqli_connect" filetype:php',
        # ── Git / Exposição de código ───────────────────────────────
        f"site:{domain} inurl:.git OR inurl:.svn OR inurl:.env",
        f'site:{domain} inurl:.git/config OR inurl:.git/HEAD',
        f'site:{domain} inurl:.DS_Store OR inurl:Thumbs.db',
        f'site:{domain} inurl:composer.json OR inurl:package.json OR inurl:Gemfile',
        f'site:{domain} inurl:.htaccess OR inurl:.htpasswd OR inurl:web.config',
        # ── Erros / Information Disclosure ──────────────────────────
        f'site:{domain} "Internal Server Error" OR "stack trace" OR "exception"',
        f'site:{domain} "Warning: mysql_" OR "Fatal error:" OR "Parse error:"',
        f'site:{domain} "ORA-" OR "MySQL server version" OR "SQLSTATE"',
        f'site:{domain} "Traceback (most recent call last)" OR "Django" intitle:"Debug"',
        f'site:{domain} intitle:"Index of" OR intitle:"Index of /"',
        f'site:{domain} intitle:"Index of" "parent directory"',
        f'site:{domain} intitle:"Apache Status" OR intitle:"Apache Server Status"',
        f'site:{domain} "Directory Listing For" OR "[To Parent Directory]"',
        # ── Backup / Upload ─────────────────────────────────────────
        f'site:{domain} inurl:backup OR inurl:bkp OR inurl:bak OR inurl:old',
        f'site:{domain} inurl:upload OR inurl:uploads OR inurl:uploaded',
        f'site:{domain} inurl:backup filetype:zip OR filetype:tar OR filetype:gz',
        # ── CMS específico ──────────────────────────────────────────
        f'site:{domain} inurl:wp-json/wp/v2/users',
        f'site:{domain} inurl:xmlrpc.php',
        f'site:{domain} inurl:joomla OR inurl:com_content OR inurl:com_users',
        f'site:{domain} inurl:drupal OR inurl:sites/default/files',
        f'site:{domain} inurl:magento OR inurl:downloader OR inurl:mage',
        # ── Redirects / SSRF ────────────────────────────────────────
        f"site:{domain} inurl:redirect OR inurl:url= OR inurl:next= OR inurl:return=",
        f'site:{domain} inurl:proxy OR inurl:forward OR inurl:wpad',
        # ── Cloud / S3 ──────────────────────────────────────────────
        f'site:{domain} "s3.amazonaws.com" OR "storage.googleapis.com" OR "blob.core.windows.net"',
        f'site:{domain} inurl:s3 OR inurl:storage OR inurl:cdn filetype:txt',
        # ── OAuth / JWT / Auth ──────────────────────────────────────
        f'site:{domain} inurl:oauth OR inurl:oauth2 OR inurl:authorize',
        f'site:{domain} inurl:saml OR inurl:sso OR inurl:oidc OR inurl:openid',
        f'site:{domain} "eyJ" inurl:token OR inurl:jwt',
        # ── Mobile / App ────────────────────────────────────────────
        f'site:{domain} inurl:app OR inurl:mobile OR inurl:android OR inurl:ios',
        f'site:{domain} filetype:apk OR filetype:ipa',
        # ── WordPress específico ────────────────────────────────────
        f'site:{domain} inurl:wp-config.php OR inurl:wp-settings.php',
        f'site:{domain} inurl:wp-json/oembed OR inurl:wp-json/wp/v2',
        # ── Câmeras / IoT ───────────────────────────────────────────
        f'site:{domain} inurl:ViewerFrame?Mode= OR inurl:MultiCameraFrame',
        f'site:{domain} intitle:"Webcam" OR intitle:"Network Camera" OR intitle:"Live View"',
        # ── Senhas default ──────────────────────────────────────────
        f'site:{domain} "admin" "password" filetype:log',
        f'site:{domain} intitle:"router" OR intitle:"modem" inurl:login',
        # ── Exposição de dados ──────────────────────────────────────
        f'site:{domain} "email" OR "senha" OR "cpf" filetype:csv',
        f'site:{domain} "username" "password" filetype:xls OR filetype:xlsx',
        f'site:{domain} ext:sql "CREATE TABLE users" OR "INSERT INTO users"',
        # ── Bug Bounty relevante ────────────────────────────────────
        f'site:{domain} inurl:callback OR inurl:webhook OR inurl:hook',
        f'site:{domain} inurl:cgi-bin OR inurl:cgi OR inurl:cmd.exe',
        f'site:{domain} inurl:shell OR inurl:cmd OR inurl:exec OR inurl:system',
        f'site:{domain} inurl:include OR inurl:require OR inurl:file= OR inurl:path=',
        f'site:{domain} "X-Forwarded-For" OR "X-Real-IP" filetype:log',
    ]


_DORK_SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|github_pat|glpat)-[A-Za-z0-9_-]{16,}\b", re.I),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|authorization)\b\s*[:=]\s*['\"]?[^\s'\",;<>]{4,}"),
)


def _result_url_in_scope(raw_url: str, domain: str) -> str | None:
    """Accept only HTTP(S) results on the target host or its subdomains."""
    if not isinstance(raw_url, str) or len(raw_url) > 4096 or any(ord(c) < 32 for c in raw_url):
        return None
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            return None
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        target = domain.strip().rstrip(".").encode("idna").decode("ascii").lower()
        try:
            target_ip = ipaddress.ip_address(target)
            if ipaddress.ip_address(host) != target_ip:
                return None
        except ValueError:
            if host != target and not host.endswith("." + target):
                return None
        # Never emit userinfo or a fragment into a report. Preserve query semantics.
        port = parsed.port
        authority_host = f"[{host}]" if ":" in host else host
        netloc = authority_host if port is None or (parsed.scheme.lower(), port) in {("http", 80), ("https", 443)} else f"{authority_host}:{port}"
        sensitive_parameter = re.compile(r"(?:^|[_-])(?:api[_-]?key|access[_-]?token|auth|authorization|code|credential|jwt|password|passwd|secret|session|signature|token)(?:$|[_-])", re.I)
        query = urlencode([
            (key, "[REDACTED]" if sensitive_parameter.search(key) else value)
            for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        ], doseq=True)
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", query, ""))
    except (UnicodeError, ValueError):
        return None


def _redact_dork_response(value: object, limit: int = 500) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(value or ""))
    text = html.unescape(unquote_plus(text))
    for pattern in _DORK_SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


def _omit_dork_payloads(value: object, dorks: list[str], limit: int) -> str:
    """Remove a full query if a search engine echoes it in a response field."""
    text = _redact_dork_response(value, max(limit, 4096))
    for dork in dorks:
        query = _redact_dork_response(dork, 4096)
        if len(query) < 8:
            continue
        lowered_query = query.lower()
        while True:
            index = text.lower().find(lowered_query)
            if index < 0:
                break
            text = text[:index] + "[CONSULTA OMITIDA]" + text[index + len(query):]
    return text[:limit]


def _contains_dork_payload(value: object, dorks: list[str]) -> bool:
    decoded = unquote_plus(str(value or "")).lower()
    return any(
        len(query := _redact_dork_response(dork, 4096)) >= 8 and query.lower() in decoded
        for dork in dorks
    )


def _classify_interesting_dork_result(item: dict) -> dict:
    """Score search evidence without treating a search result as a confirmed issue.

    All in-scope rows are retained to favor recall. Only direct, specific evidence
    receives a high confidence label; broad words such as "admin" alone do not.
    """
    title = str(item.get("title", ""))
    link = str(item.get("link", ""))
    snippet = str(item.get("snippet", ""))
    path = urlsplit(link).path.lower()
    title_l, snippet_l = title.lower(), snippet.lower()
    signals: list[tuple[int, str, str]] = []

    if re.search(r"(?:^|/)(?:\.env|\.git(?:/|$)|\.svn(?:/|$)|[^/]+\.(?:sql|bak|backup|old|dump|pem|key|p12|pfx|log|conf|ini|yml|yaml|cfg))(?:$|/)", path):
        signals.append((5, "arquivo potencialmente sensível", "extensão ou caminho sensível na URL"))
    if any(pattern.search(f"{title} {snippet}") for pattern in _DORK_SECRET_PATTERNS):
        signals.append((6, "possível segredo exposto", "padrão de credencial ou chave privada no resultado"))
    if re.search(r"(?:^|/)(?:index\.of|directory|listing)(?:/|$)", path) or re.search(r"index of|directory listing|parent directory", title_l):
        signals.append((5, "listagem de diretório", "URL ou título indica listagem de diretório"))
    if re.search(r"(?:^|/)(?:swagger(?:-ui)?|api-docs|openapi(?:\.json)?|graphql|graphiql)(?:/|$)", path):
        signals.append((3, "documentação ou endpoint de API", "caminho de API reconhecível"))
    if re.search(r"(?:^|/)(?:phpinfo(?:\.php)?|server-status|server-info|debug|\.git)(?:/|$)", path):
        signals.append((4, "superfície de diagnóstico", "caminho de diagnóstico reconhecível"))
    if re.search(r"stack trace|traceback|internal server error|fatal error|exception", title_l + " " + snippet_l):
        signals.append((3, "possível divulgação de erro", "título ou trecho contém marcador de erro"))
    if re.search(r"(?:^|/)(?:admin|administrator|dashboard|login|signin|auth|sso)(?:/|$)", path):
        signals.append((2, "superfície administrativa", "caminho de autenticação ou administração"))

    score = min(10, sum(weight for weight, _, _ in signals))
    confidence = "alta" if score >= 6 else "média" if score >= 3 else "baixa"
    return {
        "motivo": signals[0][1] if signals else "resultado em escopo para revisão",
        "confidence": confidence,
        "score": score,
        "evidencias": list(dict.fromkeys(evidence for _, _, evidence in signals)) or ["sem marcador específico; mantido para reduzir falsos negativos"],
        "confirmed": False,
    }


def _prepare_dork_result(raw: dict, domain: str, *, provider: str,
                         dorks_to_omit: list[str] | None = None) -> dict | None:
    link = _result_url_in_scope(str(raw.get("link", raw.get("url", ""))), domain)
    if not link:
        return None
    dorks_to_omit = dorks_to_omit or []
    if _contains_dork_payload(link, dorks_to_omit):
        # Drop a result URL that echoes the full search payload; it is not
        # useful enough to retain in an output artifact.
        return None
    item = {
        "titulo": _omit_dork_payloads(raw.get("title", ""), dorks_to_omit, 240),
        "link": link,
        "snippet": _omit_dork_payloads(raw.get("snippet", raw.get("content", "")), dorks_to_omit, 500),
        "provider": provider,
    }
    item.update(_classify_interesting_dork_result({"title": item["titulo"], "link": link, "snippet": item["snippet"]}))
    return item


def run_google_dorks_search(dorks: list[str], domain: str, api_key: str, cse_id: str,
                             max_queries: int = 90) -> dict:
    """Executa os dorks de fato via Google Custom Search JSON API (oficial) e
    filtra apenas os resultados que parecem interessantes (arquivos sensiveis,
    paineis admin, APIs expostas, etc), em vez de devolver o SERP bruto.

    Requer 'Chave Google CSE' e 'Google CSE ID' configurados (gratuitos, cota de
    100 consultas/dia). Nao faz scraping do google.com — usa a API oficial,
    unica forma sustentavel e dentro dos Termos de Servico do Google de
    automatizar buscas.
    """
    result: dict = {
        "dorks_executados": 0, "total_bruto": 0, "total_interessantes": 0,
        "interessantes": [], "erros": [],
    }
    seen_links: set[str] = set()
    dorks_to_run = dorks[:max_queries]

    for dork in dorks_to_run:
        try:
            r = state._SESSION.get(
                "https://www.googleapis.com/customsearch/v1",
                params={"key": api_key, "cx": cse_id, "q": dork, "num": 10},
                timeout=15, proxies=get_proxies()
            )
            result["dorks_executados"] += 1
            if r.status_code == 429 or (r.status_code == 403 and "quota" in r.text.lower()):
                result["erros"].append("Cota diaria da Google Custom Search API excedida — parando.")
                break
            if r.status_code != 200:
                result["erros"].append(f"Google CSE HTTP {r.status_code}")
                continue
            items = r.json().get("items", [])
            result["total_bruto"] += len(items)
            for raw in items:
                item = _prepare_dork_result(
                    raw, domain, provider="Google CSE", dorks_to_omit=dorks_to_run,
                )
                if not item or item["link"] in seen_links:
                    continue
                seen_links.add(item["link"])
                result["interessantes"].append(item)
        except Exception as e:
            result["erros"].append(f"Google CSE falhou: {type(e).__name__}")
            vprint(2, f"[WARN] run_google_dorks_search: {type(e).__name__}")

    result["total_interessantes"] = len(result["interessantes"])
    result["provider"] = "Google CSE"
    return result


def _validate_local_searxng_url(raw_url: str) -> str:
    """Limit SearXNG connections to an explicit loopback IP and HTTP endpoint."""
    try:
        parsed = urlsplit(raw_url.strip())
        address = ipaddress.ip_address(parsed.hostname or "")
        if parsed.scheme.lower() != "http" or not address.is_loopback or parsed.username or parsed.password:
            raise ValueError
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError
        port = parsed.port or 80
        if not 1 <= port <= 65535:
            raise ValueError
        return f"http://[{address.compressed}]:{port}" if address.version == 6 else f"http://{address.compressed}:{port}"
    except (ValueError, AttributeError):
        raise ValueError("SearXNG deve usar URL HTTP com IP de loopback explícito, como http://127.0.0.1:8080") from None


def run_searxng_dorks_search(dorks: list[str], domain: str, base_url: str = "http://127.0.0.1:8080",
                              max_queries: int = 90) -> dict:
    """Send queries only to loopback SearXNG; its enabled engines may forward them."""
    result: dict = {
        "provider": "SearXNG local (Docker)", "dorks_executados": 0,
        "total_bruto": 0, "total_interessantes": 0, "total_em_escopo": 0,
        "total_fora_de_escopo": 0, "total_duplicados": 0,
        "total_payload_echoes_omitidos": 0,
        "interessantes": [], "erros": [],
    }
    try:
        endpoint = _validate_local_searxng_url(base_url)
    except ValueError as exc:
        result["erros"].append(str(exc))
        return result

    seen_links: set[str] = set()
    consecutive_errors = 0
    # Ignore environment proxy settings: queries must go only to the local instance.
    with requests.Session() as local_session:
        local_session.trust_env = False
        for dork in dorks[:max_queries]:
            try:
                response = local_session.post(
                    endpoint + "/search",
                    data={"q": dork, "format": "json", "language": "all", "pageno": 1},
                    timeout=(3, 15), allow_redirects=False,
                    headers={"Accept": "application/json", "User-Agent": "RavenEye/6.6.6 (local SearXNG client)"},
                )
                result["dorks_executados"] += 1
                if response.status_code == 429:
                    result["erros"].append("SearXNG HTTP 429; buscas interrompidas por limite de taxa")
                    break
                if response.status_code != 200:
                    result["erros"].append(f"SearXNG HTTP {response.status_code}")
                    consecutive_errors += 1
                    if consecutive_errors >= 3:
                        break
                    continue
                try:
                    payload = response.json()
                except (ValueError, requests.exceptions.JSONDecodeError):
                    result["erros"].append("SearXNG retornou conteúdo que não é JSON; habilite search.formats: [json]")
                    break
                consecutive_errors = 0
                rows = payload.get("results", []) if isinstance(payload, dict) else []
                result["total_bruto"] += len(rows)
                for raw in rows:
                    if not isinstance(raw, dict):
                        continue
                    raw_link = str(raw.get("link", raw.get("url", "")))
                    scoped_link = _result_url_in_scope(raw_link, domain)
                    if not scoped_link:
                        result["total_fora_de_escopo"] += 1
                        continue
                    if _contains_dork_payload(scoped_link, dorks):
                        result["total_payload_echoes_omitidos"] += 1
                        continue
                    item = _prepare_dork_result(
                        raw, domain, provider="SearXNG local (Docker)", dorks_to_omit=dorks,
                    )
                    if not item:
                        result["total_fora_de_escopo"] += 1
                        continue
                    result["total_em_escopo"] += 1
                    if item["link"] in seen_links:
                        result["total_duplicados"] += 1
                        continue
                    item["engines"] = _redact_dork_response(", ".join(raw.get("engines", [])) if isinstance(raw.get("engines"), list) else "", 160)
                    seen_links.add(item["link"])
                    result["interessantes"].append(item)
            except requests.RequestException as exc:
                result["erros"].append(f"SearXNG indisponível: {type(exc).__name__}")
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    break
            except Exception as exc:
                result["erros"].append(f"Falha ao processar SearXNG: {type(exc).__name__}")
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    break

    result["total_interessantes"] = len(result["interessantes"])
    result["confidence_counts"] = {
        level: sum(1 for item in result["interessantes"] if item.get("confidence") == level)
        for level in ("alta", "média", "baixa")
    }
    return result


def path_guessing(domain: str, limit: int = 50) -> list[str]:
    """Gera URLs de paths comuns para crawl."""
    paths = [
        "admin", "login", "signin", "administrator", "dashboard", "wp-admin",
        "cpanel", "webmail", "phpmyadmin", "mysql", "backup", "config", "settings",
        "api", "swagger", "docs", "database", "sql", "dump", "log", "logs",
        "error_log", "debug", "test", "beta", "dev", "staging", "backoffice",
        ".env", ".git", ".git/config", "phpinfo.php", "info.php",
        "server-status", "server-info", "sitemap.xml", "robots.txt",
        "api/v1", "api/v2", "graphql", "api-docs", "openapi.json",
        "swagger.json", "swagger-ui", "redoc", "xmlrpc.php", "wp-login.php",
        "upload", "uploads", "files", "images", "static", "assets",
        "console", "shell", "terminal", "exec", "cmd",
        "composer.json", "package.json", "Dockerfile", ".dockerenv",
    ]
    base = domain if domain.startswith(("http://", "https://")) else f"https://{domain}"
    return [f"{base.rstrip('/')}/{p}" for p in paths][:limit]


# ==================================================================
# FUNÇÕES — Subdomínios e DNS
# ==================================================================
def get_subdomains_crtsh(domain: str) -> list[str]:
    """Enumeração passiva de subdomínios via Certificate Transparency (crt.sh)."""
    try:
        r = state._SESSION.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=20, headers={"Accept": "application/json"}, proxies=get_proxies()
        )
        if r.status_code == 200:
            subs: set[str] = set()
            for entry in r.json():
                for sub in entry.get("name_value", "").splitlines():
                    sub = sub.strip().lstrip("*.")
                    if sub.endswith(f".{domain}") or sub == domain:
                        subs.add(sub.lower())
            return sorted(subs)
    except Exception as e:
        vprint(2, f"[WARN] get_subdomains_crtsh: {e}")
    return []


class _RateLimiter:
    """Limitador de taxa simples (token bucket de 1 slot) para uso entre threads.
    Garante que chamadas concorrentes a wait() nao excedam 'rate_per_sec' no agregado."""

    def __init__(self, rate_per_sec: float) -> None:
        self.min_interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.time()
            remaining = self._last + self.min_interval - now
            if remaining > 0:
                time.sleep(remaining)
            self._last = time.time()


def _normalize_dns_word(value: object) -> str | None:
    """Normalize a DNS name/prefix and reject malformed labels before lookup."""
    raw = str(value or "").strip().rstrip(".")
    if not raw or any(char in raw for char in "/\\@?#:"):
        return None
    try:
        normalized = raw.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if len(normalized) > 253:
        return None
    labels = normalized.split(".")
    if any(
        not label
        or len(label) > 63
        or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
        for label in labels
    ):
        return None
    return normalized


def normalize_dns_domain(value: object) -> str | None:
    """Normalize a root domain and reject IP literals before DNS enumeration."""
    normalized = _normalize_dns_word(value)
    if normalized is None:
        return None
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    return None


def _resolve_subdomain_addresses(host: str) -> tuple[list[str], bool]:
    """Return IPv4 and IPv6 answers; flag resolver failures separately from NXDOMAIN."""
    try:
        records = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        expected_absence = {
            getattr(socket, "EAI_NONAME", object()),
            getattr(socket, "EAI_NODATA", object()),
        }
        return [], exc.errno not in expected_absence
    except OSError:
        return [], True

    ipv4: list[str] = []
    ipv6: list[str] = []
    for family, _socktype, _proto, _canonname, sockaddr in records:
        try:
            address = ipaddress.ip_address(sockaddr[0]).compressed
        except (IndexError, TypeError, ValueError):
            continue
        if family == socket.AF_INET:
            ipv4.append(address)
        elif family == socket.AF_INET6:
            ipv6.append(address)
    addresses = list(dict.fromkeys(ipv4 + ipv6))
    return addresses, not bool(addresses)


def brute_subdomains(
    domain: str,
    wordlist: list[str] | None = None,
    max_workers: int = 20,
    *,
    scope_rules: set[str] | None = None,
) -> list[dict]:
    """Resolve a verified set of candidate subdomains, with optional scope rules.

    Diferente do bruteforce de login: nao tenta autenticar em nada, apenas
    resolve hostnames candidatos (ex: admin.dominio.com) para ver se existem
    — a mesma natureza de get_subdomains_crtsh(), so que ativa em vez de
    passiva (util para achar subdominios que nunca tiveram certificado TLS
    emitido e por isso nao aparecem no Certificate Transparency/crt.sh).
    Multi-threaded, com rate limiting configuravel (config['dns_rate_limit'],
    consultas/segundo) para nao sobrecarregar o resolver DNS local/externo
    nem gerar falsos negativos por timeout sob rajada de requisicoes.
    """
    normalized_domain = normalize_dns_domain(domain)
    if normalized_domain is None:
        raise ValueError("Domínio DNS inválido para enumeração de subdomínios.")

    raw_words = SUBDOMAIN_WORDLIST if wordlist is None else wordlist
    wl: list[str] = []
    seen: set[str] = set()
    invalid_words = 0
    max_candidates = 500_000
    for raw_word in raw_words:
        normalized_word = _normalize_dns_word(raw_word)
        if normalized_word is None:
            invalid_words += 1
            continue
        if normalized_word not in seen:
            if len(wl) >= max_candidates:
                raise ValueError(f"A wordlist excede o limite de {max_candidates} candidatos DNS.")
            seen.add(normalized_word)
            wl.append(normalized_word)
    if scope_rules is not None:
        before_scope = len(wl)
        wl = [
            word for word in wl
            if any(host_matches_rule(f"{word}.{normalized_domain}", rule) for rule in scope_rules)
        ]
        excluded_by_scope = before_scope - len(wl)
    else:
        excluded_by_scope = 0

    if not wl:
        if scope_rules is not None and excluded_by_scope:
            print(Fore.YELLOW + "[!] Nenhum candidato DNS da wordlist está dentro do escopo configurado." + Style.RESET_ALL)
        elif invalid_words:
            print(Fore.YELLOW + "[!] A wordlist não contém candidatos DNS válidos." + Style.RESET_ALL)
        return []

    try:
        max_workers = max(1, min(32, int(max_workers)))
    except (TypeError, ValueError):
        max_workers = 1
    found: list[dict] = []
    lock = threading.Lock()
    total = len(wl)
    done = 0
    failed = 0
    limiter = _RateLimiter(state.config.get("dns_rate_limit", 30))

    def _resolve_with_retry(host: str) -> tuple[list[str], bool]:
        for attempt in range(2):
            limiter.wait()
            try:
                addresses, error = _resolve_subdomain_addresses(host)
            except Exception:
                addresses, error = [], True
            if not error or attempt:
                return addresses, error
            time.sleep(0.2)
        return [], True

    # Random labels distinguish real records from wildcard DNS answers. When
    # an explicit scope only permits specific hosts, do not probe synthetic
    # names outside that scope; resulting positives stay clearly unverified.
    probes: list[str] = []
    for _ in range(2):
        probe = f"raveneye-check-{secrets.token_hex(6)}.{normalized_domain}"
        if scope_rules is None or any(host_matches_rule(probe, rule) for rule in scope_rules):
            probes.append(probe)
    baseline: list[set[str]] = []
    baseline_errors = 0
    for probe in probes:
        addresses, error = _resolve_with_retry(probe)
        if error:
            baseline_errors += 1
        else:
            baseline.append(set(addresses))
    wildcard_check_complete = len(probes) == 2 and baseline_errors == 0 and len(baseline) == 2
    wildcard_addresses = set().union(*baseline) if wildcard_check_complete else set()
    if not wildcard_check_complete:
        wildcard_state = "unverified"
        print(Fore.YELLOW + "[i] Verificação de DNS wildcard incompleta no escopo; resultados serão marcados como não verificados." + Style.RESET_ALL)
    elif wildcard_addresses:
        wildcard_state = "detected"
        print(Fore.YELLOW + "[!] DNS wildcard respondeu aos probes; respostas coincidentes serão marcadas como ambíguas." + Style.RESET_ALL)
    else:
        wildcard_state = "clear"
        print(Fore.CYAN + "[i] Probes aleatórios não resolveram; nenhuma resposta wildcard observada." + Style.RESET_ALL)

    def _check(sub: str) -> None:
        nonlocal done, failed
        candidate = f"{sub}.{normalized_domain}"
        addresses, error = _resolve_with_retry(candidate)
        with lock:
            done += 1
            if error:
                failed += 1
            if addresses:
                if wildcard_state == "unverified":
                    confidence = "unverified"
                elif wildcard_state == "detected" and set(addresses).issubset(wildcard_addresses):
                    confidence = "wildcard_ambiguous"
                else:
                    confidence = "confirmed"
                found.append({
                    "subdomain": candidate,
                    "ip": addresses[0],
                    "ips": addresses,
                    "confidence": confidence,
                })
            print(f"\r  [{done}/{total}] testados | {len(found)} encontrados", end="", flush=True)

    print(Fore.CYAN + f"[*] Enumerando subdomínios de {normalized_domain} "
                       f"({total} candidatos válidos, {max_workers} workers, "
                       f"{state.config.get('dns_rate_limit', 30)} req/s max)" + Style.RESET_ALL)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_check, sub) for sub in wl]
        concurrent.futures.wait(futures)
    print()
    found.sort(key=lambda x: x["subdomain"])
    confirmed = sum(item["confidence"] == "confirmed" for item in found)
    ambiguous = sum(item["confidence"] == "wildcard_ambiguous" for item in found)
    unverified = sum(item["confidence"] == "unverified" for item in found)
    print(Fore.GREEN + f"[+] {confirmed} respostas DNS específicas; {ambiguous} ambíguas por wildcard; {unverified} sem verificação wildcard." + Style.RESET_ALL)
    if invalid_words:
        print(Fore.YELLOW + f"[!] Ignorados {invalid_words} itens inválidos da wordlist." + Style.RESET_ALL)
    if excluded_by_scope:
        print(Fore.YELLOW + f"[i] {excluded_by_scope} itens ficaram fora do escopo." + Style.RESET_ALL)
    if failed:
        print(Fore.YELLOW + f"[!] {failed} resoluções falharam; esses itens são inconclusivos." + Style.RESET_ALL)
    return found


# ==================================================================
# FUNÇÕES — Descoberta de IP real por tras de CDN/WAF
# ==================================================================
def is_cloudflare_ip(ip: str, ranges: dict[str, list] | None = None) -> bool:
    """Verifica se um IP esta dentro dos ranges publicos do Cloudflare."""
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    ranges = ranges or {"v4": CLOUDFLARE_IPV4_RANGES, "v6": CLOUDFLARE_IPV6_RANGES}
    cidrs = ranges["v4"] if ip_obj.version == 4 else ranges["v6"]
    for cidr in cidrs:
        try:
            if ip_obj in ipaddress.ip_network(cidr):
                return True
        except ValueError:
            continue
    return False


def get_cloudflare_ranges() -> dict[str, list[str]]:
    """Busca a lista atualizada de ranges do Cloudflare via API oficial
    (cloudflare.com/ips-v4 e ips-v6); cai para a lista embutida se nao
    houver rede ou o formato mudar. Os ranges podem ficar desatualizados
    com o tempo, entao prefere sempre a versao ao vivo quando possivel."""
    ranges = {"v4": list(CLOUDFLARE_IPV4_RANGES), "v6": list(CLOUDFLARE_IPV6_RANGES)}
    try:
        r4 = state._SESSION.get("https://www.cloudflare.com/ips-v4", timeout=8)
        if r4.status_code == 200:
            live_v4 = [l.strip() for l in r4.text.splitlines() if l.strip() and "/" in l]
            if live_v4:
                ranges["v4"] = live_v4
        r6 = state._SESSION.get("https://www.cloudflare.com/ips-v6", timeout=8)
        if r6.status_code == 200:
            live_v6 = [l.strip() for l in r6.text.splitlines() if l.strip() and "/" in l]
            if live_v6:
                ranges["v6"] = live_v6
    except Exception as e:
        vprint(2, f"[WARN] get_cloudflare_ranges: {e} — usando lista embutida")
    return ranges


def find_real_ip(domain: str, subdomains: list[str] | None = None) -> dict:
    """Tenta descobrir o IP de origem REAL por tras de um CDN/WAF (Cloudflare
    e o mais comum), usando so tecnicas passivas de DNS/enumeracao:

      1. Resolve o dominio principal e verifica se o IP esta nos ranges do CF.
      2. Resolve cada subdominio ja conhecido (de crt.sh/bruteforce DNS) — um
         subdominio esquecido (mail, dev, staging antigo, cpanel, ftp...)
         frequentemente NAO passa pelo proxy do CDN e aponta direto pro
         servidor de origem.

    Isso e reconhecimento passivo (so consultas DNS/HTTP normais), nao um
    ataque — nao tenta conectar nem validar o IP candidato contra o site,
    so aponta os candidatos pra confirmacao manual do pentester.
    """
    result: dict = {
        "dominio_atras_de_cdn": False, "cdn_detectado": None,
        "ip_principal": None, "candidatos": [], "fonte_ranges": "embutida",
    }
    ranges = get_cloudflare_ranges()
    if ranges["v4"] != CLOUDFLARE_IPV4_RANGES:
        result["fonte_ranges"] = "API oficial (atualizada)"

    main_ip = resolve_host(domain)
    result["ip_principal"] = main_ip
    if main_ip and is_cloudflare_ip(main_ip, ranges):
        result["dominio_atras_de_cdn"] = True
        result["cdn_detectado"] = "Cloudflare"

    seen_ips: set[str] = {main_ip} if main_ip else set()
    for sub in (subdomains or []):
        ip = resolve_host(sub)
        if not ip or ip in seen_ips:
            continue
        seen_ips.add(ip)
        if not is_cloudflare_ip(ip, ranges):
            result["candidatos"].append({
                "subdominio": sub, "ip": ip,
                "motivo": "subdominio nao esta atras do Cloudflare (possivel origem real)",
            })

    return result


# ==================================================================
# FUNÇÕES — Robots.txt e Sitemap
# ==================================================================
def fetch_robots_and_sitemap(base_url: str, *, allowed_domains: set[str] | None = None,
                             exclude_patterns: set[str] | None = None,
                             exact_hosts: set[str] | None = None) -> dict:
    """Collect robots and sitemap hints through the scoped, SSRF-safe client."""
    result: dict = {
        "robots_disallowed": [], "robots_allowed": [],
        "sitemap_urls": [], "raw_robots": ""
    }
    try:
        parsed_base = urlsplit(base_url)
        host = parsed_base.hostname or ""
        _ = parsed_base.port
    except (TypeError, ValueError):
        return result
    if (parsed_base.scheme.lower() not in {"http", "https"} or not host
            or parsed_base.username is not None or parsed_base.password is not None):
        return result
    domain = f"{parsed_base.scheme.lower()}://{parsed_base.netloc}"
    if allowed_domains is None and exact_hosts is None:
        # Standalone callers are restricted to the seed host by default.
        allowed_domains = set()
        exact_hosts = {host}

    def fetch(url: str) -> str | None:
        body, _error = request_url(
            url, timeout=10, max_retries=1, backoff_cap=2,
            allowed_domains=set(allowed_domains or ()),
            exclude_patterns=set(exclude_patterns or ()),
            exact_hosts=set(exact_hosts or ()),
        )
        return body

    try:
        robots_text = fetch(f"{domain}/robots.txt")
        if robots_text is not None:
            result["raw_robots"] = robots_text
            for line in robots_text.splitlines():
                line = line.strip()
                if line.lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path:
                        result["robots_disallowed"].append(f"{domain}{path}")
                elif line.lower().startswith("allow:"):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        result["robots_allowed"].append(f"{domain}{path}")
                elif line.lower().startswith("sitemap:"):
                    result["sitemap_urls"].append(line.split(":", 1)[1].strip())
    except Exception as e:
        vprint(2, f"[WARN] fetch_robots_and_sitemap robots: {e}")

    if not result["sitemap_urls"]:
        for sitemap_path in ["/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml"]:
            try:
                sitemap_url = f"{domain}{sitemap_path}"
                sitemap_text = fetch(sitemap_url)
                if sitemap_text is not None:
                    result["sitemap_urls"].append(f"{domain}{sitemap_path}")
                    locs = re.findall(r"<loc>(.*?)</loc>", sitemap_text)
                    result["sitemap_urls"].extend(locs[:200])
                    break
            except Exception as e:
                vprint(2, f"[WARN] fetch_robots_and_sitemap sitemap: {e}")
    return result


# ==================================================================
# FUNÇÕES — VirusTotal
# ==================================================================
def check_virustotal(url_or_domain: str, api_key: str) -> dict:
    """Consulta VirusTotal API v3 para uma URL/dominio. Requer API key
    (gratuita em virustotal.com, configuravel no menu Configuracoes)."""
    if not api_key:
        return {"error": "VirusTotal API key nao configurada"}
    try:
        url_id = base64.urlsafe_b64encode(url_or_domain.encode()).decode().rstrip("=")
        r = state._SESSION.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key}, timeout=20, proxies=get_proxies()
        )
        if r.status_code == 404:
            r2 = state._SESSION.post(
                "https://www.virustotal.com/api/v3/urls",
                headers={"x-apikey": api_key},
                data={"url": url_or_domain}, timeout=20, proxies=get_proxies()
            )
            if r2.status_code in (200, 201):
                return {"status": "submetido", "nota": "Analise em andamento, consulte novamente em instantes"}
            return {"error": f"HTTP {r2.status_code} ao submeter para analise"}
        if r.status_code == 200:
            data = r.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "maliciosos": stats.get("malicious", 0),
                "suspeitos": stats.get("suspicious", 0),
                "inofensivos": stats.get("harmless", 0),
                "nao_detectados": stats.get("undetected", 0),
                "permalink": f"https://www.virustotal.com/gui/url/{url_id}",
            }
        return {"error": f"HTTP {r.status_code}"}
    except Exception as e:
        vprint(2, f"[WARN] check_virustotal: {e}")
        return {"error": str(e)}


def check_virustotal_domain(domain: str, api_key: str) -> dict:
    """Consulta VirusTotal API v3 para reputacao de um dominio (endpoint
    /domains/, diferente do endpoint de URL — traz dados de DNS, categorias
    e reputacao historica do dominio como um todo)."""
    if not api_key:
        return {"error": "VirusTotal API key nao configurada"}
    try:
        r = state._SESSION.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": api_key}, timeout=20, proxies=get_proxies()
        )
        if r.status_code == 200:
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "maliciosos": stats.get("malicious", 0),
                "suspeitos": stats.get("suspicious", 0),
                "inofensivos": stats.get("harmless", 0),
                "nao_detectados": stats.get("undetected", 0),
                "reputacao": attrs.get("reputation", "N/A"),
                "categorias": list(attrs.get("categories", {}).values()),
                "permalink": f"https://www.virustotal.com/gui/domain/{domain}",
            }
        if r.status_code == 404:
            return {"error": "Dominio nao encontrado na base do VirusTotal"}
        return {"error": f"HTTP {r.status_code}"}
    except Exception as e:
        vprint(2, f"[WARN] check_virustotal_domain: {e}")
        return {"error": str(e)}


def check_virustotal_ip(ip: str, api_key: str) -> dict:
    """Consulta VirusTotal API v3 para reputacao de um IP (endpoint
    /ip_addresses/ — traz ASN, pais, provedor e reputacao historica do IP)."""
    if not api_key:
        return {"error": "VirusTotal API key nao configurada"}
    try:
        r = state._SESSION.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": api_key}, timeout=20, proxies=get_proxies()
        )
        if r.status_code == 200:
            attrs = r.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "maliciosos": stats.get("malicious", 0),
                "suspeitos": stats.get("suspicious", 0),
                "inofensivos": stats.get("harmless", 0),
                "nao_detectados": stats.get("undetected", 0),
                "asn": attrs.get("asn", "N/A"),
                "as_owner": attrs.get("as_owner", "N/A"),
                "pais": attrs.get("country", "N/A"),
                "reputacao": attrs.get("reputation", "N/A"),
                "permalink": f"https://www.virustotal.com/gui/ip-address/{ip}",
            }
        if r.status_code == 404:
            return {"error": "IP nao encontrado na base do VirusTotal"}
        return {"error": f"HTTP {r.status_code}"}
    except Exception as e:
        vprint(2, f"[WARN] check_virustotal_ip: {e}")
        return {"error": str(e)}
