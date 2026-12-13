"""Redact credentials, query values and fragments before logging."""
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

def sanitize_url(url: str) -> str:
    """Keep endpoint and parameter names while removing query values/userinfo."""
    try:
        p = urlsplit(str(url))
        if not p.scheme or not p.hostname:
            return ""
        host = p.hostname.lower()
        authority_host = f"[{host}]" if ":" in host else host
        port = p.port
        netloc = authority_host if port is None else f"{authority_host}:{port}"
        query = urlencode([(key, "[redacted]") for key, _ in parse_qsl(p.query, keep_blank_values=True)])
        return urlunsplit((p.scheme.lower(), netloc, p.path or "/", query, ""))
    except (TypeError, ValueError):
        return ""
