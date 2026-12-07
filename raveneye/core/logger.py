from __future__ import annotations
import hashlib, json, logging, os, re, stat, threading
from pathlib import Path
from typing import Any
from raveneye.core.json_safety import loads as strict_json_loads
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_SECRET = re.compile(r'(?i)(authorization|cookie|set-cookie|api[-_]?key|token|password|secret)\s*[:=]\s*[^,;\s]+(?:\s+[^,;\s]+)?')
_HEADER = re.compile(r'(?im)^[ \t]*(authorization|proxy-authorization|cookie|set-cookie|x-api-key)[ \t]*:[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*')
_QUOTED_SECRET = re.compile(r'''(?i)\b(api[-_]?key|access[-_]?token|refresh[-_]?token|token|password|passwd|secret)\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')''')
_URL = re.compile(r'https?://[^\s<>\"\']+', re.IGNORECASE)
_QUERY_LABEL = re.compile(r'(?i)\b(dorks?|search[ _-]?queries|queries|query|consultas?)\s*[:=]\s*(?:\"[^\"]*\"|\'[^\']*\'|[^,;\n]+)')
_OMIT_KEYS = {"dork", "dorks", "google_dorks", "custom_dorks", "search_query", "search_queries", "query", "queries"}
_SECRET_KEYS = {
    "api_key", "apikey", "access_key", "access_token", "auth_token", "authorization",
    "client_secret", "cookie", "credentials", "password", "passwd", "secret", "session",
    "set_cookie", "token", "proxy_authorization", "refresh_token", "private_key", "x_api_key",
}


def _sensitive_key(key: Any) -> bool:
    normalized = str(key).strip().casefold().replace("-", "_")
    return normalized in _SECRET_KEYS or normalized.endswith(("_api_key", "_access_token", "_auth_token", "_client_secret", "_password", "_passwd", "_secret", "_session", "_token"))


def _redact_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    suffix = ""
    while raw and raw[-1] in ".,;:!?)]}":
        suffix = raw[-1] + suffix
        raw = raw[:-1]
    try:
        parsed = urlsplit(raw)
        # Userinfo and fragments can carry credentials even without a query.
        netloc = parsed.netloc.rsplit('@', 1)[-1]
        if not parsed.query:
            return urlunsplit((parsed.scheme, netloc, parsed.path, '', '')) + suffix
        if "=" not in parsed.query:
            return urlunsplit((parsed.scheme, netloc, parsed.path, "query=%5BREDACTED%5D", "")) + suffix
        fields = parse_qsl(parsed.query, keep_blank_values=True)
        query_fields = []
        for key, _value in fields:
            safe_key = key if re.fullmatch(r"[A-Za-z0-9_.~-]{1,64}", key) else "query"
            query_fields.append((safe_key, "[REDACTED]"))
        query = urlencode(query_fields, doseq=True)
        return urlunsplit((parsed.scheme, netloc, parsed.path, query, "")) + suffix
    except ValueError:
        return "[URL OMITTED]" + suffix


def redact_text(value: Any) -> str:
    text = str(value)
    text = _HEADER.sub(lambda m: f"{m.group(1)}: <redacted>", text)
    text = _QUOTED_SECRET.sub(lambda m: f"{m.group(1)}=<redacted>", text)
    text = _QUERY_LABEL.sub(lambda m: f"{m.group(1)}=[QUERY OMITTED]", text)
    text = _URL.sub(_redact_url, text)
    return _SECRET.sub(lambda m: f'{m.group(1)}=<redacted>', text)


def redact_data(value: Any) -> Any:
    """Sanitize log-shaped data while retaining result/response fields."""
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            if str(key).lower() in _OMIT_KEYS:
                clean[key] = "[QUERY OMITTED]"
            elif _sensitive_key(key):
                clean[key] = "[REDACTED]"
            else:
                clean[key] = redact_data(item)
        return clean
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, tuple):
        return [redact_data(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value

def redact(value: Any) -> str:
    # Parse valid structured messages before applying textual heuristics, which
    # can otherwise damage JSON syntax and obscure the sensitive field names.
    if isinstance(value, (dict, list)):
        return json.dumps(redact_data(value), ensure_ascii=False)
    text = str(value)
    try:
        structured = strict_json_loads(text)
    except (ValueError, TypeError, RecursionError):
        if text.lstrip().startswith(("{", '["', "[{")):
            return "[MALFORMED JSON OMITTED]"
        return redact_text(text)
    if isinstance(structured, (dict, list)):
        return json.dumps(redact_data(structured), ensure_ascii=False)
    return redact_text(text)

class JsonlHandler(logging.Handler):
    def __init__(self, path: str | Path):
        super().__init__()
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, record: logging.LogRecord) -> None:
        payload = {"ts": record.created, "level": record.levelname,
                   "logger": record.name, "message": redact(record.getMessage())}
        # ASCII escaping also handles lone surrogates without leaking the record
        # in a UnicodeEncodeError diagnostic.
        line = json.dumps(payload, ensure_ascii=True) + "\n"
        if self.path.is_symlink():
            raise OSError("Refusing symbolic-link log destination")
        flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        fd = os.open(self.path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("Log destination must be a single-link regular file")
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as stream:
                stream.write(line)
        finally:
            os.close(fd)


_LOGGER_LOCK = threading.Lock()


def get_logger(path: str = "output/raveneye.jsonl") -> logging.Logger:
    # Distinct destinations must not share handlers or propagate to the root.
    marker = os.path.abspath(os.fspath(path))
    name = "raveneye.local." + hashlib.sha256(os.fsencode(marker)).hexdigest()
    with _LOGGER_LOCK:
        log = logging.getLogger(name)
        log.setLevel(logging.INFO)
        log.propagate = False
        if not any(getattr(h, "raveneye_path", None) == marker for h in log.handlers):
            handler = JsonlHandler(marker)
            handler.raveneye_path = marker
            log.addHandler(handler)
    return log


class RedactionFilter(logging.Filter):
    """Scrub formatted messages before handlers persist them."""
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = ()
        return True
