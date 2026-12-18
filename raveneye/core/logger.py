from __future__ import annotations
import json, logging, re
from logging.handlers import RotatingFileHandler
from pathlib import Path
from .private_files import check_destination, prepare_parent, private_open
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_COOKIE = re.compile(r'(?i)\b(set-cookie|cookie)\s*[:=][^\r\n]*')
_SECRET = re.compile(r'(?i)(authorization|api[-_]?key|token|password|secret)\s*[:=]\s*[^,;\s]+(?:\s+[^,;\s]+)?')
_URL = re.compile(r'https?://[^\s<>\"\']+', re.IGNORECASE)
_QUERY_LABEL = re.compile(r'(?i)\b(dorks?|search[ _-]?queries|queries|query|consultas?)\s*[:=]\s*(?:\"[^\"]*\"|\'[^\']*\'|[^,;\n]+)')
_OMIT_KEYS = {"dork", "dorks", "google_dorks", "custom_dorks", "search_query", "search_queries", "query", "queries"}
_SECRET_KEYS = {
    "api_key", "apikey", "access_key", "access_token", "auth_token", "authorization",
    "client_secret", "cookie", "credentials", "password", "passwd", "secret", "session",
    "set_cookie", "token",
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
        # User information and fragments may contain credentials even on
        # URLs without a query. Keep the original host spelling and IPv6 port.
        authority = parsed.netloc.rsplit("@", 1)[-1]
        if not parsed.hostname:
            return "[URL OMITTED]" + suffix
        if not parsed.query:
            return urlunsplit((parsed.scheme, authority, parsed.path, "", "")) + suffix
        if "=" not in parsed.query:
            return urlunsplit((parsed.scheme, authority, parsed.path, "query=%5BREDACTED%5D", "")) + suffix
        fields = parse_qsl(parsed.query, keep_blank_values=True)
        query_fields = []
        for key, _value in fields:
            safe_key = key if re.fullmatch(r"[A-Za-z0-9_.~-]{1,64}", key) else "query"
            query_fields.append((safe_key, "[REDACTED]"))
        query = urlencode(query_fields, doseq=True)
        return urlunsplit((parsed.scheme, authority, parsed.path, query, "")) + suffix
    except ValueError:
        return "[URL OMITTED]" + suffix


def redact_text(value: Any) -> str:
    text = _COOKIE.sub(lambda m: f"{m.group(1)}=<redacted>", str(value))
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
    text = str(value)
    try:
        structured = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return redact_text(text)
    if isinstance(structured, (dict, list)):
        return json.dumps(redact_data(structured), ensure_ascii=False)
    return redact_text(text)


_JSON_START = re.compile(r'\{\s*"|\[\s*(?:"|\{\s*")')
_QUOTED_FIELD = re.compile(r"""(["'])([\w-]+)\1\s*:\s*""")


def _message_fragment(text: str) -> str:
    # Preformatted dictionaries and incomplete fields have no reliable value
    # boundary. Do not try to interpret Python expressions in a log message.
    for field in _QUOTED_FIELD.finditer(text):
        name = field.group(2)
        if name.casefold() in _OMIT_KEYS or _sensitive_key(name):
            if not text.startswith(("'[REDACTED]'", "'[QUERY OMITTED]'"), field.end()):
                return "[REDACTED]"
    return redact_text(text)


def _redact_message_text(text: str) -> str:
    """Keep a prefix and suffix around complete JSON without exposing a broken tail."""
    match = _JSON_START.search(text)
    if match is None:
        return _message_fragment(text)
    decoder = json.JSONDecoder()
    parts = []
    position = 0
    while match:
        parts.append(_message_fragment(text[position:match.start()]))
        try:
            data, position = decoder.raw_decode(text, match.start())
        except (ValueError, RecursionError):
            parts.append("[REDACTED]")
            return "".join(parts)
        parts.append(json.dumps(redact_data(data), ensure_ascii=False, allow_nan=False))
        match = _JSON_START.search(text, position)
    parts.append(_message_fragment(text[position:]))
    return "".join(parts)


def _log_arguments(args):
    if isinstance(args, dict):
        return redact_data(args)
    if isinstance(args, tuple):
        return tuple(redact_data(item) if isinstance(item, (dict, list, tuple)) else item
                     for item in args)
    return args


def _private_message(record: logging.LogRecord) -> str:
    """Preserve structured keys until their values have been scrubbed."""
    try:
        msg = record.msg
        if isinstance(msg, (dict, list, tuple)):
            text = json.dumps(redact_data(msg), ensure_ascii=False, allow_nan=False, default=str)
        else:
            text = str(msg)
            if record.args:
                text = text % _log_arguments(record.args)
            text = _redact_message_text(text)
        # An escaped lone surrogate can survive decoding but not a UTF-8 file write.
        text.encode("utf-8")
        return text
    except (LookupError, TypeError, ValueError, OverflowError, RecursionError):
        # Formatting errors must not print the original message or arguments.
        return "[REDACTED]"


class PrivateRotatingFileHandler(RotatingFileHandler):
    """Apply the same checks to the first open and every subsequent rotation."""

    def _open(self):
        return private_open(Path(self.baseFilename), "a")

    def doRollover(self):
        check_destination(Path(self.baseFilename))
        for n in range(1, self.backupCount + 1):
            check_destination(Path(self.rotation_filename(f"{self.baseFilename}.{n}")))
        super().doRollover()


class JsonlHandler(logging.Handler):
    def __init__(self, path: str | Path):
        super().__init__()
        self.path = Path(path).absolute()
        prepare_parent(self.path)

    def emit(self, record: logging.LogRecord) -> None:
        payload = {"ts": record.created, "level": record.levelname,
                   "logger": redact_text(record.name), "message": _private_message(record)}
        with private_open(self.path, "a") as stream:
            stream.write(json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n")


def get_logger(path: str='output/raveneye.jsonl') -> logging.Logger:
    log=logging.getLogger('raveneye')
    log.setLevel(logging.INFO)
    marker=str(Path(path).resolve())
    if not any(getattr(h,'raveneye_path',None)==marker for h in log.handlers):
        h=JsonlHandler(path); h.raveneye_path=marker; log.addHandler(h)
    return log


class RedactionFilter(logging.Filter):
    """Scrub formatted messages before handlers persist them."""
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = _private_message(record)
        record.args = ()
        # Formatter appends tracebacks and cached stack text *after* getMessage.
        # Preserve the error type without exception values, paths or source lines.
        if record.exc_info:
            record.exc_text = f"{type(record.exc_info[1]).__name__} [REDACTED]"
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = "[REDACTED]"
        if record.stack_info:
            record.stack_info = "[REDACTED]"
        return True
