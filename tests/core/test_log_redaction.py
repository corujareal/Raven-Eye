import json
import logging

from raveneye.core.logger import JsonlHandler, RedactionFilter, redact, redact_data
from raveneye.cli.log_viewer import _matches_category, _pdf_report_from_events, _safe_log_line, export_report_file


def test_redaction_hides_url_queries_and_keeps_docker_responses():
    marker = "DORK_PAYLOAD_SENTINEL"
    value = {
        "provider": "SearXNG local (Docker)",
        "dorks": [marker],
        "response": {"title": "Useful Docker response", "url": f"https://example.test/?q={marker}&view=api"},
    }
    cleaned = redact_data(value)
    rendered = json.dumps(cleaned, ensure_ascii=False)
    assert marker not in rendered
    assert cleaned["response"]["title"] == "Useful Docker response"
    assert "[QUERY OMITTED]" in rendered
    assert "%5BREDACTED%5D" in rendered
    assert "site%3Aexample.test" not in redact("https://example.test/search?site%3Aexample.test")
    assert marker not in redact(f"query: {marker}; token=private-value")
    secret_fields = redact_data({"api_key": "private-api-key", "nested": {"access_token": "private-token", "status": "connected"}})
    assert secret_fields["api_key"] == "[REDACTED]"
    assert secret_fields["nested"]["access_token"] == "[REDACTED]"
    assert secret_fields["nested"]["status"] == "connected"
    json_message = redact('{"api_key":"private-json-key","query":"site:example.test secret","response":"useful"}')
    assert "private-json-key" not in json_message and "site:example.test secret" not in json_message
    assert "useful" in json_message
    watched = _safe_log_line(json.dumps(value))
    assert marker not in watched
    assert "Useful Docker response" in watched


def test_legacy_log_export_redacts_old_dork_fields_and_query_urls(tmp_path):
    marker = "DORK_PAYLOAD_SENTINEL"
    source = tmp_path / "old.jsonl"
    source.write_text(json.dumps({
        "category": "dork search",
        "dork": marker,
        "response": "Docker returned a matching API document",
        "url": f"https://example.test/search?q={marker}",
    }) + "\n", encoding="utf-8")
    out = export_report_file(str(source), str(tmp_path / "safe"), "jsonl")
    text = out.read_text(encoding="utf-8")
    assert marker not in text
    assert "Docker returned a matching API document" in text


def test_legacy_logging_filter_redacts_before_file_handler(tmp_path):
    path = tmp_path / "events.jsonl"
    handler = JsonlHandler(path)
    handler.addFilter(RedactionFilter())
    record = logging.LogRecord("test", logging.WARNING, __file__, 1, "query=%s url=%s", ("site:example.test secret", "https://example.test/?q=private"), None)
    handler.handle(record)
    saved = path.read_text(encoding="utf-8")
    assert "site:example.test secret" not in saved
    assert "q=private" not in saved


def test_structured_scan_log_view_and_pdf_export_keep_event_types_distinct():
    rows = [
        {"schema_version": "1.0", "timestamp": "2026-10-09T12:00:00Z", "event": "scan.summary", "target": "example.test",
         "data": {"pages_crawled": 4, "endpoints": 8}},
        {"schema_version": "1.0", "timestamp": "2026-10-09T12:00:03Z", "event": "search.summary", "target": "example.test",
         "data": {"provider": "SearXNG local (Docker)", "dorks_executados": 1, "total_bruto": 1, "total_em_escopo": 1}},
        {"schema_version": "1.0", "timestamp": "2026-10-09T12:00:04Z", "event": "search.response", "target": "example.test",
         "data": {"provider": "SearXNG local (Docker)", "titulo": "Docker response", "link": "https://example.test/.env", "snippet": "safe response"}},
        {"schema_version": "1.0", "timestamp": "2026-10-09T12:00:05Z", "event": "crawl.summary", "target": "example.test",
         "data": {"pages": 4, "endpoints": 8, "javascript_files": 2, "errors": 1, "javascript_urls": ["https://example.test/app.js"]}},
    ]

    assert sum(_matches_category(row, "dorks") for row in rows) == 2
    assert sum(_matches_category(row, "crawler") for row in rows) == 1
    display = _safe_log_line(json.dumps(rows[2]))
    assert "Docker response" in display and "SearXNG local (Docker)" in display
    report = _pdf_report_from_events(rows, "events.jsonl")
    assert report["google_dorks_results"]["interessantes"][0]["titulo"] == "Docker response"
    assert report["surface"]["endpoints"] == 8
    assert report["surface"]["javascript_files"] == 2


def test_log_viewer_removes_terminal_control_codes():
    line = json.dumps({"event": "other.event", "data": {"response": "clean\x1b[31m text\x9b31m"}}, ensure_ascii=False)
    rendered = _safe_log_line(line)
    assert "\x1b" not in rendered
    assert "\x9b" not in rendered
    assert "clean" in rendered and "text" in rendered


def _private_log_fixture(tmp_path, fmt):
    from raveneye.core.logger import PrivateRotatingFileHandler

    path = tmp_path / ("messages." + fmt)
    if fmt == "jsonl":
        return path, JsonlHandler(path)
    handler = PrivateRotatingFileHandler(path, maxBytes=160, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    handler.addFilter(RedactionFilter())
    return path, handler


def test_structured_messages_and_arguments_are_private_before_formatting(tmp_path):
    data = {"api_key": "PRIVATE", "info": {"password": "PRIVATE", "label": "Добро"}}
    original = json.dumps(data)
    for fmt in ("log", "jsonl"):
        path, handler = _private_log_fixture(tmp_path, fmt)
        logger = logging.Logger("offline", level=logging.INFO)
        logger.addHandler(handler)
        try:
            logger.info(data)
            logger.info("payload=%s", data)
            logger.info("entry %d %s", 7, [data])
            logger.info("named %(label)s %(password)s", data["info"])
        finally:
            handler.close()
        text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob(path.name + "*"))
        assert "PRIVATE" not in text
        assert text.count("Добро") == 4 and "entry 7" in text and "payload=" in text
        assert json.dumps(data) == original


def test_json_in_formatted_log_records_is_private(tmp_path):
    for fmt in ("log", "jsonl"):
        path, handler = _private_log_fixture(tmp_path, fmt)
        try:
            msg = '[INFO] café {"token":"PRIVATE","count":3} and [{"cookie":"PRIVATE","ok":true}] done'
            handler.handle(logging.makeLogRecord({"msg": msg}))
            handler.handle(logging.makeLogRecord({"msg": 'incomplete {"password":"PRIVATE"'}))
        finally:
            handler.close()
        text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob(path.name + "*"))
        assert "PRIVATE" not in text and "café" in text and "count" in text and "done" in text


def test_formatted_exception_and_stack_cannot_bypass_filter(tmp_path):
    path, handler = _private_log_fixture(tmp_path, "log")
    logger = logging.Logger("offline", level=logging.INFO)
    logger.addHandler(handler)
    try:
        try:
            raise ValueError("PRIVATE original detail")
        except ValueError:
            logger.exception("local failure")
        for field in ["stack_info", "exc_text"]:
            handler.handle(logging.makeLogRecord({"msg": "cached detail", field: "PRIVATE cached trace"}))
    finally:
        handler.close()
    text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob(path.name + "*"))
    assert "PRIVATE" not in text and "local failure" in text and "ValueError" in text
    assert text.count("cached detail") == 2


def test_recursive_or_malformed_messages_do_not_interrupt_subsequent_logging(tmp_path, capsys):
    recursive = []
    recursive.append(recursive)
    for fmt in ("log", "jsonl"):
        path, handler = _private_log_fixture(tmp_path, fmt)
        try:
            handler.handle(logging.makeLogRecord({"msg": {"token": "PRIVATE", "nested": recursive}}))
            handler.handle(logging.makeLogRecord({"msg": "broken %d", "args": ("PRIVATE",)}))
            handler.handle(logging.makeLogRecord({"msg": "ready %d", "args": (42,)}))
        finally:
            handler.close()
        text = path.read_text(encoding="utf-8")
        assert "ready 42" in text and "PRIVATE" not in text
        assert not capsys.readouterr().err


def test_bad_unicode_is_safe_to_persist_and_follow(tmp_path, capsys):
    for fmt in ("log", "jsonl"):
        path, handler = _private_log_fixture(tmp_path, fmt)
        try:
            handler.handle(logging.makeLogRecord({"msg": 'partial {"note":"\\ud800","password":"PRIVATE"}'}))
            handler.handle(logging.makeLogRecord({"msg": 'later запись'}))
        finally:
            handler.close()
        text = path.read_text(encoding="utf-8")
        assert "PRIVATE" not in text and "later запись" in text
        assert not capsys.readouterr().err


def test_log_record_without_filter_has_the_same_structured_redaction(tmp_path):
    path = tmp_path / "unfiltered.jsonl"
    handler = JsonlHandler(path)
    try:
        handler.handle(logging.makeLogRecord({"msg": "result %s", "args": ({"secret": "PRIVATE"},)}))
        handler.handle(logging.makeLogRecord({"msg": '{"api_key":"PRIVATE","label":"ok"}'}))
    finally:
        handler.close()
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(records) == 2 and "PRIVATE" not in str(records)
    assert json.loads(records[1]["message"])["label"] == "ok"


def test_preformatted_dictionary_and_partial_field_are_not_printed(tmp_path):
    for fmt in ("log", "jsonl"):
        path, handler = _private_log_fixture(tmp_path, fmt)
        logger = logging.Logger("local", level=logging.INFO)
        logger.addHandler(handler)
        try:
            logger.info("prefix " + str({"nested": {"session": "PRIVATE"}}))
            logger.info('incomplete "password": "PRIVATE",')
            logger.info("next record")
        finally:
            handler.close()
        text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob(path.name + "*"))
        assert "PRIVATE" not in text and "next record" in text
