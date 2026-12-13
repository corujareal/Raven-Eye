import json
from pathlib import Path

from raveneye_pkg import reports as report_exports, state
from raveneye.reports.dork_results import sanitize_dork_results


def test_dork_response_export_omits_query_echo_and_unscoped_results():
    payload = "DORK_PAYLOAD_SENTINEL"
    query = f"site:example.test filetype:env {payload}"
    report = {
        "target": {"domain": "example.test"},
        "google_dorks": [query],
        "google_dorks_results": {
            "provider": "SearXNG local (Docker)", "dorks_executados": 1,
            "total_bruto": 2, "interessantes": [
                {"titulo": f"Engine echoed: {query}", "link": "https://example.test/.env",
                 "snippet": f"Response contained {query}", "confidence": "alta", "confirmed": True},
                {"titulo": "Out of scope", "link": "https://elsewhere.test/.env", "snippet": "drop this"},
            ],
        },
    }
    exported = sanitize_dork_results(report)
    text = json.dumps(exported, ensure_ascii=False)
    assert payload not in text
    assert "Engine echoed" in text
    assert "Out of scope" not in text
    assert exported["total_interessantes"] == 1
    assert {"confirmed", "confidence", "score"}.isdisjoint(exported["interessantes"][0])


def test_legacy_report_formats_keep_search_responses_and_redact_query_values(tmp_path):
    query_marker = "DORK_PAYLOAD_SENTINEL"
    js_secret = "RAW_JS_SECRET_SENTINEL"
    report = {
        "target": {"domain": "example.test", "url": "https://example.test/start?token=target-secret"},
        "crawler": {
            "list": [{"url": "https://example.test/?q=page-secret"}],
            "all_urls": ["https://example.test/path?q=crawl-secret"],
            "endpoints": ["https://example.test/api?token=endpoint-secret"],
        },
        "google_dorks": [f"site:example.test {query_marker}"],
        "google_dorks_results": {
            "provider": "SearXNG local (Docker)", "dorks_executados": 1,
            "total_bruto": 1, "total_em_escopo": 1, "total_interessantes": 1,
            "interessantes": [{
                "titulo": "Docker response", "link": "https://example.test/.env",
                "snippet": "Safe engine response", "confidence": "alta",
                "provider": "SearXNG local (Docker)", "motivo": "arquivo potencialmente sensível",
            }],
        },
        "secrets_js": [{"tipo": "API key pattern", "url": "https://example.test/app.js?token=js-url-secret", "valor": js_secret}],
    }

    outputs = {
        "txt": tmp_path / "scan.txt", "json": tmp_path / "scan.json",
        "csv": tmp_path / "scan.csv", "wordlist": tmp_path / "urls.txt",
        "endpoints": tmp_path / "endpoints.txt",
    }
    report_exports.save_report(report, str(outputs["txt"]), 200)
    report_exports.save_report_json(report, str(outputs["json"]))
    report_exports.save_report_csv(report, str(outputs["csv"]))
    report_exports.save_wordlist(report, str(outputs["wordlist"]))
    report_exports.save_endpoints(report, str(outputs["endpoints"]))

    for path in outputs.values():
        text = path.read_text(encoding="utf-8")
        assert query_marker not in text and js_secret not in text
        for private_value in ("target-secret", "page-secret", "crawl-secret", "endpoint-secret", "js-url-secret"):
            assert private_value not in text
    for name in ("txt", "json", "csv"):
        text = outputs[name].read_text(encoding="utf-8")
        assert "Docker response" in text and "Safe engine response" in text
    parsed = json.loads(outputs["json"].read_text(encoding="utf-8"))
    assert parsed["summary"]["google_dorks"] == 1
    assert "secrets_js" not in parsed["data"]


def test_event_and_text_reports_survive_missing_pdf_backend(tmp_path, monkeypatch, capsys):
    base = str(tmp_path / "RavenEye_fixture")
    calls = []
    for name in (
        "save_report", "save_wordlist", "save_endpoints", "save_report_json",
        "save_report_html", "save_report_markdown", "save_report_csv",
    ):
        monkeypatch.setattr(report_exports, name, lambda *args, _name=name: calls.append(_name))
    monkeypatch.setattr(report_exports, "save_dorks_file", lambda *args: calls.append("save_dorks_file"))
    monkeypatch.setattr(report_exports, "save_report_pdf", lambda *_args: (_ for _ in ()).throw(RuntimeError("PDF fixture failure")))
    monkeypatch.setattr(state, "config", {"report_link_limit": 200})
    monkeypatch.setattr(state, "QUIET_MODE", True)

    report_exports.save_all_reports({"target": {"domain": "fixture.test"}}, base)

    event_file = Path(base + "_events.jsonl")
    assert event_file.is_file()
    assert "save_dorks_file" in calls
    assert str(event_file) in capsys.readouterr().out
