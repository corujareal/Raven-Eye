"""Offline regression checks for the retired analysis and legacy imports."""
import json
from inspect import signature

from raveneye_pkg import config_io, constants, menus, reports, scanners
from raveneye_pkg.crawler import RavenCrawler


def test_crawler_does_not_offer_automatic_probes(monkeypatch, capsys):
    monkeypatch.setattr(menus, "_clear_screen", lambda: None)
    monkeypatch.setattr(menus, "ascii_spider_web", lambda: None)
    monkeypatch.setattr(menus, "_get_targets_multi", lambda: (_ for _ in ()).throw(
        AssertionError("a retired choice cannot prompt for a target")))
    answers = iter(("8", "9", "00"))
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    menus.menu_crawler()
    menu = capsys.readouterr().out
    assert "  8  -" not in menu and "  9  -" not in menu
    assert "  10 -" in menu and "  11 -" in menu
    assert not hasattr(RavenCrawler, "_probe_parameters")
    assert {"use_payload", "use_google"}.isdisjoint(signature(RavenCrawler).parameters)
    assert not hasattr(scanners, "path_guessing")


def test_no_embedded_search_or_response_grading(monkeypatch):
    monkeypatch.setattr(scanners, "load_custom_dorks", lambda: [])
    assert not scanners.google_dork_search("example.test")
    assert not hasattr(scanners, "_classify_interesting_dork_result")
    assert not hasattr(constants, "_DORK_INTERESTING_KEYWORDS")


def test_retired_preferences_not_carried_over(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / constants.CONFIG_FILE
    path.write_text('{"param_probe_limit": 40, "language":"es"}', encoding="utf-8")
    cfg = config_io.load_config()
    assert "param_probe_limit" not in cfg
    assert config_io.save_config(cfg)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["language"] == "es" and "param_probe_limit" not in data


def test_legacy_report_drops_analysis_in_nested_results(tmp_path):
    report = {
        "target": {"domain": "example.test"},
        "crawler": {"pages": 1, "interesting_params": [{"param": "OLD-ANALYSIS"}],
                    "findings": ["OLD-ANALYSIS"]},
        "google_dorks_results": {
            "provider": "Google CSE",
            "interessantes": [{"titulo": "Preserve this title", "link": "https://example.test/",
                               "confidence": "alta", "score": 10, "motivo": "OLD-ANALYSIS",
                               "evidencias": ["OLD-ANALYSIS"], "confirmed": True}]},
    }
    path = tmp_path / "out.json"
    reports.save_report_json(report, str(path))
    result = json.loads(path.read_text(encoding="utf-8"))["data"]
    assert result["crawler"] == {"pages": 1}
    row = result["google_dorks_results"]["interessantes"][0]
    assert row["titulo"] == "Preserve this title"
    forbidden = {"score", "motivo", "confidence", "evidencias", "confirmed", "confidence_counts"}
    assert forbidden.isdisjoint(row)
    for event in reports._scan_event_records(report):
        assert forbidden.isdisjoint(event["data"])
        assert "OLD-ANALYSIS" not in json.dumps(event)


def test_imported_search_events_use_the_current_fields(tmp_path):
    from raveneye.cli.log_viewer import export_category, export_report_file
    source = tmp_path / "old.jsonl"
    row = {"schema_version": "1.0", "event": "search.response",
           "data": {"titulo": "Local", "score": 10, "confirmed": True, "motivo": "OLD-ANALYSIS"}}
    original = json.dumps(row)
    source.write_text(original, encoding="utf-8")
    for path in (export_category(source, "search", tmp_path / "events.jsonl"),
                 export_report_file(source, tmp_path / "out", "jsonl")):
        assert json.loads(path.read_text(encoding="utf-8"))["data"] == {"titulo": "Local"}
    assert source.read_text(encoding="utf-8") == original
