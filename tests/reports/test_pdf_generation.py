from pathlib import Path
from raveneye.reports.pdf import render_pdf
from raveneye.cli.log_viewer import export_category
from PIL import Image as PILImage
import json


def test_pdf_report_renders(tmp_path):
    out = tmp_path / 'report.pdf'
    render_pdf({
        'target': {'domain': 'authorized.example', 'ip': '192.0.2.10'},
        'endpoints': ['/api/example'],
    }, str(out))
    assert out.exists() and out.stat().st_size > 2000
    assert out.read_bytes().startswith(b'%PDF')


def test_log_export_pdf(tmp_path):
    src = tmp_path / 'raveneye.log'
    src.write_text(json.dumps({'category':'local','severity':'HIGH','event':'synthetic'})+'\n', encoding='utf-8')
    out = export_category(str(src), 'local', str(tmp_path / 'events.pdf'))
    assert out.exists() and out.read_bytes().startswith(b'%PDF')


def test_pdf_embeds_local_evidence_image(tmp_path):
    image = tmp_path / 'evidence.png'
    PILImage.new('RGB', (320, 180), (20, 10, 30)).save(image)
    out = tmp_path / 'visual.pdf'
    render_pdf({'target': {'domain': 'authorized.example'}, 'screenshots': [str(image)]}, str(out))
    assert out.exists() and out.stat().st_size > 2500


def test_pdf_renders_vpn_route_dork_responses(tmp_path):
    out = tmp_path / "vpn-report.pdf"
    render_pdf({
        "target": {"domain": "authorized.example"},
        "google_dorks": ["private query must not be copied"],
        "google_dorks_results": {
            "provider": "SearXNG local (Docker)", "dorks_executados": 1, "total_bruto": 2,
            "total_em_escopo": 1, "total_interessantes": 1,
            "interessantes": [{
                "titulo": "Fixture search result", "link": "https://authorized.example/.env",
                "snippet": "Sanitized response from the local engine", "provider": "SearXNG local (Docker)",
                "confidence": "alta", "score": 6, "motivo": "arquivo potencialmente sensível",
                "evidencias": ["extensão ou caminho sensível na URL"], "confirmed": False,
            }],
        },
        "asset_intelligence": {"netlas": {"status": "connected", "http_status": 200, "message": "Fixture status"}},
        "surface": {"urls": 12, "endpoints": 4, "javascript_files": 2,
                    "javascript_route_templates": 1, "crawl_errors": 1},
        "javascript_route_templates": ["https://authorized.example/api/users/{param}"],
    }, str(out))
    assert out.exists() and out.stat().st_size > 2500
    assert out.read_bytes().startswith(b"%PDF")
