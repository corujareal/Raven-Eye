from __future__ import annotations

"""Professional local PDF security-report renderer.

The renderer is deliberately self-contained: no external CDN, JavaScript, or
remote asset is required. Images are included only when they are already part
of the scan result (screenshots/evidence images) and point to existing local
files.
"""

import json
import re
from pathlib import Path
from functools import lru_cache, partial
from raveneye_pkg.constants import TOOL_VERSION
from raveneye_pkg.i18n import LocalDisplayError, current_language, translate
from datetime import datetime, timezone
from xml.sax.saxutils import escape

try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, Table, TableStyle,
        PageBreak, Image, Flowable
    )
    from reportlab.pdfbase.pdfmetrics import stringWidth
    _REPORTLAB_AVAILABLE = True
except ImportError:
    _REPORTLAB_AVAILABLE = False
    colors = None


if _REPORTLAB_AVAILABLE:
    BLACK = colors.HexColor("#07111F")
    NAVY = colors.HexColor("#0B1B2B")
    PANEL = colors.HexColor("#10263A")
    PURPLE = colors.HexColor("#44D7C8")
    PURPLE_DARK = colors.HexColor("#163F4A")
    RED = colors.HexColor("#FF657A")
    RED_DARK = colors.HexColor("#8D344A")
    WHITE = colors.white
    GREY = colors.HexColor("#C1D0DA")
    GREY_DARK = colors.HexColor("#122233")
    BORDER = colors.HexColor("#29475D")
    CYAN = colors.HexColor("#57B8FF")
    GREEN = colors.HexColor("#44D7C8")
    TEAL_INK = colors.HexColor("#167C78")
    BLUE_INK = colors.HexColor("#286A8E")
    TEXT_INK = colors.HexColor("#24394B")
    TEXT_MUTED = colors.HexColor("#526B7C")



def _safe_text(value, limit=1000):
    from raveneye.core.logger import redact, redact_data

    safe = redact(value) if isinstance(value, str) else redact_data(value)
    text = str(safe or "")
    return escape(text[:limit])


def _image_candidates(report: dict) -> list[Path]:
    candidates = []
    for key in ("screenshots", "images", "evidence_images", "screenshot_paths"):
        value = report.get(key, [])
        if isinstance(value, (str, Path)):
            value = [value]
        if isinstance(value, list):
            candidates.extend(value)
    seen = set(); result = []
    for raw in candidates:
        try:
            p = Path(raw).expanduser().resolve()
        except (TypeError, OSError):
            continue
        if p in seen or not p.is_file() or p.stat().st_size > 12 * 1024 * 1024:
            continue
        if p.suffix.lower() not in {".png", ".jpg", ".jpeg", ".webp"}:
            continue
        seen.add(p); result.append(p)
    return result[:24]


@lru_cache(maxsize=1)
def _font_pair() -> tuple[str, str]:
    """Use a local Unicode family with verified Latin and Cyrillic coverage."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont, TTFError

    for folder, regular, bold in (
        ("/usr/share/fonts/truetype/dejavu", "DejaVuSans", "DejaVuSans-Bold"),
        ("/usr/share/fonts/TTF", "DejaVuSans", "DejaVuSans-Bold"),
        ("/usr/share/fonts/dejavu-sans-fonts", "DejaVuSans", "DejaVuSans-Bold"),
        ("/usr/share/fonts/noto", "NotoSans-Regular", "NotoSans-Bold"),
        ("/usr/share/fonts/truetype/noto", "NotoSans-Regular", "NotoSans-Bold"),
        ("/system/fonts", "Roboto-Regular", "Roboto-Bold"),
        ("/System/Library/Fonts/Supplemental", "Arial", "Arial Bold"),
    ):
        root = Path(folder)
        files = [root / (name + ".ttf") for name in (regular, bold)]
        if not all(file.is_file() for file in files):
            continue
        names = ("RavenSans", "RavenSans-Bold")
        try:
            fonts = [TTFont(name, str(file)) for name, file in zip(names, files)]
        except (OSError, TTFError):
            continue
        if not all(font.face.charToGlyph.get(ord(c)) for font in fonts for c in "ÁçñЁёЯя"):
            continue
        for font in fonts:
            pdfmetrics.registerFont(font)
        pdfmetrics.registerFontFamily(names[0], normal=names[0], bold=names[1],
                                      italic=names[0], boldItalic=names[1])
        return names
    return "Helvetica", "Helvetica-Bold"


def _draw_header(canvas, doc, *, t, normal, bold, footer):
    canvas.saveState()
    width, height = A4
    canvas.setFillColor(BLACK); canvas.rect(0, height - 22 * mm, width, 22 * mm, stroke=0, fill=1)
    canvas.setFillColor(GREEN); canvas.rect(0, height - 22 * mm, 2 * mm, 22 * mm, stroke=0, fill=1)
    canvas.setStrokeColor(BORDER); canvas.setLineWidth(0.5)
    canvas.line(18 * mm, height - 18 * mm, width - 18 * mm, height - 18 * mm)
    canvas.setStrokeColor(GREEN); canvas.setLineWidth(1.2)
    route = canvas.beginPath()
    route.moveTo(width - 78 * mm, height - 11 * mm)
    route.curveTo(width - 66 * mm, height - 4 * mm, width - 57 * mm, height - 18 * mm, width - 45 * mm, height - 11 * mm)
    route.curveTo(width - 33 * mm, height - 4 * mm, width - 25 * mm, height - 18 * mm, width - 18 * mm, height - 11 * mm)
    canvas.drawPath(route, stroke=1, fill=0)
    for x in (width - 78 * mm, width - 45 * mm, width - 18 * mm):
        canvas.setFillColor(BLACK); canvas.setStrokeColor(CYAN); canvas.circle(x, height - 11 * mm, 1.6 * mm, stroke=1, fill=1)
    canvas.setFillColor(GREY)
    canvas.setFont(bold, 8)
    canvas.drawString(18 * mm, height - 12 * mm, "RAVENEYE  //  TANDAI_SEC")
    canvas.setFont(normal, 7)
    canvas.setFillColor(TEXT_MUTED)
    canvas.drawString(18 * mm, 9 * mm, "Thiago · Tandai Sec  |  " + footer)
    canvas.drawRightString(width - 18 * mm, 9 * mm, f"{t('Page').upper()} {doc.page}")
    canvas.setStrokeColor(BORDER); canvas.line(18 * mm, 13 * mm, width - 18 * mm, 13 * mm)
    canvas.restoreState()


if _REPORTLAB_AVAILABLE:
    class _TunnelDiagram(Flowable):
        """Small, locally drawn route diagram for the VPN inspired report cover."""

        def __init__(self, width: float, height: float, t) -> None:
            super().__init__()
            self.width = width
            self.height = height
            self.t = t

        def draw(self) -> None:
            canvas = self.canv
            normal, bold = _font_pair()
            t = self.t
            width, height = self.width, self.height
            canvas.setFillColor(NAVY)
            canvas.setStrokeColor(BORDER)
            canvas.roundRect(0, 0, width, height, 4 * mm, stroke=1, fill=1)
            canvas.saveState()
            canvas.setStrokeColor(colors.HexColor("#173149"))
            canvas.setLineWidth(0.35)
            for x in range(int(10 * mm), int(width), int(10 * mm)):
                canvas.line(x, 0, x, height)
            for y in range(int(10 * mm), int(height), int(10 * mm)):
                canvas.line(0, y, width, y)
            canvas.restoreState()

            center_y = height * 0.58
            left_x, gateway_x, target_x = 22 * mm, width * 0.51, width - 22 * mm
            canvas.setStrokeColor(GREEN)
            canvas.setLineWidth(1.8)
            tunnel = canvas.beginPath()
            tunnel.moveTo(left_x, center_y)
            tunnel.curveTo(width * 0.30, height * 0.96, width * 0.36, height * 0.20, gateway_x, center_y)
            tunnel.curveTo(width * 0.66, height * 0.94, width * 0.76, height * 0.24, target_x, center_y)
            canvas.drawPath(tunnel, stroke=1, fill=0)

            nodes = ((left_x, t("Operator").upper()), (gateway_x, t("Secure tunnel").upper()), (target_x, t("Target").upper()))
            for index, (x, label) in enumerate(nodes):
                radius = 5 * mm if index == 1 else 3.3 * mm
                canvas.setFillColor(BLACK if index != 1 else PURPLE_DARK)
                canvas.setStrokeColor(CYAN if index != 1 else GREEN)
                canvas.setLineWidth(1.3)
                canvas.circle(x, center_y, radius, stroke=1, fill=1)
                canvas.setFillColor(GREY)
                canvas.setFont(bold, 6.5)
                canvas.drawCentredString(x, 9 * mm, label)
            # A compact lock glyph identifies the protected middle hop.
            lock_w, lock_h = 5 * mm, 4 * mm
            canvas.setStrokeColor(GREEN); canvas.setFillColor(NAVY); canvas.setLineWidth(1)
            canvas.roundRect(gateway_x - lock_w / 2, center_y - 2 * mm, lock_w, lock_h, 0.8 * mm, stroke=1, fill=1)
            shackle = canvas.beginPath()
            shackle.moveTo(gateway_x - 1.6 * mm, center_y + 1 * mm)
            shackle.arcTo(gateway_x - 1.6 * mm, center_y + 1 * mm, gateway_x + 1.6 * mm, center_y + 5 * mm, 0, 180)
            canvas.drawPath(shackle, stroke=1, fill=0)
            canvas.setFillColor(CYAN)
            canvas.setFont(normal, 6)
            canvas.drawString(8 * mm, height - 7 * mm, "RAVENEYE  /  " + t("Local telemetry").upper())


def _log_line_text(text, t):
    """A text log can also contain serialized objects or broken JSON fields."""
    from raveneye.core import json_safety
    from raveneye.core.logger import redact_data
    from .local import redact_event

    if not re.match(r'\s*(?:\{|\[\s*\{|"(?:[^"\\]|\\.)*"\s*:)', text):
        return text
    try:
        data = json_safety.loads(text)
        safe = redact_event(data) if isinstance(data, dict) else redact_data(data)
        return json.dumps(safe, ensure_ascii=False, allow_nan=False)
    except (ValueError, RecursionError):
        return t("[Invalid JSONL record hidden]")


def _record_paragraphs(records, style, t):
    """Lay out already redacted records without dropping rows or long values."""
    for index, entry in enumerate(records, 1):
        if (isinstance(entry, dict) and entry.keys() == {"line", "content"}
                and type(entry["line"]) is int and isinstance(entry["content"], str)):
            label = t("Line {number}").format(number=entry["line"])
            text = _log_line_text(entry["content"], t)
        else:
            label = t("Record {number}").format(number=index)
            text = json.dumps(entry, ensure_ascii=False, allow_nan=False)
        if style.fontName == "Helvetica" and re.search(r"[\u0400-\u04ff]", text):
            raise LocalDisplayError(t("PDF requires a local font with Cyrillic characters."))
        # Limit layout work per paragraph. Escape after splitting so entities
        # cannot be broken across blocks or interpreted as ReportLab markup.
        prefix = f'<font color="#286A8E"><b>{label}</b></font>  ·  '
        for start in range(0, len(text) or 1, 2048):
            block = escape(text[start:start + 2048]).replace("\n", "<br/>")
            yield Paragraph(prefix + block, style)
            prefix = ""


def render_pdf(report: dict, filename: str, *, language: str | None = None) -> str:
    """Render a polished, self-contained PDF and return its path."""
    locale = current_language(language)
    t = partial(translate, locale)
    if not _REPORTLAB_AVAILABLE:
        raise LocalDisplayError(t("PDF export requires ReportLab and Pillow."))
    from raveneye.core.logger import redact_data
    from .dork_results import sanitize_dork_results

    safe_report = dict(report)
    safe_dorks = sanitize_dork_results(report)
    safe_report.pop("google_dorks", None)
    if safe_dorks:
        safe_report["google_dorks_results"] = safe_dorks
    else:
        safe_report.pop("google_dorks_results", None)
    report = redact_data(safe_report)
    logs_only = "records" in report and report.keys() <= {"records", "timestamp"}
    records = report.get("records", [])
    if not isinstance(records, list):
        raise LocalDisplayError(t("Expected a list of log records."))

    target = report.get("target", {}) if isinstance(report.get("target", {}), dict) else {}
    target_name = target.get("domain") or report.get("target") or "N/A"
    ip = target.get("ip") or report.get("ip") or "N/A"
    scan_time = report.get("timestamp") or report.get("started_at") or report.get("date") or datetime.now(timezone.utc).isoformat()
    from raveneye.core.urls import sanitize_url
    dork_results = safe_dorks
    raw_route_templates = report.get("javascript_route_templates")
    if not isinstance(raw_route_templates, list):
        crawler_data = report.get("crawler", {})
        raw_route_templates = crawler_data.get("js_route_templates", []) if isinstance(crawler_data, dict) else []
    javascript_route_templates = list(dict.fromkeys(
        value for raw in raw_route_templates if isinstance(raw, str)
        if (value := sanitize_url(raw))
    ))[:200] if isinstance(raw_route_templates, list) else []
    api_results = report.get("asset_intelligence", {})
    if not isinstance(api_results, dict):
        api_results = {}

    normal, bold = _font_pair()
    if normal == "Helvetica" and locale == "ru":
        raise LocalDisplayError(t("PDF requires a local font with Cyrillic characters."))
    styles = getSampleStyleSheet()
    for name in ("Normal", "BodyText"):
        styles[name].fontName = normal
    for name in ("Heading1", "Heading2", "Title"):
        styles[name].fontName = bold
    styles.add(ParagraphStyle(name="cover", parent=styles["Title"], fontName=bold, fontSize=27, leading=32, textColor=WHITE, alignment=TA_LEFT))
    styles.add(ParagraphStyle(name="cover_sub", parent=styles["Normal"], fontSize=11, leading=16, textColor=GREY))
    styles.add(ParagraphStyle(name="h1r", parent=styles["Heading1"], fontSize=18, leading=22, textColor=TEAL_INK, spaceAfter=8))
    styles.add(ParagraphStyle(name="h2r", parent=styles["Heading2"], fontSize=12, leading=16, textColor=BLUE_INK, spaceBefore=7, spaceAfter=5))
    styles.add(ParagraphStyle(name="body", parent=styles["BodyText"], fontSize=8.5, leading=12, textColor=TEXT_INK))
    styles.add(ParagraphStyle(name="body_dark", parent=styles["BodyText"], fontSize=8.5, leading=12, textColor=GREY))
    styles.add(ParagraphStyle(name="label", parent=styles["BodyText"], fontSize=8, leading=10, textColor=GREEN, spaceBefore=3))
    styles.add(ParagraphStyle(name="small", parent=styles["BodyText"], fontSize=7, leading=9, textColor=GREY))
    styles.add(ParagraphStyle(name="small_light", parent=styles["BodyText"], fontSize=7, leading=9, textColor=TEXT_MUTED))

    out = Path(filename)
    frame = Frame(15 * mm, 15 * mm, A4[0] - 30 * mm, A4[1] - 40 * mm, id="normal", leftPadding=0, rightPadding=0, topPadding=4 * mm, bottomPadding=4 * mm)
    title = t("Local logs") if logs_only else target_name
    footer = t("Local logs") if logs_only else t("Security report")
    doc = BaseDocTemplate(str(out), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                          topMargin=22 * mm, bottomMargin=15 * mm,
                          title=f"RavenEye {TOOL_VERSION} — {title}", author="Thiago · Tandai Sec")
    header = partial(_draw_header, t=t, normal=normal, bold=bold, footer=footer)
    doc.addPageTemplates([PageTemplate(id="raven", frames=frame, onPage=header)])

    if logs_only:
        story = [
            Paragraph(title, styles["h1r"]),
            Paragraph(f"{t('Date')}  {_safe_text(scan_time)}  ·  {t('Records')}  {len(records)}",
                      styles["small_light"]),
            Spacer(1, 4 * mm),
        ]
        if not records:
            story.append(Paragraph(t("No records to display."), styles["body"]))
        story.extend(_record_paragraphs(records, styles["body"], t))
        return _write_pdf(doc, story, out, t)

    story = []
    # Cover
    cover = Table([[Paragraph(f"RAVENEYE {TOOL_VERSION}", styles["cover"])], [Paragraph(t("I see you"), styles["cover_sub"])],
                   [Paragraph(f"<b>{t('Target')}:</b> {_safe_text(target_name)}<br/><b>IP:</b> {_safe_text(ip)}<br/><b>{t('Date')}:</b> {_safe_text(scan_time)}", styles["cover_sub"])],
                  ], colWidths=[160 * mm], rowHeights=[42 * mm, 22 * mm, 40 * mm])
    cover.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), BLACK), ("BOX", (0, 0), (-1, -1), 1.2, PURPLE),
        ("LEFTPADDING", (0, 0), (-1, -1), 14), ("RIGHTPADDING", (0, 0), (-1, -1), 14),
        ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story += [Spacer(1, 12 * mm), _TunnelDiagram(160 * mm, 47 * mm, t), Spacer(1, 4 * mm), cover, PageBreak()]

    story += [Paragraph(t("Executive summary"), styles["h1r"]), Spacer(1, 5 * mm)]
    surface = report.get("surface", {}) if isinstance(report.get("surface", {}), dict) else {}
    crawl = report.get("crawler", {}) if isinstance(report.get("crawler", {}), dict) else {}
    metrics = [
        [t(key).upper() for key in ("Pages", "Endpoints", "JS files", "Errors")],
        [str(surface.get("urls", len(crawl.get("list", []) or report.get("urls", []) or []))),
         str(surface.get("endpoints", len(crawl.get("endpoints", []) or report.get("endpoints", []) or []))),
         str(surface.get("javascript_files", len(crawl.get("js_urls", []) or []))),
         str(surface.get("crawl_errors", crawl.get("metrics", {}).get("errors", 0) if isinstance(crawl.get("metrics", {}), dict) else 0)),
        ],
    ]
    mt = Table(metrics, colWidths=[40 * mm] * 4)
    mt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY), ("TEXTCOLOR", (0, 0), (-1, -1), GREY),
        ("TEXTCOLOR", (0, 0), (1, 0), CYAN), ("TEXTCOLOR", (2, 0), (2, 0), GREEN),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("FONTNAME", (0, 0), (-1, -1), bold), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(mt)
    dork_count = dork_results.get("total_interessantes", 0) if dork_results else 0
    overview = [
        [t(key).upper() for key in ("Search responses", "Dynamic JS routes", "Integrations")],
        [str(dork_count),
         str(surface.get("javascript_route_templates", len(javascript_route_templates))),
         str(len(api_results))],
    ]
    overview_table = Table(overview, colWidths=[53 * mm] * 3)
    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), PURPLE_DARK), ("BACKGROUND", (0, 1), (-1, 1), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE), ("TEXTCOLOR", (0, 1), (-1, 1), GREY),
        ("TEXTCOLOR", (0, 1), (0, 1), CYAN), ("TEXTCOLOR", (1, 1), (1, 1), GREEN),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER), ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, -1), normal),
        ("FONTNAME", (0, 0), (-1, 0), bold), ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [Spacer(1, 5 * mm), Paragraph(t("Activity"), styles["h2r"]), overview_table]
    story.extend(_record_paragraphs(records, styles["body"], t))
    if api_results:
        api_rows = [[t("Provider").upper(), t("Status").upper(), "HTTP", t("Note").upper()]]
        for provider, result in sorted(api_results.items(), key=lambda pair: str(pair[0]).lower()):
            if not isinstance(result, dict):
                continue
            api_rows.append([
                _safe_text(str(provider)[:60]),
                _safe_text(result.get("status", "unknown"), 60),
                _safe_text(result.get("http_status", "—"), 12),
                Paragraph(_safe_text(result.get("message", ""), 240), styles["small"]),
            ])
        if len(api_rows) > 1:
            api_table = Table(api_rows, colWidths=[32 * mm, 36 * mm, 18 * mm, 74 * mm], repeatRows=1)
            api_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), normal),
                ("BACKGROUND", (0, 0), (-1, 0), PURPLE_DARK), ("BACKGROUND", (0, 1), (-1, -1), GREY_DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE), ("TEXTCOLOR", (0, 1), (-1, -1), GREY),
                ("GRID", (0, 0), (-1, -1), 0.35, BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTSIZE", (0, 0), (-1, -1), 7), ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story += [Spacer(1, 5 * mm), Paragraph(t("Integrations"), styles["h2r"]), api_table]
    if javascript_route_templates:
        story += [Spacer(1, 3 * mm), Paragraph(t("Dynamic JS routes"), styles["h2r"]), Paragraph(
            t("Dynamic values and query strings are omitted. No requests were made to the listed paths."),
            styles["body"],
        )]
        route_rows = [[Paragraph(t("Observed route"), styles["small"]), Paragraph(t("Status"), styles["small"])]]
        route_rows.extend([
            [Paragraph(_safe_text(route, 400), styles["body_dark"]),
             Paragraph(t("Template · no request sent"), styles["body_dark"])]
            for route in javascript_route_templates[:40]
        ])
        route_table = Table(route_rows, colWidths=[115 * mm, 45 * mm], repeatRows=1, hAlign="LEFT")
        route_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PURPLE_DARK), ("BACKGROUND", (0, 1), (-1, -1), GREY_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), WHITE), ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(route_table)

    if dork_results:
        story += [Spacer(1, 5 * mm), Paragraph(t("Search results"), styles["h1r"])]
        summary = t("{queries} queries | {raw} raw responses | {unique} unique results").format(
            queries=dork_results.get("dorks_executados", 0), raw=dork_results.get("total_bruto", 0),
            unique=dork_results.get("total_interessantes", 0),
        )
        story.append(Paragraph(
            f"{t('Source')}: <b>{_safe_text(dork_results.get('provider', 'N/A'), 120)}</b> · "
            + _safe_text(summary) + ". " + t("Only filtered results are included. Query text is omitted."),
            styles["body"],
        ))
        dork_rows = [[
            Paragraph(t("Response"), styles["small"]),
        ]]
        for item in dork_results.get("interessantes", [])[:40]:
            detail_text = f"<b>{_safe_text(item.get('titulo') or t('Untitled'), 240)}</b><br/>{_safe_text(item.get('link', ''), 500)}"
            if item.get("snippet"):
                detail_text += f"<br/>{_safe_text(item.get('snippet'), 500)}"
            if item.get("engines"):
                detail_text += f"<br/><font size='7'>{t('Engines')}: {_safe_text(item.get('engines'), 160)}</font>"
            dork_rows.append([Paragraph(detail_text, styles["body_dark"])])
        if len(dork_rows) > 1:
            dork_table = Table(dork_rows, colWidths=[160 * mm], repeatRows=1, hAlign="LEFT")
            dork_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), PURPLE_DARK), ("BACKGROUND", (0, 1), (-1, -1), GREY_DARK),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE), ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(dork_table)
        else:
            story.append(Paragraph(t("No results matched the filters."), styles["body"]))

    images = _image_candidates(report)
    if images:
        story.append(PageBreak()); story.append(Paragraph(t("Visual attachments"), styles["h1r"]))
        story.append(Paragraph(t("Only local images are included in this report."), styles["body"]))
        for image_path in images:
            try:
                img = Image(str(image_path))
                img._restrictSize(155 * mm, 85 * mm)
                story += [Spacer(1, 4 * mm), Paragraph(_safe_text(image_path.name, 200), styles["label"]), img]
            except Exception:
                continue

    annex = []
    tech = report.get("tech") or report.get("technologies") or {}
    if tech:
        annex.append(Paragraph(t("Detected technologies"), styles["h2r"]))
        annex.append(Paragraph(_safe_text(tech, 2500).replace("\n", "<br/>"), styles["body"]))
    endpoints = report.get("endpoints", []) or []
    if endpoints:
        annex.append(Paragraph(f"{t('Endpoints')} ({min(len(endpoints), 200)})", styles["h2r"]))
        annex.append(Paragraph("<br/>".join(_safe_text(e, 300) for e in endpoints[:200]), styles["small_light"]))
    if annex:
        story += [PageBreak(), Paragraph(t("Appendix"), styles["h1r"]), *annex]
    return _write_pdf(doc, story, out, t)


def _write_pdf(doc, story, out, t):
    from .local import new_export
    with new_export(out) as staged:
        doc.build(story, filename=str(staged))
        with staged.open("rb") as stream:
            if stream.read(4) != b"%PDF":
                raise LocalDisplayError(t("The PDF signature is missing."))
    return str(out)
