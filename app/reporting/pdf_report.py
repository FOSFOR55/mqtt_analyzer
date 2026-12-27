from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.models import AnalysisReport
from app.reporting.html_report import STATUS_LABELS
from app.reporting.json_report import report_to_dict


SEVERITY_LABELS = {
    "CRITICAL": "Критическая",
    "HIGH": "Высокая",
    "MEDIUM": "Средняя",
    "LOW": "Низкая",
    "INFO": "Информационная",
}
TEXT_COLOR = colors.HexColor("#26364d")
MUTED_COLOR = colors.HexColor("#5d6b7d")
NAVY_COLOR = colors.HexColor("#17365d")
RULE_COLOR = colors.HexColor("#9aa7b5")


@lru_cache(maxsize=1)
def _font_name() -> str:
    font_path = Path(__file__).resolve().parents[2] / "assets" / "fonts" / "DejaVuSans.ttf"
    if not font_path.is_file():
        raise OSError(f"Не найден шрифт для PDF: {font_path}")
    name = "MQTTAnalyzerDejaVu"
    if name not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(name, str(font_path)))
        pdfmetrics.registerFontFamily(name, normal=name, bold=name, italic=name, boldItalic=name)
    return name


def export_pdf_report(report: AnalysisReport, filename: str | Path) -> Path:
    """Создаёт автономный PDF A4 только из несекретных полей AnalysisReport."""
    path = Path(filename)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    font = _font_name()
    doc = SimpleDocTemplate(
        str(temporary),
        pagesize=A4,
        leftMargin=25 * mm,
        rightMargin=25 * mm,
        topMargin=22 * mm,
        bottomMargin=22 * mm,
        title=f"Отчёт MQTT Security Analyzer — {report.target}",
        author="MQTT Security Analyzer 2.0",
        subject="Результаты проверки защищённости MQTT-брокера",
    )
    styles = _styles(font)
    summary = report_to_dict(report)["summary"]
    score = str(report.security_score) if report.security_score is not None else "N/A"
    story = [
        Paragraph("Отчёт по безопасности MQTT", styles["ReportTitle"]),
        _paragraph(f"MQTT Security Analyzer 2.0 • {report.target}:{report.port}", styles["Subtitle"]),
        HRFlowable(width="100%", thickness=1, color=NAVY_COLOR, spaceBefore=5, spaceAfter=12),
        _metadata_table(report, doc.width, styles),
        Spacer(1, 9 * mm),
        Paragraph("Сводка", styles["Heading1"]),
        Paragraph(f"Итоговая оценка: {score} / 100", styles["Score"]),
        Paragraph(_risk_text(report), styles["Body"]),
        Spacer(1, 2 * mm),
        _summary_table(summary, report.cancelled, doc.width, styles),
        Spacer(1, 8 * mm),
        Paragraph("Результаты проверок", styles["Heading1"]),
        _results_table(report, doc.width, styles),
        Spacer(1, 8 * mm),
        Paragraph("Доказательства и рекомендации", styles["Heading1"]),
    ]

    if not report.results:
        story.append(Paragraph("Проверки не выполнялись.", styles["Body"]))
    for index, result in enumerate(report.results, start=1):
        status = STATUS_LABELS.get(result.status.value, result.status.value)
        severity = SEVERITY_LABELS.get(result.severity.value, result.severity.value)
        story.extend(
            [
                _paragraph(f"{index}. {result.title}", styles["FindingTitle"]),
                _paragraph(
                    f"Статус: {status} • Критичность: {severity} • Категория: {result.category} • "
                    f"ID: {result.check_id} • Длительность: {result.duration_ms} мс",
                    styles["Caption"],
                ),
                Spacer(1, 2 * mm),
                _paragraph(result.description, styles["Body"]),
                Spacer(1, 2 * mm),
                Paragraph("Доказательство", styles["DetailLabel"]),
                _paragraph(result.evidence or "Не зафиксировано", styles["Evidence"]),
                Spacer(1, 2 * mm),
                Paragraph("Рекомендация", styles["DetailLabel"]),
                _paragraph(result.recommendation or "Не требуется", styles["Body"]),
                Spacer(1, 4 * mm),
                HRFlowable(width="100%", thickness=0.4, color=RULE_COLOR, spaceAfter=4 * mm),
            ]
        )

    def header_footer(canvas, document) -> None:
        canvas.saveState()
        canvas.setFont(font, 8)
        canvas.setFillColor(MUTED_COLOR)
        canvas.drawString(document.leftMargin, A4[1] - 13 * mm, "MQTT Security Analyzer 2.0")
        canvas.line(
            document.leftMargin,
            A4[1] - 15 * mm,
            A4[0] - document.rightMargin,
            A4[1] - 15 * mm,
        )
        canvas.drawRightString(
            A4[0] - document.rightMargin,
            12 * mm,
            f"Страница {document.page}",
        )
        canvas.drawString(document.leftMargin, 12 * mm, "Пароли и другие секреты не включались")
        canvas.restoreState()

    try:
        doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return path


def _styles(font: str) -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "ReportTitle": ParagraphStyle(
            "ReportTitle",
            parent=base["Title"],
            fontName=font,
            fontSize=20,
            leading=25,
            alignment=TA_LEFT,
            textColor=NAVY_COLOR,
            spaceAfter=4,
        ),
        "Subtitle": ParagraphStyle(
            "Subtitle",
            parent=base["Normal"],
            fontName=font,
            fontSize=10,
            leading=14,
            textColor=MUTED_COLOR,
        ),
        "Heading1": ParagraphStyle(
            "Heading1",
            parent=base["Heading1"],
            fontName=font,
            fontSize=14,
            leading=18,
            textColor=NAVY_COLOR,
            spaceAfter=7,
            keepWithNext=True,
        ),
        "FindingTitle": ParagraphStyle(
            "FindingTitle",
            parent=base["Heading2"],
            fontName=font,
            fontSize=12,
            leading=16,
            textColor=NAVY_COLOR,
            spaceAfter=3,
            keepWithNext=True,
        ),
        "DetailLabel": ParagraphStyle(
            "DetailLabel",
            parent=base["Heading3"],
            fontName=font,
            fontSize=10,
            leading=13,
            textColor=NAVY_COLOR,
            spaceAfter=2,
            keepWithNext=True,
        ),
        "Body": ParagraphStyle(
            "Body",
            parent=base["BodyText"],
            fontName=font,
            fontSize=9.5,
            leading=14,
            textColor=TEXT_COLOR,
            splitLongWords=True,
        ),
        "Evidence": ParagraphStyle(
            "Evidence",
            parent=base["BodyText"],
            fontName=font,
            fontSize=9,
            leading=13,
            leftIndent=5 * mm,
            textColor=MUTED_COLOR,
            backColor=colors.HexColor("#f3f5f7"),
            borderPadding=6,
            splitLongWords=True,
        ),
        "Caption": ParagraphStyle(
            "Caption",
            parent=base["Normal"],
            fontName=font,
            fontSize=8,
            leading=11,
            textColor=MUTED_COLOR,
            splitLongWords=True,
        ),
        "Score": ParagraphStyle(
            "Score",
            parent=base["Normal"],
            fontName=font,
            fontSize=18,
            leading=23,
            textColor=NAVY_COLOR,
            spaceAfter=4,
        ),
        "Table": ParagraphStyle(
            "Table",
            parent=base["Normal"],
            fontName=font,
            fontSize=8.5,
            leading=12,
            textColor=TEXT_COLOR,
            splitLongWords=True,
        ),
        "TableHeader": ParagraphStyle(
            "TableHeader",
            parent=base["Normal"],
            fontName=font,
            fontSize=8.5,
            leading=12,
            textColor=NAVY_COLOR,
        ),
    }


def _paragraph(value, style: ParagraphStyle) -> Paragraph:
    text = escape(str(value)).replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br/>")
    return Paragraph(text, style)


def _metadata_table(report: AnalysisReport, width: float, styles) -> Table:
    rows = [
        ("Цель", f"{report.target}:{report.port}"),
        ("ID отчёта", report.report_id),
        ("Транспорт / MQTT", f"{report.transport.value.upper()} / {report.mqtt_version.value}"),
        ("Начало", report.started_at.strftime("%d.%m.%Y %H:%M:%S")),
        (
            "Завершение",
            report.finished_at.strftime("%d.%m.%Y %H:%M:%S") if report.finished_at else "—",
        ),
        ("MQTT подтверждён", _yes_no(report.is_mqtt)),
    ]
    table = Table(
        [[_paragraph(label, styles["TableHeader"]), _paragraph(value, styles["Table"])] for label, value in rows],
        colWidths=[42 * mm, width - 42 * mm],
        hAlign="LEFT",
    )
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LINEBELOW", (0, 0), (-1, -2), 0.25, colors.HexColor("#d8dde3")),
            ]
        )
    )
    return table


def _summary_table(summary: dict, cancelled: bool, width: float, styles) -> Table:
    rows = [
        ("Всего проверок", summary["checks_total"]),
        ("Выполнено проверок", summary["checks_completed"]),
        ("Критических / высоких / средних", f"{summary['critical']} / {summary['high']} / {summary['medium']}"),
        ("Анализ отменён", "да" if cancelled else "нет"),
    ]
    table = Table(
        [[_paragraph(label, styles["Table"]), _paragraph(value, styles["Table"])] for label, value in rows],
        colWidths=[width * 0.62, width * 0.38],
        hAlign="LEFT",
    )
    table.setStyle(_table_style())
    return table


def _results_table(report: AnalysisReport, width: float, styles) -> Table | Paragraph:
    if not report.results:
        return Paragraph("Нет данных", styles["Body"])
    rows = [
        [
            _paragraph("Проверка", styles["TableHeader"]),
            _paragraph("Статус", styles["TableHeader"]),
            _paragraph("Критичность", styles["TableHeader"]),
        ]
    ]
    for result in report.results:
        rows.append(
            [
                _paragraph(result.title, styles["Table"]),
                _paragraph(STATUS_LABELS.get(result.status.value, result.status.value), styles["Table"]),
                _paragraph(SEVERITY_LABELS.get(result.severity.value, result.severity.value), styles["Table"]),
            ]
        )
    table = Table(
        rows,
        colWidths=[width * 0.5, width * 0.25, width * 0.25],
        repeatRows=1,
        hAlign="LEFT",
    )
    table.setStyle(_table_style())
    return table


def _table_style() -> TableStyle:
    return TableStyle(
        [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LINEABOVE", (0, 0), (-1, 0), 1.2, TEXT_COLOR),
            ("LINEBELOW", (0, 0), (-1, 0), 0.7, TEXT_COLOR),
            ("LINEBELOW", (0, -1), (-1, -1), 1.2, TEXT_COLOR),
        ]
    )


def _risk_text(report: AnalysisReport) -> str:
    if report.cancelled:
        return "Анализ отменён; итоговая оценка не сформирована."
    score = report.security_score
    if score is None:
        return "Оценка недоступна: цель или MQTT-протокол не подтверждены."
    if score >= 80:
        return "Низкий риск по выполненным проверкам."
    if score >= 60:
        return "Средний риск по выполненным проверкам."
    if score >= 40:
        return "Высокий риск по выполненным проверкам."
    return "Критический риск по выполненным проверкам."


def _yes_no(value: bool | None) -> str:
    if value is None:
        return "неизвестно"
    return "да" if value else "нет"
