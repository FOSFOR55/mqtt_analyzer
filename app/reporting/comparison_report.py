from __future__ import annotations

from datetime import datetime
from html import escape
import json
from pathlib import Path

from app.reporting.compare import CHANGE_LABELS, ReportComparison, comparison_to_dict
from app.reporting.html_report import STATUS_LABELS
from app.reporting.json_report import write_text_atomic
from app.reporting.pdf_report import (
    MUTED_COLOR,
    NAVY_COLOR,
    _font_name,
    _paragraph,
    _styles,
    _table_style,
)
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table


CHANGE_CLASSES = {
    "added": "added",
    "removed": "removed",
    "unchanged": "unchanged",
    "resolved": "resolved",
    "regression": "regression",
    "status_changed": "status-changed",
}


def export_comparison_json(comparison: ReportComparison, filename: str | Path) -> Path:
    content = json.dumps(comparison_to_dict(comparison), ensure_ascii=False, indent=2)
    return write_text_atomic(Path(filename), content)


def export_comparison_html(comparison: ReportComparison, filename: str | Path) -> Path:
    old_report = comparison.old_report
    new_report = comparison.new_report
    old_score = _score(old_report.security_score)
    new_score = _score(new_report.security_score)
    delta = comparison.score_delta
    delta_text = f"{delta:+d}" if delta is not None else "N/A"
    delta_class = "resolved" if delta is not None and delta > 0 else "regression" if delta is not None and delta < 0 else "unchanged"

    rows = []
    for change in comparison.changes:
        change_label = CHANGE_LABELS[change.change_type]
        css_class = CHANGE_CLASSES[change.change_type.value]
        rows.append(
            "<tr>"
            f"<td>{escape(change.title)}<small>{escape(change.check_id)}</small></td>"
            f"<td>{escape(_status(change.old_status))}</td>"
            f"<td>{escape(_status(change.new_status))}</td>"
            f"<td class=\"{css_class}\">{escape(change_label)}</td>"
            "</tr>"
        )

    summary = comparison_to_dict(comparison)["summary"]
    warning = ""
    if comparison.different_targets:
        warning = (
            '<p class="warning-box">Отчёты относятся к разным целям. Различия могут отражать '
            "конфигурацию целей, а не изменение защищённости одного брокера.</p>"
        )
    html = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Сравнение MQTT-анализов — {escape(old_report.target)}</title>
<style>
:root {{ color-scheme:dark; --bg:#0b1220; --card:#121e31; --text:#e7eef8; --muted:#8ea2bc; --line:#26364d; --accent:#22d3ee; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:40px; background:var(--bg); color:var(--text); font-family:Segoe UI,Arial,sans-serif; line-height:1.5; }}
main {{ max-width:1180px; margin:auto; }}
header,.summary {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:24px; margin-bottom:20px; }}
h1 {{ margin:0 0 10px; }} .meta,small {{ color:var(--muted); }} small {{ display:block; }}
.summary {{ display:flex; gap:36px; flex-wrap:wrap; align-items:center; }}
.score {{ font-size:36px; font-weight:750; color:var(--accent); }} .delta {{ font-size:26px; font-weight:700; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); }}
th,td {{ padding:12px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }} th {{ color:var(--muted); }}
.resolved {{ color:#34d399; }} .regression {{ color:#fb7185; }} .status-changed {{ color:#fbbf24; }}
.added {{ color:#60a5fa; }} .removed,.unchanged {{ color:var(--muted); }}
.warning-box {{ color:#fbbf24; border:1px solid #7c5a19; border-radius:8px; padding:14px; }}
footer {{ color:var(--muted); margin-top:24px; font-size:13px; }}
@media print {{ body {{ background:white; color:#111; padding:0; }} header,.summary,table {{ background:white; border-color:#ccc; }} .meta,small,footer {{ color:#444; }} }}
</style>
</head>
<body><main>
<header>
<h1>Сравнение MQTT-анализов</h1>
<div class="meta">Было: {escape(old_report.target)}:{old_report.port} • {escape(old_report.started_at.isoformat())} • ID {escape(old_report.report_id)}</div>
<div class="meta">Стало: {escape(new_report.target)}:{new_report.port} • {escape(new_report.started_at.isoformat())} • ID {escape(new_report.report_id)}</div>
</header>
{warning}
<div class="summary">
<div><span class="score">{escape(old_score)} → {escape(new_score)}</span><br><span class="meta">Оценка из 100</span></div>
<div class="delta {delta_class}">Δ {escape(delta_text)}</div>
<div>Устранено: {summary['resolved']}<br>Ухудшений: {summary['regression']}</div>
<div>Без изменений: {summary['unchanged']}<br>Добавлено: {summary['added']}<br>Удалено: {summary['removed']}</div>
</div>
<h2>Изменения проверок</h2>
<table><thead><tr><th>Проверка</th><th>Было</th><th>Стало</th><th>Изменение</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<footer>MQTT Security Analyzer 2.0. Сформировано {escape(datetime.now().isoformat())}. Секреты в сравнение не включались.</footer>
</main></body></html>"""
    return write_text_atomic(Path(filename), html)


def export_comparison_pdf(comparison: ReportComparison, filename: str | Path) -> Path:
    """Создаёт печатный PDF с изменениями между двумя несекретными отчётами."""
    path = Path(filename)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    font = _font_name()
    old_report = comparison.old_report
    new_report = comparison.new_report
    doc = SimpleDocTemplate(
        str(temporary),
        pagesize=A4,
        leftMargin=25 * mm,
        rightMargin=25 * mm,
        topMargin=22 * mm,
        bottomMargin=22 * mm,
        title="Сравнение анализов MQTT Security Analyzer",
        author="MQTT Security Analyzer 2.0",
        subject="Изменение результатов проверки защищённости MQTT-брокера",
    )
    styles = _styles(font)
    payload = comparison_to_dict(comparison)
    summary = payload["summary"]
    delta_text = f"{comparison.score_delta:+d}" if comparison.score_delta is not None else "N/A"
    old_score = _score(old_report.security_score)
    new_score = _score(new_report.security_score)

    metadata = Table(
        [
            [
                _paragraph("Было", styles["TableHeader"]),
                _paragraph(
                    f"{old_report.target}:{old_report.port}\n"
                    f"{old_report.started_at:%d.%m.%Y %H:%M:%S}\nID: {old_report.report_id}",
                    styles["Table"],
                ),
            ],
            [
                _paragraph("Стало", styles["TableHeader"]),
                _paragraph(
                    f"{new_report.target}:{new_report.port}\n"
                    f"{new_report.started_at:%d.%m.%Y %H:%M:%S}\nID: {new_report.report_id}",
                    styles["Table"],
                ),
            ],
        ],
        colWidths=[30 * mm, doc.width - 30 * mm],
        hAlign="LEFT",
    )
    metadata.setStyle(_table_style())

    summary_rows = [
        ("Оценка", f"{old_score} → {new_score}"),
        ("Изменение оценки", delta_text),
        ("Устранено / ухудшений", f"{summary['resolved']} / {summary['regression']}"),
        ("Без изменений / другой статус", f"{summary['unchanged']} / {summary['status_changed']}"),
        ("Добавлено / удалено проверок", f"{summary['added']} / {summary['removed']}"),
    ]
    summary_table = Table(
        [
            [_paragraph(label, styles["Table"]), _paragraph(value, styles["Table"])]
            for label, value in summary_rows
        ],
        colWidths=[doc.width * 0.62, doc.width * 0.38],
        hAlign="LEFT",
    )
    summary_table.setStyle(_table_style())

    story = [
        Paragraph("Сравнение анализов MQTT", styles["ReportTitle"]),
        _paragraph(
            f"{old_report.target}:{old_report.port} → {new_report.target}:{new_report.port}",
            styles["Subtitle"],
        ),
        HRFlowable(width="100%", thickness=1, color=NAVY_COLOR, spaceBefore=5, spaceAfter=12),
        metadata,
        Spacer(1, 8 * mm),
        Paragraph("Сводка изменений", styles["Heading1"]),
        _paragraph(f"Оценка: {old_score} → {new_score}    Δ {delta_text}", styles["Score"]),
        summary_table,
        Spacer(1, 8 * mm),
    ]
    if comparison.different_targets:
        story.extend(
            [
                _paragraph(
                    "Внимание: отчёты относятся к разным целям. Различия могут отражать "
                    "конфигурацию целей, а не изменение защищённости одного брокера.",
                    styles["Body"],
                ),
                Spacer(1, 5 * mm),
            ]
        )
    story.append(Paragraph("Изменения проверок", styles["Heading1"]))
    if comparison.changes:
        rows = [
            [
                _paragraph("Проверка", styles["TableHeader"]),
                _paragraph("Было", styles["TableHeader"]),
                _paragraph("Стало", styles["TableHeader"]),
                _paragraph("Изменение", styles["TableHeader"]),
            ]
        ]
        for change in comparison.changes:
            rows.append(
                [
                    _paragraph(f"{change.title}\nID: {change.check_id}", styles["Table"]),
                    _paragraph(_status(change.old_status), styles["Table"]),
                    _paragraph(_status(change.new_status), styles["Table"]),
                    _paragraph(CHANGE_LABELS[change.change_type], styles["Table"]),
                ]
            )
        changes_table = Table(
            rows,
            colWidths=[doc.width * 0.4, doc.width * 0.2, doc.width * 0.2, doc.width * 0.2],
            repeatRows=1,
            hAlign="LEFT",
        )
        changes_table.setStyle(_table_style())
        story.append(changes_table)
    else:
        story.append(Paragraph("Нет проверок для сравнения.", styles["Body"]))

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
        canvas.drawRightString(A4[0] - document.rightMargin, 12 * mm, f"Страница {document.page}")
        canvas.drawString(document.leftMargin, 12 * mm, "Пароли и другие секреты не включались")
        canvas.restoreState()

    try:
        doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return path


def _score(score: int | None) -> str:
    return str(score) if score is not None else "N/A"


def _status(status) -> str:
    return "—" if status is None else STATUS_LABELS.get(status.value, status.value)
