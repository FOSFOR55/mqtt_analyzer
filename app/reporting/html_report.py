from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path

from app.core.models import AnalysisReport, CheckStatus
from app.reporting.json_report import report_to_dict, write_text_atomic


STATUS_LABELS = {
    "PASS": "Пройдено",
    "FAIL": "Проблема",
    "WARNING": "Предупреждение",
    "UNKNOWN": "Неизвестно",
    "SKIPPED": "Пропущено",
    "ERROR": "Ошибка",
}


def export_html_report(report: AnalysisReport, filename: str | Path) -> Path:
    data = report_to_dict(report)
    score = str(report.security_score) if report.security_score is not None else "N/A"
    rows = []
    details = []
    for result in report.results:
        status = result.status.value
        rows.append(
            "<tr>"
            f"<td><span class=\"status {escape(status.lower())}\">{escape(STATUS_LABELS.get(status, status))}</span></td>"
            f"<td>{escape(result.title)}</td>"
            f"<td>{escape(result.severity.value)}</td>"
            f"<td>{escape(result.description)}</td>"
            "</tr>"
        )
        details.append(
            "<section class=\"finding\">"
            f"<h3>{escape(result.title)} <small>{escape(result.check_id)}</small></h3>"
            f"<p>{escape(result.description)}</p>"
            f"<h4>Доказательство</h4><pre>{escape(result.evidence or 'Не зафиксировано')}</pre>"
            f"<h4>Рекомендация</h4><p>{escape(result.recommendation or 'Не требуется')}</p>"
            "</section>"
        )

    summary = data["summary"]
    html = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MQTT Security Analyzer — {escape(report.target)}</title>
<style>
:root {{ color-scheme: dark; --bg:#0b1220; --card:#121e31; --text:#e7eef8; --muted:#8ea2bc; --line:#26364d; --accent:#22d3ee; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:40px; background:var(--bg); color:var(--text); font-family:Segoe UI,Arial,sans-serif; line-height:1.5; }}
main {{ max-width:1180px; margin:auto; }}
header, .summary, .finding {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:24px; margin-bottom:20px; }}
h1 {{ margin:0 0 8px; }} h2 {{ margin-top:28px; }} h3 {{ margin-bottom:4px; }} h4 {{ color:var(--muted); margin-bottom:6px; }}
.meta, small {{ color:var(--muted); }} .score {{ font-size:52px; font-weight:750; color:var(--accent); }}
.summary {{ display:flex; gap:28px; flex-wrap:wrap; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); }}
th,td {{ padding:12px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
th {{ color:var(--muted); }}
.status {{ font-weight:700; }} .pass {{ color:#34d399; }} .fail {{ color:#fb7185; }} .warning {{ color:#fbbf24; }}
.unknown,.skipped {{ color:#8ea2bc; }} .error {{ color:#fb7185; }}
pre {{ white-space:pre-wrap; word-break:break-word; background:var(--bg); padding:14px; border-radius:8px; color:var(--muted); }}
footer {{ color:var(--muted); margin-top:28px; font-size:13px; }}
@media print {{ body {{ background:white; color:#111; padding:0; }} header,.summary,.finding,table {{ background:white; border-color:#ccc; }} .meta,small,pre {{ color:#444; }} }}
</style>
</head>
<body><main>
<header>
<h1>MQTT Security Analyzer 2.0</h1>
<div class="meta">Цель: {escape(report.target)}:{report.port} • Транспорт: {escape(report.transport.value.upper())} • Начало: {escape(report.started_at.isoformat())}</div>
<div class="meta">ID отчёта: {escape(report.report_id)}</div>
</header>
<div class="summary">
<div><span class="score">{escape(score)}</span> / 100</div>
<div>Проверок: {summary['checks_total']}<br>Выполнено: {summary['checks_completed']}</div>
<div>Критических: {summary['critical']}<br>Высоких: {summary['high']}<br>Средних: {summary['medium']}</div>
<div>MQTT подтверждён: {escape(str(report.is_mqtt))}<br>Отменён: {'да' if report.cancelled else 'нет'}</div>
</div>
<h2>Результаты проверок</h2>
<table><thead><tr><th>Статус</th><th>Проверка</th><th>Критичность</th><th>Описание</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<h2>Доказательства и рекомендации</h2>
{''.join(details)}
<footer>Сформировано {escape(datetime.now().isoformat())}. Пароли и другие секреты в отчёт не включались.</footer>
</main></body></html>"""
    return write_text_atomic(Path(filename), html)
