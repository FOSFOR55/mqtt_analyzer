"""Создаёт демонстрационный PDF сравнения без сети и секретов."""

from dataclasses import replace
from pathlib import Path

from app.reporting.compare import compare_reports
from app.reporting.comparison_report import export_comparison_pdf
from scripts.check_reporting import build_comparison_reports


def main() -> None:
    old_report, new_report = build_comparison_reports()
    old_report.target = "broker.lab.local"
    new_report.target = "broker-new.lab.local"
    new_report.port = 8883
    for report in (old_report, new_report):
        report.results = [
            replace(result, description=result.description.replace("<script>alert(1)</script>", "демо"))
            for result in report.results
        ]
    comparison = compare_reports(old_report, new_report)
    output = Path(__file__).resolve().parents[1] / "exports" / "demo_comparison.pdf"
    export_comparison_pdf(comparison, output)
    print(output)
    print(f"Изменений: {len(comparison.changes)}")
    print(f"Размер: {output.stat().st_size} байт")


if __name__ == "__main__":
    main()
