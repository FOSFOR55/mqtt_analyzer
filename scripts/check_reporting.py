"""Проверки экспорта, локальной истории и сравнения отчётов."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QItemSelectionModel
from PySide6.QtWidgets import QApplication, QMessageBox

from app.core.models import (
    AnalysisReport,
    CheckResult,
    CheckStatus,
    MQTTVersion,
    Severity,
    Transport,
)
from app.core.profiles import JsonProfileStore
from app.gui.comparison_dialog import ComparisonDialog
from app.gui.main_window import MainWindow
from app.reporting.compare import ChangeType, compare_reports, comparison_to_dict
from app.reporting.comparison_report import (
    export_comparison_html,
    export_comparison_json,
    export_comparison_pdf,
)
from app.reporting.html_report import export_html_report
from app.reporting.json_report import (
    JsonHistoryStore,
    export_json_report,
    report_from_dict,
    report_to_dict,
)
from app.reporting.pdf_report import export_pdf_report


def make_result(check_id: str, status: CheckStatus, title: str | None = None) -> CheckResult:
    is_problem = status in {CheckStatus.FAIL, CheckStatus.WARNING}
    return CheckResult(
        check_id=check_id,
        title=title or f"Проверка {check_id}",
        category="Test",
        status=status,
        severity=Severity.HIGH if is_problem else Severity.INFO,
        description=f"Описание {check_id} <script>alert(1)</script>",
        evidence=f"Доказательство {check_id}",
        recommendation=f"Рекомендация {check_id}",
        score_penalty=20 if is_problem else 0,
        duration_ms=15,
    )


def make_report(started_at: datetime, score: int | None) -> AnalysisReport:
    return AnalysisReport(
        target="broker<script>alert(1)</script>",
        port=1883,
        started_at=started_at,
        report_id=f"report-{started_at:%H%M%S}",
        transport=Transport.TLS,
        mqtt_version=MQTTVersion.V5,
        finished_at=started_at + timedelta(seconds=3),
        security_score=score,
        accessible=True,
        is_mqtt=True,
    )


def check_json_round_trip() -> None:
    report = make_report(datetime(2026, 12, 23, 10, 0, 0), 80)
    report.results = [make_result("auth", CheckStatus.FAIL)]
    restored = report_from_dict(report_to_dict(report))
    assert restored.report_id == report.report_id
    assert restored.target == report.target
    assert restored.transport == Transport.TLS
    assert restored.mqtt_version == MQTTVersion.V5
    assert restored.started_at == report.started_at
    assert restored.finished_at == report.finished_at
    assert restored.security_score == 80
    assert restored.results == report.results
    assert restored.completed_checks == 1


def check_html_escaping_and_secrets() -> None:
    report = make_report(datetime(2026, 12, 23, 10, 0, 0), 80)
    report.results = [make_result("auth", CheckStatus.FAIL)]
    with tempfile.TemporaryDirectory() as directory:
        json_path = export_json_report(report, Path(directory) / "report.json")
        html_path = export_html_report(report, Path(directory) / "report.html")
        json_text = json_path.read_text(encoding="utf-8")
        html_text = html_path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "test-password" not in json_text
    assert "test-password" not in html_text
    assert "https://" not in html_text
    assert "http://" not in html_text


def check_pdf_export() -> None:
    report = make_report(datetime(2026, 12, 23, 10, 0, 0), 80)
    report.results = [
        make_result("auth", CheckStatus.FAIL),
        make_result("tls", CheckStatus.PASS),
        make_result("wildcard", CheckStatus.WARNING),
    ]
    with tempfile.TemporaryDirectory() as directory:
        path = export_pdf_report(report, Path(directory) / "report.pdf")
        content = path.read_bytes()
        assert content.startswith(b"%PDF-")
        assert content.rstrip().endswith(b"%%EOF")
        assert len(content) > 5000
        assert b"test-password" not in content
        assert not Path(f"{path}.tmp").exists()


def check_history_store() -> None:
    old_report = make_report(datetime(2026, 12, 23, 10, 0, 0), 40)
    new_report = make_report(datetime(2026, 12, 23, 11, 0, 0), 65)
    with tempfile.TemporaryDirectory() as directory:
        store = JsonHistoryStore(directory)
        store.save(old_report)
        store.save(new_report)
        (Path(directory) / "broken.json").write_text("{broken", encoding="utf-8")
        entries = store.list_entries()
        assert len(entries) == 2
        assert [entry.report_id for entry in entries] == [new_report.report_id, old_report.report_id]
        assert entries[0].checks_total == 0
        assert store.load(old_report.report_id).report_id == old_report.report_id
        loaded = json.loads(entries[0].path.read_text(encoding="utf-8"))
        assert loaded["schema_version"] == "2.0"
        assert "password" not in loaded
        old_path = next(entry.path for entry in entries if entry.report_id == old_report.report_id)
        store.delete(old_report.report_id)
        assert not old_path.exists()
        assert [entry.report_id for entry in store.list_entries()] == [new_report.report_id]
        try:
            store.load(old_report.report_id)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("Удалённый отчёт не должен загружаться")


def build_comparison_reports() -> tuple[AnalysisReport, AnalysisReport]:
    old_report = make_report(datetime(2026, 12, 23, 10, 0, 0), 40)
    old_report.results = [
        make_result("auth", CheckStatus.FAIL, "Анонимный доступ"),
        make_result("tls", CheckStatus.PASS, "TLS"),
        make_result("wildcard", CheckStatus.WARNING, "Подписка #"),
        make_result("system", CheckStatus.SKIPPED, "Системные топики"),
    ]
    new_report = make_report(datetime(2026, 12, 23, 11, 0, 0), 65)
    new_report.results = [
        make_result("auth", CheckStatus.PASS, "Анонимный доступ"),
        make_result("tls", CheckStatus.FAIL, "TLS"),
        make_result("wildcard", CheckStatus.WARNING, "Подписка #"),
        make_result("acl", CheckStatus.FAIL, "ACL"),
    ]
    return old_report, new_report


def check_comparison() -> None:
    old_report, new_report = build_comparison_reports()
    comparison = compare_reports(old_report, new_report)
    changes = {change.check_id: change.change_type for change in comparison.changes}
    assert comparison.score_delta == 25
    assert changes == {
        "auth": ChangeType.RESOLVED,
        "tls": ChangeType.REGRESSION,
        "wildcard": ChangeType.UNCHANGED,
        "system": ChangeType.REMOVED,
        "acl": ChangeType.ADDED,
    }

    payload = comparison_to_dict(comparison)
    assert payload["report_type"] == "comparison"
    assert payload["schema_version"] == "2.0"
    assert payload["score_delta"] == 25
    assert payload["old_report"]["report_id"] == old_report.report_id
    assert payload["new_report"]["report_id"] == new_report.report_id
    assert payload["summary"] == {
        "added": 1,
        "removed": 1,
        "unchanged": 1,
        "resolved": 1,
        "regression": 1,
        "status_changed": 0,
    }
    assert len(payload["changes"]) == 5
    assert {item["change_type"] for item in payload["changes"]} == {
        "resolved",
        "regression",
        "unchanged",
        "removed",
        "added",
    }

    with tempfile.TemporaryDirectory() as directory:
        json_path = export_comparison_json(comparison, Path(directory) / "comparison.json")
        html_path = export_comparison_html(comparison, Path(directory) / "comparison.html")
        pdf_path = export_comparison_pdf(comparison, Path(directory) / "comparison.pdf")
        json_text = json_path.read_text(encoding="utf-8")
        html_text = html_path.read_text(encoding="utf-8")
        pdf_content = pdf_path.read_bytes()
    assert json.loads(json_text) == payload
    assert "40 → 65" in html_text
    assert "Δ +25" in html_text
    assert "Устранено: 1" in html_text
    assert "Ухудшений: 1" in html_text
    assert "Анонимный доступ" in html_text
    assert "Стало хуже" in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "https://" not in html_text
    assert "http://" not in html_text
    assert "test-password" not in json_text
    assert "test-password" not in html_text
    assert pdf_content.startswith(b"%PDF-")
    assert pdf_content.rstrip().endswith(b"%%EOF")
    assert b"test-password" not in pdf_content

    new_report.security_score = None
    assert compare_reports(old_report, new_report).score_delta is None


def check_gui_history() -> None:
    QApplication.instance() or QApplication([])
    old_report, new_report = build_comparison_reports()
    other_report = make_report(datetime(2026, 12, 23, 12, 0, 0), 90)
    other_report.target = "other.example"
    other_report.port = 8883
    with tempfile.TemporaryDirectory() as directory:
        store = JsonHistoryStore(directory)
        window = MainWindow(
            history_store=store,
            profile_store=JsonProfileStore(Path(directory) / "profiles.json"),
        )
        assert not window.export_json_button.isEnabled()
        assert not window.export_html_button.isEnabled()
        assert not window.export_pdf_button.isEnabled()
        window._on_analysis_finished(old_report)
        window._on_analysis_finished(new_report)
        window._on_analysis_finished(other_report)
        assert len(store.list_entries()) == 3
        assert window._current_report is other_report
        assert window.export_json_button.isEnabled()
        assert window.export_pdf_button.isEnabled()
        pdf_path = Path(directory) / "gui-report.pdf"
        with (
            patch(
                "app.gui.main_window.QFileDialog.getSaveFileName",
                return_value=(str(pdf_path), ""),
            ),
            patch("app.gui.main_window.QMessageBox.information") as information,
        ):
            window.export_pdf_button.click()
        assert pdf_path.read_bytes().startswith(b"%PDF-")
        information.assert_called_once()
        window.nav_history.click()
        assert window.stack.currentWidget() is window.history_page
        assert window.history_page.table.rowCount() == 3
        assert window.history_page.target_filter.count() == 3

        other_index = next(
            index
            for index in range(window.history_page.target_filter.count())
            if window.history_page.target_filter.itemData(index) == ("other.example", 8883)
        )
        window.history_page.target_filter.setCurrentIndex(other_index)
        assert window.history_page.table.rowCount() == 1
        window.history_page.table.selectRow(0)
        assert window.history_page.delete_button.isEnabled()
        with patch(
            "app.gui.history_page.QMessageBox.question",
            return_value=QMessageBox.StandardButton.No,
        ):
            window.history_page._delete_selected()
        assert len(store.list_entries()) == 3
        with patch(
            "app.gui.history_page.QMessageBox.question",
            return_value=QMessageBox.StandardButton.Yes,
        ):
            window.history_page._delete_selected()
        assert len(store.list_entries()) == 2
        assert window.history_page.table.rowCount() == 2
        assert not window.history_page.delete_button.isEnabled()

        window._open_history_report(old_report.report_id)
        assert window._current_report is not None
        assert window._current_report.report_id == old_report.report_id
        assert len(store.list_entries()) == 2
        assert window.results_subtitle.text().startswith("Отчёт из истории")
        dialog = ComparisonDialog(compare_reports(old_report, new_report), window)
        assert dialog.table.rowCount() == 5
        assert "25" in dialog.score_label.text()
        assert dialog.export_json_button.isEnabled()
        assert dialog.export_html_button.isEnabled()
        assert dialog.export_pdf_button.isEnabled()
        for report_format, button in (
            ("json", dialog.export_json_button),
            ("html", dialog.export_html_button),
            ("pdf", dialog.export_pdf_button),
        ):
            export_path = Path(directory) / f"gui-comparison.{report_format}"
            with (
                patch(
                    "app.gui.comparison_dialog.QFileDialog.getSaveFileName",
                    return_value=(str(export_path), ""),
                ),
                patch("app.gui.comparison_dialog.QMessageBox.information") as information,
            ):
                button.click()
            assert export_path.is_file()
            information.assert_called_once()
        assert json.loads((Path(directory) / "gui-comparison.json").read_text(encoding="utf-8"))[
            "report_type"
        ] == "comparison"
        assert "Сравнение MQTT-анализов" in (
            Path(directory) / "gui-comparison.html"
        ).read_text(encoding="utf-8")
        assert (Path(directory) / "gui-comparison.pdf").read_bytes().startswith(b"%PDF-")
        dialog.close()

        window.nav_history.click()
        table = window.history_page.table
        selection_model = table.selectionModel()
        for row in range(table.rowCount()):
            selection_model.select(
                table.model().index(row, 0),
                QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows,
            )
        assert len(selection_model.selectedRows()) == 2
        with patch(
            "app.gui.history_page.QMessageBox.question",
            return_value=QMessageBox.StandardButton.Yes,
        ):
            window.history_page._delete_selected()
        assert store.list_entries() == []
        assert table.rowCount() == 0
        window._reset_analysis()
        assert window._current_report is None
        assert not window.export_json_button.isEnabled()
        assert not window.export_pdf_button.isEnabled()
        window.close()


def main() -> None:
    checks = [
        check_json_round_trip,
        check_html_escaping_and_secrets,
        check_pdf_export,
        check_history_store,
        check_comparison,
        check_gui_history,
    ]
    for check in checks:
        check()
        print(f"OK: {check.__name__}")


if __name__ == "__main__":
    main()
