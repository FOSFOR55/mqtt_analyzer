from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from app.core.models import AnalysisReport, CheckStatus
from app.reporting.json_report import SCHEMA_VERSION


class ChangeType(str, Enum):
    ADDED = "added"
    REMOVED = "removed"
    UNCHANGED = "unchanged"
    RESOLVED = "resolved"
    REGRESSION = "regression"
    STATUS_CHANGED = "status_changed"


CHANGE_LABELS = {
    ChangeType.ADDED: "Добавлена",
    ChangeType.REMOVED: "Удалена",
    ChangeType.UNCHANGED: "Без изменений",
    ChangeType.RESOLVED: "Устранено",
    ChangeType.REGRESSION: "Стало хуже",
    ChangeType.STATUS_CHANGED: "Статус изменился",
}


@dataclass(frozen=True, slots=True)
class ComparisonChange:
    check_id: str
    title: str
    change_type: ChangeType
    old_status: CheckStatus | None
    new_status: CheckStatus | None


@dataclass(frozen=True, slots=True)
class ReportComparison:
    old_report: AnalysisReport
    new_report: AnalysisReport
    score_delta: int | None
    changes: list[ComparisonChange]

    @property
    def different_targets(self) -> bool:
        return (self.old_report.target, self.old_report.port) != (
            self.new_report.target,
            self.new_report.port,
        )


def compare_reports(old_report: AnalysisReport, new_report: AnalysisReport) -> ReportComparison:
    """Сравнивает хронологически старый и новый отчёты по идентификаторам проверок."""
    old_results = {result.check_id: result for result in old_report.results}
    new_results = {result.check_id: result for result in new_report.results}
    ordered_ids = list(old_results)
    ordered_ids.extend(check_id for check_id in new_results if check_id not in old_results)

    changes: list[ComparisonChange] = []
    for check_id in ordered_ids:
        old_result = old_results.get(check_id)
        new_result = new_results.get(check_id)
        if old_result is None:
            assert new_result is not None
            changes.append(
                ComparisonChange(
                    check_id=check_id,
                    title=new_result.title,
                    change_type=ChangeType.ADDED,
                    old_status=None,
                    new_status=new_result.status,
                )
            )
            continue
        if new_result is None:
            changes.append(
                ComparisonChange(
                    check_id=check_id,
                    title=old_result.title,
                    change_type=ChangeType.REMOVED,
                    old_status=old_result.status,
                    new_status=None,
                )
            )
            continue

        old_status = old_result.status
        new_status = new_result.status
        if old_status == new_status:
            change_type = ChangeType.UNCHANGED
        elif old_status in {CheckStatus.FAIL, CheckStatus.WARNING} and new_status == CheckStatus.PASS:
            change_type = ChangeType.RESOLVED
        elif old_status == CheckStatus.PASS and new_status in {CheckStatus.FAIL, CheckStatus.WARNING}:
            change_type = ChangeType.REGRESSION
        else:
            change_type = ChangeType.STATUS_CHANGED
        changes.append(
            ComparisonChange(
                check_id=check_id,
                title=new_result.title,
                change_type=change_type,
                old_status=old_status,
                new_status=new_status,
            )
        )

    score_delta = None
    if old_report.security_score is not None and new_report.security_score is not None:
        score_delta = new_report.security_score - old_report.security_score
    return ReportComparison(
        old_report=old_report,
        new_report=new_report,
        score_delta=score_delta,
        changes=changes,
    )


def comparison_to_dict(comparison: ReportComparison) -> dict:
    return {
        "application": "MQTT Security Analyzer",
        "schema_version": SCHEMA_VERSION,
        "report_type": "comparison",
        "old_report": _report_metadata(comparison.old_report),
        "new_report": _report_metadata(comparison.new_report),
        "different_targets": comparison.different_targets,
        "score_delta": comparison.score_delta,
        "summary": {
            change_type.value: sum(change.change_type == change_type for change in comparison.changes)
            for change_type in ChangeType
        },
        "changes": [
            {
                "check_id": change.check_id,
                "title": change.title,
                "change_type": change.change_type.value,
                "old_status": change.old_status.value if change.old_status else None,
                "new_status": change.new_status.value if change.new_status else None,
            }
            for change in comparison.changes
        ],
    }


def _report_metadata(report: AnalysisReport) -> dict:
    return {
        "report_id": report.report_id,
        "target": report.target,
        "port": report.port,
        "transport": report.transport.value,
        "mqtt_version": report.mqtt_version.value,
        "started_at": report.started_at.isoformat(),
        "finished_at": report.finished_at.isoformat() if report.finished_at else None,
        "security_score": report.security_score,
    }
