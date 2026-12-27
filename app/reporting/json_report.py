from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from app.core.models import (
    AnalysisReport,
    CheckResult,
    CheckStatus,
    MQTTVersion,
    Severity,
    Transport,
)
from app.core.scanner import ScanReport


SCHEMA_VERSION = "2.0"


def report_to_dict(report: AnalysisReport) -> dict:
    return {
        "application": "MQTT Security Analyzer",
        "schema_version": SCHEMA_VERSION,
        "report_id": report.report_id,
        "target": report.target,
        "port": report.port,
        "transport": report.transport.value,
        "mqtt_version": report.mqtt_version.value,
        "started_at": report.started_at.isoformat(),
        "finished_at": report.finished_at.isoformat() if report.finished_at else None,
        "security_score": report.security_score,
        "accessible": report.accessible,
        "is_mqtt": report.is_mqtt,
        "cancelled": report.cancelled,
        "summary": {
            "checks_total": len(report.results),
            "checks_completed": report.completed_checks,
            "critical": _count_severity(report, Severity.CRITICAL),
            "high": _count_severity(report, Severity.HIGH),
            "medium": _count_severity(report, Severity.MEDIUM),
        },
        "results": [
            {
                "check_id": result.check_id,
                "title": result.title,
                "category": result.category,
                "status": result.status.value,
                "severity": result.severity.value,
                "description": result.description,
                "evidence": result.evidence,
                "recommendation": result.recommendation,
                "score_penalty": result.score_penalty,
                "duration_ms": result.duration_ms,
            }
            for result in report.results
        ],
    }


def report_from_dict(data: dict) -> AnalysisReport:
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Неподдерживаемая версия JSON-отчёта")
    report = AnalysisReport(
        target=str(data["target"]),
        port=int(data["port"]),
        started_at=datetime.fromisoformat(data["started_at"]),
        report_id=str(data["report_id"]),
        transport=Transport(data.get("transport", "mqtt")),
        mqtt_version=MQTTVersion(data.get("mqtt_version", "auto")),
        finished_at=datetime.fromisoformat(data["finished_at"]) if data.get("finished_at") else None,
        security_score=data.get("security_score"),
        accessible=data.get("accessible"),
        is_mqtt=data.get("is_mqtt"),
        cancelled=bool(data.get("cancelled", False)),
    )
    report.results = [
        CheckResult(
            check_id=str(item["check_id"]),
            title=str(item["title"]),
            category=str(item["category"]),
            status=CheckStatus(item["status"]),
            severity=Severity(item.get("severity", "INFO")),
            description=str(item["description"]),
            evidence=str(item.get("evidence", "")),
            recommendation=str(item.get("recommendation", "")),
            score_penalty=int(item.get("score_penalty", 0)),
            duration_ms=int(item.get("duration_ms", 0)),
        )
        for item in data.get("results", [])
    ]
    return report


def export_json_report(report: AnalysisReport, filename: str | Path) -> Path:
    path = Path(filename)
    content = json.dumps(report_to_dict(report), ensure_ascii=False, indent=2)
    return write_text_atomic(path, content)


def scan_report_to_dict(scan: ScanReport, reports: list[AnalysisReport]) -> dict:
    return {
        "application": "MQTT Security Analyzer",
        "schema_version": SCHEMA_VERSION,
        "report_type": "network_scan",
        "report_id": scan.report_id,
        "network": scan.network,
        "port": scan.port,
        "started_at": scan.started_at.isoformat(),
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "cancelled": scan.cancelled,
        "summary": {
            "hosts_total": scan.total_hosts,
            "hosts_scanned": scan.scanned_hosts,
            "brokers_found": len(scan.brokers),
            "reports_completed": len(reports),
        },
        "brokers": [
            {
                "host": broker.host,
                "port": broker.port,
                "protocol": broker.protocol,
                "reason_code": broker.reason_code,
            }
            for broker in scan.brokers
        ],
        "reports": [report_to_dict(report) for report in reports],
    }


def export_scan_json_report(
    scan: ScanReport,
    reports: list[AnalysisReport],
    filename: str | Path,
) -> Path:
    path = Path(filename)
    content = json.dumps(scan_report_to_dict(scan, reports), ensure_ascii=False, indent=2)
    return write_text_atomic(path, content)


def write_text_atomic(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)
    return path


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    report_id: str
    target: str
    port: int
    started_at: datetime
    security_score: int | None
    checks_total: int
    critical: int
    high: int
    medium: int
    path: Path


class JsonHistoryStore:
    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)

    def save(self, report: AnalysisReport) -> Path:
        filename = f"{report.started_at:%Y%m%dT%H%M%S}_{report.report_id}.json"
        return export_json_report(report, self.directory / filename)

    def list_entries(self) -> list[HistoryEntry]:
        if not self.directory.exists():
            return []
        entries: list[HistoryEntry] = []
        for path in self.directory.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                summary = data.get("summary", {})
                entries.append(
                    HistoryEntry(
                        report_id=str(data["report_id"]),
                        target=str(data["target"]),
                        port=int(data["port"]),
                        started_at=datetime.fromisoformat(data["started_at"]),
                        security_score=data.get("security_score"),
                        checks_total=int(summary.get("checks_total", len(data.get("results", [])))),
                        critical=int(summary.get("critical", 0)),
                        high=int(summary.get("high", 0)),
                        medium=int(summary.get("medium", 0)),
                        path=path,
                    )
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return sorted(entries, key=lambda entry: entry.started_at, reverse=True)

    def load(self, report_id: str) -> AnalysisReport:
        entry = next((item for item in self.list_entries() if item.report_id == report_id), None)
        if entry is None:
            raise FileNotFoundError(f"Отчёт {report_id} не найден")
        return report_from_dict(json.loads(entry.path.read_text(encoding="utf-8")))

    def delete(self, report_id: str) -> None:
        entry = next((item for item in self.list_entries() if item.report_id == report_id), None)
        if entry is None:
            raise FileNotFoundError(f"Отчёт {report_id} не найден")
        entry.path.unlink()


def _count_severity(report: AnalysisReport, severity: Severity) -> int:
    return sum(
        result.severity == severity and result.status in {CheckStatus.FAIL, CheckStatus.WARNING}
        for result in report.results
    )
