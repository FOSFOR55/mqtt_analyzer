from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime
from threading import Event

from app.core.checks.acl_flow import ACLFlowCheck
from app.core.checks.authentication import AnonymousAccessCheck
from app.core.checks.availability import PortAvailabilityCheck
from app.core.checks.base import CheckContext, SecurityCheck
from app.core.checks.credentials import DefaultCredentialsCheck
from app.core.checks.protocol import MQTTIdentificationCheck
from app.core.checks.publishing import PublishPermissionCheck
from app.core.checks.subscriptions import SystemTopicSubscriptionCheck, WildcardSubscriptionCheck
from app.core.checks.tls import TLSCertificateCheck
from app.core.models import AnalysisReport, CheckResult, CheckStatus, TargetConfig


CheckStartedCallback = Callable[[str, str], None]
CheckFinishedCallback = Callable[[CheckResult], None]


class AnalysisRunner:
    """Последовательно выполняет проверки и возвращает независимый от UI отчёт."""

    def __init__(self, selected_check_ids: Iterable[str]) -> None:
        self.selected_check_ids = list(dict.fromkeys(selected_check_ids))
        self.cancellation = Event()

    def cancel(self) -> None:
        self.cancellation.set()

    def run(
        self,
        target: TargetConfig,
        on_check_started: CheckStartedCallback | None = None,
        on_check_finished: CheckFinishedCallback | None = None,
    ) -> AnalysisReport:
        target.validate()
        report = AnalysisReport(
            target=target.host,
            port=target.port,
            started_at=datetime.now(),
            transport=target.transport,
            mqtt_version=target.mqtt_version,
        )
        prerequisites = [PortAvailabilityCheck(), MQTTIdentificationCheck()]
        checks: list[tuple[str, str, str, SecurityCheck | None]] = [
            (check.check_id, check.title, check.category, check) for check in prerequisites
        ]
        for check_id in self.selected_check_ids:
            check = self._resolve_check(check_id)
            if check is None:
                raise ValueError(f"Неизвестная проверка: {check_id}")
            checks.append((check.check_id, check.title, check.category, check))
        context = CheckContext(target=target, cancellation=self.cancellation)

        for check_id, title, category, check in checks:
            if self.cancellation.is_set():
                report.cancelled = True
                self._append_skipped(report, check_id, title, category, "Анализ отменён пользователем", on_check_finished)
                continue

            blocked_reason = self._blocked_reason(report, check_id)
            if blocked_reason is not None:
                self._append_skipped(report, check_id, title, category, blocked_reason, on_check_finished)
                continue

            if check is None:
                self._append_skipped(
                    report,
                    check_id,
                    title,
                    category,
                    "Проверка запланирована, но ещё не подключена к движку",
                    on_check_finished,
                )
                continue

            if on_check_started is not None:
                on_check_started(check_id, title)
            try:
                result = check.run(context)
            except Exception as exc:
                result = CheckResult(
                    check_id=check_id,
                    title=title,
                    category=category,
                    status=CheckStatus.ERROR,
                    description="Внутренняя ошибка проверки",
                    evidence=f"{type(exc).__name__}: {exc}",
                    recommendation="Ошибку необходимо исправить; результат не участвует в оценке безопасности.",
                )
            self._store_result(report, result)
            if on_check_finished is not None:
                on_check_finished(result)

        report.cancelled = report.cancelled or self.cancellation.is_set()
        security_evaluated = any(
            item.check_id not in {"port", "protocol"}
            and item.status in {CheckStatus.PASS, CheckStatus.FAIL, CheckStatus.WARNING}
            for item in report.results
        )
        if report.accessible is True and report.is_mqtt is True and security_evaluated and not report.cancelled:
            report.security_score = max(0, 100 - sum(item.score_penalty for item in report.results))
        report.finished_at = datetime.now()
        return report

    def _resolve_check(self, check_id: str) -> SecurityCheck | None:
        check_types = {
            "auth": AnonymousAccessCheck,
            "credentials": DefaultCredentialsCheck,
            "tls": TLSCertificateCheck,
            "wildcard": WildcardSubscriptionCheck,
            "system": SystemTopicSubscriptionCheck,
            "publish": PublishPermissionCheck,
            "acl": ACLFlowCheck,
        }
        check_type = check_types.get(check_id)
        return check_type() if check_type is not None else None

    @staticmethod
    def _blocked_reason(report: AnalysisReport, check_id: str) -> str | None:
        if check_id == "port":
            return None
        if report.accessible is not True:
            return "Проверка невозможна: TCP-порт недоступен"
        if check_id not in {"protocol", "tls"} and report.is_mqtt is not True:
            return "Проверка невозможна: MQTT-протокол не подтверждён"
        if check_id == "credentials":
            auth_result = next((item for item in report.results if item.check_id == "auth"), None)
            if auth_result is not None and auth_result.status == CheckStatus.FAIL:
                return "Анонимный доступ уже подтверждён; попытки стандартных паролей не требуются"
        return None

    @staticmethod
    def _store_result(report: AnalysisReport, result: CheckResult) -> None:
        report.results.append(result)
        if result.check_id == "port":
            report.accessible = result.status == CheckStatus.PASS
        elif result.check_id == "protocol":
            report.is_mqtt = True if result.status == CheckStatus.PASS else None

    @staticmethod
    def _append_skipped(
        report: AnalysisReport,
        check_id: str,
        title: str,
        category: str,
        reason: str,
        callback: CheckFinishedCallback | None,
    ) -> None:
        result = CheckResult(
            check_id=check_id,
            title=title,
            category=category,
            status=CheckStatus.SKIPPED,
            description=reason,
        )
        report.results.append(result)
        if callback is not None:
            callback(result)
