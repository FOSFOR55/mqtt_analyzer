from __future__ import annotations

from app.core.checks.base import CheckContext, SecurityCheck
from app.core.checks.connection import probe_mqtt
from app.core.models import CheckResult, CheckStatus, Severity


class AnonymousAccessCheck(SecurityCheck):
    check_id = "auth"
    title = "Анонимный доступ"
    category = "Authentication"
    _AUTH_REFUSALS = {4, 5, 134, 135}

    def run(self, context: CheckContext) -> CheckResult:
        if context.cancellation.is_set():
            return self._result(CheckStatus.SKIPPED, "Проверка отменена")
        probe = probe_mqtt(context.target, context.cancellation)
        evidence = (
            f"MQTT {probe.protocol}; CONNACK Reason Code {probe.reason_code}."
            if probe.connack_received
            else probe.error or "Ответ брокера не получен."
        )

        if probe.reason_code == 0:
            return self._result(
                CheckStatus.FAIL,
                "Брокер разрешает подключение без имени пользователя и пароля",
                evidence,
                "Включить обязательную аутентификацию и настроить ограничительные ACL.",
                Severity.CRITICAL,
                40,
            )
        if probe.reason_code in self._AUTH_REFUSALS:
            return self._result(
                CheckStatus.PASS,
                "Анонимное подключение отклонено брокером",
                evidence,
                "Сохранять обязательную аутентификацию и регулярно проверять ACL.",
            )
        if probe.connack_received:
            return self._result(
                CheckStatus.UNKNOWN,
                "Не удалось однозначно определить политику анонимного доступа",
                evidence,
                "Проверить конфигурацию брокера и смысл полученного Reason Code.",
            )
        return self._result(
            CheckStatus.UNKNOWN,
            "Проверка аутентификации не выполнена",
            evidence,
            "Проверить доступность брокера, TLS и параметры подключения.",
        )

    def _result(
        self,
        status: CheckStatus,
        description: str,
        evidence: str = "",
        recommendation: str = "",
        severity: Severity = Severity.INFO,
        score_penalty: int = 0,
    ) -> CheckResult:
        return CheckResult(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status=status,
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            severity=severity,
            score_penalty=score_penalty,
        )
