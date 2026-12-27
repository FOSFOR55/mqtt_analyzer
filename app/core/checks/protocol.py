from __future__ import annotations

from app.core.checks.base import CheckContext, SecurityCheck
from app.core.checks.connection import probe_mqtt
from app.core.models import CheckResult, CheckStatus


class MQTTIdentificationCheck(SecurityCheck):
    check_id = "protocol"
    title = "Идентификация MQTT-брокера"
    category = "Protocol"

    def run(self, context: CheckContext) -> CheckResult:
        if context.cancellation.is_set():
            return self._result(CheckStatus.UNKNOWN, "Проверка отменена")
        probe = probe_mqtt(context.target, context.cancellation)
        if probe.connack_received:
            return self._result(
                CheckStatus.PASS,
                f"MQTT {probe.protocol} подтверждён",
                f"Получен CONNACK с Reason Code {probe.reason_code}. "
                "Любой CONNACK, включая отказ в доступе, подтверждает MQTT-службу.",
            )
        return self._result(
            CheckStatus.UNKNOWN,
            "MQTT-протокол не подтверждён",
            probe.error or "Брокер не вернул CONNACK.",
            "Убедиться, что на порту работает MQTT, проверить TLS и версию протокола.",
        )

    def _result(
        self,
        status: CheckStatus,
        description: str,
        evidence: str = "",
        recommendation: str = "",
    ) -> CheckResult:
        return CheckResult(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status=status,
            description=description,
            evidence=evidence,
            recommendation=recommendation,
        )
