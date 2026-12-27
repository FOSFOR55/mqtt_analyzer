from __future__ import annotations

import socket

from app.core.checks.base import CheckContext, SecurityCheck
from app.core.models import CheckResult, CheckStatus


class PortAvailabilityCheck(SecurityCheck):
    check_id = "port"
    title = "Доступность TCP-порта"
    category = "Availability"

    def run(self, context: CheckContext) -> CheckResult:
        target = context.target
        if context.cancellation.is_set():
            return self._result(CheckStatus.SKIPPED, "Проверка отменена")
        try:
            with socket.create_connection(
                (target.host, target.port),
                timeout=target.timeout_seconds,
            ):
                pass
            return self._result(
                CheckStatus.PASS,
                "TCP-порт открыт и принимает соединения",
                f"Установлено TCP-соединение с {target.host}:{target.port}.",
            )
        except OSError as exc:
            return self._result(
                CheckStatus.FAIL,
                "TCP-порт закрыт или цель недоступна",
                f"{type(exc).__name__}: {exc}",
            )

    def _result(self, status: CheckStatus, description: str, evidence: str = "") -> CheckResult:
        return CheckResult(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            status=status,
            description=description,
            evidence=evidence,
            recommendation="Проверить адрес, порт, маршрутизацию и правила межсетевого экрана."
            if status == CheckStatus.FAIL
            else "",
        )
