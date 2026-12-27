from __future__ import annotations

from dataclasses import dataclass

from app.core.checks.base import CheckContext, SecurityCheck
from app.core.checks.connection import probe_mqtt
from app.core.models import CheckResult, CheckStatus, Severity


DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("guest", "guest"),
    ("mqtt", "mqtt"),
    ("user", "user"),
    ("test", "test"),
    ("broker", "broker"),
)


@dataclass(frozen=True, slots=True)
class CredentialAttempt:
    username: str
    reason_code: int | None
    error: str | None


class DefaultCredentialsCheck(SecurityCheck):
    check_id = "credentials"
    title = "Стандартные учётные данные"
    category = "Authentication"
    is_active = True

    def run(self, context: CheckContext) -> CheckResult:
        target = context.target
        if not target.allow_active_tests:
            return self._result(CheckStatus.SKIPPED, "Активные проверки не разрешены пользователем")
        if context.cancellation.is_set():
            return self._result(CheckStatus.SKIPPED, "Проверка отменена")

        selected = DEFAULT_CREDENTIALS[:target.credential_attempt_limit]
        attempts: list[CredentialAttempt] = []
        successful: tuple[str, CredentialAttempt] | None = None

        for index, (username, password) in enumerate(selected):
            if context.cancellation.is_set():
                break
            probe = probe_mqtt(target, context.cancellation, username=username, password=password)
            attempt = CredentialAttempt(username, probe.reason_code, probe.error)
            attempts.append(attempt)
            if probe.reason_code == 0:
                successful = (username, attempt)
                break
            if index < len(selected) - 1 and target.credential_attempt_delay_seconds:
                if context.cancellation.wait(target.credential_attempt_delay_seconds):
                    break

        evidence = self._evidence(attempts, len(selected))
        if successful is not None:
            username, _ = successful
            return self._result(
                CheckStatus.FAIL,
                f"Брокер принял стандартные учётные данные пользователя «{username}»",
                evidence,
                "Немедленно заменить стандартный пароль на уникальный, ограничить права учётной записи и проверить журналы доступа.",
                Severity.CRITICAL,
                35,
            )
        if context.cancellation.is_set():
            return self._result(
                CheckStatus.SKIPPED,
                "Проверка стандартных учётных данных отменена",
                evidence,
            )
        if any(attempt.error for attempt in attempts) or not attempts:
            return self._result(
                CheckStatus.UNKNOWN,
                "Проверка выполнена не полностью из-за ошибок подключения",
                evidence,
                "Проверить доступность брокера, TLS, ограничения частоты подключений и параметры теста.",
            )
        return self._result(
            CheckStatus.PASS,
            f"Ни одна из {len(attempts)} проверенных стандартных комбинаций не была принята",
            evidence,
            "Сохранять уникальные пароли; результат относится только к проверенному списку и установленному лимиту.",
        )

    @staticmethod
    def _evidence(attempts: list[CredentialAttempt], planned: int) -> str:
        lines = [
            f"Встроенный список: {len(DEFAULT_CREDENTIALS)} комбинаций; запланировано с учётом лимита: {planned}.",
            "Пароли в отчёт не включаются. Остановка после первого успешного подключения.",
        ]
        for index, attempt in enumerate(attempts, start=1):
            if attempt.reason_code is not None:
                outcome = f"CONNACK Reason Code {attempt.reason_code}"
            else:
                outcome = attempt.error or "Ответ не получен"
            lines.append(f"Попытка {index}: пользователь «{attempt.username}»; {outcome}")
        return "\n".join(lines)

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
