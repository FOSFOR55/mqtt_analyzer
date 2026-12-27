from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from uuid import uuid4


class Transport(str, Enum):
    PLAINTEXT = "mqtt"
    TLS = "mqtts"


class MQTTVersion(str, Enum):
    AUTO = "auto"
    V3_1_1 = "3.1.1"
    V5 = "5.0"


class CheckStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    UNKNOWN = "UNKNOWN"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass(frozen=True, slots=True)
class TargetConfig:
    host: str
    port: int = 1883
    transport: Transport = Transport.PLAINTEXT
    mqtt_version: MQTTVersion = MQTTVersion.AUTO
    timeout_seconds: float = 3.0
    username: str | None = None
    password: str | None = field(default=None, repr=False, compare=False)
    ca_file: str | None = None
    tls_port: int = 8883
    allow_active_tests: bool = False
    credential_attempt_limit: int = 3
    credential_attempt_delay_seconds: float = 0.25

    def validate(self) -> None:
        if not self.host.strip():
            raise ValueError("Не указан адрес MQTT-брокера")
        if not 1 <= self.port <= 65535 or not 1 <= self.tls_port <= 65535:
            raise ValueError("Порт должен находиться в диапазоне 1–65535")
        if self.timeout_seconds <= 0:
            raise ValueError("Таймаут должен быть больше нуля")
        if not 1 <= self.credential_attempt_limit <= 100:
            raise ValueError("Лимит попыток должен находиться в диапазоне 1–100")
        if not 0 <= self.credential_attempt_delay_seconds <= 10:
            raise ValueError("Пауза между попытками должна находиться в диапазоне 0–10 с")


@dataclass(frozen=True, slots=True)
class CheckResult:
    check_id: str
    title: str
    category: str
    status: CheckStatus
    description: str
    evidence: str = ""
    recommendation: str = ""
    severity: Severity = Severity.INFO
    score_penalty: int = 0
    duration_ms: int = 0


@dataclass(slots=True)
class AnalysisReport:
    target: str
    port: int
    started_at: datetime
    report_id: str = field(default_factory=lambda: uuid4().hex)
    transport: Transport = Transport.PLAINTEXT
    mqtt_version: MQTTVersion = MQTTVersion.AUTO
    results: list[CheckResult] = field(default_factory=list)
    finished_at: datetime | None = None
    security_score: int | None = None
    accessible: bool | None = None
    is_mqtt: bool | None = None
    cancelled: bool = False

    @property
    def completed_checks(self) -> int:
        return sum(
            result.status not in {CheckStatus.SKIPPED, CheckStatus.UNKNOWN, CheckStatus.ERROR}
            for result in self.results
        )
