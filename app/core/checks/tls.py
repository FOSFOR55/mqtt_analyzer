from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from app.core.checks.base import CheckContext, SecurityCheck
from app.core.models import CheckResult, CheckStatus, Severity, Transport


@dataclass(frozen=True, slots=True)
class CertificateInfo:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    dns_names: tuple[str, ...]
    ip_addresses: tuple[str, ...]
    self_signed: bool

    @property
    def days_remaining(self) -> int:
        return (self.not_after - datetime.now(UTC)).days

    @property
    def san(self) -> str:
        values = [*self.dns_names, *self.ip_addresses]
        return ", ".join(values) if values else "отсутствуют"


@dataclass(frozen=True, slots=True)
class TLSProbeResult:
    port: int
    certificate: CertificateInfo | None = None
    tls_version: str | None = None
    cipher: str | None = None
    error: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.certificate is not None and self.error is None


class TLSCertificateCheck(SecurityCheck):
    check_id = "tls"
    title = "TLS и сертификат"
    category = "Transport"

    def run(self, context: CheckContext) -> CheckResult:
        target = context.target
        if context.cancellation.is_set():
            return self._result(CheckStatus.SKIPPED, "Проверка отменена")

        port = target.port if target.transport == Transport.TLS else target.tls_port
        verified = self._probe(target, port, verify=True)
        if verified.succeeded:
            return self._valid_certificate_result(target, verified)

        diagnostic = self._probe(target, port, verify=False)
        if diagnostic.succeeded:
            certificate = diagnostic.certificate
            assert certificate is not None
            expired = certificate.not_after < datetime.now(UTC)
            not_yet_valid = certificate.not_before > datetime.now(UTC)
            if expired:
                description = "TLS доступен, но сертификат просрочен"
            elif not_yet_valid:
                description = "TLS доступен, но срок действия сертификата ещё не начался"
            else:
                description = "TLS доступен, но сертификат не прошёл проверку подлинности"
            if target.transport == Transport.PLAINTEXT:
                description += "; основной порт использует MQTT без TLS"
            return self._result(
                CheckStatus.FAIL,
                description,
                self._evidence(diagnostic, verified.error),
                "Установить доверенный сертификат с корректным именем хоста и сроком действия. "
                "Для внутреннего CA добавить его в доверенное хранилище клиентов.",
                Severity.HIGH,
                20,
            )

        description = (
            f"TLS не подтверждён на текущем порту {port}"
            if target.transport == Transport.TLS
            else f"Основной порт использует MQTT без TLS; TLS не подтверждён на дополнительном порту {port}"
        )
        return self._result(
            CheckStatus.UNKNOWN if target.transport == Transport.TLS else CheckStatus.WARNING,
            description,
            self._evidence(None, verified.error, diagnostic.error),
            "Проверить TLS-listener, порт, CA и сертификат. Результат относится только к указанному порту.",
            Severity.INFO if target.transport == Transport.TLS else Severity.HIGH,
            0 if target.transport == Transport.TLS else 10,
        )

    def _valid_certificate_result(self, target: TargetConfig, probe: TLSProbeResult) -> CheckResult:
        certificate = probe.certificate
        assert certificate is not None
        if target.transport == Transport.PLAINTEXT:
            return self._result(
                CheckStatus.WARNING,
                f"Основной порт использует MQTT без TLS; защищённый listener доступен на порту {probe.port}",
                self._evidence(probe),
                "Перевести клиентов на MQTTS и ограничить незашифрованный listener, если он не нужен.",
                Severity.HIGH,
                10,
            )
        if certificate.days_remaining < 0:
            return self._result(
                CheckStatus.FAIL,
                "Срок действия сертификата истёк",
                self._evidence(probe),
                "Немедленно обновить сертификат и проверить процесс автоматического продления.",
                Severity.HIGH,
                20,
            )
        if certificate.days_remaining <= 30:
            return self._result(
                CheckStatus.WARNING,
                f"Сертификат действителен, но истекает через {certificate.days_remaining} дн.",
                self._evidence(probe),
                "Запланировать продление сертификата и проверить автоматическое обновление.",
                Severity.LOW,
                5,
            )
        return self._result(
            CheckStatus.PASS,
            "TLS-соединение и проверка сертификата успешны",
            self._evidence(probe),
            "Сохранять проверку цепочки и имени хоста; отслеживать срок действия сертификата.",
        )

    @staticmethod
    def _probe(target: TargetConfig, port: int, verify: bool) -> TLSProbeResult:
        try:
            context = ssl.create_default_context(cafile=target.ca_file if verify else None)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            if not verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((target.host, port), timeout=target.timeout_seconds) as raw_socket:
                raw_socket.settimeout(target.timeout_seconds)
                with context.wrap_socket(raw_socket, server_hostname=target.host) as tls_socket:
                    der = tls_socket.getpeercert(binary_form=True)
                    if not der:
                        return TLSProbeResult(port=port, error="Сервер не предоставил TLS-сертификат")
                    cipher = tls_socket.cipher()
                    return TLSProbeResult(
                        port=port,
                        certificate=TLSCertificateCheck._parse_certificate(der),
                        tls_version=tls_socket.version(),
                        cipher=cipher[0] if cipher else None,
                    )
        except Exception as exc:
            return TLSProbeResult(port=port, error=f"{type(exc).__name__}: {exc}")

    @staticmethod
    def _parse_certificate(der: bytes) -> CertificateInfo:
        certificate = x509.load_der_x509_certificate(der)
        not_before = getattr(certificate, "not_valid_before_utc", None)
        not_after = getattr(certificate, "not_valid_after_utc", None)
        if not_before is None:
            not_before = certificate.not_valid_before.replace(tzinfo=UTC)
        if not_after is None:
            not_after = certificate.not_valid_after.replace(tzinfo=UTC)
        try:
            extension = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            san = extension.value
            dns_names = tuple(san.get_values_for_type(x509.DNSName))
            ip_addresses = tuple(str(value) for value in san.get_values_for_type(x509.IPAddress))
        except x509.ExtensionNotFound:
            dns_names = ()
            ip_addresses = ()
        subject = certificate.subject.rfc4514_string()
        issuer = certificate.issuer.rfc4514_string()
        return CertificateInfo(
            subject=subject,
            issuer=issuer,
            not_before=not_before,
            not_after=not_after,
            dns_names=dns_names,
            ip_addresses=ip_addresses,
            self_signed=subject == issuer,
        )

    @staticmethod
    def _evidence(
        probe: TLSProbeResult | None,
        verification_error: str | None = None,
        diagnostic_error: str | None = None,
    ) -> str:
        lines: list[str] = []
        if probe is not None and probe.certificate is not None:
            certificate = probe.certificate
            lines.extend(
                [
                    f"Порт: {probe.port}",
                    f"TLS: {probe.tls_version}; шифр: {probe.cipher}",
                    f"Subject: {certificate.subject}",
                    f"Issuer: {certificate.issuer}",
                    f"Действителен: {certificate.not_before.date()} — {certificate.not_after.date()}",
                    f"SAN: {certificate.san}",
                    f"Самоподписанный: {'да' if certificate.self_signed else 'нет'}",
                ]
            )
        if verification_error:
            lines.append(f"Проверка подлинности: {verification_error}")
        if diagnostic_error:
            lines.append(f"Диагностическое TLS-подключение: {diagnostic_error}")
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
