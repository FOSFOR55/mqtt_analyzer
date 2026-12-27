"""Матрица проверок анализатора на настоящем Mosquitto, только 127.0.0.1."""

from __future__ import annotations

from pathlib import Path

from app.core.models import AnalysisReport, CheckStatus, MQTTVersion, TargetConfig, Transport
from app.core.runner import AnalysisRunner
from tests.certificates import create_tls_server
from tests.mosquitto_broker import MosquittoBroker, find_mosquitto, free_port


STRONG_PASSWORD = "strong-test-password"


def listener_config(
    port: int,
    *,
    anonymous: bool,
    password_file: Path | None = None,
    acl_file: Path | None = None,
    tls: tuple[Path, Path] | None = None,
) -> str:
    lines = [f"listener {port} 127.0.0.1", f"allow_anonymous {'true' if anonymous else 'false'}"]
    if password_file is not None:
        lines.append(f"password_file {password_file.as_posix()}")
    if acl_file is not None:
        lines.append(f"acl_file {acl_file.as_posix()}")
    if tls is not None:
        certificate, key = tls
        lines.extend([f"certfile {certificate.as_posix()}", f"keyfile {key.as_posix()}"])
    return "\n".join(lines) + "\n"


def run_analysis(
    broker: MosquittoBroker,
    checks: list[str],
    *,
    version: MQTTVersion = MQTTVersion.V5,
    username: str | None = None,
    password: str | None = None,
    transport: Transport = Transport.PLAINTEXT,
    ca_file: str | None = None,
    tls_port: int = 8883,
    active: bool = False,
) -> AnalysisReport:
    target = TargetConfig(
        host="127.0.0.1",
        port=broker.port,
        transport=transport,
        mqtt_version=version,
        timeout_seconds=2,
        username=username,
        password=password,
        ca_file=ca_file,
        tls_port=tls_port,
        allow_active_tests=active,
        credential_attempt_limit=8,
        credential_attempt_delay_seconds=0,
    )
    return AnalysisRunner(checks).run(target)


def by_id(report: AnalysisReport) -> dict:
    return {result.check_id: result for result in report.results}


def check_anonymous(version: MQTTVersion) -> None:
    with MosquittoBroker() as broker:
        broker.start(listener_config(broker.port, anonymous=True))
        report = run_analysis(broker, ["auth", "wildcard", "system"], version=version)
    results = by_id(report)
    assert results["port"].status == CheckStatus.PASS
    assert results["protocol"].status == CheckStatus.PASS
    assert version.value.split(".")[0] in results["protocol"].description or version == MQTTVersion.V5
    assert results["auth"].status == CheckStatus.FAIL
    assert results["wildcard"].status == CheckStatus.WARNING
    assert results["system"].status == CheckStatus.WARNING
    assert report.security_score == 45


def check_anonymous_v5() -> None:
    check_anonymous(MQTTVersion.V5)


def check_anonymous_v311() -> None:
    check_anonymous(MQTTVersion.V3_1_1)


def check_authentication_and_defaults_rejected() -> None:
    with MosquittoBroker() as broker:
        passwords = broker.create_password_file([("user", STRONG_PASSWORD)])
        broker.start(listener_config(broker.port, anonymous=False, password_file=passwords))
        report = run_analysis(
            broker,
            ["auth", "credentials"],
            username="user",
            password=STRONG_PASSWORD,
            active=True,
        )
    results = by_id(report)
    assert results["protocol"].status == CheckStatus.PASS
    assert results["auth"].status == CheckStatus.PASS
    assert results["credentials"].status == CheckStatus.PASS
    assert report.security_score == 100
    assert STRONG_PASSWORD not in str(report)


def check_default_credentials_accepted() -> None:
    with MosquittoBroker() as broker:
        passwords = broker.create_password_file([("admin", "admin")])
        broker.start(listener_config(broker.port, anonymous=False, password_file=passwords))
        report = run_analysis(broker, ["auth", "credentials"], active=True)
    results = by_id(report)
    assert results["auth"].status == CheckStatus.PASS
    assert results["credentials"].status == CheckStatus.FAIL
    assert "admin:admin" not in results["credentials"].evidence
    assert report.security_score == 65


def check_restrictive_acl() -> None:
    with MosquittoBroker() as broker:
        passwords = broker.create_password_file([("user", STRONG_PASSWORD)])
        acl = broker.directory / "acl.txt"
        acl.write_text("user user\ntopic deny #\ntopic deny $SYS/#\n", encoding="utf-8")
        broker.start(
            listener_config(broker.port, anonymous=False, password_file=passwords, acl_file=acl)
        )
        report = run_analysis(
            broker,
            ["auth", "wildcard", "system", "publish", "acl"],
            username="user",
            password=STRONG_PASSWORD,
            active=True,
        )
    results = by_id(report)
    assert results["auth"].status == CheckStatus.PASS
    # acl_file Mosquitto может принять фильтр, но запретить чтение сообщений.
    assert results["wildcard"].status == CheckStatus.WARNING
    assert results["system"].status == CheckStatus.WARNING
    for check_id in ("publish", "acl"):
        assert results[check_id].status == CheckStatus.PASS, (
            check_id,
            results[check_id].status,
            results[check_id].evidence,
        )
    assert report.security_score == 85


def start_tls_broker(broker: MosquittoBroker, expired: bool = False) -> str:
    _, ca_file = create_tls_server(str(broker.directory), expired=expired)
    certificate = broker.directory / "server.crt"
    key = broker.directory / "server.key"
    broker.start(listener_config(broker.port, anonymous=True, tls=(certificate, key)))
    return ca_file


def check_tls_trusted() -> None:
    with MosquittoBroker() as broker:
        ca_file = start_tls_broker(broker)
        report = run_analysis(
            broker,
            ["auth", "tls"],
            transport=Transport.TLS,
            ca_file=ca_file,
        )
    results = by_id(report)
    assert results["protocol"].status == CheckStatus.PASS
    assert results["auth"].status == CheckStatus.FAIL
    assert results["tls"].status == CheckStatus.PASS, results["tls"].evidence
    assert report.security_score == 60


def check_tls_self_signed_untrusted() -> None:
    with MosquittoBroker() as broker:
        start_tls_broker(broker)
        report = run_analysis(broker, ["tls"], transport=Transport.TLS)
    result = by_id(report)["tls"]
    assert result.status == CheckStatus.FAIL
    assert "не прошёл проверку подлинности" in result.description
    assert "Самоподписанный: да" in result.evidence
    assert report.security_score is None


def check_tls_expired() -> None:
    with MosquittoBroker() as broker:
        ca_file = start_tls_broker(broker, expired=True)
        report = run_analysis(broker, ["tls"], transport=Transport.TLS, ca_file=ca_file)
    result = by_id(report)["tls"]
    assert result.status == CheckStatus.FAIL
    assert "просрочен" in result.description
    assert report.security_score is None


def check_plaintext_and_tls_listeners() -> None:
    with MosquittoBroker() as broker:
        _, ca_file = create_tls_server(str(broker.directory))
        certificate = broker.directory / "server.crt"
        key = broker.directory / "server.key"
        tls_port = free_port()
        config = listener_config(broker.port, anonymous=True) + listener_config(
            tls_port,
            anonymous=True,
            tls=(certificate, key),
        )
        broker.start(config)
        report = run_analysis(
            broker,
            ["auth", "tls"],
            ca_file=ca_file,
            tls_port=tls_port,
        )
    results = by_id(report)
    assert results["protocol"].status == CheckStatus.PASS
    assert results["auth"].status == CheckStatus.FAIL
    assert results["tls"].status == CheckStatus.WARNING
    assert str(tls_port) in results["tls"].description
    assert report.security_score == 50


def main() -> None:
    binary = find_mosquitto()
    if binary is None:
        print("SKIP: Mosquitto не найден; задайте MOSQUITTO_BINARY для запуска матрицы")
        return
    print(f"Реальный брокер: {binary}")
    checks = [
        check_anonymous_v5,
        check_anonymous_v311,
        check_authentication_and_defaults_rejected,
        check_default_credentials_accepted,
        check_restrictive_acl,
        check_tls_trusted,
        check_tls_self_signed_untrusted,
        check_tls_expired,
        check_plaintext_and_tls_listeners,
    ]
    for check in checks:
        check()
        print(f"OK: {check.__name__}")
    print(f"Матрица Mosquitto завершена: {len(checks)} сценариев")


if __name__ == "__main__":
    main()
