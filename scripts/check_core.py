"""Интеграционные проверки движка и QThread на локальном MQTT-ответчике."""

import os
import socket
import tempfile
import threading
import time
from dataclasses import replace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.core.models import CheckStatus, MQTTVersion, TargetConfig, Transport
from app.core.profiles import JsonProfileStore
from app.core.runner import AnalysisRunner
from app.gui.main_window import MainWindow
from app.reporting.json_report import JsonHistoryStore
from tests.certificates import create_tls_server
from tests.local_broker import LocalMQTTBroker


def make_target(port: int, version: MQTTVersion = MQTTVersion.AUTO) -> TargetConfig:
    return TargetConfig(host="127.0.0.1", port=port, mqtt_version=version, timeout_seconds=1.0)


def make_active_target(
    port: int,
    version: MQTTVersion = MQTTVersion.AUTO,
    username: str | None = None,
) -> TargetConfig:
    return TargetConfig(
        host="127.0.0.1",
        port=port,
        mqtt_version=version,
        timeout_seconds=1.0,
        username=username,
        password="test-password" if username else None,
        allow_active_tests=True,
    )


def check_anonymous_access() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        report = AnalysisRunner(["auth", "publish"]).run(make_target(broker.port))
    results = {result.check_id: result for result in report.results}
    assert report.accessible is True
    assert report.is_mqtt is True
    assert results["protocol"].status == CheckStatus.PASS
    assert results["auth"].status == CheckStatus.FAIL
    assert results["publish"].status == CheckStatus.SKIPPED
    assert report.security_score == 60


def check_authentication_required() -> None:
    with LocalMQTTBroker(reason_v5=135, reason_v311=5) as broker:
        report = AnalysisRunner(["auth"]).run(make_target(broker.port))
    results = {result.check_id: result for result in report.results}
    assert results["protocol"].status == CheckStatus.PASS
    assert results["auth"].status == CheckStatus.PASS
    assert report.security_score == 100


def check_protocol_fallback() -> None:
    with LocalMQTTBroker(reason_v5=132, reason_v311=5) as broker:
        report = AnalysisRunner(["auth"]).run(make_target(broker.port))
    results = {result.check_id: result for result in report.results}
    assert "3.1.1" in results["protocol"].description
    assert results["auth"].status == CheckStatus.PASS


def check_closed_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as temporary:
        temporary.bind(("127.0.0.1", 0))
        port = temporary.getsockname()[1]
    report = AnalysisRunner(["auth"]).run(make_target(port))
    results = {result.check_id: result for result in report.results}
    assert report.accessible is False
    assert results["port"].status == CheckStatus.FAIL
    assert results["protocol"].status == CheckStatus.SKIPPED
    assert results["auth"].status == CheckStatus.SKIPPED
    assert report.security_score is None


def check_cancellation() -> None:
    runner = AnalysisRunner(["auth"])
    runner.cancel()
    report = runner.run(make_target(1883))
    assert report.cancelled is True
    assert report.security_score is None
    assert all(result.status == CheckStatus.SKIPPED for result in report.results)


def check_cancellation_during_run() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        runner = AnalysisRunner(["auth"])

        def cancel_before_auth(check_id: str, title: str) -> None:
            if check_id == "auth":
                runner.cancel()

        report = runner.run(make_target(broker.port), on_check_started=cancel_before_auth)
    assert report.cancelled is True
    assert report.security_score is None
    assert report.results[-1].status == CheckStatus.SKIPPED


def check_wildcard_allowed() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=0) as broker:
        report = AnalysisRunner(["wildcard"]).run(make_target(broker.port))
    result = next(item for item in report.results if item.check_id == "wildcard")
    assert result.status == CheckStatus.WARNING
    assert report.security_score == 95
    assert broker.subscriptions == [(5, "#")]
    assert "не фактическую доставку" in result.evidence


def check_wildcard_rejected_v5() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=135) as broker:
        report = AnalysisRunner(["wildcard"]).run(make_target(broker.port))
    result = next(item for item in report.results if item.check_id == "wildcard")
    assert result.status == CheckStatus.PASS
    assert "135" in result.evidence
    assert report.security_score == 100


def check_wildcard_rejected_v311() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=128) as broker:
        target = make_target(broker.port, MQTTVersion.V3_1_1)
        report = AnalysisRunner(["wildcard"]).run(target)
    result = next(item for item in report.results if item.check_id == "wildcard")
    assert result.status == CheckStatus.PASS
    assert "128" in result.evidence
    assert broker.subscriptions == [(4, "#")]


def check_system_topic_allowed() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=0) as broker:
        report = AnalysisRunner(["system"]).run(make_target(broker.port))
    result = next(item for item in report.results if item.check_id == "system")
    assert result.status == CheckStatus.WARNING
    assert report.security_score == 90
    assert broker.subscriptions == [(5, "$SYS/#")]


def check_subscription_requires_credentials() -> None:
    with LocalMQTTBroker(reason_v5=135, reason_v311=5) as broker:
        report = AnalysisRunner(["wildcard"]).run(make_target(broker.port))
    result = next(item for item in report.results if item.check_id == "wildcard")
    assert result.status == CheckStatus.SKIPPED
    assert report.security_score is None


def check_valid_tls() -> None:
    with tempfile.TemporaryDirectory() as directory:
        tls_context, ca_file = create_tls_server(directory)
        with LocalMQTTBroker(reason_v5=0, reason_v311=0, tls_context=tls_context) as broker:
            target = TargetConfig(
                host="127.0.0.1",
                port=broker.port,
                transport=Transport.TLS,
                ca_file=ca_file,
                timeout_seconds=1.0,
            )
            report = AnalysisRunner(["tls"]).run(target)
    result = next(item for item in report.results if item.check_id == "tls")
    assert report.is_mqtt is True
    assert result.status == CheckStatus.PASS
    assert "TLS: TLSv1.3" in result.evidence or "TLS: TLSv1.2" in result.evidence
    assert "127.0.0.1" in result.evidence
    assert report.security_score == 100


def check_expired_tls() -> None:
    with tempfile.TemporaryDirectory() as directory:
        tls_context, ca_file = create_tls_server(directory, expired=True)
        with LocalMQTTBroker(reason_v5=0, reason_v311=0, tls_context=tls_context) as broker:
            target = TargetConfig(
                host="127.0.0.1",
                port=broker.port,
                transport=Transport.TLS,
                ca_file=ca_file,
                timeout_seconds=1.0,
            )
            report = AnalysisRunner(["tls"]).run(target)
    result = next(item for item in report.results if item.check_id == "tls")
    assert result.status == CheckStatus.FAIL
    assert "просрочен" in result.description
    assert "Проверка подлинности" in result.evidence
    assert report.security_score is None


def check_plaintext_without_tls_on_additional_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as temporary:
        temporary.bind(("127.0.0.1", 0))
        tls_port = temporary.getsockname()[1]
    with LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        target = make_target(broker.port)
        target = TargetConfig(
            host=target.host,
            port=target.port,
            timeout_seconds=target.timeout_seconds,
            tls_port=tls_port,
        )
        report = AnalysisRunner(["tls"]).run(target)
    result = next(item for item in report.results if item.check_id == "tls")
    assert result.status == CheckStatus.WARNING
    assert f"порту {tls_port}" in result.description
    assert report.security_score == 90


def check_active_tests_disabled() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=0, puback_code=0) as broker:
        report = AnalysisRunner(["credentials", "publish", "acl"]).run(make_target(broker.port))
    assert all(result.status == CheckStatus.SKIPPED for result in report.results[2:])
    assert not broker.published
    assert not broker.subscriptions
    assert broker.connection_usernames == [None]
    assert report.security_score is None


def check_publish_allowed_anonymous() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, puback_code=0) as broker:
        report = AnalysisRunner(["publish"]).run(make_active_target(broker.port))
    result = next(item for item in report.results if item.check_id == "publish")
    assert result.status == CheckStatus.FAIL
    assert report.security_score == 80
    assert len(broker.published) == 1
    assert broker.published[0][1].startswith("mqtt-analyzer/")
    assert broker.published[0][1].endswith("/test")
    assert "PUBACK Reason Code: 0" in result.evidence


def check_publish_denied_v5() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, puback_code=135) as broker:
        report = AnalysisRunner(["publish"]).run(make_active_target(broker.port))
    result = next(item for item in report.results if item.check_id == "publish")
    assert result.status == CheckStatus.PASS
    assert "PUBACK Reason Code: 135" in result.evidence
    assert report.security_score == 100


def check_publish_allowed_v311() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, puback_code=0) as broker:
        target = make_active_target(broker.port, MQTTVersion.V3_1_1)
        report = AnalysisRunner(["publish"]).run(target)
    result = next(item for item in report.results if item.check_id == "publish")
    assert result.status == CheckStatus.FAIL
    assert "MQTT 3.1.1" in result.evidence
    assert len(broker.published) == 1


def check_publish_authenticated_is_informational() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, puback_code=0) as broker:
        target = make_active_target(broker.port, username="test-user")
        report = AnalysisRunner(["publish"]).run(target)
    result = next(item for item in report.results if item.check_id == "publish")
    assert result.status == CheckStatus.WARNING
    assert result.score_penalty == 0
    assert report.security_score == 100


def check_acl_flow_allowed() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=0, puback_code=0) as broker:
        report = AnalysisRunner(["acl"]).run(make_active_target(broker.port))
    result = next(item for item in report.results if item.check_id == "acl")
    assert result.status == CheckStatus.FAIL
    assert "Совпадающее сообщение получено: да" in result.evidence
    assert report.security_score == 80
    assert len(broker.published) == 1
    assert broker.subscriptions[0][1].endswith("/flow")


def check_acl_flow_allowed_v311() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=0, puback_code=0) as broker:
        target = make_active_target(broker.port, MQTTVersion.V3_1_1)
        report = AnalysisRunner(["acl"]).run(target)
    result = next(item for item in report.results if item.check_id == "acl")
    assert result.status == CheckStatus.FAIL
    assert "MQTT 3.1.1" in result.evidence
    assert "Совпадающее сообщение получено: да" in result.evidence


def check_acl_flow_subscription_denied() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=135, puback_code=0) as broker:
        report = AnalysisRunner(["acl"]).run(make_active_target(broker.port))
    result = next(item for item in report.results if item.check_id == "acl")
    assert result.status == CheckStatus.PASS
    assert "SUBACK: 135" in result.evidence
    assert not broker.published
    assert report.security_score == 100


def check_acl_flow_publish_denied() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, suback_code=0, puback_code=135) as broker:
        report = AnalysisRunner(["acl"]).run(make_active_target(broker.port))
    result = next(item for item in report.results if item.check_id == "acl")
    assert result.status == CheckStatus.PASS
    assert "PUBACK: 135" in result.evidence
    assert "Совпадающее сообщение получено: нет" in result.evidence
    assert report.security_score == 100


def check_acl_flow_message_not_delivered() -> None:
    with LocalMQTTBroker(
        reason_v5=0,
        reason_v311=0,
        suback_code=0,
        puback_code=0,
        route_messages=False,
    ) as broker:
        report = AnalysisRunner(["acl"]).run(make_active_target(broker.port))
    result = next(item for item in report.results if item.check_id == "acl")
    assert result.status == CheckStatus.UNKNOWN
    assert "Совпадающее сообщение получено: нет" in result.evidence
    assert report.security_score is None


def check_acl_flow_authentication_required() -> None:
    with LocalMQTTBroker(reason_v5=135, reason_v311=5, suback_code=0, puback_code=0) as broker:
        report = AnalysisRunner(["acl"]).run(make_active_target(broker.port))
    result = next(item for item in report.results if item.check_id == "acl")
    assert result.status == CheckStatus.SKIPPED
    assert not broker.published
    assert report.security_score is None


def check_default_credentials_stop_after_success() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, valid_credentials=("mqtt", "mqtt")) as broker:
        target = replace(
            make_active_target(broker.port),
            credential_attempt_limit=8,
            credential_attempt_delay_seconds=0,
        )
        report = AnalysisRunner(["credentials"]).run(target)
    result = next(item for item in report.results if item.check_id == "credentials")
    assert result.status == CheckStatus.FAIL
    assert report.security_score == 65
    assert broker.connection_usernames == [None, "admin", "admin", "admin", "guest", "mqtt"]
    assert "user" not in broker.connection_usernames
    assert "mqtt:mqtt" not in result.evidence
    assert "Пароли в отчёт не включаются" in result.evidence


def check_default_credentials_attempt_limit() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, valid_credentials=("good", "strong")) as broker:
        target = replace(
            make_active_target(broker.port),
            credential_attempt_limit=3,
            credential_attempt_delay_seconds=0,
        )
        report = AnalysisRunner(["credentials"]).run(target)
    result = next(item for item in report.results if item.check_id == "credentials")
    assert result.status == CheckStatus.PASS
    assert broker.connection_usernames == [None, "admin", "admin", "admin"]
    assert "3 проверенных" in result.description
    assert report.security_score == 100


def check_default_credentials_skipped_for_anonymous_broker() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        target = replace(make_active_target(broker.port), credential_attempt_delay_seconds=0)
        report = AnalysisRunner(["auth", "credentials"]).run(target)
    result = next(item for item in report.results if item.check_id == "credentials")
    assert result.status == CheckStatus.SKIPPED
    assert "Анонимный доступ уже подтверждён" in result.description
    assert broker.connection_usernames == [None, None]
    assert report.security_score == 60


def check_default_credentials_v311() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, valid_credentials=("guest", "guest")) as broker:
        target = replace(
            make_active_target(broker.port, MQTTVersion.V3_1_1),
            credential_attempt_limit=4,
            credential_attempt_delay_seconds=0,
        )
        report = AnalysisRunner(["credentials"]).run(target)
    result = next(item for item in report.results if item.check_id == "credentials")
    assert result.status == CheckStatus.FAIL
    assert broker.connection_usernames == [None, "admin", "admin", "admin", "guest"]
    assert report.security_score == 65


def check_default_credentials_cancel_during_delay() -> None:
    with LocalMQTTBroker(reason_v5=0, reason_v311=0, valid_credentials=("good", "strong")) as broker:
        target = replace(
            make_active_target(broker.port),
            credential_attempt_limit=8,
            credential_attempt_delay_seconds=2.0,
        )
        runner = AnalysisRunner(["credentials"])
        reports = []

        def run_analysis() -> None:
            reports.append(runner.run(target))

        thread = threading.Thread(target=run_analysis)
        thread.start()
        deadline = time.monotonic() + 3
        while len(broker.connection_usernames) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        runner.cancel()
        thread.join(timeout=2)
        assert not thread.is_alive()

    result = next(item for item in reports[0].results if item.check_id == "credentials")
    assert result.status == CheckStatus.SKIPPED
    assert len(broker.connection_usernames) == 2
    assert reports[0].cancelled is True
    assert reports[0].security_score is None


def check_gui_thread() -> None:
    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as directory, LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        window = MainWindow(
            history_store=JsonHistoryStore(directory),
            profile_store=JsonProfileStore(f"{directory}/profiles.json"),
        )
        for check_id, checkbox in window._checkboxes.items():
            checkbox.setChecked(check_id == "auth")
        window.host_input.setText("127.0.0.1")
        window.port_input.setValue(broker.port)
        window.start_button.click()

        deadline = time.monotonic() + 5
        while (window._running or window._worker_thread is not None) and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)

        assert not window._running
        assert window._worker_thread is None
        assert len(window._visible_results) == 3
        assert window.results_table.rowCount() == 3
        assert window.score_label.text() == "60"
        assert window.stage_list.count() == 3
        assert len(JsonHistoryStore(directory).list_entries()) == 1
        assert window._current_report is not None
        window.close()


def main() -> None:
    checks = [
        check_anonymous_access,
        check_authentication_required,
        check_protocol_fallback,
        check_closed_port,
        check_cancellation,
        check_cancellation_during_run,
        check_wildcard_allowed,
        check_wildcard_rejected_v5,
        check_wildcard_rejected_v311,
        check_system_topic_allowed,
        check_subscription_requires_credentials,
        check_valid_tls,
        check_expired_tls,
        check_plaintext_without_tls_on_additional_port,
        check_active_tests_disabled,
        check_publish_allowed_anonymous,
        check_publish_denied_v5,
        check_publish_allowed_v311,
        check_publish_authenticated_is_informational,
        check_acl_flow_allowed,
        check_acl_flow_allowed_v311,
        check_acl_flow_subscription_denied,
        check_acl_flow_publish_denied,
        check_acl_flow_message_not_delivered,
        check_acl_flow_authentication_required,
        check_default_credentials_stop_after_success,
        check_default_credentials_attempt_limit,
        check_default_credentials_skipped_for_anonymous_broker,
        check_default_credentials_v311,
        check_default_credentials_cancel_during_delay,
        check_gui_thread,
    ]
    for check in checks:
        check()
        print(f"OK: {check.__name__}")


if __name__ == "__main__":
    main()
