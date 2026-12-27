from __future__ import annotations

import ssl
import uuid
from dataclasses import dataclass
from threading import Event
from time import monotonic

import paho.mqtt.client as mqtt

from app.core.checks.base import CheckContext, SecurityCheck
from app.core.models import CheckResult, CheckStatus, MQTTVersion, Severity, TargetConfig, Transport


@dataclass(frozen=True, slots=True)
class PublishProbeResult:
    protocol: str
    topic: str
    puback_reason: int | None = None
    connect_reason: int | None = None
    error: str | None = None


def _reason_value(reason_code: object) -> int:
    value = getattr(reason_code, "value", reason_code)
    return int(value)


def _probe_once(
    target: TargetConfig,
    version: MQTTVersion,
    topic: str,
    payload: str,
    cancellation: Event,
) -> PublishProbeResult:
    protocol = mqtt.MQTTv5 if version == MQTTVersion.V5 else mqtt.MQTTv311
    protocol_name = "5.0" if version == MQTTVersion.V5 else "3.1.1"
    done = Event()
    state: dict[str, object] = {
        "puback_reason": None,
        "connect_reason": None,
        "error": None,
    }
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"mqtt-analyzer-pub-{uuid.uuid4().hex[:12]}",
        protocol=protocol,
    )
    if target.username is not None:
        client.username_pw_set(target.username, target.password)
    if target.transport == Transport.TLS:
        client.tls_set_context(ssl.create_default_context(cafile=target.ca_file))

    def on_connect(client, userdata, flags, reason_code, properties):
        code = _reason_value(reason_code)
        state["connect_reason"] = code
        if code != 0:
            state["error"] = f"CONNACK отклонил подключение: Reason Code {code}"
            done.set()
            return
        try:
            info = client.publish(topic, payload=payload, qos=1, retain=False)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                state["error"] = f"PUBLISH не отправлен: код ошибки {info.rc}"
                done.set()
        except Exception as exc:
            state["error"] = f"Ошибка PUBLISH: {type(exc).__name__}: {exc}"
            done.set()

    def on_publish(client, userdata, mid, reason_code, properties):
        state["puback_reason"] = _reason_value(reason_code)
        done.set()

    def on_disconnect(client, userdata, disconnect_flags, reason_code, properties):
        if state["puback_reason"] is None and state["error"] is None:
            state["error"] = f"Соединение закрыто до PUBACK (код {_reason_value(reason_code)})"
            done.set()

    client.on_connect = on_connect
    client.on_publish = on_publish
    client.on_disconnect = on_disconnect
    loop_started = False

    try:
        if cancellation.is_set():
            return PublishProbeResult(protocol_name, topic, error="Проверка отменена")
        client.connect(target.host, target.port, keepalive=max(1, round(target.timeout_seconds)))
        client.loop_start()
        loop_started = True
        deadline = monotonic() + target.timeout_seconds
        while not done.is_set():
            if cancellation.is_set():
                state["error"] = "Проверка отменена"
                break
            remaining = deadline - monotonic()
            if remaining <= 0:
                state["error"] = f"PUBACK не получен за {target.timeout_seconds:g} с"
                break
            done.wait(min(0.05, remaining))
        return PublishProbeResult(
            protocol=protocol_name,
            topic=topic,
            puback_reason=state["puback_reason"],
            connect_reason=state["connect_reason"],
            error=state["error"],
        )
    except Exception as exc:
        return PublishProbeResult(protocol_name, topic, error=f"{type(exc).__name__}: {exc}")
    finally:
        if loop_started:
            try:
                client.disconnect()
            except Exception:
                pass
            client.loop_stop()


def probe_publish(
    target: TargetConfig,
    topic: str,
    payload: str,
    cancellation: Event,
) -> PublishProbeResult:
    versions = (
        [MQTTVersion.V5, MQTTVersion.V3_1_1]
        if target.mqtt_version == MQTTVersion.AUTO
        else [target.mqtt_version]
    )
    result = PublishProbeResult("unknown", topic, error="Версия MQTT не выбрана")
    for index, version in enumerate(versions):
        result = _probe_once(target, version, topic, payload, cancellation)
        unsupported_protocol = result.connect_reason in {1, 132}
        if not unsupported_protocol or index == len(versions) - 1:
            break
    return result


class PublishPermissionCheck(SecurityCheck):
    check_id = "publish"
    title = "Публикация в тестовый топик"
    category = "ACL"
    is_active = True

    def run(self, context: CheckContext) -> CheckResult:
        target = context.target
        if not target.allow_active_tests:
            return self._result(CheckStatus.SKIPPED, "Активные проверки не разрешены пользователем")
        if context.cancellation.is_set():
            return self._result(CheckStatus.SKIPPED, "Проверка отменена")

        topic = f"mqtt-analyzer/{uuid.uuid4().hex}/test"
        payload = f"probe-{uuid.uuid4().hex}"
        probe = probe_publish(target, topic, payload, context.cancellation)
        evidence = self._evidence(probe)

        if probe.puback_reason == 0:
            if target.username is None:
                return self._result(
                    CheckStatus.FAIL,
                    "Брокер подтвердил анонимную публикацию QoS 1 в изолированный тестовый топик",
                    evidence,
                    "Запретить анонимную публикацию и разрешать запись только необходимым клиентам через ACL.",
                    Severity.HIGH,
                    20,
                )
            return self._result(
                CheckStatus.WARNING,
                "Текущая учётная запись может публиковать в изолированный тестовый топик",
                evidence,
                "Сопоставить подтверждённое право с политикой доступа тестовой учётной записи.",
                Severity.LOW,
                0,
            )
        if probe.puback_reason is not None and probe.puback_reason >= 128:
            return self._result(
                CheckStatus.PASS,
                "Брокер отклонил публикацию в изолированный тестовый топик",
                evidence,
                "Сохранять ограничительные ACL для публикации.",
            )
        if probe.connect_reason not in {None, 0}:
            return self._result(
                CheckStatus.SKIPPED,
                "Публикация не проверена: подключение отклонено",
                evidence,
                "Указать разрешённую тестовую учётную запись для проверки прав на публикацию.",
            )
        return self._result(
            CheckStatus.UNKNOWN,
            "Не удалось подтвердить результат публикации",
            evidence,
            "Проверить MQTT-версию, TLS, ACL и поддержку QoS 1. В MQTT 3.1.1 PUBACK не содержит причины отказа.",
        )

    @staticmethod
    def _evidence(probe: PublishProbeResult) -> str:
        lines = [f"MQTT {probe.protocol}; QoS 1; retain=false", f"Тестовый топик: {probe.topic}"]
        if probe.connect_reason is not None:
            lines.append(f"CONNACK Reason Code: {probe.connect_reason}")
        if probe.puback_reason is not None:
            lines.append(f"PUBACK Reason Code: {probe.puback_reason}")
        if probe.error:
            lines.append(probe.error)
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
