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
class ACLFlowProbeResult:
    protocol: str
    topic: str
    suback_codes: tuple[int, ...] = ()
    puback_reason: int | None = None
    subscriber_connect: int | None = None
    publisher_connect: int | None = None
    message_received: bool = False
    error: str | None = None


def _reason_value(reason_code: object) -> int:
    value = getattr(reason_code, "value", reason_code)
    return int(value)


def _make_client(target: TargetConfig, version: MQTTVersion, role: str) -> mqtt.Client:
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"mqtt-analyzer-{role}-{uuid.uuid4().hex[:10]}",
        protocol=mqtt.MQTTv5 if version == MQTTVersion.V5 else mqtt.MQTTv311,
    )
    if target.username is not None:
        client.username_pw_set(target.username, target.password)
    if target.transport == Transport.TLS:
        client.tls_set_context(ssl.create_default_context(cafile=target.ca_file))
    return client


def _wait(
    event: Event,
    fatal: Event,
    cancellation: Event,
    timeout: float,
    state: dict[str, object],
    timeout_message: str,
) -> bool:
    deadline = monotonic() + timeout
    while not event.is_set():
        if fatal.is_set():
            return False
        if cancellation.is_set():
            state["error"] = "Проверка отменена"
            return False
        remaining = deadline - monotonic()
        if remaining <= 0:
            state["error"] = timeout_message
            return False
        event.wait(min(0.05, remaining))
    return True


def _probe_flow_once(
    target: TargetConfig,
    version: MQTTVersion,
    topic: str,
    payload: str,
    cancellation: Event,
) -> ACLFlowProbeResult:
    protocol_name = "5.0" if version == MQTTVersion.V5 else "3.1.1"
    subscribed = Event()
    published = Event()
    message_received = Event()
    fatal = Event()
    state: dict[str, object] = {
        "suback_codes": (),
        "puback_reason": None,
        "subscriber_connect": None,
        "publisher_connect": None,
        "message_received": False,
        "error": None,
    }
    subscriber = _make_client(target, version, "subscriber")
    publisher = _make_client(target, version, "publisher")
    started: list[mqtt.Client] = []

    def set_error(message: str) -> None:
        if state["error"] is None:
            state["error"] = message
        fatal.set()

    def on_subscriber_connect(client, userdata, flags, reason_code, properties):
        code = _reason_value(reason_code)
        state["subscriber_connect"] = code
        if code != 0:
            set_error(f"CONNACK подписчика: Reason Code {code}")
            return
        try:
            result, mid = client.subscribe(topic, qos=0)
            if result != mqtt.MQTT_ERR_SUCCESS:
                set_error(f"SUBSCRIBE не отправлен: код {result}")
        except Exception as exc:
            set_error(f"Ошибка SUBSCRIBE: {type(exc).__name__}: {exc}")

    def on_subscribe(client, userdata, mid, reason_code_list, properties):
        codes = tuple(_reason_value(code) for code in reason_code_list)
        state["suback_codes"] = codes
        if codes and all(code in {0, 1, 2} for code in codes):
            subscribed.set()
        else:
            set_error(f"Подписка отклонена: {codes}")

    def on_message(client, userdata, message):
        if message.topic == topic and message.payload.decode("utf-8") == payload:
            state["message_received"] = True
            message_received.set()

    def on_publisher_connect(client, userdata, flags, reason_code, properties):
        code = _reason_value(reason_code)
        state["publisher_connect"] = code
        if code != 0:
            set_error(f"CONNACK издателя: Reason Code {code}")
            return
        try:
            info = client.publish(topic, payload=payload, qos=1, retain=False)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                set_error(f"PUBLISH не отправлен: код {info.rc}")
        except Exception as exc:
            set_error(f"Ошибка PUBLISH: {type(exc).__name__}: {exc}")

    def on_publish(client, userdata, mid, reason_code, properties):
        state["puback_reason"] = _reason_value(reason_code)
        published.set()

    def on_subscriber_disconnect(client, userdata, disconnect_flags, reason_code, properties):
        if not message_received.is_set() and state["error"] is None:
            set_error(f"Подписчик отключён до получения сообщения (код {_reason_value(reason_code)})")

    def on_publisher_disconnect(client, userdata, disconnect_flags, reason_code, properties):
        if state["puback_reason"] is None and state["error"] is None:
            set_error(f"Издатель отключён до PUBACK (код {_reason_value(reason_code)})")

    subscriber.on_connect = on_subscriber_connect
    subscriber.on_subscribe = on_subscribe
    subscriber.on_message = on_message
    subscriber.on_disconnect = on_subscriber_disconnect
    publisher.on_connect = on_publisher_connect
    publisher.on_publish = on_publish
    publisher.on_disconnect = on_publisher_disconnect

    try:
        subscriber.connect(target.host, target.port, keepalive=max(1, round(target.timeout_seconds)))
        subscriber.loop_start()
        started.append(subscriber)
        _wait(
            subscribed,
            fatal,
            cancellation,
            target.timeout_seconds,
            state,
            f"SUBACK не получен за {target.timeout_seconds:g} с",
        )

        if subscribed.is_set():
            publisher.connect(target.host, target.port, keepalive=max(1, round(target.timeout_seconds)))
            publisher.loop_start()
            started.append(publisher)
            _wait(
                published,
                fatal,
                cancellation,
                target.timeout_seconds,
                state,
                f"PUBACK не получен за {target.timeout_seconds:g} с",
            )

        if state["puback_reason"] == 0:
            _wait(
                message_received,
                fatal,
                cancellation,
                target.timeout_seconds,
                state,
                f"Тестовое сообщение не получено за {target.timeout_seconds:g} с",
            )
    except Exception as exc:
        if state["error"] is None:
            state["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        for client in reversed(started):
            try:
                client.disconnect()
            except Exception:
                pass
            client.loop_stop()

    return ACLFlowProbeResult(
        protocol=protocol_name,
        topic=topic,
        suback_codes=state["suback_codes"],
        puback_reason=state["puback_reason"],
        subscriber_connect=state["subscriber_connect"],
        publisher_connect=state["publisher_connect"],
        message_received=state["message_received"],
        error=state["error"],
    )


def probe_acl_flow(
    target: TargetConfig,
    topic: str,
    payload: str,
    cancellation: Event,
) -> ACLFlowProbeResult:
    versions = (
        [MQTTVersion.V5, MQTTVersion.V3_1_1]
        if target.mqtt_version == MQTTVersion.AUTO
        else [target.mqtt_version]
    )
    result = ACLFlowProbeResult("unknown", topic, error="Версия MQTT не выбрана")
    for index, version in enumerate(versions):
        result = _probe_flow_once(target, version, topic, payload, cancellation)
        unsupported_protocol = {result.subscriber_connect, result.publisher_connect} & {1, 132}
        if not unsupported_protocol or index == len(versions) - 1:
            break
    return result


class ACLFlowCheck(SecurityCheck):
    check_id = "acl"
    title = "Фактический ACL двумя клиентами"
    category = "ACL"
    is_active = True

    def run(self, context: CheckContext) -> CheckResult:
        target = context.target
        if not target.allow_active_tests:
            return self._result(CheckStatus.SKIPPED, "Активные проверки не разрешены пользователем")
        if context.cancellation.is_set():
            return self._result(CheckStatus.SKIPPED, "Проверка отменена")

        topic = f"mqtt-analyzer/{uuid.uuid4().hex}/flow"
        payload = f"acl-probe-{uuid.uuid4().hex}"
        probe = probe_acl_flow(target, topic, payload, context.cancellation)
        evidence = self._evidence(probe)
        subscription_rejected = bool(probe.suback_codes) and any(code >= 128 for code in probe.suback_codes)
        publication_rejected = probe.puback_reason is not None and probe.puback_reason >= 128

        if probe.message_received:
            if target.username is None:
                return self._result(
                    CheckStatus.FAIL,
                    "Анонимные клиенты подтверждённо обменялись сообщением в изолированном топике",
                    evidence,
                    "Ограничить анонимные подписки и публикации; настроить отдельные ACL для клиентов.",
                    Severity.HIGH,
                    20,
                )
            return self._result(
                CheckStatus.WARNING,
                "Текущая учётная запись подтверждённо поддерживает обмен сообщениями между двумя клиентами",
                evidence,
                "Сопоставить разрешённые операции с политикой тестовой учётной записи.",
                Severity.LOW,
                0,
            )
        if subscription_rejected or publication_rejected:
            return self._result(
                CheckStatus.PASS,
                "ACL заблокировали хотя бы один этап тестового обмена",
                evidence,
                "Сохранять ограничения и отдельно проверять права каждой роли клиентов.",
            )
        if probe.subscriber_connect not in {None, 0} or probe.publisher_connect not in {None, 0}:
            return self._result(
                CheckStatus.SKIPPED,
                "Сквозная проверка не выполнена: подключение отклонено",
                evidence,
                "Указать разрешённую тестовую учётную запись.",
            )
        return self._result(
            CheckStatus.UNKNOWN,
            "Фактическая доставка тестового сообщения не подтверждена",
            evidence,
            "Проверить ACL, QoS, TLS и журнал брокера. Сообщение не покидало изолированный тестовый топик.",
        )

    @staticmethod
    def _evidence(probe: ACLFlowProbeResult) -> str:
        lines = [
            f"MQTT {probe.protocol}; два независимых клиента",
            f"Тестовый топик: {probe.topic}",
            "Полезная нагрузка: уникальный случайный маркер; retain=false",
        ]
        if probe.subscriber_connect is not None:
            lines.append(f"CONNACK подписчика: {probe.subscriber_connect}")
        if probe.suback_codes:
            lines.append(f"SUBACK: {', '.join(map(str, probe.suback_codes))}")
        if probe.publisher_connect is not None:
            lines.append(f"CONNACK издателя: {probe.publisher_connect}")
        if probe.puback_reason is not None:
            lines.append(f"PUBACK: {probe.puback_reason}")
        lines.append(f"Совпадающее сообщение получено: {'да' if probe.message_received else 'нет'}")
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
