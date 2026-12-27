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
class SubscriptionProbeResult:
    protocol: str
    topic: str
    suback_codes: tuple[int, ...] = ()
    connect_reason: int | None = None
    error: str | None = None

    @property
    def granted(self) -> bool:
        return bool(self.suback_codes) and all(code in {0, 1, 2} for code in self.suback_codes)

    @property
    def rejected(self) -> bool:
        return bool(self.suback_codes) and any(code >= 128 for code in self.suback_codes)


def _reason_value(reason_code: object) -> int:
    value = getattr(reason_code, "value", reason_code)
    return int(value)


def _probe_once(
    target: TargetConfig,
    version: MQTTVersion,
    topic: str,
    cancellation: Event,
) -> SubscriptionProbeResult:
    protocol = mqtt.MQTTv5 if version == MQTTVersion.V5 else mqtt.MQTTv311
    protocol_name = "5.0" if version == MQTTVersion.V5 else "3.1.1"
    done = Event()
    state: dict[str, object] = {
        "suback_codes": (),
        "connect_reason": None,
        "error": None,
    }
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"mqtt-analyzer-sub-{uuid.uuid4().hex[:12]}",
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
            result, mid = client.subscribe(topic, qos=0)
            if result != mqtt.MQTT_ERR_SUCCESS:
                state["error"] = f"SUBSCRIBE не отправлен: код ошибки {result}"
                done.set()
        except Exception as exc:
            state["error"] = f"Ошибка SUBSCRIBE: {type(exc).__name__}: {exc}"
            done.set()

    def on_subscribe(client, userdata, mid, reason_code_list, properties):
        state["suback_codes"] = tuple(_reason_value(code) for code in reason_code_list)
        done.set()

    def on_disconnect(client, userdata, disconnect_flags, reason_code, properties):
        if not state["suback_codes"] and state["error"] is None:
            state["error"] = f"Соединение закрыто до SUBACK (код {_reason_value(reason_code)})"
            done.set()

    client.on_connect = on_connect
    client.on_subscribe = on_subscribe
    client.on_disconnect = on_disconnect
    loop_started = False

    try:
        if cancellation.is_set():
            return SubscriptionProbeResult(protocol_name, topic, error="Проверка отменена")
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
                state["error"] = f"SUBACK не получен за {target.timeout_seconds:g} с"
                break
            done.wait(min(0.05, remaining))

        return SubscriptionProbeResult(
            protocol=protocol_name,
            topic=topic,
            suback_codes=state["suback_codes"],
            connect_reason=state["connect_reason"],
            error=state["error"],
        )
    except Exception as exc:
        return SubscriptionProbeResult(
            protocol_name,
            topic,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if loop_started:
            try:
                client.disconnect()
            except Exception:
                pass
            client.loop_stop()


def probe_subscription(target: TargetConfig, topic: str, cancellation: Event) -> SubscriptionProbeResult:
    versions = (
        [MQTTVersion.V5, MQTTVersion.V3_1_1]
        if target.mqtt_version == MQTTVersion.AUTO
        else [target.mqtt_version]
    )
    result = SubscriptionProbeResult("unknown", topic, error="Версия MQTT не выбрана")
    for index, version in enumerate(versions):
        result = _probe_once(target, version, topic, cancellation)
        unsupported_protocol = result.connect_reason in {1, 132}
        if not unsupported_protocol or index == len(versions) - 1:
            break
    return result


class SubscriptionCheck(SecurityCheck):
    category = "ACL"

    def __init__(
        self,
        check_id: str,
        title: str,
        topic: str,
        severity: Severity,
        score_penalty: int,
        recommendation: str,
    ) -> None:
        self.check_id = check_id
        self.title = title
        self.topic = topic
        self.severity = severity
        self.score_penalty = score_penalty
        self.recommendation = recommendation

    def run(self, context: CheckContext) -> CheckResult:
        if context.cancellation.is_set():
            return self._result(CheckStatus.SKIPPED, "Проверка отменена")
        probe = probe_subscription(context.target, self.topic, context.cancellation)
        evidence = self._evidence(probe)

        if probe.granted:
            return self._result(
                CheckStatus.WARNING,
                f"Брокер принял подписку на {self.topic}; доступ к сообщениям этим не подтверждён",
                evidence,
                self.recommendation,
                self.severity,
                self.score_penalty,
            )
        if probe.rejected:
            return self._result(
                CheckStatus.PASS,
                f"Брокер отклонил подписку на {self.topic}",
                evidence,
                "Сохранять ограничительные ACL и периодически проверять их отдельными учётными записями.",
            )
        if probe.connect_reason not in {None, 0}:
            return self._result(
                CheckStatus.SKIPPED,
                "Подписка не проверена: подключение без действующих учётных данных отклонено",
                evidence,
                "Для проверки ACL указать разрешённую тестовую учётную запись.",
            )
        return self._result(
            CheckStatus.UNKNOWN,
            f"Не удалось определить доступность подписки на {self.topic}",
            evidence,
            "Проверить учётные данные, версию MQTT, TLS и настройки брокера.",
        )

    @staticmethod
    def _evidence(probe: SubscriptionProbeResult) -> str:
        lines = [f"MQTT {probe.protocol}; фильтр: {probe.topic}"]
        if probe.connect_reason is not None:
            lines.append(f"CONNACK Reason Code: {probe.connect_reason}")
        if probe.suback_codes:
            lines.append(f"SUBACK Reason Codes: {', '.join(map(str, probe.suback_codes))}")
            if probe.granted:
                lines.append("Положительный SUBACK подтверждает принятие фильтра, но не фактическую доставку сообщений.")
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
            category="ACL",
            status=status,
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            severity=severity,
            score_penalty=score_penalty,
        )


class WildcardSubscriptionCheck(SubscriptionCheck):
    def __init__(self) -> None:
        super().__init__(
            check_id="wildcard",
            title="Подписка на #",
            topic="#",
            severity=Severity.MEDIUM,
            score_penalty=5,
            recommendation="Проверить фактическую доставку двухклиентской ACL-проверкой; при необходимости запретить глобальные подписки средствами брокера.",
        )


class SystemTopicSubscriptionCheck(SubscriptionCheck):
    def __init__(self) -> None:
        super().__init__(
            check_id="system",
            title="Доступ к $SYS/#",
            topic="$SYS/#",
            severity=Severity.MEDIUM,
            score_penalty=10,
            recommendation="Ограничить $SYS/# для обычных клиентов и отдельно проверить фактическую доставку сообщений.",
        )
