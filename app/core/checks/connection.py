from __future__ import annotations

import ssl
import uuid
from dataclasses import dataclass
from threading import Event
from time import monotonic

import paho.mqtt.client as mqtt

from app.core.models import MQTTVersion, TargetConfig, Transport


@dataclass(frozen=True, slots=True)
class MQTTProbeResult:
    protocol: str
    reason_code: int | None = None
    error: str | None = None

    @property
    def connack_received(self) -> bool:
        return self.reason_code is not None


def _reason_value(reason_code: object) -> int:
    value = getattr(reason_code, "value", reason_code)
    return int(value)


def _probe_once(
    target: TargetConfig,
    version: MQTTVersion,
    cancellation: Event,
    username: str | None,
    password: str | None,
) -> MQTTProbeResult:
    protocol = mqtt.MQTTv5 if version == MQTTVersion.V5 else mqtt.MQTTv311
    protocol_name = "5.0" if version == MQTTVersion.V5 else "3.1.1"
    done = Event()
    state: dict[str, object] = {"reason_code": None, "error": None}

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"mqtt-analyzer-{uuid.uuid4().hex[:16]}",
        protocol=protocol,
    )
    if username is not None:
        client.username_pw_set(username, password)

    if target.transport == Transport.TLS:
        context = ssl.create_default_context(cafile=target.ca_file)
        client.tls_set_context(context)

    def on_connect(client, userdata, flags, reason_code, properties):
        state["reason_code"] = _reason_value(reason_code)
        done.set()

    def on_disconnect(client, userdata, disconnect_flags, reason_code, properties):
        if state["reason_code"] is None:
            state["error"] = f"Соединение закрыто до CONNACK (код {_reason_value(reason_code)})"
            done.set()

    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    loop_started = False

    try:
        if cancellation.is_set():
            return MQTTProbeResult(protocol_name, error="Проверка отменена")

        client.connect(
            target.host,
            target.port,
            keepalive=max(1, round(target.timeout_seconds)),
        )
        client.loop_start()
        loop_started = True

        deadline = monotonic() + target.timeout_seconds
        while not done.is_set():
            if cancellation.is_set():
                state["error"] = "Проверка отменена"
                break
            remaining = deadline - monotonic()
            if remaining <= 0:
                state["error"] = f"CONNACK не получен за {target.timeout_seconds:g} с"
                break
            done.wait(min(0.05, remaining))

        return MQTTProbeResult(
            protocol=protocol_name,
            reason_code=state["reason_code"],
            error=state["error"],
        )
    except Exception as exc:
        return MQTTProbeResult(
            protocol=protocol_name,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if loop_started:
            try:
                client.disconnect()
            except Exception:
                pass
            client.loop_stop()


def probe_mqtt(
    target: TargetConfig,
    cancellation: Event,
    username: str | None = None,
    password: str | None = None,
) -> MQTTProbeResult:
    versions = (
        [MQTTVersion.V5, MQTTVersion.V3_1_1]
        if target.mqtt_version == MQTTVersion.AUTO
        else [target.mqtt_version]
    )
    result = MQTTProbeResult("unknown", error="Версия MQTT не выбрана")
    for index, version in enumerate(versions):
        result = _probe_once(target, version, cancellation, username, password)
        unsupported_protocol = result.reason_code in {1, 132}
        if not unsupported_protocol or index == len(versions) - 1:
            break
    return result
