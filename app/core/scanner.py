from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import IPv4Network, ip_network
import socket
from threading import Event
from collections.abc import Callable
from uuid import uuid4

from app.core.checks.connection import probe_mqtt
from app.core.models import MQTTVersion, TargetConfig, Transport


MAX_SCAN_HOSTS = 4096


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Параметры обнаружения MQTT-брокеров без активных проверок безопасности."""

    network: str
    port: int = 1883
    transport: Transport = Transport.PLAINTEXT
    mqtt_version: MQTTVersion = MQTTVersion.AUTO
    timeout_seconds: float = 1.0
    max_workers: int = 32
    ca_file: str | None = None

    def validate(self) -> None:
        try:
            network = ip_network(self.network.strip(), strict=False)
        except ValueError as exc:
            raise ValueError("Укажите корректную IPv4-подсеть, например 192.168.1.0/24") from exc
        if not isinstance(network, IPv4Network):
            raise ValueError("Сканирование поддерживает только IPv4-подсети")
        if network.num_addresses > MAX_SCAN_HOSTS:
            raise ValueError(f"Слишком большой диапазон: разрешено не более {MAX_SCAN_HOSTS} адресов")
        if not 1 <= self.port <= 65535:
            raise ValueError("Порт должен находиться в диапазоне 1–65535")
        if self.timeout_seconds <= 0:
            raise ValueError("Таймаут должен быть больше нуля")
        if not 1 <= self.max_workers <= 128:
            raise ValueError("Число потоков сканирования должно находиться в диапазоне 1–128")

    def hosts(self) -> list[str]:
        self.validate()
        network = ip_network(self.network.strip(), strict=False)
        return [str(host) for host in network.hosts()]

    def to_target(self, host: str) -> TargetConfig:
        return TargetConfig(
            host=host,
            port=self.port,
            transport=self.transport,
            mqtt_version=self.mqtt_version,
            timeout_seconds=self.timeout_seconds,
            ca_file=self.ca_file,
            allow_active_tests=False,
        )


@dataclass(frozen=True, slots=True)
class DiscoveredBroker:
    host: str
    port: int
    protocol: str
    reason_code: int


@dataclass(slots=True)
class ScanReport:
    network: str
    port: int
    started_at: datetime
    total_hosts: int
    report_id: str = field(default_factory=lambda: uuid4().hex)
    finished_at: datetime | None = None
    scanned_hosts: int = 0
    brokers: list[DiscoveredBroker] = field(default_factory=list)
    cancelled: bool = False


ScanProgressCallback = Callable[[int, int], None]
BrokerFoundCallback = Callable[[DiscoveredBroker], None]


class NetworkScanner:
    """Параллельно ищет MQTT-брокеры и поддерживает отмену через Event."""

    def __init__(self) -> None:
        self.cancellation = Event()

    def cancel(self) -> None:
        self.cancellation.set()

    def scan(
        self,
        config: ScanConfig,
        on_progress: ScanProgressCallback | None = None,
        on_broker_found: BrokerFoundCallback | None = None,
    ) -> ScanReport:
        hosts = config.hosts()
        report = ScanReport(
            network=str(ip_network(config.network.strip(), strict=False)),
            port=config.port,
            started_at=datetime.now(),
            total_hosts=len(hosts),
            cancelled=self.cancellation.is_set(),
        )
        if report.cancelled:
            report.finished_at = datetime.now()
            return report

        executor = ThreadPoolExecutor(
            max_workers=config.max_workers,
            thread_name_prefix="mqtt-discovery",
        )
        futures: dict[Future[DiscoveredBroker | None], str] = {}
        try:
            for host in hosts:
                if self.cancellation.is_set():
                    break
                future = executor.submit(self._probe_host, config, host)
                futures[future] = host

            for future in as_completed(futures):
                if self.cancellation.is_set():
                    break
                broker = future.result()
                report.scanned_hosts += 1
                if broker is not None:
                    report.brokers.append(broker)
                    if on_broker_found is not None:
                        on_broker_found(broker)
                if on_progress is not None:
                    on_progress(report.scanned_hosts, report.total_hosts)
        except BaseException:
            self.cancellation.set()
            raise
        finally:
            executor.shutdown(wait=True, cancel_futures=True)

        report.cancelled = self.cancellation.is_set()
        report.brokers.sort(key=lambda broker: tuple(int(part) for part in broker.host.split(".")))
        report.finished_at = datetime.now()
        return report

    def _probe_host(self, config: ScanConfig, host: str) -> DiscoveredBroker | None:
        if self.cancellation.is_set():
            return None
        try:
            with socket.create_connection((host, config.port), timeout=config.timeout_seconds):
                pass
        except OSError:
            return None
        if self.cancellation.is_set():
            return None

        probe = probe_mqtt(config.to_target(host), self.cancellation)
        if not probe.connack_received or probe.reason_code is None:
            return None
        return DiscoveredBroker(
            host=host,
            port=config.port,
            protocol=probe.protocol,
            reason_code=probe.reason_code,
        )
