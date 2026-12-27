"""Проверки обнаружения MQTT-брокеров только на loopback и без внешних сетей."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.core.profiles import JsonProfileStore
from app.core.scanner import NetworkScanner, ScanConfig
from app.gui.main_window import MainWindow
from app.reporting.json_report import JsonHistoryStore
from tests.local_broker import LocalMQTTBroker


def check_config_validation() -> None:
    assert ScanConfig("127.0.0.1/32").hosts() == ["127.0.0.1"]
    assert len(ScanConfig("192.168.1.15/24").hosts()) == 254
    invalid = [
        ScanConfig("не-подсеть"),
        ScanConfig("::1/128"),
        ScanConfig("10.0.0.0/19"),
        ScanConfig("127.0.0.1/32", port=0),
        ScanConfig("127.0.0.1/32", timeout_seconds=0),
        ScanConfig("127.0.0.1/32", max_workers=129),
    ]
    for config in invalid:
        try:
            config.validate()
        except ValueError:
            continue
        raise AssertionError(f"Некорректная конфигурация принята: {config}")


def check_local_discovery() -> None:
    progress: list[tuple[int, int]] = []
    with LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        config = ScanConfig(
            "127.0.0.1/32",
            port=broker.port,
            timeout_seconds=1,
            max_workers=4,
        )
        report = NetworkScanner().scan(config, on_progress=lambda done, total: progress.append((done, total)))
    assert report.total_hosts == 1
    assert report.scanned_hosts == 1
    assert not report.cancelled
    assert len(report.brokers) == 1
    assert report.brokers[0].host == "127.0.0.1"
    assert report.brokers[0].port == broker.port
    assert report.brokers[0].reason_code == 0
    assert progress == [(1, 1)]
    assert broker.connection_usernames == [None]
    assert not broker.subscriptions
    assert not broker.published


def check_open_non_mqtt_port_is_not_broker() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    listener.settimeout(1)
    port = listener.getsockname()[1]

    def respond_not_mqtt() -> None:
        try:
            connection, _ = listener.accept()
            with connection:
                connection.recv(1024)
                connection.sendall(b"not-mqtt")
        except OSError:
            pass

    thread = threading.Thread(target=respond_not_mqtt, daemon=True)
    thread.start()
    try:
        report = NetworkScanner().scan(
            ScanConfig("127.0.0.1/32", port=port, timeout_seconds=1, max_workers=1)
        )
    finally:
        listener.close()
        thread.join(timeout=2)
    assert report.scanned_hosts == 1
    assert report.brokers == []


def check_cancellation_before_start() -> None:
    scanner = NetworkScanner()
    scanner.cancel()
    report = scanner.scan(ScanConfig("127.0.0.0/24", timeout_seconds=0.1))
    assert report.cancelled
    assert report.scanned_hosts == 0
    assert report.total_hosts == 254
    assert report.brokers == []
    assert report.finished_at is not None


def wait_for_worker(app: QApplication, window: MainWindow, timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while (window._running or window._worker_thread is not None) and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    assert not window._running
    assert window._worker_thread is None


def check_gui_discovery_and_analysis() -> None:
    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as directory, LocalMQTTBroker(reason_v5=0, reason_v311=0) as broker:
        store = JsonHistoryStore(directory)
        window = MainWindow(
            history_store=store,
            profile_store=JsonProfileStore(Path(directory) / "profiles.json"),
        )
        for check_id, checkbox in window._checkboxes.items():
            checkbox.setChecked(check_id == "auth")
        window.target_mode_input.setCurrentIndex(1)
        assert window.scan_options.isVisible() or not window.scan_options.isHidden()
        window.host_input.setText("127.0.0.1/32")
        window.port_input.setValue(broker.port)
        window.timeout_input.setValue(1)
        window.scan_workers_input.setValue(2)
        window.start_button.click()
        wait_for_worker(app, window)

        assert window._scan_report is not None
        assert len(window._scan_report.brokers) == 1
        assert window.discovery_list.count() == 1
        assert window.analyze_discovered_button.isEnabled()
        assert store.list_entries() == []

        window.analyze_discovered_button.click()
        wait_for_worker(app, window)
        assert window.target_mode_input.currentIndex() == 0
        assert window._current_report is not None
        assert window._current_report.target == "127.0.0.1"
        assert window._current_report.security_score == 60
        assert len(store.list_entries()) == 1
        window.close()


def check_gui_cancellation() -> None:
    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as directory:
        window = MainWindow(
            history_store=JsonHistoryStore(directory),
            profile_store=JsonProfileStore(Path(directory) / "profiles.json"),
        )
        window.target_mode_input.setCurrentIndex(1)
        window.host_input.setText("127.0.0.0/24")
        window.timeout_input.setValue(1)

        original_probe = NetworkScanner._probe_host

        def waiting_probe(scanner, config, host):
            if host.endswith(".1"):
                return original_probe(scanner, config, host)
            scanner.cancellation.wait(2)
            return None

        with patch.object(NetworkScanner, "_probe_host", waiting_probe):
            window.start_button.click()
            time.sleep(0.1)
            app.processEvents()
            window.cancel_button.click()
            wait_for_worker(app, window, timeout=4)
        assert window._scan_report is not None
        assert window._scan_report.cancelled
        assert window.status_badge.text() == "ОТМЕНЕНО"
        assert window.start_button.isEnabled()
        window.close()


def main() -> None:
    checks = [
        check_config_validation,
        check_local_discovery,
        check_open_non_mqtt_port_is_not_broker,
        check_cancellation_before_start,
        check_gui_discovery_and_analysis,
        check_gui_cancellation,
    ]
    for check in checks:
        check()
        print(f"OK: {check.__name__}")


if __name__ == "__main__":
    main()
