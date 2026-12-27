"""Проверки хранилища профилей и его интеграции с GUI."""

from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QMessageBox

from app.core.models import MQTTVersion, TargetConfig, Transport
from app.core.profiles import ConnectionProfile, JsonProfileStore
from app.gui.main_window import MainWindow
from app.reporting.json_report import JsonHistoryStore


def make_target() -> TargetConfig:
    return TargetConfig(
        host="broker.local",
        port=8883,
        transport=Transport.TLS,
        mqtt_version=MQTTVersion.V5,
        timeout_seconds=7,
        username="auditor",
        password="test-password",
        ca_file=r"C:\certs\lab-ca.pem",
        tls_port=9443,
        allow_active_tests=True,
        credential_attempt_limit=6,
        credential_attempt_delay_seconds=0.75,
    )


def check_profile_store() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "profiles.json"
        store = JsonProfileStore(path)
        assert store.list_profiles() == []

        profile = ConnectionProfile.from_target("Лабораторный брокер", make_target())
        store.save(profile)
        raw = path.read_text(encoding="utf-8")
        assert "test-password" not in raw
        assert '"password"' not in raw
        assert "allow_active_tests" not in raw
        assert "credential_attempt" not in raw

        loaded = store.list_profiles()
        assert len(loaded) == 1
        restored = loaded[0].to_target()
        assert restored.host == "broker.local"
        assert restored.port == 8883
        assert restored.transport == Transport.TLS
        assert restored.mqtt_version == MQTTVersion.V5
        assert restored.timeout_seconds == 7
        assert restored.username == "auditor"
        assert restored.ca_file == r"C:\certs\lab-ca.pem"
        assert restored.tls_port == 9443
        assert restored.password is None
        assert not restored.allow_active_tests

        updated = ConnectionProfile.from_target(
            "Обновлённый профиль",
            replace(make_target(), host="mqtt.internal", port=1884),
            profile_id=profile.profile_id,
        )
        store.save(updated)
        assert [item.name for item in store.list_profiles()] == ["Обновлённый профиль"]
        duplicate = ConnectionProfile.from_target("обновлённый профиль", make_target())
        try:
            store.save(duplicate)
        except ValueError:
            pass
        else:
            raise AssertionError("Имена профилей должны быть уникальны без учёта регистра")
        assert not store.delete("missing")
        assert store.delete(profile.profile_id)
        assert store.list_profiles() == []

        path.write_text("{broken", encoding="utf-8")
        try:
            store.list_profiles()
        except ValueError:
            pass
        else:
            raise AssertionError("Повреждённый файл профилей должен давать понятную ошибку")


def check_profile_gui() -> None:
    QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as directory:
        profile_store = JsonProfileStore(Path(directory) / "profiles.json")
        window = MainWindow(
            demo_mode=True,
            history_store=JsonHistoryStore(Path(directory) / "history"),
            profile_store=profile_store,
        )
        assert window.profile_combo.count() == 1
        assert not window.delete_profile_button.isEnabled()

        target = make_target()
        window.host_input.setText(target.host)
        window.port_input.setValue(target.port)
        window.transport_input.setCurrentIndex(1)
        window.version_input.setCurrentIndex(2)
        window.timeout_input.setValue(7)
        window.tls_port_input.setValue(target.tls_port)
        window.username_input.setText("auditor")
        window.password_input.setText("test-password")
        window.ca_file_input.setText(target.ca_file or "")
        window.active_tests_input.setChecked(True)
        with patch(
            "app.gui.main_window.QInputDialog.getText",
            return_value=("Локальный TLS", True),
        ):
            window.save_profile_button.click()

        profiles = profile_store.list_profiles()
        assert len(profiles) == 1
        assert window.profile_combo.count() == 2
        assert window.profile_combo.currentData() == profiles[0].profile_id
        assert window.delete_profile_button.isEnabled()
        assert "test-password" not in profile_store.path.read_text(encoding="utf-8")

        window.host_input.setText("temporary.invalid")
        window.password_input.setText("must-be-cleared")
        window.active_tests_input.setChecked(True)
        window.profile_combo.setCurrentIndex(0)
        window.profile_combo.setCurrentIndex(1)
        assert window.host_input.text() == "broker.local"
        assert window.port_input.value() == 8883
        assert window.transport_input.currentIndex() == 1
        assert window.version_input.currentIndex() == 2
        assert window.timeout_input.value() == 7
        assert window.tls_port_input.value() == 9443
        assert window.username_input.text() == "auditor"
        assert window.ca_file_input.text() == r"C:\certs\lab-ca.pem"
        assert window.password_input.text() == ""
        assert not window.active_tests_input.isChecked()

        window.port_input.setValue(1884)
        window.password_input.setText("updated-secret")
        with patch(
            "app.gui.main_window.QInputDialog.getText",
            return_value=("Локальный TLS", True),
        ):
            window.save_profile_button.click()
        assert len(profile_store.list_profiles()) == 1
        assert profile_store.list_profiles()[0].port == 1884
        assert "updated-secret" not in profile_store.path.read_text(encoding="utf-8")

        with patch(
            "app.gui.main_window.QMessageBox.question",
            return_value=QMessageBox.StandardButton.No,
        ):
            window.delete_profile_button.click()
        assert len(profile_store.list_profiles()) == 1
        with patch(
            "app.gui.main_window.QMessageBox.question",
            return_value=QMessageBox.StandardButton.Yes,
        ):
            window.delete_profile_button.click()
        assert profile_store.list_profiles() == []
        assert window.profile_combo.count() == 1
        assert not window.delete_profile_button.isEnabled()
        window.close()


def main() -> None:
    for check in (check_profile_store, check_profile_gui):
        check()
        print(f"OK: {check.__name__}")


if __name__ == "__main__":
    main()
