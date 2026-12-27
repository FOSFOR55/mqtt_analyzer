"""Создаёт изображение макета без запуска длительного цикла событий."""

import os
from pathlib import Path
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.core.models import MQTTVersion, TargetConfig, Transport
from app.core.profiles import ConnectionProfile, JsonProfileStore
from app.gui.main_window import MainWindow
from app.reporting.json_report import JsonHistoryStore


def main() -> None:
    app = QApplication([])
    app.setStyle("Fusion")
    with tempfile.TemporaryDirectory() as directory:
        profile_store = JsonProfileStore(Path(directory) / "profiles.json")
        profile_store.save(
            ConnectionProfile.from_target(
                "Локальный Mosquitto",
                TargetConfig(host="127.0.0.1", mqtt_version=MQTTVersion.V5),
            )
        )
        profile_store.save(
            ConnectionProfile.from_target(
                "Тестовый MQTTS",
                TargetConfig(
                    host="broker.lab.local",
                    port=8883,
                    transport=Transport.TLS,
                    mqtt_version=MQTTVersion.V5,
                    username="auditor",
                ),
            )
        )
        window = MainWindow(
            demo_mode=True,
            history_store=JsonHistoryStore(Path(directory) / "history"),
            profile_store=profile_store,
        )
        window.show()
        window.profile_combo.setCurrentIndex(1)
        app.processEvents()

        window.start_button.click()
        while window._running:
            window._demo_timer.stop()
            window._advance_demo()
            app.processEvents()

        output = Path(__file__).resolve().parents[1] / "preview.png"
        if not window.grab().save(str(output)):
            raise RuntimeError("Не удалось сохранить изображение макета")
        print(output)
        print(f"Проверок в демонстрационном отчёте: {len(window._visible_results)}")
        print(f"Оценка: {window.score_label.text()}/100")
        print(f"Сохранённых профилей: {window.profile_combo.count() - 1}")
        assert window.left_content.width() <= window.left_scroll.viewport().width()
        assert window.config_card.height() >= window.config_card.minimumSizeHint().height()

        window._reset_analysis()
        window.target_mode_input.setCurrentIndex(1)
        window.host_input.setText("192.168.1.0/24")
        window.start_button.click()
        app.processEvents()
        scan_output = Path(__file__).resolve().parents[1] / "preview_scan.png"
        if not window.grab().save(str(scan_output)):
            raise RuntimeError("Не удалось сохранить изображение режима сканирования")
        print(scan_output)
        print(f"Найдено демонстрационных брокеров: {window.discovery_list.count()}")
        window.close()


if __name__ == "__main__":
    main()
