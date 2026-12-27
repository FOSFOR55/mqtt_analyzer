"""Сохраняет предпросмотр после реального анализа локального MQTT-ответчика."""

import os
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.core.profiles import JsonProfileStore
from app.gui.main_window import MainWindow
from app.reporting.json_report import JsonHistoryStore
from tests.local_broker import LocalMQTTBroker


def main() -> None:
    app = QApplication([])
    app.setStyle("Fusion")
    with tempfile.TemporaryDirectory() as directory, LocalMQTTBroker(
        reason_v5=0, reason_v311=0, suback_code=0, puback_code=0
    ) as broker:
        window = MainWindow(
            history_store=JsonHistoryStore(directory),
            profile_store=JsonProfileStore(Path(directory) / "profiles.json"),
        )
        window.show()
        window.active_tests_input.setChecked(True)
        for check_id, checkbox in window._checkboxes.items():
            checkbox.setChecked(check_id in {"auth", "publish", "acl"})
        window.host_input.setText("127.0.0.1")
        window.port_input.setValue(broker.port)
        window.start_button.click()

        deadline = time.monotonic() + 5
        while (window._running or window._worker_thread is not None) and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        app.processEvents()
        assert not window._running, "Реальный анализ не завершился за отведённое время"
        window.nav_results.click()
        app.processEvents()

        output = Path(__file__).resolve().parents[1] / "preview_real.png"
        if not window.grab().save(str(output)):
            raise RuntimeError("Не удалось сохранить изображение реального анализа")
        print(output)
        print(f"Проверок: {len(window._visible_results)}; оценка: {window.score_label.text()}/100")
        window.nav_history.click()
        app.processEvents()
        history_output = Path(__file__).resolve().parents[1] / "preview_history.png"
        if not window.grab().save(str(history_output)):
            raise RuntimeError("Не удалось сохранить изображение истории анализов")
        print(history_output)
        window.close()


if __name__ == "__main__":
    main()
