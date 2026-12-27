"""Создаёт представительный PDF из демонстрационного отчёта без сети."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.core.profiles import JsonProfileStore
from app.gui.main_window import MainWindow
from app.reporting.json_report import JsonHistoryStore
from app.reporting.pdf_report import export_pdf_report


def main() -> None:
    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as directory:
        window = MainWindow(
            demo_mode=True,
            history_store=JsonHistoryStore(Path(directory) / "history"),
            profile_store=JsonProfileStore(Path(directory) / "profiles.json"),
        )
        window.host_input.setText("broker.lab.local")
        window.active_tests_input.setChecked(True)
        window._checkboxes["credentials"].setChecked(True)
        window.start_button.click()
        while window._running:
            window._demo_timer.stop()
            window._advance_demo()
            app.processEvents()
        assert window._current_report is not None

        output = Path(__file__).resolve().parents[1] / "exports" / "demo_report.pdf"
        export_pdf_report(window._current_report, output)
        print(output)
        print(f"Проверок: {len(window._current_report.results)}")
        print(f"Размер: {output.stat().st_size} байт")
        window.close()


if __name__ == "__main__":
    main()
