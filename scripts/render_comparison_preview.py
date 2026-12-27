"""Сохраняет изображение окна сравнения без сетевых операций."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.core.profiles import JsonProfileStore
from app.gui.comparison_dialog import ComparisonDialog
from app.gui.main_window import MainWindow
from app.reporting.compare import compare_reports
from app.reporting.json_report import JsonHistoryStore
from scripts.check_reporting import build_comparison_reports


def main() -> None:
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    old_report, new_report = build_comparison_reports()
    with tempfile.TemporaryDirectory() as directory:
        window = MainWindow(
            demo_mode=True,
            history_store=JsonHistoryStore(directory),
            profile_store=JsonProfileStore(Path(directory) / "profiles.json"),
        )
        dialog = ComparisonDialog(compare_reports(old_report, new_report), window)
        dialog.show()
        app.processEvents()

        output = Path(__file__).resolve().parents[1] / "preview_comparison.png"
        if not dialog.grab().save(str(output)):
            raise RuntimeError("Не удалось сохранить изображение окна сравнения")
        print(output)
        print(f"Размер: {dialog.width()} × {dialog.height()} px")
        print(f"Строк сравнения: {dialog.table.rowCount()}")
        dialog.close()
        window.close()


if __name__ == "__main__":
    main()
