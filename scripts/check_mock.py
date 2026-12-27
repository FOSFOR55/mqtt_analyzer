"""Быстрая проверка состояний интерактивного макета без сети."""

import os
from pathlib import Path
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from app.core.profiles import JsonProfileStore
from app.gui.main_window import MainWindow
from app.reporting.json_report import JsonHistoryStore


def drain_demo(window: MainWindow) -> None:
    while window._running:
        window._demo_timer.stop()
        window._advance_demo()


def main() -> None:
    app = QApplication([])
    temporary = tempfile.TemporaryDirectory()
    store = JsonHistoryStore(temporary.name)
    window = MainWindow(
        demo_mode=True,
        history_store=store,
        profile_store=JsonProfileStore(Path(temporary.name) / "profiles.json"),
    )

    assert len(window._selected_check_ids()) == 4
    window.active_tests_input.setChecked(True)
    assert len(window._selected_check_ids()) == 6
    assert not window.credential_limit_input.isEnabled()
    window._checkboxes["credentials"].setChecked(True)
    assert len(window._selected_check_ids()) == 7
    assert window.credential_limit_input.isEnabled()
    assert window.credential_delay_input.isEnabled()
    window.credential_limit_input.setValue(5)
    window.credential_delay_input.setValue(0.5)
    target = window._build_target_config()
    assert target.credential_attempt_limit == 5
    assert target.credential_attempt_delay_seconds == 0.5

    window.start_button.click()
    drain_demo(window)
    assert len(window._visible_results) == 7
    assert window.stage_list.count() == 7
    assert window.progress.value() == 100
    assert window.start_button.isEnabled()
    assert window._current_report is not None
    assert window.export_json_button.isEnabled()
    assert window.export_html_button.isEnabled()
    assert window.export_pdf_button.isEnabled()
    assert store.list_entries() == []

    window.nav_results.click()
    assert window.stack.currentWidget() is window.results_page
    assert window.results_table.rowCount() == 7
    assert window.evidence_text.toPlainText().strip()

    window._show_analysis_page()
    window._reset_analysis()
    assert window._current_report is None
    assert not window.export_json_button.isEnabled()
    assert not window.export_html_button.isEnabled()
    assert not window.export_pdf_button.isEnabled()
    window.active_tests_input.setChecked(False)
    window.start_button.click()
    window._demo_timer.stop()
    window._advance_demo()
    window.cancel_button.click()
    assert not window._running
    assert window.status_badge.text() == "ОТМЕНЕНО"
    assert window.start_button.isEnabled()
    assert window.stage_list.count() == 4
    assert store.list_entries() == []

    window.target_mode_input.setCurrentIndex(1)
    window.host_input.setText("127.0.0.0/30")
    window.start_button.click()
    assert window._scan_report is not None
    assert window._scan_report.total_hosts == 2
    assert window.discovery_list.count() == 2
    assert window.analyze_discovered_button.isEnabled()
    assert store.list_entries() == []
    window.analyze_discovered_button.click()
    drain_demo(window)
    assert window.target_mode_input.currentIndex() == 0
    assert window._current_report is not None
    assert window._current_report.target == "127.0.0.1"
    assert store.list_entries() == []
    window.close()
    temporary.cleanup()

    print("OK: проверки, результаты, навигация, экспорт, сканирование и отмена")


if __name__ == "__main__":
    main()
