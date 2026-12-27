from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.reporting.compare import CHANGE_LABELS, ChangeType, ReportComparison
from app.reporting.comparison_report import (
    export_comparison_html,
    export_comparison_json,
    export_comparison_pdf,
)
from app.reporting.html_report import STATUS_LABELS

CHANGE_COLORS = {
    ChangeType.ADDED: "#60a5fa",
    ChangeType.REMOVED: "#8ea2bc",
    ChangeType.UNCHANGED: "#8ea2bc",
    ChangeType.RESOLVED: "#34d399",
    ChangeType.REGRESSION: "#fb7185",
    ChangeType.STATUS_CHANGED: "#fbbf24",
}


class ComparisonDialog(QDialog):
    def __init__(self, comparison: ReportComparison, parent=None) -> None:
        super().__init__(parent)
        self.comparison = comparison
        self.setWindowTitle("Сравнение отчётов — MQTT Security Analyzer")
        self.resize(1050, 680)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(14)
        title = QLabel("Сравнение результатов")
        title.setProperty("role", "pageTitle")
        layout.addWidget(title)

        old_report = comparison.old_report
        new_report = comparison.new_report
        targets = QLabel(
            f"Было: {old_report.target}:{old_report.port} • {old_report.started_at:%d.%m.%Y %H:%M:%S}\n"
            f"Стало: {new_report.target}:{new_report.port} • {new_report.started_at:%d.%m.%Y %H:%M:%S}"
        )
        targets.setProperty("role", "subtitle")
        layout.addWidget(targets)

        old_score = str(old_report.security_score) if old_report.security_score is not None else "N/A"
        new_score = str(new_report.security_score) if new_report.security_score is not None else "N/A"
        delta = comparison.score_delta
        delta_text = f"{delta:+d}" if delta is not None else "недоступно"
        self.score_label = QLabel(f"Оценка: {old_score} → {new_score}    Изменение: {delta_text}")
        self.score_label.setStyleSheet(
            f"font-size: 22px; font-weight: 700; color: {self._delta_color(delta)}; background: transparent;"
        )
        layout.addWidget(self.score_label)

        if comparison.different_targets:
            warning = QLabel(
                "Эти отчёты относятся к разным брокерам. Различия могут быть связаны с их настройками, "
                "а не с изменением защищённости одного сервера."
            )
            warning.setWordWrap(True)
            warning.setStyleSheet("color: #fbbf24; background: transparent;")
            layout.addWidget(warning)

        resolved = sum(change.change_type == ChangeType.RESOLVED for change in comparison.changes)
        regressions = sum(change.change_type == ChangeType.REGRESSION for change in comparison.changes)
        summary = QLabel(f"Проблем устранено: {resolved}    Новых проблем: {regressions}")
        summary.setProperty("role", "subtitle")
        layout.addWidget(summary)

        self.table = QTableWidget(len(comparison.changes), 4)
        self.table.setHorizontalHeaderLabels(["Проверка", "Было", "Стало", "Изменение"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column in range(1, 4):
            self.table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        for row, change in enumerate(comparison.changes):
            values = [
                change.title,
                self._status_label(change.old_status),
                self._status_label(change.new_status),
                CHANGE_LABELS[change.change_type],
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 3:
                    item.setForeground(QColor(CHANGE_COLORS[change.change_type]))
                self.table.setItem(row, column, item)
        self.table.resizeRowsToContents()
        layout.addWidget(self.table, 1)

        actions = QHBoxLayout()
        self.export_json_button = QPushButton("Экспорт JSON")
        self.export_json_button.clicked.connect(lambda: self._export("json"))
        self.export_html_button = QPushButton("Экспорт HTML")
        self.export_html_button.clicked.connect(lambda: self._export("html"))
        self.export_pdf_button = QPushButton("Экспорт PDF")
        self.export_pdf_button.clicked.connect(lambda: self._export("pdf"))
        actions.addWidget(self.export_json_button)
        actions.addWidget(self.export_html_button)
        actions.addWidget(self.export_pdf_button)
        actions.addStretch()
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.button(QDialogButtonBox.StandardButton.Close).setText("Закрыть")
        buttons.rejected.connect(self.reject)
        actions.addWidget(buttons)
        layout.addLayout(actions)

    def _export(self, report_format: str) -> None:
        old_started = self.comparison.old_report.started_at
        new_started = self.comparison.new_report.started_at
        filename = (
            f"mqtt_comparison_{old_started:%Y%m%d_%H%M%S}_to_"
            f"{new_started:%Y%m%d_%H%M%S}.{report_format}"
        )
        directory = Path(__file__).resolve().parents[2] / "exports"
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            QMessageBox.warning(self, "Экспорт", f"Не удалось создать каталог экспорта:\n{exc}")
            return
        formats = {
            "json": ("JSON-отчёты (*.json)", export_comparison_json),
            "html": ("HTML-отчёты (*.html)", export_comparison_html),
            "pdf": ("PDF-отчёты (*.pdf)", export_comparison_pdf),
        }
        file_filter, exporter = formats[report_format]
        selected, _ = QFileDialog.getSaveFileName(
            self,
            f"Экспорт сравнения в {report_format.upper()}",
            str(directory / filename),
            file_filter,
        )
        if not selected:
            return
        path = Path(selected)
        if not path.suffix:
            path = path.with_suffix(f".{report_format}")
        try:
            exporter(self.comparison, path)
        except OSError as exc:
            QMessageBox.warning(self, "Экспорт", f"Не удалось сохранить сравнение:\n{exc}")
            return
        QMessageBox.information(self, "Экспорт", f"Сравнение сохранено:\n{path}")

    @staticmethod
    def _status_label(status) -> str:
        return "—" if status is None else STATUS_LABELS.get(status.value, status.value)

    @staticmethod
    def _delta_color(delta: int | None) -> str:
        if delta is None or delta == 0:
            return "#8ea2bc"
        return "#34d399" if delta > 0 else "#fb7185"
