from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.reporting.json_report import HistoryEntry, JsonHistoryStore


class HistoryPage(QWidget):
    open_requested = Signal(str)
    compare_requested = Signal(str, str)

    def __init__(self, history_store: JsonHistoryStore, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._history_store = history_store
        self._all_entries: list[HistoryEntry] = []
        self._entries: list[HistoryEntry] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 26)
        layout.setSpacing(16)

        header = QHBoxLayout()
        titles = QVBoxLayout()
        title = QLabel("История анализов")
        title.setProperty("role", "pageTitle")
        subtitle = QLabel("Сохранённые отчёты и сравнение результатов")
        subtitle.setProperty("role", "subtitle")
        titles.addWidget(title)
        titles.addWidget(subtitle)
        header.addLayout(titles)
        header.addStretch()
        filter_label = QLabel("Брокер:")
        filter_label.setProperty("role", "fieldLabel")
        header.addWidget(filter_label)
        self.target_filter = QComboBox()
        self.target_filter.setMinimumWidth(220)
        self.target_filter.currentIndexChanged.connect(self._apply_filter)
        header.addWidget(self.target_filter)
        self.refresh_button = QPushButton("Обновить")
        self.refresh_button.clicked.connect(self.refresh)
        header.addWidget(self.refresh_button)
        layout.addLayout(header)

        actions = QHBoxLayout()
        self.open_button = QPushButton("Открыть")
        self.open_button.clicked.connect(self._open_selected)
        self.compare_button = QPushButton("Сравнить выбранные")
        self.compare_button.setObjectName("accentButton")
        self.compare_button.clicked.connect(self._compare_selected)
        self.delete_button = QPushButton("Удалить выбранные")
        self.delete_button.setObjectName("dangerButton")
        self.delete_button.clicked.connect(self._delete_selected)
        actions.addWidget(self.open_button)
        actions.addWidget(self.compare_button)
        actions.addWidget(self.delete_button)
        actions.addStretch()
        hint = QLabel("Выберите два отчёта, чтобы увидеть изменения.")
        hint.setProperty("role", "caption")
        actions.addWidget(hint)
        layout.addLayout(actions)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["Дата и время", "Брокер", "Оценка", "Проверок", "Крит.", "Выс.", "Сред."]
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for column in range(2, 7):
            self.table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemSelectionChanged.connect(self._update_actions)
        self.table.itemDoubleClicked.connect(self._open_item)
        layout.addWidget(self.table, 1)

        self.empty_label = QLabel()
        self.empty_label.setProperty("role", "subtitle")
        layout.addWidget(self.empty_label)
        self.refresh()

    def refresh(self) -> None:
        selected_target = self.target_filter.currentData()
        self._all_entries = self._history_store.list_entries()
        targets = sorted(
            {(entry.target, entry.port) for entry in self._all_entries},
            key=lambda target: (target[0].casefold(), target[1]),
        )
        self.target_filter.blockSignals(True)
        self.target_filter.clear()
        self.target_filter.addItem("Все брокеры", None)
        selected_index = 0
        for target, port in targets:
            self.target_filter.addItem(f"{target}:{port}", (target, port))
            if (target, port) == selected_target:
                selected_index = self.target_filter.count() - 1
        self.target_filter.setCurrentIndex(selected_index)
        self.target_filter.blockSignals(False)
        self._apply_filter()

    def _apply_filter(self) -> None:
        selected_target = self.target_filter.currentData()
        self._entries = [
            entry
            for entry in self._all_entries
            if selected_target is None or (entry.target, entry.port) == selected_target
        ]
        self.table.clearSelection()
        self.table.setRowCount(len(self._entries))
        for row, entry in enumerate(self._entries):
            values = [
                entry.started_at.strftime("%d.%m.%Y %H:%M:%S"),
                f"{entry.target}:{entry.port}",
                str(entry.security_score) if entry.security_score is not None else "N/A",
                str(entry.checks_total),
                str(entry.critical),
                str(entry.high),
                str(entry.medium),
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, entry.report_id)
                if column >= 2:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.table.setItem(row, column, item)
        self.table.resizeRowsToContents()
        if not self._all_entries:
            status = "Здесь появятся отчёты после завершения анализа."
        elif not self._entries:
            status = "Для этого брокера отчётов нет."
        elif selected_target is not None:
            status = f"Показано отчётов: {len(self._entries)} из {len(self._all_entries)}."
        else:
            status = f"Всего отчётов: {len(self._entries)}."
        self.empty_label.setText(status)
        self._update_actions()

    def _selected_entries(self) -> list[HistoryEntry]:
        rows = sorted(index.row() for index in self.table.selectionModel().selectedRows())
        return [self._entries[row] for row in rows]

    def _update_actions(self) -> None:
        selected_count = len(self.table.selectionModel().selectedRows())
        self.open_button.setEnabled(selected_count == 1)
        self.compare_button.setEnabled(selected_count == 2)
        self.delete_button.setEnabled(selected_count >= 1)

    def _open_selected(self) -> None:
        selected = self._selected_entries()
        if len(selected) == 1:
            self.open_requested.emit(selected[0].report_id)

    def _compare_selected(self) -> None:
        selected = self._selected_entries()
        if len(selected) != 2:
            QMessageBox.information(self, "Сравнение", "Выберите ровно два отчёта.")
            return
        old_entry, new_entry = sorted(selected, key=lambda entry: entry.started_at)
        self.compare_requested.emit(old_entry.report_id, new_entry.report_id)

    def _delete_selected(self) -> None:
        selected = self._selected_entries()
        if not selected:
            return
        message = (
            "Удалить выбранный отчёт?"
            if len(selected) == 1
            else f"Удалить выбранные отчёты? Выбрано: {len(selected)}."
        )
        answer = QMessageBox.question(
            self,
            "Удаление из истории",
            message + "\nЭто действие нельзя отменить.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        errors: list[str] = []
        for entry in selected:
            try:
                self._history_store.delete(entry.report_id)
            except OSError as exc:
                errors.append(f"{entry.target}:{entry.port}: {exc}")
        self.refresh()
        if errors:
            QMessageBox.warning(self, "Удаление из истории", "Не удалось удалить некоторые отчёты:\n" + "\n".join(errors))

    def _open_item(self, item: QTableWidgetItem) -> None:
        report_id = item.data(Qt.ItemDataRole.UserRole)
        if report_id:
            self.open_requested.emit(str(report_id))
