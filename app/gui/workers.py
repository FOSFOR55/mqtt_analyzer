from __future__ import annotations

from PySide6.QtCore import QObject, Signal, Slot

from app.core.models import AnalysisReport, CheckResult, TargetConfig
from app.core.runner import AnalysisRunner
from app.core.scanner import NetworkScanner, ScanConfig, ScanReport


class AnalysisWorker(QObject):
    """Qt-адаптер: выполняет движок в отдельном QThread."""

    check_started = Signal(str, str)
    check_finished = Signal(object)
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, target: TargetConfig, selected_check_ids: list[str]) -> None:
        super().__init__()
        self._target = target
        self._runner = AnalysisRunner(selected_check_ids)

    @Slot()
    def run(self) -> None:
        try:
            report: AnalysisReport = self._runner.run(
                self._target,
                on_check_started=self.check_started.emit,
                on_check_finished=self.check_finished.emit,
            )
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.finished.emit(report)

    @Slot()
    def cancel(self) -> None:
        # threading.Event безопасно устанавливается из GUI-потока.
        self._runner.cancel()


class ScanWorker(QObject):
    """Выполняет обнаружение брокеров в отдельном QThread."""

    progress = Signal(int, int)
    broker_found = Signal(object)
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, config: ScanConfig) -> None:
        super().__init__()
        self._scanner = NetworkScanner()
        self._config = config

    @Slot()
    def run(self) -> None:
        try:
            report: ScanReport = self._scanner.scan(
                self._config,
                on_progress=self.progress.emit,
                on_broker_found=self.broker_found.emit,
            )
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.finished.emit(report)

    @Slot()
    def cancel(self) -> None:
        self._scanner.cancel()
