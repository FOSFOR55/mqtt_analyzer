from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from threading import Event

from app.core.models import CheckResult, TargetConfig


@dataclass(frozen=True, slots=True)
class CheckContext:
    target: TargetConfig
    cancellation: Event


class SecurityCheck(ABC):
    """Контракт проверки, не зависящий от GUI и CLI."""

    check_id: str
    title: str
    category: str
    is_active: bool = False

    @abstractmethod
    def run(self, context: CheckContext) -> CheckResult:
        """Выполнить проверку и вернуть результат без побочных действий в UI."""
        raise NotImplementedError
