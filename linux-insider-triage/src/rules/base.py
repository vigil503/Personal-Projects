from abc import ABC, abstractmethod
from triage.models import Finding, LogEvent


class BaseRule(ABC):
    rule_id: str
    title: str
    severity: str = "medium"

    @abstractmethod
    def evaluate(self, events: list[LogEvent]) -> list[Finding]:
        """Evaluate parsed events and return triggered findings."""