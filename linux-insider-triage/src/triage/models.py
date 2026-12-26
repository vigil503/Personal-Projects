from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class LogEvent:
    timestamp: datetime | None
    host: str
    service: str
    user: str | None
    message: str
    raw_line: str
    line_number: int
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str  # "low" | "medium" | "high"
    event: LogEvent
    reason: str
    tags: list[str] = field(default_factory=list)


@dataclass
class TriageSummary:
    files_processed: int
    total_events: int
    parsed_with_ts: int
    findings: list[Finding]