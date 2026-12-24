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
