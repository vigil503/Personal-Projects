from datetime import datetime
import re
from .models import LogEvent

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\s]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\s\[]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
USER_PATTERNS = [
    re.compile(r"\bfor (?:invalid user )?(?P<user>[a-zA-Z0-9_.-]+)\b"),
    re.compile(r"\buser=(?P<user>[a-zA-Z0-9_.-]+)\b"),
    re.compile(r"\bsudo:\s+(?P<user>[a-zA-Z0-9_.-]+)\s+:"),
    re.compile(r"^(?P<user>[a-zA-Z0-9_.-]+)\s+ran:\s+"),
]


def _extract_user(message: str) -> str | None:
    for pattern in USER_PATTERNS:
        match = pattern.search(message)
        if match:
            return match.group("user")
    return None


def parse_line(line: str, line_number: int, default_year: int = 2026) -> LogEvent:
    clean = line.rstrip("\r\n")

    if m := ISO_RE.match(clean):
        ts_str = m.group("ts").replace("Z", "+00:00")
        try:
            ts = datetime.fromisoformat(ts_str)
        except ValueError:
            ts = None
        msg = m.group("msg")
        return LogEvent(
            timestamp=ts,
            host=m.group("host"),
            service=m.group("proc"),
            user=_extract_user(msg),
            message=msg,
            raw_line=clean,
            line_number=line_number,
            extra={"pid": m.group("pid")},
        )

    if m := SYSLOG_RE.match(clean):
        ts_raw = f"{default_year} {m.group('mon')} {int(m.group('day')):02d} {m.group('time')}"
        try:
            ts = datetime.strptime(ts_raw, "%Y %b %d %H:%M:%S")
        except ValueError:
            ts = None
        msg = m.group("msg")
        return LogEvent(
            timestamp=ts,
            host=m.group("host"),
            service=m.group("proc"),
            user=_extract_user(msg),
            message=msg,
            raw_line=clean,
            line_number=line_number,
            extra={"pid": m.group("pid")},
        )

    return LogEvent(
        timestamp=None,
        host="unknown",
        service="raw",
        user=_extract_user(clean),
        message=clean,
        raw_line=clean,
        line_number=line_number,
    )


def parse_file(path: str, default_year: int = 2026) -> list[LogEvent]:
    events: list[LogEvent] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for idx, line in enumerate(handle, start=1):
            if line.strip():
                events.append(parse_line(line, idx, default_year=default_year))
    return events
