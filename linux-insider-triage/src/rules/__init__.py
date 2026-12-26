from dataclasses import dataclass
import re
from triage.models import Finding, LogEvent
from .base import BaseRule

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass
class OffHoursSshRule(BaseRule):
    rule_id: str = "INS-001"
    title: str = "Off-hours SSH login"
    severity: str = "medium"
    start_hour: int = 6
    end_hour: int = 20

    def evaluate(self, events: list[LogEvent]) -> list[Finding]:
        findings: list[Finding] = []
        for event in events:
            if event.service != "sshd" or event.timestamp is None:
                continue
            if "Accepted " not in event.message:
                continue
            hour = event.timestamp.hour
            if hour < self.start_hour or hour >= self.end_hour:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        event=event,
                        reason=f"SSH authentication occurred at local hour {hour:02d}:00",
                        tags=["auth", "off-hours"],
                    )
                )
        return findings


@dataclass
class RootEscalationRule(BaseRule):
    rule_id: str = "INS-002"
    title: str = "Privilege escalation to root"
    severity: str = "high"

    def evaluate(self, events: list[LogEvent]) -> list[Finding]:
        findings: list[Finding] = []
        for event in events:
            if event.service == "sudo" and "USER=root" in event.message:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        event=event,
                        reason="sudo session elevated privileges to root",
                        tags=["priv-esc", "sudo"],
                    )
                )
        return findings


@dataclass
class StagingArchiveRule(BaseRule):
    rule_id: str = "INS-003"
    title: str = "Suspicious archive or staging command"
    severity: str = "high"
    pattern: re.Pattern[str] = re.compile(
        r"\b(tar|zip|7z|scp|rsync|curl|nc)\b[^\n]*(/tmp/|/dev/shm/|exfil|dump|customers)",
        re.IGNORECASE,
    )

    def evaluate(self, events: list[LogEvent]) -> list[Finding]:
        findings: list[Finding] = []
        for event in events:
            if self.pattern.search(event.message):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        event=event,
                        reason="Command matches archive/staging/exfiltration indicator",
                        tags=["collection", "staging"],
                    )
                )
        return findings


def default_rules() -> list[BaseRule]:
    return [
        OffHoursSshRule(),
        RootEscalationRule(),
        StagingArchiveRule(),
    ]


def run_rules(
    events: list[LogEvent],
    rules: list[BaseRule] | None = None,
    min_severity: str = "low",
) -> list[Finding]:
    active_rules = rules if rules is not None else default_rules()
    threshold = SEVERITY_ORDER.get(min_severity.lower(), 1)
    findings: list[Finding] = []

    for rule in active_rules:
        for finding in rule.evaluate(events):
            if SEVERITY_ORDER.get(finding.severity.lower(), 1) >= threshold:
                findings.append(finding)

    findings.sort(key=lambda f: (f.event.line_number, f.rule_id))
    return findings