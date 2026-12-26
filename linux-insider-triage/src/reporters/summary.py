from collections import Counter
import json
from triage.models import TriageSummary


def render_text(summary: TriageSummary) -> str:
    lines = [
        f"Files processed: {summary.files_processed}",
        f"Events parsed:   {summary.total_events} ({summary.parsed_with_ts} with timestamps)",
        f"Findings:        {len(summary.findings)}",
    ]

    if summary.findings:
        counts = Counter(f.severity for f in summary.findings)
        breakdown = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        lines.append(f"By severity:     {breakdown}")
        lines.append("")
        for f in summary.findings:
            ts = f.event.timestamp.isoformat() if f.event.timestamp else "no-ts"
            user = f.event.user or "unknown"
            lines.append(
                f"[{f.severity.upper()}] {f.rule_id} {f.title} | "
                f"{f.event.host}:{f.event.line_number} | user={user} | {ts}"
            )
            lines.append(f"  Reason: {f.reason}")

    return "\n".join(lines)


def render_json(summary: TriageSummary) -> str:
    payload = {
        "files_processed": summary.files_processed,
        "total_events": summary.total_events,
        "parsed_with_ts": summary.parsed_with_ts,
        "findings_count": len(summary.findings),
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "reason": f.reason,
                "tags": f.tags,
                "host": f.event.host,
                "service": f.event.service,
                "user": f.event.user,
                "line_number": f.event.line_number,
                "timestamp": f.event.timestamp.isoformat() if f.event.timestamp else None,
            }
            for f in summary.findings
        ],
    }
    return json.dumps(payload, indent=2)