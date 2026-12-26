import argparse
from pathlib import Path
from reporters.summary import render_json, render_text
from rules import run_rules
from .models import LogEvent, TriageSummary
from .parser import parse_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="insider-triage",
        description="Triage Linux auth and system logs for insider-risk indicators.",
    )
    parser.add_argument(
        "logs",
        nargs="+",
        help="Path(s) to Linux log files (auth.log, secure, syslog, etc.)",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=2026,
        help="Fallback year for traditional syslog timestamps without a year",
    )
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="Minimum finding severity to report",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    all_events: list[LogEvent] = []
    files_processed = 0

    for log_path in args.logs:
        path = Path(log_path)
        if not path.exists():
            print(f"[WARN] File not found: {path}")
            continue
        events = parse_file(str(path), default_year=args.year)
        all_events.extend(events)
        files_processed += 1

    findings = run_rules(all_events, min_severity=args.min_severity)
    summary = TriageSummary(
        files_processed=files_processed,
        total_events=len(all_events),
        parsed_with_ts=sum(1 for e in all_events if e.timestamp is not None),
        findings=findings,
    )

    if args.format == "json":
        print(render_json(summary))
    else:
        print(render_text(summary))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())