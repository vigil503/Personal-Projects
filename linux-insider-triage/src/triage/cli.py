import argparse
from pathlib import Path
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    total_events = 0
    parsed_with_ts = 0

    for log_path in args.logs:
        path = Path(log_path)
        if not path.exists():
            print(f"[WARN] File not found: {path}")
            continue
        events = parse_file(str(path), default_year=args.year)
        total_events += len(events)
        parsed_with_ts += sum(1 for e in events if e.timestamp is not None)
        print(f"[OK] {path}: {len(events)} lines parsed")

    print(f"Summary: {parsed_with_ts}/{total_events} events have parsed timestamps.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
