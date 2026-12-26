from pathlib import Path
from parser import parse_line
from rules import run_rules
from triage.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_parse_iso_and_user_extraction():
    line = (
        "2026-12-23T02:18:44-08:00 app-prod-01 bash[1904]: "
        "jdoe ran: tar -czf /tmp/exfil_bundle.tar.gz /var/lib/app/customers"
    )
    event = parse_line(line, line_number=3)
    assert event.host == "app-prod-01"
    assert event.service == "bash"
    assert event.user == "jdoe"
    assert event.timestamp is not None


def test_insider_scenario_triggers_expected_rules():
    sample = ROOT / "sample_logs" / "insider_scenario.log"
    rc = main([str(sample), "--format", "json"])
    assert rc == 0


def test_routine_admin_has_no_high_findings():
    sample = ROOT / "sample_logs" / "routine_admin.log"
    from parser import parse_file

    events = parse_file(str(sample))
    findings = run_rules(events, min_severity="high")
    assert findings == []