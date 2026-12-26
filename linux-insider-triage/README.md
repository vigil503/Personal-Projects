# linux-insider-triage

A lightweight Python CLI tool that parses Linux authentication and system logs (`auth.log`, `secure`, `syslog`) and flags insider-risk indicators such as off-hours SSH logins, privilege escalation to `root`, and suspicious archive/staging commands.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip pytest
pip install -e .
pytest -v
```

## Usage & Testing

### General
```bash
insider-triage sample_logs/insider_scenario.log
insider-triage sample_logs/insider_scenario.log --format json
insider-triage sample_logs/insider_scenario.log --min-severity high
insider-triage sample_logs/routine_admin.log --min-severity high
```

### Edge Cases
```bash
# Missing file warning (continues processing remaining logs)
insider-triage sample_logs/does_not_exist.log sample_logs/insider_scenario.log

# Fallback year for traditional syslog timestamps without a year
insider-triage --year 2026 sample_logs/routine_admin.log
```
#### Documentation
As for detection rules, severities, and false-positive notes: docs/rules.md