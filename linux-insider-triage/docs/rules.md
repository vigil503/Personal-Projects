# Detection Rules

`linux-insider-triage` evaluates parsed `LogEvent` records against a default rule set and filters results with `--min-severity` (`low` < `medium` < `high`).

## Severity & Filtering
- **low**: Informational or weak signals.
- **medium**: Worth reviewing in context (e.g., off-hours authentication).
- **high**: Strong indicators of privilege escalation or staging/exfiltration.

## Rules

### `INS-001` — Off-hours SSH login
- **Severity:** `medium`
- **Tags:** `auth`, `off-hours`
- **Trigger:** An `sshd` event with a parsed timestamp whose message contains `Accepted ` outside the `06:00`–`19:59` local-hour window (`hour < 6` or `hour >= 20`).
- **Common false positives:** On-call engineers, automated deployment runners, cross-timezone log ingestion where timestamps were not normalized.

### `INS-002` — Privilege escalation to root
- **Severity:** `high`
- **Tags:** `priv-esc`, `sudo`
- **Trigger:** A `sudo` event whose message contains `USER=root`.
- **Common false positives:** Routine administrative maintenance, configuration management jobs, break-glass tickets.

### `INS-003` — Suspicious archive or staging command
- **Severity:** `high`
- **Tags:** `collection`, `staging`
- **Trigger:** Event message matches `tar`, `zip`, `7z`, `scp`, `rsync`, `curl`, or `nc` (case-insensitive) alongside staging/exfiltration indicators such as `/tmp/`, `/dev/shm/`, `exfil`, `dump`, or `customers`.
- **Common false positives:** Backup scripts writing temporary archives, log rotation, customer-support debugging bundles.

## Adding a Custom Rule
1. Subclass `BaseRule` in `src/rules/base.py` and implement `evaluate(self, events: list[LogEvent]) -> list[Finding]`.
2. Register the rule in `default_rules()` inside `src/rules/__init__.py`.
3. Add a unit test under `tests/` covering both a positive and baseline case.