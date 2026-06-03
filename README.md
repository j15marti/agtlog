# agtlog

agtlog creates a local security and cost report for Claude Code sessions.

It records what Claude Code read, changed, and executed inside your project,
estimates token cost, and reports possible sensitive context exposure such as
API keys, `.env` files, private keys, and production configs.

The first version supports Claude Code only. Logs stay on your computer by
default.

## Quick Start

```bash
python -m agtlog init claude
python -m agtlog menu
python -m agtlog logs --latest
python -m agtlog report
```

When packaged, the same commands are available as `agtlog`.

## Scan Mode vs Real-Time Tracking

Putting agtlog code/config in a repository enables scan-and-report commands, for
example:

```bash
python -m agtlog scan
python -m agtlog report
```

Automatic real-time Claude Code activity tracking requires Claude Code hooks.
Run `agtlog init claude` to install report-only hooks in
`.claude/settings.local.json`.

## Privacy Defaults

By default:

- Logs and reports stay on your computer.
- Source code is not uploaded.
- Terminal output is not uploaded.
- Full shell commands are not uploaded.
- File contents are not uploaded.
- Secret values are not stored.
- Email reports are off.
- Anonymous usage trend reporting is off.

Optional email reports and anonymous usage trends use aggregate metadata only.

## Traceability Model

agtlog uses three levels of stable local identifiers:

- Session ID: `AGT-S-YYYYMMDD-HHMMSS-shortuuid`
- Event ID: `AGT-E-YYYYMMDD-000001`
- Finding ID: `AGT-F-YYYYMMDD-000001`

Every finding points back to one or more source events. For example:

```text
Finding AGT-F-20260602-000001 was caused by Event AGT-E-20260602-000006:
Claude Code referenced .env.local during session AGT-S-20260602-101422-a8f3.
```

Useful lookup commands:

```bash
python -m agtlog events --latest
python -m agtlog findings --latest
python -m agtlog event AGT-E-20260602-000006
python -m agtlog finding AGT-F-20260602-000001
python -m agtlog trace AGT-F-20260602-000001
python -m agtlog timeline --latest
```

## Local Data Layout

agtlog writes a structured `.agtlog` folder:

```text
.agtlog/
  config.yml
  sessions/YYYY/MM/DD/AGT-S-.../
    session.json
    events.jsonl
    findings.jsonl
    report.md
    report.json
    timeline.txt
    summary.txt
    snapshots/
    scans/
    redacted/
  indexes/
    latest-session.txt
    sessions.jsonl
    events.index.jsonl
    findings.index.jsonl
  reports/
    latest.md
    latest.json
  retention/
  telemetry/
```

Retention deletes whole expired session folders and updates local indexes.

## Current MVP Scope

Implemented in this scaffold:

- `init claude`, `menu`, `logs --latest`, `report`, `status`, `doctor`, `scan`
- `events`, `findings`, `event`, `finding`, `trace`, and `timeline`
- Local `.agtlog` storage with sessions, events, findings, reports, indexes
- Stable local IDs for sessions, events, findings, and retention cleanup
- Sensitive path detection, secret-like pattern detection, and high-risk command categorization
- Retention, email opt-in settings, and anonymous telemetry opt-in settings
- Claude Code hook payload ingestion for common read, write, edit, shell, search, and stop events

Still to expand:

- Broader fixture coverage against real Claude Code hook payload variants.
- Token and cost estimation from available local Claude Code metadata.
- Email report delivery and anonymous aggregate upload endpoints.
