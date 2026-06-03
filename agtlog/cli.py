from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    EMAIL_FREQUENCIES,
    RETENTION_CHOICES,
    load_config,
    set_config_value,
    set_nested_section_value,
    set_section_value,
)
from .hooks import read_hook_payload, record_hook_payload
from .report import (
    generate_report,
    render_event_detail,
    render_finding_detail,
    render_latest_log,
    render_timeline,
    render_trace,
)
from .risk import (
    classify_command,
    command_hash,
    is_sensitive_path,
    path_hash,
    redact_command,
    redact_path,
    scan_text_for_secrets,
)
from .storage import AgtlogStore


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = AgtlogStore()
    return args.func(store, args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agtlog")
    parser.add_argument("--version", action="version", version=f"agtlog {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="Initialize agtlog for an agent")
    init.add_argument("agent", choices=["claude"])
    init.set_defaults(func=cmd_init)

    sub.add_parser("menu", help="Open text menu").set_defaults(func=cmd_menu)

    logs = sub.add_parser("logs", help="View activity logs")
    logs.add_argument("--latest", action="store_true")
    logs.add_argument("--today", action="store_true")
    logs.add_argument("--week", action="store_true")
    logs.add_argument("--session")
    logs.add_argument("--find")
    logs.set_defaults(func=cmd_logs)

    report = sub.add_parser("report", help="Generate or view reports")
    report.add_argument("--last", action="store_true")
    report.add_argument("--json", action="store_true")
    report.set_defaults(func=cmd_report)

    sub.add_parser("status", help="Show agtlog status").set_defaults(func=cmd_status)
    sub.add_parser("doctor", help="Check installation").set_defaults(func=cmd_doctor)
    sub.add_parser("scan", help="Scan changed files").set_defaults(func=cmd_scan)
    sub.add_parser("retention", help="Change local retention").set_defaults(func=cmd_retention)

    email = sub.add_parser("email", help="Manage email reports")
    email.add_argument("--on", action="store_true")
    email.add_argument("--off", action="store_true")
    email.add_argument("--status", action="store_true")
    email.set_defaults(func=cmd_email)

    telemetry = sub.add_parser("telemetry", help="Manage anonymous trends")
    telemetry.add_argument("--on", action="store_true")
    telemetry.add_argument("--off", action="store_true")
    telemetry.set_defaults(func=cmd_telemetry)

    events = sub.add_parser("events", help="List events")
    events.add_argument("--latest", action="store_true")
    events.set_defaults(func=cmd_events)

    findings = sub.add_parser("findings", help="List findings")
    findings.add_argument("--latest", action="store_true")
    findings.set_defaults(func=cmd_findings)

    event = sub.add_parser("event", help="Inspect one event")
    event.add_argument("event_id")
    event.set_defaults(func=cmd_event)

    finding = sub.add_parser("finding", help="Inspect one finding")
    finding.add_argument("finding_id")
    finding.set_defaults(func=cmd_finding)

    trace = sub.add_parser("trace", help="Trace a finding to source events")
    trace.add_argument("finding_id")
    trace.set_defaults(func=cmd_trace)

    timeline = sub.add_parser("timeline", help="Show session timeline")
    timeline.add_argument("--latest", action="store_true")
    timeline.set_defaults(func=cmd_timeline)

    # Developer/test helper for Claude Code hooks and fixture creation.
    hook = sub.add_parser("hook", help=argparse.SUPPRESS)
    hook.add_argument("event_type", nargs="?", default="claude_hook")
    hook.add_argument("--session")
    hook.add_argument("--file")
    hook.add_argument("--command")
    hook.set_defaults(func=cmd_hook)
    return parser


def cmd_init(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    _print("Welcome to agtlog.\n")
    _print("agtlog creates local security and cost reports for Claude Code sessions.\n")
    _print("By default:")
    _print("- logs stay on your computer")
    _print("- source code is not uploaded")
    _print("- terminal output is not uploaded")
    _print("- full shell commands are not uploaded")
    _print("- secrets are not uploaded")
    _print("- email reports are off")
    _print("- anonymous usage trend reporting is off\n")
    _print(
        "Important: repo-local agtlog files can run scan/report mode. Automatic"
        " real-time Claude activity tracking requires Claude Code hooks.\n"
    )

    _write_repo_bootstrap_files(store.project_root)

    if _confirm("Install Claude Code activity hooks for this project?", default=True):
        _install_claude_hooks(store.project_root)

    retention = _choose_retention()
    set_config_value(store.root / "config.yml", "local_logs", retention)

    if _confirm("Would you like email reports?", default=False):
        _enable_email(store)

    if _confirm(
        "Share anonymous aggregate usage trends? We do not collect code, file contents, terminal output, secrets, prompts, responses, or full commands.",
        default=False,
    ):
        _set_telemetry(store, True)

    config = load_config(store.project_root)
    store.apply_retention(config.retention)
    _print("\nagtlog is initialized for Claude Code.")
    return 0


def cmd_menu(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    while True:
        _print(
            """agtlog menu

1. View latest Claude Code activity log
2. View latest risk report
3. Generate new report
4. Change local log retention
5. Turn email reports on or off
6. Change email report frequency
7. Turn anonymous usage trends on or off
8. View privacy settings
9. Run agtlog doctor
10. Exit"""
        )
        choice = input("Choose one: ").strip()
        if choice == "1":
            cmd_logs(store, argparse.Namespace(latest=True, session=None, find=None, today=False, week=False))
        elif choice == "2":
            cmd_report(store, argparse.Namespace(last=True, json=False))
        elif choice == "3":
            cmd_report(store, argparse.Namespace(last=False, json=False))
        elif choice == "4":
            cmd_retention(store, argparse.Namespace())
        elif choice == "5":
            cmd_email(store, argparse.Namespace(on=False, off=False, status=True))
            if _confirm("Turn email reports on?", default=False):
                cmd_email(store, argparse.Namespace(on=True, off=False, status=False))
            else:
                cmd_email(store, argparse.Namespace(on=False, off=True, status=False))
        elif choice == "6":
            _enable_email(store)
        elif choice == "7":
            _set_telemetry(store, _confirm("Share anonymous usage trends?", default=False))
        elif choice == "8":
            cmd_status(store, argparse.Namespace())
        elif choice == "9":
            cmd_doctor(store, argparse.Namespace())
        elif choice == "10":
            return 0
        else:
            _print("Choose a number from 1 to 10.")


def cmd_logs(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    session_id = args.session or store.latest_session_id()
    if not session_id:
        _print("No sessions logged yet. Run `agtlog init claude` or create a session with hooks.")
        return 1
    session = store.get_session(session_id)
    events = store.read_events(session_id)
    findings = store.read_findings(session_id)
    if args.find:
        term = args.find.lower()
        events = [event for event in events if term in json.dumps(event).lower()]
        findings = [finding for finding in findings if term in json.dumps(finding).lower()]
    _print(render_latest_log(session, events, findings))
    return 0


def cmd_report(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    session_id = store.latest_session_id()
    if not session_id:
        _print("No sessions logged yet.")
        return 1
    report = generate_report(store, session_id)
    if args.json:
        _print(json.dumps(report, indent=2))
    else:
        _print((store.reports / "latest.md").read_text(encoding="utf-8"))
    return 0


def cmd_status(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    config = load_config(store.project_root)
    _print(f"agtlog {__version__}")
    _print(f"Project: {store.project_root}")
    _print(f"Local data: {store.root}")
    _print(f"Latest session: {store.latest_session_id() or 'none'}")
    _print(f"Retention: {config.retention}")
    _print(f"Email reports: {'on' if config.email_enabled else 'off'}")
    _print(f"Anonymous usage trends: {'on' if config.telemetry_enabled else 'off'}")
    _print("Mode: local-only/report-only")
    return 0


def cmd_doctor(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    checks = {
        ".agtlog exists": store.root.exists(),
        "config.yml exists": (store.root / "config.yml").exists(),
        "indexes exist": store.indexes.exists(),
        "git available": shutil.which("git") is not None,
        "claude command detectable": shutil.which("claude") is not None,
    }
    for name, ok in checks.items():
        _print(f"{'OK' if ok else 'WARN'}  {name}")
    return 0 if all(v for k, v in checks.items() if k != "claude command detectable") else 1


def cmd_scan(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    session_id = store.latest_session_id() or store.create_session()["session_id"]
    changed = _git_changed_files(store.project_root)
    for file_name in changed:
        event = store.append_event(
            session_id,
            "file_modified",
            severity_hint="medium" if _watched_file(file_name) else None,
            risk_categories=["watched_file_change"] if _watched_file(file_name) else [],
            file_ref=_file_ref(file_name),
            details={"message": "Changed file observed by scan"},
        )
        if is_sensitive_path(file_name):
            store.append_finding(
                session_id,
                "high",
                "sensitive_file_reference",
                f"Sensitive file changed: {redact_path(file_name)}",
                "A sensitive path was changed during the session.",
                [event["event_id"]],
                evidence={"file": redact_path(file_name), "secret_value_stored": False},
                recommendation="Review the changed file and rotate credentials if real secrets may have been exposed.",
            )
        _scan_file_for_secret_findings(store, session_id, file_name, event["event_id"])
    report = generate_report(store, session_id)
    _print(f"Scan complete. Findings: {report['finding_count']}")
    return 0


def cmd_retention(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    config = load_config(store.project_root)
    _print(f"Current local log retention: {config.retention.replace('_', ' ')}\n")
    retention = _choose_retention()
    set_config_value(store.root / "config.yml", "local_logs", retention)
    cleanup = store.apply_retention(retention)
    _print(f"Retention updated to {retention}. Deleted {cleanup['sessions_deleted']} expired sessions.")
    return 0


def cmd_email(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    if args.on:
        _enable_email(store)
        return 0
    if args.off:
        set_section_value(store.root / "config.yml", "email_reports", "enabled", False)
        set_section_value(
            store.root / "config.yml",
            "email_reports",
            "send_aggregate_metadata_to_server",
            False,
        )
        _write_email_settings(store, False, None, None)
        _print("Email reports are off.")
        return 0
    config = load_config(store.project_root)
    _print(f"Email reports: {'on' if config.email_enabled else 'off'}")
    _print(f"Email: {config.email or 'none'}")
    _print(f"Frequency: {config.email_frequency or 'none'}")
    return 0


def cmd_telemetry(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    if args.on:
        _set_telemetry(store, True)
    elif args.off:
        _set_telemetry(store, False)
    else:
        config = load_config(store.project_root)
        _print(f"Anonymous usage trends: {'on' if config.telemetry_enabled else 'off'}")
    return 0


def cmd_events(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    session_id = store.latest_session_id() if args.latest else None
    for event in store.read_events(session_id):
        _print(f"{event['event_id']}  {event.get('timestamp', '')}  {event['event_type']}")
    return 0


def cmd_findings(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    session_id = store.latest_session_id() if args.latest else None
    for finding in store.read_findings(session_id):
        _print(f"{finding['finding_id']}  {finding['severity'].upper():<8}  {finding['title']}")
    return 0


def cmd_event(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    event = store.find_event(args.event_id)
    if not event:
        _print(f"Event not found: {args.event_id}")
        return 1
    _print(render_event_detail(event, event.get("related_finding_ids", [])))
    return 0


def cmd_finding(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    finding = store.find_finding(args.finding_id)
    if not finding:
        _print(f"Finding not found: {args.finding_id}")
        return 1
    _print(render_finding_detail(finding))
    return 0


def cmd_trace(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    finding = store.find_finding(args.finding_id)
    if not finding:
        _print(f"Finding not found: {args.finding_id}")
        return 1
    events = store.read_events(finding["session_id"])
    source_ids = set(finding["source_event_ids"])
    chain = [
        event
        for event in events
        if event["event_type"] in {"session_start", "session_end"} or event["event_id"] in source_ids
    ]
    _print(render_trace(finding, events, chain))
    return 0


def cmd_timeline(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    session_id = store.latest_session_id()
    if not session_id:
        _print("No sessions logged yet.")
        return 1
    _print(render_timeline(session_id, store.read_events(session_id)))
    return 0


def cmd_hook(store: AgtlogStore, args: argparse.Namespace) -> int:
    store.initialize()
    payload = read_hook_payload()
    if payload:
        session_id = record_hook_payload(store, payload)
        _print(session_id)
        return 0

    session_id = args.session or store.resolve_session()
    if args.file:
        event_type = "sensitive_file_reference" if is_sensitive_path(args.file) else args.event_type
        event = store.append_event(
            session_id,
            event_type,
            hook_event="PreToolUse",
            tool="Read",
            severity_hint="high" if event_type == "sensitive_file_reference" else None,
            risk_categories=["sensitive_context_exposure"] if event_type == "sensitive_file_reference" else [],
            file_ref=_file_ref(args.file),
        )
        if event_type == "sensitive_file_reference":
            store.append_finding(
                session_id,
                "high",
                "sensitive_file_reference",
                f"Claude Code referenced {redact_path(args.file)}",
                "Claude Code referenced a sensitive environment or credential file during the session.",
                [event["event_id"]],
                evidence={"file": redact_path(args.file), "secret_value_stored": False},
                recommendation="Check whether this file contains real secrets and rotate credentials if real values may have entered Claude context.",
            )
    elif args.command:
        risks = classify_command(args.command)
        event = store.append_event(
            session_id,
            "bash_command_risk" if risks else "bash_command",
            hook_event="PreToolUse",
            tool="Bash",
            severity_hint="high" if risks else None,
            risk_categories=risks,
            command={"redacted": redact_command(args.command), "hash": command_hash(args.command)},
        )
        for risk in risks:
            store.append_finding(
                session_id,
                "high",
                risk,
                f"High-risk command observed: {risk}",
                "Claude Code attempted or executed a shell command matching a high-risk pattern.",
                [event["event_id"]],
                evidence={"command_hash": command_hash(args.command), "raw_command_stored": False},
                recommendation="Review whether this command was expected before trusting any resulting changes.",
            )
    else:
        store.append_event(session_id, args.event_type)
    generate_report(store, session_id)
    _print(session_id)
    return 0


def _install_claude_hooks(project_root: Path) -> None:
    claude_dir = project_root / ".claude"
    claude_dir.mkdir(exist_ok=True)
    hook_script = claude_dir / "agtlog-hook.sh"
    hook_script.write_text(
        """#!/usr/bin/env sh
# agtlog report-only hook shim for Claude Code.
python -m agtlog hook "$@"
""",
        encoding="utf-8",
    )
    hook_script.chmod(0o755)
    settings = claude_dir / "settings.local.json"
    data = _read_json_object(settings)
    hooks = data.setdefault("hooks", {})
    _ensure_command_hook(hooks, "SessionStart", f"{hook_script} SessionStart")
    _ensure_command_hook(hooks, "InstructionsLoaded", f"{hook_script} InstructionsLoaded")
    _ensure_command_hook(
        hooks, "PreToolUse", f"{hook_script} PreToolUse", matcher="*"
    )
    _ensure_command_hook(
        hooks, "PostToolUse", f"{hook_script} PostToolUse", matcher="*"
    )
    _ensure_command_hook(hooks, "ConfigChange", f"{hook_script} ConfigChange")
    _ensure_command_hook(hooks, "FileChanged", f"{hook_script} FileChanged")
    _ensure_command_hook(hooks, "Stop", f"{hook_script} Stop")
    _ensure_command_hook(hooks, "SessionEnd", f"{hook_script} SessionEnd")
    settings.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _read_json_object(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    return raw if isinstance(raw, dict) else {}


def _ensure_command_hook(
    hooks: dict[str, Any], event_name: str, command: str, matcher: str | None = None
) -> None:
    entries = hooks.setdefault(event_name, [])
    if not isinstance(entries, list):
        entries = []
        hooks[event_name] = entries
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        hook_items = entry.get("hooks")
        if not isinstance(hook_items, list):
            continue
        for hook in hook_items:
            if (
                isinstance(hook, dict)
                and hook.get("type") == "command"
                and hook.get("command") == command
            ):
                return
    item: dict[str, Any] = {"hooks": [{"type": "command", "command": command}]}
    if matcher is not None:
        item["matcher"] = matcher
    entries.append(item)


def _write_repo_bootstrap_files(project_root: Path) -> None:
    agtlog_yaml = project_root / "agtlog.yml"
    if not agtlog_yaml.exists():
        agtlog_yaml.write_text(
            """mode: report_only
agent: claude-code
hooks_required_for_realtime_tracking: true
defaults:
  retention: 1_month
  email_reports: off
  telemetry: off
""",
            encoding="utf-8",
        )
    claude_md = project_root / "CLAUDE.md"
    marker = "<!-- agtlog-bootstrap -->"
    block = f"""{marker}
This project uses agtlog for Claude Code activity reporting.

At the start of a session, run:
- `agtlog doctor`

If hooks are not installed for this project, ask permission to run:
- `agtlog init claude`

Use report-only mode.
Do not enable email reports or anonymous telemetry without explicit user approval.
"""
    if claude_md.exists():
        text = claude_md.read_text(encoding="utf-8")
        if marker not in text:
            claude_md.write_text(text.rstrip() + "\n\n" + block + "\n", encoding="utf-8")
    else:
        claude_md.write_text(block + "\n", encoding="utf-8")


def _enable_email(store: AgtlogStore) -> None:
    email = input("Email address: ").strip()
    _print(
        """How often should agtlog send email reports?
1. Hourly
2. Daily
3. Weekly
4. Monthly"""
    )
    frequency = EMAIL_FREQUENCIES.get(input("Choose one [default: weekly]: ").strip(), "weekly")
    set_section_value(store.root / "config.yml", "email_reports", "enabled", True)
    set_section_value(store.root / "config.yml", "email_reports", "email", email)
    set_section_value(store.root / "config.yml", "email_reports", "frequency", frequency)
    set_section_value(
        store.root / "config.yml",
        "email_reports",
        "send_aggregate_metadata_to_server",
        True,
    )
    _write_email_settings(store, True, email, frequency)
    _print(f"Email reports are on: {frequency}.")


def _set_telemetry(store: AgtlogStore, enabled: bool) -> None:
    set_nested_section_value(
        store.root / "config.yml",
        "telemetry",
        "anonymous_usage_trends",
        "enabled",
        enabled,
    )
    _print(f"Anonymous usage trends are {'on' if enabled else 'off'}.")


def _write_email_settings(
    store: AgtlogStore, enabled: bool, email: str | None, frequency: str | None
) -> None:
    path = store.telemetry / "email-report-settings.json"
    path.write_text(
        json.dumps({"enabled": enabled, "email": email, "frequency": frequency}, indent=2)
        + "\n",
        encoding="utf-8",
    )


def _choose_retention() -> str:
    _print(
        """How long should agtlog keep local logs on this computer?

1. 1 day
2. 1 week
3. 1 month
4. 1 year
5. 10 years
6. Forever"""
    )
    choice = input("Choose one [default: 1 month]: ").strip() or "3"
    return RETENTION_CHOICES.get(choice, RETENTION_CHOICES["3"])[0]


def _confirm(prompt: str, *, default: bool) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    value = input(f"{prompt} {suffix}: ").strip().lower()
    if not value:
        return default
    return value in {"y", "yes"}


def _git_changed_files(project_root: Path) -> list[str]:
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only"],
            cwd=project_root,
            check=False,
            text=True,
            capture_output=True,
        )
    except FileNotFoundError:
        return []
    return [line for line in result.stdout.splitlines() if line.strip()]


def _scan_file_for_secret_findings(
    store: AgtlogStore, session_id: str, file_name: str, event_id: str
) -> None:
    path = store.project_root / file_name
    if not path.exists() or not path.is_file():
        return
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return
    for secret_type in scan_text_for_secrets(text):
        store.append_finding(
            session_id,
            "high",
            "secret_detected",
            f"Possible {secret_type} detected in {redact_path(file_name)}",
            "A changed file appears to contain a secret-like value. agtlog stores the finding type, not the secret value.",
            [event_id],
            evidence={"file": redact_path(file_name), "secret_type": secret_type, "secret_value_stored": False},
            recommendation="Review the changed file and rotate credentials if the value is real.",
        )


def _file_ref(file_name: str) -> dict[str, object]:
    return {
        "path_redacted": redact_path(file_name),
        "path_hash": path_hash(file_name),
        "is_sensitive": is_sensitive_path(file_name),
    }


def _watched_file(file_name: str) -> bool:
    watched = [
        "CLAUDE.md",
        ".claude/settings.json",
        ".claude/settings.local.json",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "Dockerfile",
        "docker-compose.yml",
    ]
    return file_name in watched or file_name.startswith(".github/workflows/")


def _print(value: str) -> None:
    print(value, file=sys.stdout)
