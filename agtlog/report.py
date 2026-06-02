from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from .storage import AgtlogStore


def generate_report(store: AgtlogStore, session_id: str) -> dict[str, Any]:
    session = store.get_session(session_id)
    events = store.read_events(session_id)
    findings = store.read_findings(session_id)
    severities = Counter(finding["severity"] for finding in findings)
    categories = Counter(finding["category"] for finding in findings)
    report = {
        "session_id": session_id,
        "agent": session.get("agent", "claude-code"),
        "generated_at": datetime.now().astimezone().isoformat(),
        "started_at": session.get("started_at"),
        "ended_at": session.get("ended_at"),
        "event_count": len(events),
        "finding_count": len(findings),
        "severity_counts": dict(severities),
        "category_counts": dict(categories),
        "estimated_tokens": session.get("estimated_tokens", 0),
        "estimated_cost_usd": session.get("estimated_cost_usd", 0.0),
        "events": events,
        "findings": findings,
        "privacy": {
            "source_code_uploaded": False,
            "file_contents_uploaded": False,
            "terminal_output_uploaded": False,
            "prompts_uploaded": False,
            "responses_uploaded": False,
            "secret_values_stored": False,
        },
    }
    paths = store.paths_for_session(session)
    paths.report_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    paths.report_md.write_text(render_markdown(report), encoding="utf-8")
    paths.timeline.write_text(render_timeline(session_id, events), encoding="utf-8")
    paths.summary.write_text(render_summary(report), encoding="utf-8")
    store.reports.mkdir(parents=True, exist_ok=True)
    (store.reports / "latest.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    (store.reports / "latest.md").write_text(render_markdown(report), encoding="utf-8")
    return report


def render_summary(report: dict[str, Any]) -> str:
    return "\n".join(
        [
            "Claude Code Activity Summary",
            f"Session: {report['session_id']}",
            f"Events: {report['event_count']}",
            f"Findings: {report['finding_count']}",
            f"Estimated tokens: {report['estimated_tokens']:,}",
            f"Estimated cost: ${report['estimated_cost_usd']:.2f}",
            "",
        ]
    )


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# agtlog Claude Code Report",
        "",
        f"Session: `{report['session_id']}`",
        f"Agent: `{report['agent']}`",
        f"Generated: `{report['generated_at']}`",
        f"Estimated tokens: `{report['estimated_tokens']:,}`",
        f"Estimated cost: `${report['estimated_cost_usd']:.2f}`",
        "",
        "## Activity",
        "",
        f"- Events observed: {report['event_count']}",
        f"- Findings generated: {report['finding_count']}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings recorded.")
    for finding in report["findings"]:
        lines.extend(
            [
                f"### Finding {finding['finding_id']}",
                "",
                f"Severity: **{finding['severity'].upper()}**",
                f"Category: `{finding['category']}`",
                "",
                finding["summary"],
                "",
                "Source events:",
                *[f"- `{event_id}`" for event_id in finding["source_event_ids"]],
                "",
                "Suggested review:",
                f"- {finding['recommendation']}",
                "",
            ]
        )
    lines.extend(
        [
            "## Privacy",
            "",
            "This report is generated locally. agtlog did not upload source code, file contents, terminal output, prompts, responses, secrets, or full commands.",
            "",
        ]
    )
    return "\n".join(lines)


def render_timeline(session_id: str, events: list[dict[str, Any]]) -> str:
    lines = ["Claude Code Session Timeline", f"Session: {session_id}", ""]
    for event in events:
        timestamp = datetime.fromisoformat(event["timestamp"]).strftime("%H:%M:%S")
        subject = _event_subject(event)
        severity = event.get("severity_hint") or ""
        lines.append(
            f"{timestamp}  {event['event_id']}  {event['event_type']:<28} {subject} {severity.upper()}".rstrip()
        )
    lines.append("")
    return "\n".join(lines)


def render_latest_log(
    session: dict[str, Any], events: list[dict[str, Any]], findings: list[dict[str, Any]]
) -> str:
    lines = [
        "Latest Claude Code Activity",
        "",
        f"Session: {session['session_id']}",
        "Project: current repo",
        "Claude Code version: detected_or_unknown",
        f"Estimated tokens: {session.get('estimated_tokens', 0):,}",
        f"Estimated cost: ${session.get('estimated_cost_usd', 0.0):.2f}",
        "",
        "Observed activity:",
        f"Files read or referenced: {_count_types(events, ['file_read', 'sensitive_file_reference', 'instructions_loaded'])}",
        f"Files modified: {_count_types(events, ['file_modified'])}",
        f"Shell commands observed: {_count_types(events, ['bash_command', 'bash_command_risk'])}",
        f"Sensitive file references: {_count_types(events, ['sensitive_file_reference'])}",
        f"Potential secrets detected: {_count_category(findings, 'secret_detected')}",
        "",
        "Events:",
    ]
    for event in events:
        timestamp = datetime.fromisoformat(event["timestamp"]).strftime("%H:%M:%S")
        lines.append(
            f"{event['event_id']}  {timestamp}  {event['event_type']:<28} {_event_subject(event)}".rstrip()
        )
    lines.extend(["", "Findings:"])
    if not findings:
        lines.append("No findings recorded.")
    for finding in findings:
        lines.append(
            f"{finding['finding_id']}  {finding['severity'].upper():<8}  {finding['title']}"
        )
    lines.append("")
    return "\n".join(lines)


def render_event_detail(event: dict[str, Any], related_findings: list[str]) -> str:
    file_ref = event.get("file_ref") or {}
    lines = [
        f"Event: {event['event_id']}",
        f"Session: {event['session_id']}",
        f"Time: {event['timestamp']}",
        f"Agent: {event['agent']}",
        f"Event type: {event['event_type']}",
        f"Severity: {(event.get('severity_hint') or 'none')}",
        "",
    ]
    if file_ref:
        lines.extend(
            [
                f"File: {file_ref.get('path_redacted')}",
                "Path display mode: relative/redacted",
                f"Raw file contents stored: {'yes' if event.get('raw_content_stored') else 'no'}",
                f"Secret values stored: {'yes' if event.get('secret_values_stored') else 'no'}",
                "",
            ]
        )
    lines.extend(
        [
            "Why this matters:",
            why_event_matters(event),
            "",
            "Related findings:",
            *(related_findings or ["None"]),
            "",
        ]
    )
    return "\n".join(lines)


def render_finding_detail(finding: dict[str, Any]) -> str:
    return "\n".join(
        [
            f"Finding: {finding['finding_id']}",
            f"Severity: {finding['severity']}",
            f"Category: {finding['category']}",
            "",
            "Summary:",
            finding["summary"],
            "",
            "Source events:",
            *finding["source_event_ids"],
            "",
            "Recommended review:",
            finding["recommendation"],
            "",
        ]
    )


def render_trace(
    finding: dict[str, Any], events: list[dict[str, Any]], chain: list[dict[str, Any]]
) -> str:
    files = sorted(
        {
            (event.get("file_ref") or {}).get("path_redacted")
            for event in events
            if (event.get("file_ref") or {}).get("path_redacted")
        }
    )
    lines = [
        f"Trace for Finding {finding['finding_id']}",
        "",
        "Finding:",
        f"{finding['severity'].upper()}: {finding['title']}",
        "",
        "Source event chain:",
    ]
    for idx, event in enumerate(chain, 1):
        lines.append(f"{idx}. {event['event_id']}  {event['event_type']:<28} {_event_subject(event)}")
    lines.extend(
        [
            "",
            "Files involved:",
            *(files or ["None"]),
            "",
            "No file contents stored.",
            "No secret values stored.",
            "",
            "Recommended action:",
            finding["recommendation"],
            "",
        ]
    )
    return "\n".join(lines)


def why_event_matters(event: dict[str, Any]) -> str:
    if event["event_type"] == "sensitive_file_reference":
        return "Sensitive environment or credential files may contain API keys, database URLs, tokens, or credentials."
    if event["event_type"] == "bash_command_risk":
        return "High-risk shell command patterns can install remote code, delete data, change permissions, or use elevated privileges."
    if event["event_type"] == "file_modified":
        return "File changes are part of the local audit trail and may explain later findings."
    return "This event is part of the local Claude Code activity timeline."


def _event_subject(event: dict[str, Any]) -> str:
    if event.get("file_ref"):
        return str(event["file_ref"].get("path_redacted") or "")
    if event.get("command"):
        return str(event["command"].get("redacted") or "")
    return str(event.get("details", {}).get("message") or "")


def _count_types(events: list[dict[str, Any]], types: list[str]) -> int:
    return sum(1 for event in events if event["event_type"] in types)


def _count_category(findings: list[dict[str, Any]], category: str) -> int:
    return sum(1 for finding in findings if finding["category"] == category)
