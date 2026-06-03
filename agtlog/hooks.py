from __future__ import annotations

import json
import sys
from datetime import datetime
from typing import Any

from .report import generate_report
from .risk import classify_command, command_hash, is_sensitive_path, path_hash, redact_command, redact_path
from .storage import AgtlogStore


WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
READ_TOOLS = {"Read", "Glob", "Grep", "LS", "NotebookRead"}


def read_hook_payload(stdin: Any = None) -> dict[str, Any] | None:
    stream = stdin or sys.stdin
    if getattr(stream, "isatty", lambda: True)():
        return None
    raw = stream.read().strip()
    if not raw:
        return None
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return {"raw_payload_parse_error": True}
    return payload if isinstance(payload, dict) else {"payload": payload}


def record_hook_payload(store: AgtlogStore, payload: dict[str, Any]) -> str:
    external_session_id = _string(payload.get("session_id") or payload.get("conversation_id"))
    timestamp = _timestamp(payload)
    session_id = store.resolve_session(external_session_id, timestamp)
    hook_event = _string(payload.get("hook_event_name") or payload.get("hook_event"))
    tool = _string(payload.get("tool_name") or payload.get("tool"))
    tool_input = _dict(payload.get("tool_input") or payload.get("input"))

    if payload.get("raw_payload_parse_error"):
        store.append_event(
            session_id,
            "hook_payload_parse_error",
            source="claude_hook",
            hook_event=hook_event,
            details={"message": "Claude Code hook payload was not valid JSON"},
            timestamp=timestamp,
        )
        return session_id

    if hook_event in {"Stop", "SessionEnd"}:
        store.append_event(
            session_id,
            "session_end",
            source="claude_hook",
            hook_event=hook_event,
            details={"message": "Claude Code session stopped"},
            timestamp=timestamp,
        )
        generate_report(store, session_id)
        return session_id
    if hook_event == "SessionStart":
        # create_session already writes a session_start event.
        generate_report(store, session_id)
        return session_id
    if hook_event == "InstructionsLoaded":
        store.append_event(
            session_id,
            "instructions_loaded",
            source="claude_hook",
            hook_event=hook_event,
            details={"message": "Claude instructions loaded"},
            timestamp=timestamp,
        )
        generate_report(store, session_id)
        return session_id
    if hook_event == "ConfigChange":
        store.append_event(
            session_id,
            "config_change",
            source="claude_hook",
            hook_event=hook_event,
            details={"message": "Claude configuration changed"},
            timestamp=timestamp,
        )
        generate_report(store, session_id)
        return session_id
    if hook_event == "FileChanged":
        file_name = _extract_path(tool_input)
        store.append_event(
            session_id,
            "file_changed",
            source="claude_hook",
            hook_event=hook_event,
            file_ref=_file_ref(file_name) if file_name else None,
            details={"message": "Claude file change event observed"},
            timestamp=timestamp,
        )
        generate_report(store, session_id)
        return session_id

    if tool == "Bash":
        _record_bash(store, session_id, hook_event, tool, _string(tool_input.get("command")), timestamp)
    elif tool in WRITE_TOOLS:
        _record_file_event(store, session_id, "file_modified", hook_event, tool, tool_input, timestamp)
    elif tool in READ_TOOLS:
        file_name = _extract_path(tool_input)
        event_type = "sensitive_file_reference" if file_name and is_sensitive_path(file_name) else "file_read"
        _record_file_event(store, session_id, event_type, hook_event, tool, tool_input, timestamp)
    else:
        store.append_event(
            session_id,
            "claude_hook",
            source="claude_hook",
            hook_event=hook_event,
            tool=tool,
            details={
                "message": "Claude Code hook observed",
                "external_session_id_present": external_session_id is not None,
            },
            timestamp=timestamp,
        )

    generate_report(store, session_id)
    return session_id


def _record_bash(
    store: AgtlogStore,
    session_id: str,
    hook_event: str | None,
    tool: str | None,
    command: str | None,
    timestamp: datetime | None,
) -> None:
    risks = classify_command(command or "")
    event = store.append_event(
        session_id,
        "bash_command_risk" if risks else "bash_command",
        source="claude_hook",
        hook_event=hook_event,
        tool=tool,
        severity_hint="high" if risks else None,
        risk_categories=risks,
        command={"redacted": redact_command(command or ""), "hash": command_hash(command or "")},
        timestamp=timestamp,
    )
    for risk in risks:
        store.append_finding(
            session_id,
            "high",
            risk,
            f"High-risk command observed: {risk}",
            "Claude Code attempted or executed a shell command matching a high-risk pattern.",
            [event["event_id"]],
            evidence={"command_hash": command_hash(command or ""), "raw_command_stored": False},
            recommendation="Review whether this command was expected before trusting any resulting changes.",
            timestamp=timestamp,
        )


def _record_file_event(
    store: AgtlogStore,
    session_id: str,
    event_type: str,
    hook_event: str | None,
    tool: str | None,
    tool_input: dict[str, Any],
    timestamp: datetime | None,
) -> None:
    file_name = _extract_path(tool_input)
    event = store.append_event(
        session_id,
        event_type,
        source="claude_hook",
        hook_event=hook_event,
        tool=tool,
        severity_hint="high" if event_type == "sensitive_file_reference" else None,
        risk_categories=["sensitive_context_exposure"] if event_type == "sensitive_file_reference" else [],
        file_ref=_file_ref(file_name) if file_name else None,
        details={"message": "Claude Code tool use observed"},
        timestamp=timestamp,
    )
    if event_type == "sensitive_file_reference" and file_name:
        store.append_finding(
            session_id,
            "high",
            "sensitive_file_reference",
            f"Claude Code referenced {redact_path(file_name)}",
            "Claude Code referenced a sensitive environment or credential file during the session.",
            [event["event_id"]],
            evidence={"file": redact_path(file_name), "secret_value_stored": False},
            recommendation="Check whether this file contains real secrets and rotate credentials if real values may have entered Claude context.",
            timestamp=timestamp,
        )


def _extract_path(tool_input: dict[str, Any]) -> str | None:
    for key in ("file_path", "path", "notebook_path"):
        value = _string(tool_input.get(key))
        if value:
            return value
    return None


def _file_ref(file_name: str) -> dict[str, object]:
    return {
        "path_redacted": redact_path(file_name),
        "path_hash": path_hash(file_name),
        "is_sensitive": is_sensitive_path(file_name),
    }


def _timestamp(payload: dict[str, Any]) -> datetime | None:
    value = _string(payload.get("timestamp"))
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _string(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None
