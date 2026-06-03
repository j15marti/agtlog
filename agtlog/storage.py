from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .config import write_default_config
from .ids import cleanup_id, event_id, finding_id, session_id


AGENT = "claude-code"


@dataclass(frozen=True)
class SessionPaths:
    root: Path
    session: Path
    events: Path
    findings: Path
    report_md: Path
    report_json: Path
    timeline: Path
    summary: Path


class AgtlogStore:
    def __init__(self, project_root: Path | None = None) -> None:
        self.project_root = (project_root or Path.cwd()).resolve()
        self.root = self.project_root / ".agtlog"
        self.indexes = self.root / "indexes"
        self.reports = self.root / "reports"
        self.retention = self.root / "retention"
        self.telemetry = self.root / "telemetry"

    def initialize(self) -> None:
        for path in [
            self.root,
            self.indexes,
            self.reports,
            self.reports / "daily",
            self.reports / "weekly",
            self.reports / "monthly",
            self.retention,
            self.telemetry,
        ]:
            path.mkdir(parents=True, exist_ok=True)

        config = self.root / "config.yml"
        if not config.exists():
            write_default_config(config)

        readme = self.root / "README.md"
        if not readme.exists():
            readme.write_text(_local_readme(), encoding="utf-8")

        for name in [
            "sessions.jsonl",
            "claude-sessions.jsonl",
            "events.index.jsonl",
            "findings.index.jsonl",
        ]:
            (self.indexes / name).touch(exist_ok=True)
        (self.retention / "cleanup-log.jsonl").touch(exist_ok=True)
        (self.telemetry / "pending-upload.jsonl").touch(exist_ok=True)
        (self.telemetry / "upload-log.jsonl").touch(exist_ok=True)
        (self.telemetry / "email-report-settings.json").write_text(
            json.dumps({"enabled": False, "email": None, "frequency": None}, indent=2)
            + "\n",
            encoding="utf-8",
        )

    def create_session(self, started_at: datetime | None = None) -> dict[str, Any]:
        self.initialize()
        now = started_at or datetime.now().astimezone()
        sid = session_id(now)
        path = self.session_dir_for(sid, now)
        for child in [
            path,
            path / "snapshots",
            path / "scans",
            path / "redacted",
        ]:
            child.mkdir(parents=True, exist_ok=True)
        record = {
            "session_id": sid,
            "agent": AGENT,
            "started_at": now.isoformat(),
            "ended_at": None,
            "project_path_hash": "local-only",
            "event_count": 0,
            "finding_count": 0,
            "estimated_tokens": 0,
            "estimated_cost_usd": 0.0,
            "path": str(path.relative_to(self.root)),
        }
        self._paths_for(path).session.write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )
        self._append_jsonl(self.indexes / "sessions.jsonl", record)
        (self.indexes / "latest-session.txt").write_text(sid + "\n", encoding="utf-8")
        self.append_event(
            sid,
            "session_start",
            source="agtlog",
            timestamp=now,
            details={"message": "Claude Code session started"},
        )
        return record

    def resolve_session(
        self, external_session_id: str | None = None, started_at: datetime | None = None
    ) -> str:
        """Return a local AGT session id for a Claude Code hook payload."""
        self.initialize()
        if external_session_id:
            mapping_path = self.indexes / "claude-sessions.jsonl"
            for row in self._read_jsonl(mapping_path):
                if row.get("external_session_id") == external_session_id:
                    return str(row["session_id"])
            session = self.create_session(started_at)
            self._append_jsonl(
                mapping_path,
                {
                    "external_session_id": external_session_id,
                    "session_id": session["session_id"],
                    "created_at": session["started_at"],
                },
            )
            return str(session["session_id"])

        latest = self.latest_session_id()
        if latest:
            return latest
        return str(self.create_session(started_at)["session_id"])

    def append_event(
        self,
        session: str,
        event_type: str,
        *,
        source: str = "claude_hook",
        hook_event: str | None = None,
        tool: str | None = None,
        severity_hint: str | None = None,
        risk_categories: list[str] | None = None,
        file_ref: dict[str, Any] | None = None,
        command: dict[str, Any] | None = None,
        details: dict[str, Any] | None = None,
        timestamp: datetime | None = None,
    ) -> dict[str, Any]:
        session_record = self.get_session(session)
        paths = self.paths_for_session(session_record)
        sequence = self._next_sequence(paths.events)
        now = timestamp or datetime.now().astimezone()
        record = {
            "event_id": event_id(now, sequence),
            "session_id": session,
            "sequence": sequence,
            "timestamp": now.isoformat(),
            "agent": AGENT,
            "claude_code_version": "detected_or_unknown",
            "event_type": event_type,
            "source": source,
            "hook_event": hook_event,
            "tool": tool,
            "severity_hint": severity_hint,
            "risk_categories": risk_categories or [],
            "file_ref": file_ref,
            "command": command,
            "raw_content_stored": False,
            "secret_values_stored": False,
            "related_finding_ids": [],
            "details": details or {},
        }
        self._append_jsonl(paths.events, record)
        self._append_jsonl(self.indexes / "events.index.jsonl", _event_index(record))
        self._update_session_counts(session, event_delta=1)
        return record

    def append_finding(
        self,
        session: str,
        severity: str,
        category: str,
        title: str,
        summary: str,
        source_event_ids: list[str],
        *,
        evidence: dict[str, Any] | None = None,
        recommendation: str | None = None,
        timestamp: datetime | None = None,
    ) -> dict[str, Any]:
        session_record = self.get_session(session)
        paths = self.paths_for_session(session_record)
        sequence = self._next_sequence(paths.findings)
        now = timestamp or datetime.now().astimezone()
        record = {
            "finding_id": finding_id(now, sequence),
            "session_id": session,
            "created_at": now.isoformat(),
            "severity": severity.lower(),
            "category": category,
            "title": title,
            "summary": summary,
            "source_event_ids": source_event_ids,
            "evidence": evidence or {},
            "recommendation": recommendation
            or "Review the source event locally and rotate credentials if exposure is possible.",
        }
        self._append_jsonl(paths.findings, record)
        self._append_jsonl(self.indexes / "findings.index.jsonl", _finding_index(record))
        self._link_finding_to_events(paths.events, record["finding_id"], source_event_ids)
        self._update_session_counts(session, finding_delta=1)
        return record

    def latest_session_id(self) -> str | None:
        path = self.indexes / "latest-session.txt"
        if not path.exists():
            return None
        value = path.read_text(encoding="utf-8").strip()
        return value or None

    def get_session(self, session: str) -> dict[str, Any]:
        for record in self._read_jsonl(self.indexes / "sessions.jsonl"):
            if record.get("session_id") == session:
                return record
        raise KeyError(f"Unknown session: {session}")

    def paths_for_session(self, record: dict[str, Any]) -> SessionPaths:
        return self._paths_for(self.root / record["path"])

    def session_dir_for(self, sid: str, dt: datetime) -> Path:
        return self.root / "sessions" / f"{dt:%Y}" / f"{dt:%m}" / f"{dt:%d}" / sid

    def latest_paths(self) -> SessionPaths | None:
        latest = self.latest_session_id()
        if latest is None:
            return None
        return self.paths_for_session(self.get_session(latest))

    def read_events(self, session: str | None = None) -> list[dict[str, Any]]:
        if session:
            return list(self._read_jsonl(self.paths_for_session(self.get_session(session)).events))
        return list(self._read_jsonl(self.indexes / "events.index.jsonl"))

    def read_findings(self, session: str | None = None) -> list[dict[str, Any]]:
        if session:
            return list(
                self._read_jsonl(self.paths_for_session(self.get_session(session)).findings)
            )
        return list(self._read_jsonl(self.indexes / "findings.index.jsonl"))

    def find_event(self, event: str) -> dict[str, Any] | None:
        for index_record in self._read_jsonl(self.indexes / "events.index.jsonl"):
            if index_record.get("event_id") == event:
                for full_record in self.read_events(index_record["session_id"]):
                    if full_record.get("event_id") == event:
                        return full_record
        return None

    def find_finding(self, finding: str) -> dict[str, Any] | None:
        for index_record in self._read_jsonl(self.indexes / "findings.index.jsonl"):
            if index_record.get("finding_id") == finding:
                for full_record in self.read_findings(index_record["session_id"]):
                    if full_record.get("finding_id") == finding:
                        return full_record
        return None

    def apply_retention(self, retention: str) -> dict[str, Any]:
        if retention == "forever":
            return {"sessions_deleted": 0, "events_deleted": 0, "findings_deleted": 0}
        cutoff = datetime.now().astimezone() - _retention_delta(retention)
        deleted_sessions: set[str] = set()
        events_deleted = 0
        findings_deleted = 0

        for record in list(self._read_jsonl(self.indexes / "sessions.jsonl")):
            started = datetime.fromisoformat(record["started_at"])
            if started < cutoff:
                paths = self.paths_for_session(record)
                events_deleted += len(list(self._read_jsonl(paths.events)))
                findings_deleted += len(list(self._read_jsonl(paths.findings)))
                shutil.rmtree(paths.root, ignore_errors=True)
                deleted_sessions.add(record["session_id"])

        if deleted_sessions:
            self._rewrite_jsonl(
                self.indexes / "sessions.jsonl",
                [
                    row
                    for row in self._read_jsonl(self.indexes / "sessions.jsonl")
                    if row.get("session_id") not in deleted_sessions
                ],
            )
            self._rewrite_jsonl(
                self.indexes / "events.index.jsonl",
                [
                    row
                    for row in self._read_jsonl(self.indexes / "events.index.jsonl")
                    if row.get("session_id") not in deleted_sessions
                ],
            )
            self._rewrite_jsonl(
                self.indexes / "findings.index.jsonl",
                [
                    row
                    for row in self._read_jsonl(self.indexes / "findings.index.jsonl")
                    if row.get("session_id") not in deleted_sessions
                ],
            )

        now = datetime.now().astimezone()
        cleanup = {
            "cleanup_id": cleanup_id(now, 1 + len(list(self._read_jsonl(self.retention / "cleanup-log.jsonl")))),
            "timestamp": now.isoformat(),
            "retention_policy": retention,
            "sessions_deleted": len(deleted_sessions),
            "events_deleted": events_deleted,
            "findings_deleted": findings_deleted,
        }
        self._append_jsonl(self.retention / "cleanup-log.jsonl", cleanup)
        return cleanup

    def _paths_for(self, root: Path) -> SessionPaths:
        return SessionPaths(
            root=root,
            session=root / "session.json",
            events=root / "events.jsonl",
            findings=root / "findings.jsonl",
            report_md=root / "report.md",
            report_json=root / "report.json",
            timeline=root / "timeline.txt",
            summary=root / "summary.txt",
        )

    def _next_sequence(self, jsonl: Path) -> int:
        return 1 + len(list(self._read_jsonl(jsonl)))

    def _update_session_counts(
        self, session: str, *, event_delta: int = 0, finding_delta: int = 0
    ) -> None:
        records = list(self._read_jsonl(self.indexes / "sessions.jsonl"))
        updated = []
        for record in records:
            if record.get("session_id") == session:
                record["event_count"] = int(record.get("event_count", 0)) + event_delta
                record["finding_count"] = int(record.get("finding_count", 0)) + finding_delta
                paths = self.paths_for_session(record)
                paths.session.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            updated.append(record)
        self._rewrite_jsonl(self.indexes / "sessions.jsonl", updated)

    def _link_finding_to_events(
        self, path: Path, finding: str, source_event_ids: list[str]
    ) -> None:
        updated = []
        for event in self._read_jsonl(path):
            if event.get("event_id") in source_event_ids:
                event.setdefault("related_finding_ids", [])
                if finding not in event["related_finding_ids"]:
                    event["related_finding_ids"].append(finding)
            updated.append(event)
        self._rewrite_jsonl(path, updated)

    def _append_jsonl(self, path: Path, record: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    def _rewrite_jsonl(self, path: Path, records: list[dict[str, Any]]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(record, sort_keys=True) + "\n")

    def _read_jsonl(self, path: Path):
        if not path.exists():
            return
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    yield json.loads(line)


def _event_index(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_id": record["event_id"],
        "session_id": record["session_id"],
        "timestamp": record["timestamp"],
        "event_type": record["event_type"],
        "severity_hint": record.get("severity_hint"),
    }


def _finding_index(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "finding_id": record["finding_id"],
        "session_id": record["session_id"],
        "created_at": record["created_at"],
        "severity": record["severity"],
        "category": record["category"],
        "title": record["title"],
        "source_event_ids": record["source_event_ids"],
    }


def _retention_delta(value: str) -> timedelta:
    return {
        "1_day": timedelta(days=1),
        "1_week": timedelta(weeks=1),
        "1_month": timedelta(days=31),
        "1_year": timedelta(days=365),
        "10_years": timedelta(days=3650),
    }.get(value, timedelta(days=31))


def _local_readme() -> str:
    return """# agtlog local data

agtlog stores Claude Code activity logs and reports in this folder.

By default, agtlog stores redacted commands, file references, event IDs,
finding IDs, risk categories, and timestamps. It does not store source code,
file contents, secret values, prompts, or Claude responses.
"""
