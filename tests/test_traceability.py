from __future__ import annotations

from datetime import datetime, timezone

from agtlog.report import generate_report, render_trace
from agtlog.storage import AgtlogStore


def test_event_and_finding_ids_are_traceable(tmp_path):
    store = AgtlogStore(tmp_path)
    session = store.create_session(datetime(2026, 6, 2, 10, 14, 22, tzinfo=timezone.utc))

    event = store.append_event(
        session["session_id"],
        "sensitive_file_reference",
        severity_hint="high",
        risk_categories=["sensitive_context_exposure"],
        file_ref={
            "path_redacted": ".env.local",
            "path_hash": "sha256:test",
            "is_sensitive": True,
        },
        timestamp=datetime(2026, 6, 2, 10, 18, 5, tzinfo=timezone.utc),
    )
    finding = store.append_finding(
        session["session_id"],
        "high",
        "sensitive_file_reference",
        "Claude Code referenced .env.local",
        "Claude Code referenced a sensitive environment file during the session.",
        [event["event_id"]],
        evidence={"file": ".env.local", "secret_value_stored": False},
        timestamp=datetime(2026, 6, 2, 10, 18, 6, tzinfo=timezone.utc),
    )

    assert session["session_id"].startswith("AGT-S-20260602-101422-")
    assert event["event_id"] == "AGT-E-20260602-000002"
    assert finding["finding_id"] == "AGT-F-20260602-000001"
    assert store.find_event(event["event_id"])["related_finding_ids"] == [
        finding["finding_id"]
    ]
    assert store.find_finding(finding["finding_id"])["source_event_ids"] == [
        event["event_id"]
    ]


def test_report_and_trace_include_source_event_ids(tmp_path):
    store = AgtlogStore(tmp_path)
    session = store.create_session(datetime(2026, 6, 2, 10, 14, 22, tzinfo=timezone.utc))
    event = store.append_event(
        session["session_id"],
        "bash_command_risk",
        severity_hint="high",
        risk_categories=["remote_script_execution"],
        command={"redacted": "curl <url> | sh", "hash": "sha256:test"},
        timestamp=datetime(2026, 6, 2, 10, 20, 44, tzinfo=timezone.utc),
    )
    finding = store.append_finding(
        session["session_id"],
        "high",
        "remote_script_execution",
        "Remote script execution pattern observed",
        "Claude Code attempted or executed a shell command matching a high-risk pattern.",
        [event["event_id"]],
        timestamp=datetime(2026, 6, 2, 10, 20, 45, tzinfo=timezone.utc),
    )

    report = generate_report(store, session["session_id"])
    markdown = (store.reports / "latest.md").read_text(encoding="utf-8")
    trace = render_trace(
        finding,
        store.read_events(session["session_id"]),
        [event for event in store.read_events(session["session_id"]) if event["event_id"] in finding["source_event_ids"]],
    )

    assert report["findings"][0]["source_event_ids"] == [event["event_id"]]
    assert finding["finding_id"] in markdown
    assert event["event_id"] in markdown
    assert "Remote script execution pattern observed" in trace
    assert event["event_id"] in trace
