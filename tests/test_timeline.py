import sqlite3
from pathlib import Path

import pytest

from parser import timeline


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    database_path = tmp_path / "test_timeline.db"
    schema_path = (
        Path(__file__).resolve().parents[1]
        / "parser"
        / "database"
        / "schema.sql"
    )

    def create_connection():
        connection = sqlite3.connect(database_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    connection = create_connection()

    try:
        schema = schema_path.read_text(encoding="utf-8")
        connection.executescript(schema)

        connection.execute(
            'INSERT INTO "Case" ("caseID") VALUES (?)',
            ("CASE-001",)
        )

        connection.execute(
            """
            INSERT INTO "Evidence_File"
                ("caseID", "file_name", "source_module")
            VALUES (?, ?, ?)
            """,
            ("CASE-001", "evidence1.evtx", "event_logs_parser")
        )

        evidence_id = connection.execute(
            'SELECT evidenceID FROM "Evidence_File"'
        ).fetchone()[0]

        events = [
            (
                "process",
                "2026-11-12T10:00:00+00:00",
                "Process started"
            ),
            (
                "system_event",
                "2026-11-12T09:00:00+00:00",
                "System event occurred"
            ),
            (
                "browser_history",
                "2026-11-12T11:00:00+00:00",
                "Browser visit"
            ),
            (
                "invalid_event",
                "invalid-timestamp",
                "Invalid timestamp event"
            ),
        ]

        for artifact_type, timestamp, description in events:
            connection.execute(
                """
                INSERT INTO "Artifact"
                    (
                        evidenceID,
                        artifact_type,
                        timestamp_utc,
                        event_description
                    )
                VALUES (?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    artifact_type,
                    timestamp,
                    description
                )
            )

        connection.commit()

    finally:
        connection.close()

    monkeypatch.setattr(timeline, "get_connection", create_connection)

    return database_path


def test_get_timeline_returns_events_in_chronological_order(test_database):
    events = timeline.get_timeline()

    assert len(events) == 3

    timestamps = [event["timestamp_utc"] for event in events]

    assert timestamps == sorted(timestamps)


def test_get_timeline_returns_evidence_information(test_database):
    events = timeline.get_timeline()

    event = events[0]

    assert event["caseID"] == "CASE-001"
    assert event["evidence_file"] == "evidence1.evtx"
    assert event["source_module"] == "event_logs_parser"
    assert event["artifactID"] is not None


def test_get_timeline_filters_by_case_id(test_database):
    events = timeline.get_timeline(case_id="CASE-001")

    assert len(events) == 3
    assert all(event["caseID"] == "CASE-001" for event in events)

    events = timeline.get_timeline(case_id="UNKNOWN-CASE")

    assert events == []


def test_get_timeline_filters_by_time_range(test_database):
    events = timeline.get_timeline(
        start_time="2026-11-12T09:30:00+00:00",
        end_time="2026-11-12T10:30:00+00:00"
    )

    assert len(events) == 1
    assert events[0]["event_description"] == "Process started"


def test_get_timeline_respects_limit(test_database):
    events = timeline.get_timeline(limit=2)

    assert len(events) == 2


def test_get_timeline_ignores_invalid_timestamps(test_database):
    events = timeline.get_timeline()

    descriptions = [event["event_description"] for event in events]

    assert "Invalid timestamp event" not in descriptions


def test_get_timeline_rejects_non_positive_limit(test_database):
    with pytest.raises(ValueError):
        timeline.get_timeline(limit=0)

    with pytest.raises(ValueError):
        timeline.get_timeline(limit=-1)
