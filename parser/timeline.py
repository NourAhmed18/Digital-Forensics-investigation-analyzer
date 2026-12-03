from datetime import datetime, timezone

from parser.database.db import get_connection


def get_timeline(case_id=None, start_time=None, end_time=None, limit=None):
    """
    Retrieve forensic events in chronological order.

    Args:
        case_id: Optional case identifier.
        start_time: Optional UTC start timestamp (ISO 8601).
        end_time: Optional UTC end timestamp (ISO 8601).
        limit: Optional maximum number of events.

    Returns:
        A list of timeline event dictionaries.
    """

    if limit is not None and limit <= 0:
        raise ValueError("limit must be a positive integer")

    query = """
        SELECT
            A.artifactID,
            A.evidenceID,
            E.caseID,
            A.artifact_type,
            A.original_timestamp,
            A.original_timezone,
            A.timestamp_utc,
            A.event_description,
            E.file_name AS evidence_file,
            E.source_module
        FROM Artifact AS A
        INNER JOIN Evidence_File AS E
            ON A.evidenceID = E.evidenceID
        WHERE A.timestamp_utc IS NOT NULL
          AND TRIM(A.timestamp_utc) != ''
    """

    params = []

    if case_id is not None:
        query += " AND E.caseID = ?"
        params.append(case_id)

    if start_time is not None:
        query += " AND A.timestamp_utc >= ?"
        params.append(start_time)

    if end_time is not None:
        query += " AND A.timestamp_utc <= ?"
        params.append(end_time)

    query += """
        ORDER BY A.timestamp_utc ASC, A.artifactID ASC
    """

    if limit is not None:
        query += " LIMIT ?"
        params.append(limit)

    connection = get_connection()

    try:
        rows = connection.execute(query, params).fetchall()
        columns = [
            description[0]
            for description in connection.execute(query, params).description
        ]

        events = []

        for row in rows:
            event = dict(zip(columns, row))

            try:
                timestamp = datetime.fromisoformat(
                    event["timestamp_utc"].replace("Z", "+00:00")
                )

                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)

                event["timestamp_utc"] = timestamp.astimezone(
                    timezone.utc
                ).isoformat()

            except (ValueError, AttributeError):
                continue

            events.append(event)

        return events

    finally:
        connection.close()


if __name__ == "__main__":
    timeline = get_timeline()

    print(f"Timeline events: {len(timeline)}")

    for event in timeline:
        print(
            f"{event['timestamp_utc']} | "
            f"{event['artifact_type']} | "
            f"{event['event_description']}"
        )
