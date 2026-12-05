"""Timestamp normalization: every normalized time in the database is UTC, in ONE format.

A single fixed format ("2026-11-29T10:00:00.000000+00:00") matters because the
timeline sorts and filters these strings; mixed formats would sort wrongly.
"""

import re
from datetime import datetime, timedelta, timezone

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def parse_offset(value):
    """'+0200' / '+02:00' / 'UTC' -> tzinfo. Returns None if unknown."""
    if not value:
        return None
    text = str(value).strip()
    if text.upper() in ("UTC", "Z"):
        return timezone.utc
    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text)
    if not match:
        return None
    sign = 1 if match.group(1) == "+" else -1
    delta = timedelta(hours=int(match.group(2)), minutes=int(match.group(3)))
    if delta >= timedelta(hours=24):
        return None
    return timezone(sign * delta)


def format_utc(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def to_utc(value, assume_tz=timezone.utc):
    """ISO-8601 text or datetime -> canonical UTC text. Returns None if unparseable.

    ``assume_tz`` is applied only to values that carry no timezone of their own.
    """
    if value in (None, ""):
        return None
    try:
        if isinstance(value, datetime):
            moment = value
        else:
            text = str(value).strip()
            if text.endswith(("Z", "z")):
                text = text[:-1] + "+00:00"
            # Windows uses 7 fraction digits, journald uses +0200 (no colon)
            text = re.sub(r"(\.\d{6})\d+", r"\1", text)
            text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
            moment = datetime.fromisoformat(text)
        if moment.tzinfo is None:
            if assume_tz is None:
                return None
            moment = moment.replace(tzinfo=assume_tz)
        return format_utc(moment)
    except (ValueError, TypeError, OverflowError):
        return None


def _from_epoch(epoch, microseconds):
    try:
        if microseconds in (None, "", 0):
            return None
        return format_utc(epoch + timedelta(microseconds=int(microseconds)))
    except (ValueError, TypeError, OverflowError):
        return None


def webkit_to_utc(value):
    """Chrome/Edge: microseconds since 1601-01-01 UTC. 0 means 'not set'."""
    return _from_epoch(WEBKIT_EPOCH, value)


def unix_us_to_utc(value):
    """Firefox: microseconds since 1970-01-01 UTC."""
    return _from_epoch(UNIX_EPOCH, value)


def unix_ms_to_utc(value):
    try:
        return unix_us_to_utc(int(value) * 1000) if value else None
    except (ValueError, TypeError):
        return None
