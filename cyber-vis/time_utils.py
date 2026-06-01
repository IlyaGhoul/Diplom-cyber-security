from __future__ import annotations

from datetime import datetime, timedelta, timezone


APP_TIMEZONE = timezone(timedelta(hours=5), name="UTC+5")


def app_now() -> datetime:
    return datetime.now(APP_TIMEZONE)


def app_now_iso() -> str:
    return app_now().isoformat()


def ensure_app_timezone(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=APP_TIMEZONE)
    return value.astimezone(APP_TIMEZONE)


def parse_app_datetime(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None

    if isinstance(value, datetime):
        return ensure_app_timezone(value)

    text = str(value).strip()
    if not text:
        return None

    normalized = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None

    return ensure_app_timezone(parsed)


def normalize_timestamp(value: str | datetime | None, fallback_to_now: bool = False) -> str | None:
    parsed = parse_app_datetime(value)
    if parsed is not None:
        return parsed.isoformat()

    if fallback_to_now:
        return app_now_iso()

    if value is None:
        return None

    text = str(value).strip()
    return text or None
