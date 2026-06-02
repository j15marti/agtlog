from __future__ import annotations

import secrets
from datetime import datetime


def date_part(dt: datetime) -> str:
    return dt.strftime("%Y%m%d")


def session_id(dt: datetime | None = None) -> str:
    now = dt or datetime.now().astimezone()
    return f"AGT-S-{now:%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"


def event_id(dt: datetime, sequence: int) -> str:
    return f"AGT-E-{date_part(dt)}-{sequence:06d}"


def finding_id(dt: datetime, sequence: int) -> str:
    return f"AGT-F-{date_part(dt)}-{sequence:06d}"


def cleanup_id(dt: datetime, sequence: int) -> str:
    return f"AGT-C-{date_part(dt)}-{sequence:06d}"
