"""The scheduler for time-limited records."""

from __future__ import annotations

from celery import shared_task

from apps.core.middleware import acting_as
from apps.records import schedule


@shared_task(name="records.apply_schedules", ignore_result=True)
def apply_schedules() -> dict:
    """Every minute: activate, expire, and lower TTLs.

    Also queues a run for the exact second of each boundary within the next minute.
    """
    with acting_as(None, source="task"):
        return schedule.run_due()


@shared_task(name="records.apply_schedules_zone", ignore_result=True)
def apply_schedules_zone(zone_id: int) -> dict:
    """One zone's due work, queued for the second a window starts or ends."""
    with acting_as(None, source="task"):
        return schedule.run_due(zone_ids=[zone_id])
