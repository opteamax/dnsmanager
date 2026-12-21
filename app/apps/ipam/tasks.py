"""Background IPAM work.

PTR writes push to IPAM asynchronously: a slow or unreachable NetBox must not
make a successful DNS change look like a failure to the person who made it.
What cannot be delivered is remembered and retried by every pull run.
"""

from __future__ import annotations

from datetime import timedelta

from celery import shared_task
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from apps.ipam import service


@shared_task(name="ipam.push_ptr_changes")
def push_ptr_changes(zone_id: int, operations: list[dict], actor_id: int | None = None,
                     changed_at: str | None = None) -> dict:
    """Mirror PTR changes just written to PowerDNS into IPAM."""
    if not service.enabled():
        return {"status": "disabled"}
    addresses = service.note_operations(
        operations, actor_id=actor_id,
        changed_at=parse_datetime(changed_at) if changed_at else None,
    )
    return service.push_pending(addresses)


@shared_task(name="ipam.pull_changes")
def pull_changes(minutes: int | None = None) -> dict:
    """Poll IPAM for renamed addresses, then deliver what IPAM has not heard yet.

    ``minutes`` looks back a fixed time instead of to the last complete run.
    """
    if not service.enabled():
        return {"status": "disabled"}
    with service.only_run() as alone:
        if not alone:
            return {"status": "running"}  # it takes longer than the interval between two
        since = timezone.now() - timedelta(minutes=minutes) if minutes else service.pull_since()
        result = service.pull_changes(since=since)
        result["pushed"] = service.push_pending()
        return result


@shared_task(name="ipam.push_zone")
def push_zone(zone_id: int) -> dict:
    from apps.zones.models import Zone

    zone = Zone.objects.filter(pk=zone_id).first()
    if not zone:
        return {"status": "missing"}
    return service.push_zone(zone)
