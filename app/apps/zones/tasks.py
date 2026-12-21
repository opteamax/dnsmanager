"""Periodic zone maintenance, and the work that takes too long for a request."""

from __future__ import annotations

import logging

from celery import shared_task
from django.contrib.auth import get_user_model
from django.db.models import F
from django.utils import timezone

from apps.core.middleware import acting_as
from apps.records.service import settle_interrupted_changes
from apps.zones import importer, services
from apps.zones.models import Zone
from apps.zones.services import refresh_zone_mirror, sync_zone_list

logger = logging.getLogger(__name__)

# How long one delivery of a bulk task works before it hands the rest to a new
# one. Well below both the time limit of a task and the time after which the
# broker delivers an unfinished task a second time.
SLICE_SECONDS = 300


@shared_task(name="zones.sync_zone_list")
def sync_zone_list_task() -> dict:
    """Reconcile the local state with PowerDNS.

    Catches zones created or removed outside dnsmanager — a restore, a
    pdnsutil session, another tool sharing the same server — and approved
    changes whose writer died before it could record the outcome.
    """
    settled = settle_interrupted_changes()
    return {**sync_zone_list(), "changes_settled": settled}


@shared_task(name="zones.refresh_mirrors")
def refresh_mirrors(limit: int = 200) -> dict:
    """Refresh cached serials and record counts, longest untouched first.

    Zones never looked at come before all others. The order is by attempt, not
    by success: a zone that fails goes to the back like the rest.
    """
    refreshed, failed = 0, 0
    zones = (Zone.objects.filter(missing_since__isnull=True)
             .order_by(F("refresh_attempted_at").asc(nulls_first=True), "pk")[:limit])
    for zone in zones:
        try:
            refresh_zone_mirror(zone)
            refreshed += 1
        except Exception as exc:
            failed += 1
            Zone.objects.filter(pk=zone.pk).update(sync_error=str(exc),
                                                   refresh_attempted_at=timezone.now())
            logger.warning("refreshing %s failed: %s", zone.name, exc)
    return {"refreshed": refreshed, "failed": failed}


@shared_task(name="zones.apply_import_batch")
def apply_import_batch(batch_id: int, user_id: int) -> None:
    """Apply an archive. Started by :func:`apps.zones.importer.start_bulk_import`.

    Safe to deliver more than once: what is applied stays applied, and what
    was interrupted is picked up again.
    """
    user = get_user_model().objects.filter(pk=user_id).first()
    with acting_as(user, source="task"):
        delay = importer.continue_bulk_import(batch_id, user, seconds=SLICE_SECONDS)
    if delay is not None:
        apply_import_batch.apply_async((batch_id, user_id), countdown=delay)


@shared_task(name="zones.apply_nameserver_set_to_zones")
def apply_nameserver_set_to_zones(set_id: int, user_id: int, run: str) -> None:
    """Roll a set out. Started by :func:`apps.zones.services.start_set_rollout`."""
    user = get_user_model().objects.filter(pk=user_id).first()
    if user is None:
        return
    with acting_as(user, source="task"):
        again = services.continue_set_rollout(set_id, user, run, seconds=SLICE_SECONDS)
    if again:
        apply_nameserver_set_to_zones.delay(set_id, user_id, run)
