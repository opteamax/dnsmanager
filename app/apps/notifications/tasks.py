"""Background delivery of notifications."""

from __future__ import annotations

from celery import shared_task

from apps.notifications import service


# An attempt can outlast its own timeouts: a mail server may be slow at every
# step. Both limits stay below service.LEASE; the soft one still lets the
# attempt be recorded.
@shared_task(name="notifications.deliver", ignore_result=True,
             soft_time_limit=4 * 60, time_limit=4 * 60 + 30)
def deliver(channel_id: int) -> int:
    """What is due in one channel."""
    return service.deliver(channel_id)


@shared_task(name="notifications.queue_due", ignore_result=True)
def queue_due() -> dict:
    """Every minute: what has to be tried again, or was never queued."""
    return service.queue_due()
