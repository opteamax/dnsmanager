"""Telling people about what happened.

:func:`notify` is called where something has happened, right after its audit
entry. It writes one :class:`Delivery` per recipient in the same transaction,
so nothing is announced that was rolled back, and sends in the background. It
never raises: no DNS change fails because of a message about it.

One worker at a time sends for a channel, oldest message first. A target that
does not answer thus costs one worker a few seconds now and then, however many
messages wait for it, and the other workers stay free for DNS and certificates.

What cannot be delivered is tried again for about a day and then marked as
failed, visible on the channel's page.
"""

from __future__ import annotations

import logging
import time
from datetime import timedelta
from functools import partial

from celery.exceptions import SoftTimeLimitExceeded
from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone, translation
from django.utils.translation import gettext as _

from apps.accounts.models import User
from apps.core import audit
from apps.core.exceptions import ValidationFailed
from apps.notifications import senders
from apps.notifications.events import EVENTS
from apps.notifications.models import Channel, Delivery
from apps.zones.models import AccessLevel, Zone
from apps.zones.permissions import has_level

logger = logging.getLogger(__name__)

State = Delivery.State

#: Minutes to the next attempt at a message after each failed one.
RETRY_AFTER = (1, 5, 15, 60, 240, 480, 720)
MAX_ATTEMPTS = len(RETRY_AFTER) + 1
#: The same for a target that fails as a whole. The last one repeats …
TARGET_RETRY_AFTER = (1, 5, 15, 60)
#: … until the waiting messages are this old.
GIVE_UP_AFTER = timedelta(days=1)
#: How long a worker goes on with one channel before others get a turn.
TURN = timedelta(minutes=1)
#: How long it holds the channel at most. Longer than the time limit of the
#: task, so that nobody else starts while an attempt may still be running.
LEASE = timedelta(minutes=5)
#: Seconds after which a test starts no further mail. With the deadline of the
#: last one that stays below the time a web request may take.
TEST_TIME = 30
#: Deliveries are a log of the last weeks, not an archive.
KEEP = timedelta(days=30)

# Teams takes 28 KB at most, and nobody reads a longer list in a chat.
MAX_LINES = 20
MAX_TEXT = 300


# ─────────────────────────────────────────────────────────────────────────────
# Filing
# ─────────────────────────────────────────────────────────────────────────────

def notify(event: str, *, zone=None, facts=(), lines=(), path: str = "", people=(),
           **names) -> None:
    """Report ``event`` to every channel that wants it.

    ``facts`` are (label, value) pairs, ``lines`` a list; ``people`` are the
    users it concerns. ``facts``, ``lines`` and ``people`` may be callables,
    called only if somebody listens, with the language of the channel active.
    Do not put errors of other systems in here, only a hint where to look.
    """
    try:
        with transaction.atomic():
            _file(event, zone, facts, lines, path, people, names)
    except Exception:
        logger.exception("could not file the notification %s", event)


def _file(event, zone, facts, lines, path, people, names) -> None:
    channels = [c for c in Channel.objects.filter(enabled=True)
                if event in c.events and _covers(c, zone)]
    if not channels:
        return
    if zone is not None:
        names = {"zone": zone.display_name, **names}
    subject = {"zone": zone.name} if zone is not None else {}

    concerned = None
    mailed = set()
    deliveries = []
    for channel in channels:
        with translation.override(channel.language):
            message = {**_message(event, names, facts, lines, path), **subject}
        if channel.kind != Channel.Kind.EMAIL:
            deliveries.append(Delivery(channel=channel, event=event, message=message))
            continue
        to = [(address, None) for address in channel.addresses]
        if channel.include_people:
            if concerned is None:
                concerned = [user for user in _value(people) if _may_hear(user, zone)]
            to += [(user.email, user) for user in concerned]
        for address, user in to:
            # Two channels that reach the same person make one mail.
            if address.lower() not in mailed:
                mailed.add(address.lower())
                deliveries.append(Delivery(channel=channel, event=event, message=message,
                                           recipient=address, user=user))
    Delivery.objects.bulk_create(deliveries)
    filed = list(dict.fromkeys(d.channel_id for d in deliveries))
    transaction.on_commit(partial(_queue, filed), robust=True)


def _covers(channel: Channel, zone) -> bool:
    if channel.group_id is None:
        return True
    return zone is not None and zone.assignments.filter(group_id=channel.group_id).exists()


def _value(given):
    return given() if callable(given) else given


def _may_hear(user, zone) -> bool:
    """Can the user be mailed, and may they still see the zone?"""
    return bool(user is not None and user.is_active and not user.access_suspended_at
                and user.email
                and (zone is None or has_level(user, zone, AccessLevel.READ)))


def _clean(value) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT - 1] + "…"


def _message(event: str, names: dict, facts, lines, path: str) -> dict:
    lines = [_clean(line) for line in _value(lines)]
    if len(lines) > MAX_LINES:
        more = len(lines) - MAX_LINES
        lines = [*lines[:MAX_LINES], _("… and %(count)d more") % {"count": more}]
    return {
        "title": _clean(EVENTS[event].title % names),
        "facts": [[_clean(label), _clean(value)] for label, value in _value(facts) if value],
        "lines": lines,
        **_link(path),
    }


def _link(path: str) -> dict:
    return {"url": settings.PUBLIC_URL + path if settings.PUBLIC_URL and path else "",
            "open": _("Open")}


def approvers(zone, *, but) -> list[User]:
    """Who can decide a change in this zone that ``but`` has requested.

    Administrators can as well, but they hear of it only where nobody else could.
    """
    users = User.objects.filter(is_active=True, access_suspended_at=None).exclude(pk=but.pk)
    granted = zone.assignments.filter(level__in=[AccessLevel.APPROVE, AccessLevel.MANAGE])
    found = list(users.filter(
        Q(pk__in=granted.filter(user__isnull=False).values("user"))
        | Q(group_memberships__group__in=granted.filter(group__isnull=False).values("group"))
    ).distinct())
    return found or list(users.filter(is_dns_admin=True))


# ─────────────────────────────────────────────────────────────────────────────
# Sending
# ─────────────────────────────────────────────────────────────────────────────

def _queue(channel_ids: list[int]) -> None:
    from apps.notifications.tasks import deliver as task

    for pk in channel_ids:
        try:
            task.delay(pk)
        except Exception:
            # The periodic run finds it.
            logger.warning("could not queue the notifications of channel %s", pk, exc_info=True)


def _available(now) -> Q:
    """Channels nobody is sending for, and whose target is not being left alone."""
    return (Q(busy_until__isnull=True) | Q(busy_until__lte=now)) & (
        Q(retry_at__isnull=True) | Q(retry_at__lte=now))


def _due(now):
    return Delivery.objects.filter(state=State.PENDING, next_attempt_at__lte=now)


def queue_due() -> dict:
    """Queue the channels with something due: failed attempts, and what was never
    queued. Clears old entries."""
    now = timezone.now()
    channels = list(Channel.objects.filter(_available(now), pk__in=_due(now).values("channel"))
                    .values_list("pk", flat=True))
    _queue(channels)
    Delivery.objects.filter(created_at__lt=now - KEEP).exclude(state=State.PENDING).delete()
    return {"queued": len(channels)}


def deliver(channel_id: int) -> int:
    """Send what is due in a channel, unless another worker is at it. Returns how
    many attempts that took."""
    now = timezone.now()
    lease = now + LEASE
    mine = Channel.objects.filter(pk=channel_id)
    if not mine.filter(_available(now)).update(busy_until=lease):
        return 0
    attempts = 0
    try:
        while timezone.now() < now + TURN:
            delivery = (_due(timezone.now()).filter(channel=channel_id)
                        .select_related("channel", "user").order_by("pk").first())
            if delivery is None:
                break
            attempts += 1
            if not _attempt(delivery):
                break
    finally:
        # Only the own lease: whoever took over after it ran out keeps theirs.
        mine.filter(busy_until=lease).update(busy_until=None)
    # The turn was over, or something was filed while this worker was finishing.
    now = timezone.now()
    if mine.filter(_available(now), pk__in=_due(now).values("channel")).exists():
        _queue([channel_id])
    return attempts


def _attempt(delivery: Delivery) -> bool:
    """One attempt. False if the target does not take anything at the moment."""
    if delivery.attempts >= MAX_ATTEMPTS:
        # An attempt that ends by itself is settled below; these did not.
        _finish(delivery, State.FAILED,
                _("The worker was interrupted during every attempt."))
        return True
    was_due = delivery.next_attempt_at
    # Stored before sending: an attempt that kills the worker counts as well.
    delivery.attempts += 1
    delivery.next_attempt_at = timezone.now() + timedelta(
        minutes=RETRY_AFTER[min(delivery.attempts, len(RETRY_AFTER)) - 1])
    delivery.save(update_fields=["attempts", "next_attempt_at"])

    channel = delivery.channel
    try:
        _check_still_wanted(delivery)
        senders.send(channel, delivery.message, recipient=delivery.recipient,
                     token=str(delivery.token), event=delivery.event,
                     created=delivery.created_at)
    except Exception as exc:
        if isinstance(exc, senders.SendError):
            error = exc
        elif isinstance(exc, SoftTimeLimitExceeded):
            # It may be this message, so the attempt counts; it is more likely the target.
            error = senders.SendError(_("The attempt took too long."), target=True)
        else:
            logger.exception("notification %s failed unexpectedly", delivery.pk)
            error = senders.SendError(_("Internal error, see the log of the worker."))
        logger.warning("notification %s via %s failed: %s", delivery.pk, channel, error)
        if error.blameless:
            # Stays the oldest one due, so that the order is kept.
            delivery.attempts -= 1
            delivery.next_attempt_at = was_due
        given_up = error.permanent or delivery.attempts >= MAX_ATTEMPTS
        _finish(delivery, State.FAILED if given_up else State.PENDING, str(error))
        if error.target:
            _leave_alone(channel, str(error))
        return not error.target

    _finish(delivery, State.SENT)
    if channel.failures:
        _reachable_again(channel)
    return True


def _finish(delivery: Delivery, state: str, error: str = "") -> None:
    delivery.state, delivery.last_error = state, error
    if state == State.SENT:
        delivery.sent_at = timezone.now()
    delivery.save(update_fields=["state", "last_error", "sent_at", "attempts",
                                 "next_attempt_at"])


def _check_still_wanted(delivery: Delivery) -> None:
    """A message can wait for a day. The channel, its recipients and their rights
    are those of now, not of when it was written."""
    channel, user = delivery.channel, delivery.user
    if not channel.enabled:
        raise senders.SendError(_("The channel was switched off."), permanent=True)
    name = delivery.message.get("zone")
    zone = Zone.objects.filter(name=name).first() if name else None
    if name and zone is None and (user or channel.group_id):
        wanted = False  # nobody has access to a zone that is gone
    elif not _covers(channel, zone):
        wanted = False
    elif channel.kind != Channel.Kind.EMAIL:
        wanted = True
    elif user is not None:
        wanted = (channel.include_people and _may_hear(user, zone)
                  and user.email.lower() == delivery.recipient.lower())
    else:
        wanted = delivery.recipient.lower() in [a.lower() for a in channel.addresses]
    if not wanted:
        raise senders.SendError(_("Not sent: the recipient or their access was removed "
                                  "meanwhile."), permanent=True)


def _leave_alone(channel: Channel, error: str) -> None:
    """The target fails: put off everything that waits for it, and give up what is
    too old by now."""
    now = timezone.now()
    channel.failures += 1
    minutes = TARGET_RETRY_AFTER[min(channel.failures, len(TARGET_RETRY_AFTER)) - 1]
    Channel.objects.filter(pk=channel.pk).update(
        failures=channel.failures, retry_at=now + timedelta(minutes=minutes))
    waiting = Delivery.objects.filter(channel=channel, state=State.PENDING)
    waiting.filter(created_at__lte=now - GIVE_UP_AFTER).update(state=State.FAILED,
                                                               last_error=error)
    waiting.filter(next_attempt_at__lte=now).update(last_error=error)


def _reachable_again(channel: Channel) -> None:
    channel.failures, channel.retry_at = 0, None
    Channel.objects.filter(pk=channel.pk).update(failures=0, retry_at=None)


def send_test(user, channel: Channel) -> None:
    """Send a test message right away, so that its error reaches whoever asked."""
    with translation.override(channel.language):
        message = {"title": _("Test message"), "lines": [],
                   "facts": [[_("Channel"), channel.name], [_("Sent by"), str(user)]],
                   **_link("/")}
    if channel.kind != Channel.Kind.EMAIL:
        senders.send(channel, message, token=str(Delivery().token))
        _reachable_again(channel)
        return
    to = channel.addresses or [user.email]
    if not any(to):
        raise ValidationFailed(_("The channel has no fixed recipients and your account has no "
                                 "email address."))
    started = time.monotonic()
    for sent, address in enumerate(to):
        if time.monotonic() - started > TEST_TIME:
            raise senders.SendError(
                _("The mail server is slow: only %(sent)d of %(count)d test messages were sent.")
                % {"sent": sent, "count": len(to)})
        senders.send(channel, message, recipient=address)
    _reachable_again(channel)


# ─────────────────────────────────────────────────────────────────────────────
# Channels
# ─────────────────────────────────────────────────────────────────────────────

def save_channel(channel: Channel, *, secret: str = "", signing_key: str | None = None
                 ) -> Channel:
    """``signing_key``: None keeps it, "" removes it."""
    created = channel.pk is None
    if secret:
        channel.secret = secret
    if signing_key is not None:
        channel.signing_key = signing_key
    # Perhaps this corrects what made the target fail.
    channel.failures, channel.retry_at = 0, None
    # Not ``busy_until``: a worker may have taken the channel since it was read.
    channel.save(update_fields=None if created else [
        f.name for f in Channel._meta.concrete_fields
        if not f.primary_key and f.name not in ("busy_until", "created_at")])
    audit.record("create" if created else "update", "notification_channel",
                 summary=_("Notification channel %(name)s saved") % {"name": channel.name},
                 object_id=channel.pk,
                 after={"kind": channel.kind, "enabled": channel.enabled,
                        "target": channel.target, "include_people": channel.include_people,
                        "homeserver": channel.homeserver, "events": channel.events,
                        "group": str(channel.group or ""), "new_credentials": bool(secret),
                        "signed": bool(channel.signing_key_encrypted)})
    return channel


def delete_channel(channel: Channel) -> None:
    pk = channel.pk
    channel.delete()
    audit.record("delete", "notification_channel",
                 summary=_("Notification channel %(name)s deleted") % {"name": channel.name},
                 object_id=pk, before={"kind": channel.kind, "target": channel.target})
