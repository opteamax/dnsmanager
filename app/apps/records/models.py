"""What is to change in a zone later.

Records themselves are not stored here: PowerDNS is the source of truth for
what a zone holds *now*.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.db.models import F, Q
from django.utils.translation import gettext_lazy as _


class RecordSchedule(models.Model):
    """A validity window ``[active_from, expires_at)`` for one record.

    ``kind=record`` is one plain record, identified as everywhere else by name,
    type and content in wire format. ``kind=split`` is the split-horizon record
    of a name and type; ``spec`` holds the LUA content and the rules it was
    made from. For a plain record ``spec`` only carries the comment.

    ``base_ttl`` is the TTL the RRset is meant to have, ``ttl_applied`` the one
    it was last given while being brought down ahead of ``expires_at`` (see
    ``schedule_rules.served_ttl``).

    A record that takes the place of another names that one in ``replaces``. The
    window of the old record then ``gives_way``: its ``expires_at`` is the start
    of what comes next, and ``own_end`` the end it has if nothing does.
    """

    class Kind(models.TextChoices):
        RECORD = "record", _("Record")
        SPLIT = "split", _("Split answers")

    class State(models.TextChoices):
        # Not in PowerDNS yet; written at ``active_from``.
        PENDING = "pending", _("scheduled")
        # In PowerDNS, removed at ``expires_at``.
        ACTIVE = "active", _("active, expires")
        # Activated, and nothing more to do.
        DONE = "done", _("activated")
        EXPIRED = "expired", _("expired")
        CANCELLED = "cancelled", _("withdrawn")
        FAILED = "failed", _("failed")

    LIVE_STATES = (State.PENDING, State.ACTIVE)

    zone = models.ForeignKey("zones.Zone", on_delete=models.CASCADE,
                             related_name="record_schedules")
    kind = models.CharField(max_length=8, choices=Kind.choices, default=Kind.RECORD)
    name = models.CharField(max_length=255)
    rtype = models.CharField(max_length=16)
    content = models.TextField(blank=True)
    spec = models.JSONField(null=True, blank=True)
    ttl = models.PositiveIntegerField()

    active_from = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    state = models.CharField(max_length=12, choices=State.choices, default=State.PENDING)

    base_ttl = models.PositiveIntegerField(null=True, blank=True)
    ttl_applied = models.PositiveIntegerField(null=True, blank=True)

    # Kind, name, type and content of a record, not a row: the window of the old
    # record can be withdrawn and set again while the replacement waits.
    replaces = models.JSONField(null=True, blank=True)
    gives_way = models.BooleanField(default=False)
    own_end = models.DateTimeField(null=True, blank=True)
    # Planned without approval in a zone that asks for it, as an ACME challenge.
    acme_exempt = models.BooleanField(default=False)
    # Set just before the record is sent to PowerDNS. A write can arrive although
    # its answer does not, and the record is then ours, not somebody else's.
    write_started_at = models.DateTimeField(null=True, blank=True)

    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    # Kept as text as well, like in the audit log: it outlives the account.
    created_by_label = models.CharField(max_length=255, blank=True)
    created_via = models.CharField(max_length=16, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    activated_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)

    attempts = models.PositiveIntegerField(default=0)
    # Only ever text a client may see, see ``core.exceptions.public_error``.
    last_error = models.TextField(blank=True)

    class Meta:
        verbose_name = _("record schedule")
        verbose_name_plural = _("record schedules")
        ordering = ["active_from", "expires_at", "pk"]
        constraints = [
            models.CheckConstraint(
                condition=Q(active_from__isnull=False) | Q(expires_at__isnull=False),
                name="record_schedule_bounded",
            ),
            models.CheckConstraint(
                condition=(Q(active_from__isnull=True) | Q(expires_at__isnull=True)
                           | Q(expires_at__gt=F("active_from"))),
                name="record_schedule_ordered",
            ),
            models.CheckConstraint(condition=Q(kind__in=["record", "split"]),
                                   name="record_schedule_kind"),
            models.CheckConstraint(
                condition=Q(state__in=["pending", "active", "done", "expired", "cancelled",
                                       "failed"]),
                name="record_schedule_state",
            ),
        ]
        indexes = [
            # What the scheduler looks for every minute.
            models.Index(fields=["active_from"], name="record_schedule_due_from",
                         condition=Q(state="pending")),
            models.Index(fields=["expires_at"], name="record_schedule_due_until",
                         condition=Q(state__in=["pending", "active"])),
            models.Index(fields=["zone", "state"], name="record_schedule_zone"),
        ]

    def __str__(self):
        return f"{self.rtype} {self.name} [{self.active_from} - {self.expires_at}]"

    @property
    def is_live(self) -> bool:
        return self.state in self.LIVE_STATES

    @property
    def is_split(self) -> bool:
        return self.kind == self.Kind.SPLIT

    @property
    def shown_content(self) -> str:
        if not self.is_split:
            return self.content
        rules = (self.spec or {}).get("rules") or []
        return "split: " + ", ".join(rules[-1]["answers"] if rules else [])

    @property
    def shown_ttl(self) -> int:
        return next(ttl for ttl in (self.ttl_applied, self.base_ttl, self.ttl)
                    if ttl is not None)
