"""DNSSEC state that PowerDNS does not track for us.

PowerDNS knows which keys exist and which are active. What it cannot know is
where a zone stands in a rollover, whether the parent has picked up a new DS,
and when the operator last confirmed the delegation — and those are exactly
the facts that decide whether the next step is safe.
"""

from __future__ import annotations

import math
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

# How long resolvers may still hold a DS after the parent dropped it.
DS_TTL_WAIT = timedelta(hours=48)


class DelegationState(models.Model):
    """What the registrar/parent currently publishes for a zone.

    Nothing here is discovered automatically by default — the parent may be a
    registrar with no API. The operator records what they submitted, and
    dnsmanager warns when the keys move away from it.
    """

    zone = models.OneToOneField("zones.Zone", on_delete=models.CASCADE,
                                related_name="delegation_state")
    ds_published = models.JSONField(default=list, blank=True,
                                    help_text=_("DS records confirmed present in the parent zone."))
    # When the last DS was recorded as gone. Resolvers may hold it for a while
    # yet, and until then the zone has to stay signed.
    ds_withdrawn_at = models.DateTimeField(null=True, blank=True)
    confirmed_at = models.DateTimeField(null=True, blank=True)
    confirmed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                     on_delete=models.SET_NULL, related_name="+")
    registrar = models.CharField(max_length=200, blank=True)
    notes = models.TextField(blank=True)

    class Meta:
        verbose_name = _("delegation state")
        verbose_name_plural = _("delegation states")

    def __str__(self):
        return f"DS state for {self.zone}"

    @property
    def unsign_wait_hours(self) -> int:
        """Hours until no resolver can hold the DS any more."""
        if self.ds_published or not self.ds_withdrawn_at:
            return 0
        remaining = (self.ds_withdrawn_at + DS_TTL_WAIT - timezone.now()).total_seconds()
        return max(0, math.ceil(remaining / 3600))


class KeyRollover(models.Model):
    """A rollover in progress, with the step it is waiting on.

    Rollovers fail when a step happens too early — a key withdrawn while
    resolvers still have the old DS cached takes the zone off the internet.
    Each step therefore records when it was taken; the next step is offered
    only once enough time has passed.
    """

    class Kind(models.TextChoices):
        KSK = "ksk", _("Key signing key")
        ZSK = "zsk", _("Zone signing key")
        CSK = "csk", _("Combined signing key")
        ALGORITHM = "algorithm", _("Algorithm rollover")

    class Stage(models.TextChoices):
        SIGNATURES_ADDED = "signatures", _("New signatures added, new keys not published yet")
        NEW_KEY_PUBLISHED = "published", _("New key published, waiting for propagation")
        DS_SUBMITTED = "ds_submitted", _("New DS submitted to the parent")
        DS_CONFIRMED = "ds_confirmed", _("New DS visible in the parent")
        NEW_KEY_ACTIVE = "active", _("New key signing, old key still published")
        OLD_KEY_RETIRED = "retired", _("Old key withdrawn")
        COMPLETED = "completed", _("Completed")
        CANCELLED = "cancelled", _("Cancelled")

    zone = models.ForeignKey("zones.Zone", on_delete=models.CASCADE, related_name="rollovers")
    kind = models.CharField(max_length=16, choices=Kind.choices)
    stage = models.CharField(max_length=16, choices=Stage.choices,
                             default=Stage.NEW_KEY_PUBLISHED, db_index=True)

    old_key_id = models.IntegerField(null=True, blank=True)
    new_key_id = models.IntegerField(null=True, blank=True)
    # An algorithm rollover on a KSK/ZSK zone replaces both keys together; the
    # two fields above then hold the KSKs and these the ZSKs.
    old_zsk_id = models.IntegerField(null=True, blank=True)
    new_zsk_id = models.IntegerField(null=True, blank=True)
    algorithm = models.CharField(max_length=32, blank=True)

    started_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT,
                                   related_name="rollovers")
    started_at = models.DateTimeField(auto_now_add=True)
    stage_entered_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    # Set when a step was taken back: resolvers may hold the withdrawn DS or
    # key until then, so the new keys have to stay for that long.
    cancel_after = models.DateTimeField(null=True, blank=True)
    notes = models.TextField(blank=True)

    class Meta:
        verbose_name = _("key rollover")
        verbose_name_plural = _("key rollovers")
        ordering = ["-started_at"]

    def __str__(self):
        return f"{self.zone} {self.get_kind_display()} ({self.get_stage_display()})"

    @property
    def is_active(self) -> bool:
        return self.stage not in (self.Stage.COMPLETED, self.Stage.CANCELLED)

    @property
    def old_key_ids(self) -> list[int]:
        return [k for k in (self.old_key_id, self.old_zsk_id) if k is not None]

    @property
    def new_key_ids(self) -> list[int]:
        return [k for k in (self.new_key_id, self.new_zsk_id) if k is not None]

    @property
    def can_cancel(self) -> bool:
        """Whether the new keys can be removed without harming the zone.

        Only before the parent has been given a DS for them. From then on the
        parent may vouch for nothing but the new key, and removing it would
        take the zone offline for every validating resolver.
        """
        if self.kind == self.Kind.ALGORITHM:
            stages = {self.Stage.SIGNATURES_ADDED}
        elif self.kind == self.Kind.ZSK:
            # No DS is involved: the new key is unused until it starts signing.
            stages = {self.Stage.NEW_KEY_PUBLISHED, self.Stage.DS_SUBMITTED,
                      self.Stage.DS_CONFIRMED}
        else:
            stages = {self.Stage.NEW_KEY_PUBLISHED}
        return self.stage in stages and not self.cancel_wait_hours

    @property
    def cancel_wait_hours(self) -> int:
        """Hours until a step that was taken back has expired from caches."""
        if not self.cancel_after:
            return 0
        remaining = (self.cancel_after - timezone.now()).total_seconds()
        return max(0, math.ceil(remaining / 3600))
