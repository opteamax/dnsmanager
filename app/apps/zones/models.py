"""Zones: the local mirror, who may touch them, and pending changes.

PowerDNS holds the DNS data. What it cannot hold is everything *around* the
data — who owns a zone, whether changes need a second pair of eyes, whether
this zone syncs to IPAM. That is what lives here.

The mirror (``Zone``) exists so the zone list, search and permission checks do
not need a PowerDNS round trip per request. It is refreshed on write and by a
periodic task; records themselves are never mirrored, because a stale record
shown as current is worse than a slightly slower page.
"""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.pdns.client import canonical


class AccessLevel(models.TextChoices):
    """What an assignment allows, from least to most."""

    READ = "read", _("Read — view the zone and its records")
    EDIT = "edit", _("Edit records — add, change and delete records")
    APPROVE = "approve", _("Approve — review and release changes of others")
    MANAGE = "manage", _("Manage zone — DNSSEC, transfers, settings, assignments")


# Ordered for comparison: a level implies every level to its left, except that
# APPROVE deliberately does not imply EDIT — a reviewer who cannot edit is the
# point of separating the two.
LEVEL_RANK = {
    AccessLevel.READ: 1,
    AccessLevel.EDIT: 2,
    AccessLevel.APPROVE: 2,
    AccessLevel.MANAGE: 3,
}


def work_lease() -> timedelta:
    """How long background work may be silent before it counts as dead.

    Longer than any worker may live, so nothing is ever taken over from a
    process that is still writing.
    """
    return timedelta(seconds=settings.CELERY_TASK_TIME_LIMIT + 60)


def _holds_nul(value) -> bool:
    if isinstance(value, list):
        return any(_holds_nul(item) for item in value)
    return isinstance(value, str) and "\0" in value


def refuse_nul(instance: models.Model) -> None:
    """Raise for every text field with a NUL, which PostgreSQL cannot store."""
    broken = [field.name for field in instance._meta.concrete_fields
              if _holds_nul(getattr(instance, field.attname))]
    if broken:
        raise ValidationError(
            dict.fromkeys(broken, _("Null characters are not allowed.")))


class NameserverSet(models.Model):
    """A named group of nameservers, and everything that follows from it.

    Most installations serve every zone from the same handful of nameservers,
    and the few that do not (a customer with their own secondaries, an
    internal split-horizon set) want that difference stated once rather than
    re-typed per zone. A set carries all four facts that travel together:

    * the **NS records** written at the zone apex,
    * the **NOTIFY targets** the primary tells about a change,
    * who may **transfer** the zone, and with which **TSIG** keys.

    Getting those out of step is the classic hidden-primary failure: a
    secondary that is listed in NS but never notified serves yesterday's data
    until somebody notices.
    """

    class PrimaryRole(models.TextChoices):
        HIDDEN = "hidden", _("Hidden primary — not published, only notifies the secondaries")
        PUBLIC = "public", _("Public primary — answers queries and is published as an NS")

    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    is_default = models.BooleanField(
        default=False,
        help_text=_("Preselected when a zone is created, and used when nothing is chosen."),
    )

    # Whether this installation's own nameserver is one of the published ones.
    # It changes what goes into the NS set and the SOA, and it is a property of
    # the deployment rather than of any single zone.
    primary_role = models.CharField(
        max_length=8, choices=PrimaryRole.choices, default=PrimaryRole.HIDDEN,
        verbose_name=_("This server's role"),
    )
    primary_hostname = models.CharField(
        max_length=253, blank=True,
        verbose_name=_("This server's public name"),
        help_text=_("Only for a public primary: the name published as an NS record and "
                    "named in the SOA. It must resolve to this server."),
    )

    # The nameservers themselves are rows (see Nameserver below): each one
    # states how a zone reaches it, which differs per secondary far more often
    # than the list of names does.
    allow_axfr = models.JSONField(
        default=list, blank=True,
        help_text=_("Addresses and prefixes allowed to transfer the zone."),
    )
    tsig_keys = models.JSONField(
        default=list, blank=True,
        help_text=_("TSIG key names allowed to transfer the zone."),
    )

    soa_primary = models.CharField(
        max_length=253, blank=True,
        help_text=_("Primary nameserver named in the SOA. Empty uses the first NS. On a "
                    "hidden primary this is a public nameserver, not the hidden one."),
    )
    soa_mail = models.CharField(
        max_length=253, blank=True,
        help_text=_("Hostmaster address, with the @ written as a dot. Empty uses the "
                    "server default."),
    )

    master_addresses = models.JSONField(
        default=list, blank=True,
        help_text=_("Addresses of this primary as the secondaries see it. Used when a "
                    "zone is created on a secondary through its API, and it is what "
                    "that secondary will transfer from — on a hidden primary these are "
                    "not the NS addresses."),
    )

    # The last (or current) roll-out to the zones of this set, for the page
    # that shows its progress. See apps.zones.services.start_set_rollout.
    rollout = models.JSONField(null=True, blank=True, editable=False)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("nameserver set")
        verbose_name_plural = _("nameserver sets")
        ordering = ["name"]

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        self.soa_primary = canonical(self.soa_primary) if self.soa_primary else ""
        self.primary_hostname = (canonical(self.primary_hostname)
                                 if self.primary_hostname else "")
        self.soa_mail = canonical(self.soa_mail) if self.soa_mail else ""
        if not self._state.adding and kwargs.get("update_fields") is None:
            # A roll-out may have moved on since this object was loaded; its
            # progress is only ever written by the roll-out itself.
            kwargs["update_fields"] = [f.name for f in self._meta.concrete_fields
                                       if not f.primary_key and f.name != "rollout"]
        super().save(*args, **kwargs)
        if self.is_default:
            NameserverSet.objects.exclude(pk=self.pk).filter(is_default=True).update(
                is_default=False
            )

    def clean(self):
        refuse_nul(self)

    @classmethod
    def get_default(cls):
        return cls.objects.filter(is_default=True).first()

    @property
    def is_hidden_primary(self) -> bool:
        return self.primary_role == self.PrimaryRole.HIDDEN

    @property
    def nameservers(self) -> list[str]:
        """The names that become NS records, in order.

        A public primary is published first — it is a nameserver like any
        other, and clients should be able to reach it. A hidden primary is not
        in the list at all: that is the entire point of hiding it, and an NS
        record pointing at a server the world cannot query is a lame
        delegation.
        """
        published = [server.hostname for server in self.servers.all()
                     if server.include_in_ns]
        if not self.is_hidden_primary and self.primary_hostname:
            return [self.primary_hostname, *published]
        return published

    @property
    def notify_targets(self) -> list[str]:
        """What the operator configured as NOTIFY targets, addresses or names.

        A secondary is notified whether or not it appears in the NS set: a
        stealth secondary still has to hear about a change, and a name in the
        NS set that this primary cannot reach is a delegation, not a target.
        """
        return [server.notify_address for server in self.servers.all()
                if server.notify_address]

    def resolved_notify_targets(self) -> tuple[list[str], list[str]]:
        """Return ``(addresses, unresolved)`` for ALSO-NOTIFY.

        PowerDNS wants literal addresses here — a host name in ALSO-NOTIFY is
        not resolved, it is ignored, and the secondary simply never hears
        about a change. So names are resolved as the metadata is written, and
        whatever could not be resolved is handed back to be reported rather
        than dropped in silence.
        """
        from apps.zones.slaves import resolve_notify_targets

        return resolve_notify_targets(self.notify_targets)

    @property
    def primary(self) -> str:
        """The name to put in the SOA.

        For a public primary that is this server itself. For a hidden one it
        has to be a name the world can actually reach — one of the
        secondaries — because resolvers do query the SOA primary, and pointing
        it at a hidden server produces timeouts that look like a broken zone.
        """
        if self.soa_primary:
            return self.soa_primary
        if not self.is_hidden_primary and self.primary_hostname:
            return self.primary_hostname
        names = self.nameservers
        return names[0] if names else ""

    @property
    def zone_count(self) -> int:
        return self.zones.count()

    def as_metadata(self) -> dict:
        """The PowerDNS zone metadata this set implies.

        ALSO-NOTIFY is filled in by the caller from
        :meth:`resolved_notify_targets` — see the note there about names.
        """
        return {
            "ALSO-NOTIFY": list(self.notify_targets or []),
            "ALLOW-AXFR-FROM": list(self.allow_axfr or []),
            "TSIG-ALLOW-AXFR": list(self.tsig_keys or []),
        }


class Zone(models.Model):
    """Local metadata for one PowerDNS zone."""

    name = models.CharField(max_length=255, unique=True,
                            help_text=_("Canonical zone name, with trailing dot."))
    kind = models.CharField(max_length=16, default="Master")
    is_reverse = models.BooleanField(default=False, db_index=True)

    # Which nameservers serve this zone, who gets notified, and who may
    # transfer it. PROTECT rather than SET_NULL: silently detaching every zone
    # from its nameservers is not a deletion anybody meant to perform.
    nameserver_set = models.ForeignKey(
        NameserverSet, null=True, blank=True, on_delete=models.PROTECT,
        related_name="zones", verbose_name=_("nameserver set"),
    )

    # ── cached from PowerDNS, refreshed on write and by the sync task ──
    serial = models.BigIntegerField(default=0)
    record_count = models.IntegerField(default=0)
    dnssec_enabled = models.BooleanField(default=False)
    last_synced_at = models.DateTimeField(null=True, blank=True)
    # When a refresh was last tried, successful or not. The refresh works
    # through the zones in this order, so one that always fails waits its turn
    # like every other instead of blocking the front of the queue.
    refresh_attempted_at = models.DateTimeField(null=True, blank=True, editable=False)
    # Set while PowerDNS does not list the zone. Nothing here is deleted for
    # it: who may edit a zone and whether it needs approval exists only in this
    # database, and PowerDNS may merely be waiting for its backup.
    missing_since = models.DateTimeField(null=True, blank=True, editable=False)
    sync_error = models.TextField(blank=True)

    # ── policy ──
    approval_required = models.BooleanField(
        default=False,
        verbose_name=_("Four-eyes approval"),
        help_text=_("Changes are queued for review instead of being applied directly."),
    )
    acme_without_approval = models.BooleanField(
        default=False,
        verbose_name=_("Except ACME challenges from approval"),
        help_text=_("TXT records named _acme-challenge are written at once, so that acme.sh "
                    "and certbot work. Whoever may edit records can then obtain certificates "
                    "for names in this zone without a second person. Only a DNS "
                    "administrator can enable this."),
    )
    lua_records_enabled = models.BooleanField(
        default=False,
        verbose_name=_("Allow LUA records"),
        help_text=_("LUA records execute code in the nameserver on every query. "
                    "Only a DNS administrator can enable this."),
    )
    ipam_sync_enabled = models.BooleanField(
        default=True,
        verbose_name=_("Synchronise with IPAM"),
        help_text=_("For reverse zones: keep PTR records and NetBox in step."),
    )

    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("zone")
        verbose_name_plural = _("zones")
        ordering = ["name"]

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        self.name = canonical(self.name)
        if not self.pk:
            self.is_reverse = self.name.endswith((".in-addr.arpa.", ".ip6.arpa."))
        super().save(*args, **kwargs)

    @property
    def display_name(self) -> str:
        """Name without the trailing dot — what people call the zone."""
        return self.name.rstrip(".")

    def mark_synced(self, *, serial: int, record_count: int, dnssec: bool) -> None:
        now = timezone.now()
        Zone.objects.filter(pk=self.pk).update(
            serial=serial,
            record_count=record_count,
            dnssec_enabled=dnssec,
            last_synced_at=now,
            refresh_attempted_at=now,
            missing_since=None,
            sync_error="",
        )


class Nameserver(models.Model):
    """One secondary in a set, and how a zone gets onto it.

    Secondaries differ in what they will accept, and the difference decides
    what has to happen when a zone is created here:

    * **Autoprimary (supermaster)** — the secondary is configured to trust
      NOTIFY from this primary and creates the zone itself. Nothing to do, but
      it only works if the secondary already knows our address and one of the
      zone's NS records matches the name it expects.
    * **PowerDNS API** — we create the zone on the secondary ourselves, as a
      slave pointing back at this primary. Needs its API URL and key.
    * **Prepared manually** — somebody adds the zone there by hand. dnsmanager
      cannot do it, so it says so instead of pretending the zone is live.

    Getting this wrong is quiet: the primary happily serves a zone that no
    public nameserver has ever heard of, and the first symptom is a customer
    saying their domain does not resolve.
    """

    class Provisioning(models.TextChoices):
        SUPERMASTER = "supermaster", _("Autoprimary — creates the zone from our NOTIFY")
        API = "pdns_api", _("PowerDNS API — we create the zone there")
        MANUAL = "manual", _("Prepared manually on the secondary")

    nameserver_set = models.ForeignKey(NameserverSet, on_delete=models.CASCADE,
                                       related_name="servers")
    hostname = models.CharField(
        max_length=253,
        help_text=_("Host name of the secondary, as it should appear in NS records."),
    )
    address = models.CharField(
        max_length=45, blank=True,
        help_text=_("Address to send NOTIFY to and to reach the API on. Empty means "
                    "the host name is resolved instead — fine for a public secondary, "
                    "wrong for one that answers on a different address than it "
                    "publishes."),
    )
    include_in_ns = models.BooleanField(
        default=True, verbose_name=_("Publish as NS record"),
        help_text=_("Off for a stealth secondary: it still receives NOTIFY and may "
                    "transfer, but the world is not told to ask it."),
    )

    provisioning = models.CharField(
        max_length=16, choices=Provisioning.choices, default=Provisioning.MANUAL,
        verbose_name=_("How zones get there"),
    )
    api_url = models.URLField(
        blank=True, verbose_name=_("API URL"),
        help_text=_("For example https://ns2.example.com:8081 — the PowerDNS webserver, "
                    "not the DNS port."),
    )
    api_key_encrypted = models.TextField(blank=True, editable=False)
    api_server_id = models.CharField(
        max_length=64, default="localhost",
        help_text=_("Server id in the API path. 'localhost' unless it was changed."),
    )
    api_verify_tls = models.BooleanField(
        default=True, verbose_name=_("Verify the API certificate"),
        help_text=_("Turn off only for a secondary with a self-signed certificate on a "
                    "trusted network."),
    )

    position = models.PositiveSmallIntegerField(default=0)
    notes = models.TextField(blank=True)

    class Meta:
        verbose_name = _("nameserver")
        verbose_name_plural = _("nameservers")
        ordering = ["position", "hostname"]
        constraints = [
            models.UniqueConstraint(fields=["nameserver_set", "hostname"],
                                    name="unique_nameserver_per_set"),
        ]

    def __str__(self):
        return self.hostname.rstrip(".")

    def save(self, *args, **kwargs):
        self.hostname = canonical(self.hostname)
        super().save(*args, **kwargs)

    def clean(self):
        refuse_nul(self)

    @property
    def api_key(self) -> str:
        from apps.core.crypto import decrypt

        return decrypt(self.api_key_encrypted)

    @api_key.setter
    def api_key(self, value: str) -> None:
        from apps.core.crypto import encrypt

        self.api_key_encrypted = encrypt(value)

    @property
    def notify_address(self) -> str:
        """What to put in ALSO-NOTIFY: the explicit address, or the name."""
        return self.address or self.hostname.rstrip(".")

    @property
    def creates_zones_itself(self) -> bool:
        return self.provisioning == self.Provisioning.SUPERMASTER

    @property
    def is_api_managed(self) -> bool:
        return self.provisioning == self.Provisioning.API

    @property
    def needs_manual_work(self) -> bool:
        return self.provisioning == self.Provisioning.MANUAL


class SlaveZoneState(models.Model):
    """What we know about one zone on one secondary.

    Kept because "did that zone ever arrive on ns3" is the question a
    hidden-primary setup makes hard to answer: the primary's own view is
    always healthy.
    """

    class State(models.TextChoices):
        PENDING = "pending", _("Waiting")
        CREATED = "created", _("Created through the API")
        NOTIFIED = "notified", _("NOTIFY sent — the secondary creates it")
        MANUAL = "manual", _("Must be created by hand")
        CONFIRMED = "confirmed", _("Answering with the zone")
        LEFTOVER = "leftover", _("No longer in the set — still has the zone")
        FAILED = "failed", _("Failed")

    zone = models.ForeignKey(Zone, on_delete=models.CASCADE, related_name="slave_states")
    nameserver = models.ForeignKey(Nameserver, on_delete=models.CASCADE,
                                   related_name="zone_states")
    state = models.CharField(max_length=16, choices=State.choices, default=State.PENDING)
    # The copy there is one we put there or took over, through the API, or was seen
    # there before the API was given up. The state
    # does not say so: a query turns it into "failed" or "confirmed", whoever
    # the zone on that server belongs to.
    placed = models.BooleanField(default=False, editable=False)
    serial = models.BigIntegerField(null=True, blank=True,
                                    help_text=_("SOA serial the secondary last answered with."))
    # What this primary answered with at that moment. Not the stored serial:
    # PowerDNS may serve a higher one (default-soa-edit).
    primary_serial = models.BigIntegerField(null=True, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)
    message = models.CharField(max_length=500, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("secondary zone state")
        verbose_name_plural = _("secondary zone states")
        ordering = ["nameserver__position", "nameserver__hostname"]
        constraints = [
            models.UniqueConstraint(fields=["zone", "nameserver"],
                                    name="unique_zone_per_nameserver"),
        ]

    def __str__(self):
        return f"{self.zone} on {self.nameserver}: {self.get_state_display()}"

    @property
    def is_behind(self) -> bool:
        return (self.serial is not None and self.primary_serial is not None
                and self.serial < self.primary_serial)

    @property
    def is_healthy(self) -> bool:
        return self.state in (self.State.CONFIRMED, self.State.CREATED)


class ZoneAssignment(models.Model):
    """Grants a group or a single user one access level on one zone.

    A zone may be assigned to any number of groups and users; the effective
    level is the highest one that applies.
    """

    zone = models.ForeignKey(Zone, on_delete=models.CASCADE, related_name="assignments")
    group = models.ForeignKey("accounts.Group", null=True, blank=True,
                              on_delete=models.CASCADE, related_name="zone_assignments")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.CASCADE, related_name="zone_assignments")
    level = models.CharField(max_length=16, choices=AccessLevel.choices,
                             default=AccessLevel.EDIT)
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")

    class Meta:
        verbose_name = _("zone assignment")
        verbose_name_plural = _("zone assignments")
        constraints = [
            models.UniqueConstraint(fields=["zone", "group", "level"],
                                    name="unique_zone_group_level",
                                    condition=models.Q(group__isnull=False)),
            models.UniqueConstraint(fields=["zone", "user", "level"],
                                    name="unique_zone_user_level",
                                    condition=models.Q(user__isnull=False)),
            # Exactly one of group/user — an assignment to neither would grant
            # access to nobody and quietly clutter the list.
            models.CheckConstraint(
                condition=(models.Q(group__isnull=False, user__isnull=True)
                           | models.Q(group__isnull=True, user__isnull=False)),
                name="assignment_targets_group_or_user",
            ),
        ]

    def __str__(self):
        target = self.group or self.user
        return f"{target} → {self.zone} ({self.get_level_display()})"


class ChangeRequest(models.Model):
    """A change waiting for approval on a zone with four-eyes enabled.

    The payload is the exact set of RRset operations that would have been sent
    to PowerDNS. Approving replays it; nothing is re-derived from a form, so
    what the reviewer saw is what gets applied.
    """

    class State(models.TextChoices):
        PENDING = "pending", _("Waiting for approval")
        APPROVED = "approved", _("Approved")
        REJECTED = "rejected", _("Rejected")
        APPLIED = "applied", _("Applied")
        FAILED = "failed", _("Failed")
        WITHDRAWN = "withdrawn", _("Withdrawn")

    zone = models.ForeignKey(Zone, on_delete=models.CASCADE, related_name="change_requests")
    state = models.CharField(max_length=16, choices=State.choices,
                             default=State.PENDING, db_index=True)

    summary = models.CharField(max_length=300)
    # [{"name", "type", "ttl", "changetype", "records": [...]}, …]
    operations = models.JSONField()
    # Snapshot of the affected RRsets before the change, for the diff view.
    before = models.JSONField(null=True, blank=True)
    # What happens besides those operations, or instead of them at a later
    # time: the validity window of the record, and which record an edit moved.
    # See apps.records.schedule.
    schedule = models.JSONField(null=True, blank=True)

    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT,
                                     related_name="change_requests")
    requested_at = models.DateTimeField(auto_now_add=True)
    request_comment = models.TextField(blank=True)

    reviewed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                    on_delete=models.SET_NULL, related_name="reviewed_changes")
    reviewed_at = models.DateTimeField(null=True, blank=True)
    review_comment = models.TextField(blank=True)

    applied_at = models.DateTimeField(null=True, blank=True)
    error = models.TextField(blank=True)

    class Meta:
        verbose_name = _("change request")
        verbose_name_plural = _("change requests")
        ordering = ["-requested_at"]
        indexes = [models.Index(fields=["state", "-requested_at"])]

    def __str__(self):
        return f"{self.zone}: {self.summary} ({self.get_state_display()})"

    @property
    def is_open(self) -> bool:
        return self.state == self.State.PENDING

    @property
    def schedule_text(self) -> str:
        """The window this request asks for, in words; empty without one."""
        from apps.records.schedule import describe_plan

        return describe_plan(self.schedule)


class ZoneImportBatch(models.Model):
    """One upload that carried several zone files.

    Operators migrating from another server rarely have one zone — they have a
    directory of them, or a tarball a colleague sent. The batch keeps those
    together so they can be reviewed as a set and applied in one go, with each
    zone's own outcome recorded next to it.
    """

    class State(models.TextChoices):
        PARSED = "parsed", _("Parsed — waiting for confirmation")
        APPLYING = "applying", _("Being applied")
        APPLIED = "applied", _("Applied")
        PARTIAL = "partial", _("Applied with failures")
        FAILED = "failed", _("Failed")
        DISCARDED = "discarded", _("Discarded")

    source_filename = models.CharField(max_length=255, blank=True)
    state = models.CharField(max_length=16, choices=State.choices, default=State.PARSED)
    replace_existing = models.BooleanField(
        default=True,
        help_text=_("Imported data replaces what the zone holds, rather than merging."),
    )
    # Files in the archive that were not zone files, or could not be parsed.
    skipped = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True)

    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT,
                                   related_name="import_batches")
    created_at = models.DateTimeField(auto_now_add=True)
    # Touched before every zone while the batch is being applied.
    last_activity_at = models.DateTimeField(null=True, blank=True)
    applied_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("import batch")
        verbose_name_plural = _("import batches")
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.source_filename or 'upload'} ({self.get_state_display()})"

    @property
    def zone_count(self) -> int:
        return self.imports.count()

    @property
    def is_stalled(self) -> bool:
        """Being applied, but whatever was applying it is gone."""
        return (self.state == self.State.APPLYING
                and (self.last_activity_at is None
                     or self.last_activity_at < timezone.now() - work_lease()))

    @property
    def can_apply(self) -> bool:
        return self.state in (self.State.PARSED, self.State.PARTIAL) or self.is_stalled

    def progress(self) -> dict:
        """Counts of the selected zones by outcome, and the one in hand."""
        states = dict(self.imports.filter(selected=True).order_by().values_list("state")
                      .annotate(count=models.Count("pk")))
        applied, queued, failed = (states.get(state, 0) for state in (
            ZoneImport.State.APPLIED, ZoneImport.State.QUEUED, ZoneImport.State.FAILED))
        return {
            "total": sum(states.values()),
            "done": applied + queued + failed,
            "applied": applied,
            "queued": queued,
            "failed": failed,
            "current": (self.imports.filter(state=ZoneImport.State.APPLYING)
                        .values_list("zone_name", flat=True).first() or ""),
        }


class ZoneImport(models.Model):
    """A zone-file upload, kept so an import can be reviewed before it applies."""

    class State(models.TextChoices):
        PARSED = "parsed", _("Parsed — waiting for confirmation")
        APPLYING = "applying", _("Being applied")
        APPLIED = "applied", _("Applied")
        QUEUED = "queued", _("Waiting for approval")
        FAILED = "failed", _("Failed")
        DISCARDED = "discarded", _("Discarded")

    zone_name = models.CharField(max_length=255)
    state = models.CharField(max_length=16, choices=State.choices, default=State.PARSED)
    source_filename = models.CharField(max_length=255, blank=True)
    # Set when this file arrived as part of an archive upload.
    batch = models.ForeignKey(ZoneImportBatch, null=True, blank=True, on_delete=models.CASCADE,
                              related_name="imports")
    # Lets a reviewer drop individual zones from a batch before applying it.
    selected = models.BooleanField(default=True)
    raw_content = models.TextField()
    # Parsed RRsets and the diff against what the zone holds right now.
    parsed_rrsets = models.JSONField(null=True, blank=True)
    diff = models.JSONField(null=True, blank=True)
    create_zone = models.BooleanField(
        default=False,
        help_text=_("The zone does not exist yet and will be created."),
    )
    # The zone this import created, written together with the zone itself. An
    # import that was interrupted afterwards may carry on with that zone, and
    # with no other of the same name.
    created_zone = models.ForeignKey(Zone, null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+", editable=False)
    replace_existing = models.BooleanField(
        default=False,
        help_text=_("Delete records that are not in the file, instead of merging."),
    )
    error = models.TextField(blank=True)

    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT,
                                   related_name="zone_imports")
    created_at = models.DateTimeField(auto_now_add=True)
    claimed_at = models.DateTimeField(null=True, blank=True, editable=False)
    applied_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("zone import")
        verbose_name_plural = _("zone imports")
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.zone_name} ({self.get_state_display()})"

    @classmethod
    def claimable(cls) -> models.Q:
        """Imports that may be applied: reviewed ones, and interrupted ones."""
        return (models.Q(state=cls.State.PARSED)
                | models.Q(state=cls.State.APPLYING,
                           claimed_at__lt=timezone.now() - work_lease()))

    def claim(self) -> bool:
        """Take this import for the calling process; False if another has it.

        One conditional UPDATE, so of two clicks on "apply" exactly one wins.
        """
        now = timezone.now()
        taken = (ZoneImport.objects.filter(pk=self.pk).filter(self.claimable())
                 .update(state=self.State.APPLYING, claimed_at=now, error=""))
        if taken:
            self.refresh_from_db()
        return bool(taken)

    @property
    def can_apply(self) -> bool:
        return (self.state == self.State.PARSED
                or (self.state == self.State.APPLYING and self.claimed_at is not None
                    and self.claimed_at < timezone.now() - work_lease()))
