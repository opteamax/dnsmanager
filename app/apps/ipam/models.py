"""Per-address bookkeeping for the IPAM synchronisation.

Two systems that may both change the same fact need a record of who changed it
last, or "last writer wins" degenerates into "whoever polls last wins". One row
per address, holding what each side said and when.
"""

from django.db import models
from django.utils.translation import gettext_lazy as _


class AddressSync(models.Model):
    class Origin(models.TextChoices):
        DNS = "dns", _("dnsmanager")
        IPAM = "ipam", _("IPAM")

    address = models.GenericIPAddressField(unique=True, db_index=True)

    dns_name = models.CharField(max_length=255, blank=True,
                                help_text=_("Host name currently in the PTR record."))
    # The name both sides are compared with: a side that still has it has not
    # been changed since.
    ipam_name = models.CharField(max_length=255, blank=True,
                                 help_text=_("Host name last seen in IPAM."))

    last_change_origin = models.CharField(max_length=8, choices=Origin.choices,
                                          default=Origin.DNS)
    dns_changed_at = models.DateTimeField(null=True, blank=True)
    ipam_changed_at = models.DateTimeField(null=True, blank=True)
    last_synced_at = models.DateTimeField(null=True, blank=True)

    # Work that could not be finished, retried on every run until it is.
    push_pending = models.BooleanField(
        default=False, db_index=True,
        help_text=_("The PTR has changed and IPAM has not been told yet."))
    pull_pending = models.BooleanField(
        default=False, db_index=True,
        help_text=_("IPAM has changed and the PTR could not be updated yet."))
    # A name from IPAM that waits for (or was refused) four-eyes approval.
    change_request = models.ForeignKey("zones.ChangeRequest", null=True, blank=True,
                                       on_delete=models.SET_NULL, related_name="+")
    requested_name = models.CharField(max_length=255, blank=True,
                                      help_text=_("Host name last taken over from IPAM."))

    ipam_object_id = models.CharField(max_length=64, blank=True)
    # Set when both sides changed between two syncs and one had to lose. Stays
    # until somebody has seen it.
    conflict = models.BooleanField(default=False, db_index=True)
    conflict_detail = models.TextField(blank=True)
    last_error = models.TextField(blank=True)

    class Meta:
        verbose_name = _("address synchronisation")
        verbose_name_plural = _("address synchronisations")
        ordering = ["address"]

    def __str__(self):
        return f"{self.address} → {self.dns_name or '(none)'}"

    @property
    def status_text(self) -> str:
        """What is still open for this address, for the overview."""
        if self.change_request:
            name = self.requested_name or "—"
            if self.change_request.is_open:
                return _("'%(name)s' from IPAM waits for approval.") % {"name": name}
            return _("'%(name)s' from IPAM: %(state)s") % {
                "name": name, "state": self.change_request.get_state_display()}
        if self.push_pending:
            return " ".join(filter(None, [str(_("IPAM not updated yet.")), self.last_error]))
        return self.last_error


class PullState(models.Model):
    """When IPAM was last asked for changes — a single row.

    The next run starts there, however long ago that is, so nothing that
    changed while the worker or IPAM was down is missed.
    """

    last_complete_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("IPAM pull state")
        verbose_name_plural = _("IPAM pull state")

    def __str__(self):
        return f"{self.last_complete_at or '(never)'}"
