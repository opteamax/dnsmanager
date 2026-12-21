"""What can be reported. Channels store the keys, so a key never changes its meaning."""

from typing import NamedTuple

from django.utils.translation import gettext_lazy as _


class Event(NamedTuple):
    label: str          # in the form
    title: str          # of the message; filled with the arguments of notify()
    urgent: bool        # somebody has to act: preselected for a new channel


EVENTS = {
    "approval_requested": Event(
        _("A change is waiting for approval"), _("Approval needed: %(zone)s"), True),
    "change_approved": Event(
        _("A change was approved"), _("Change approved: %(zone)s"), False),
    "change_rejected": Event(
        _("A change was rejected"), _("Change rejected: %(zone)s"), False),
    "change_failed": Event(
        _("An approved change could not be applied"), _("Change failed: %(zone)s"), True),
    "record_activated": Event(
        _("A scheduled record became active"), _("Scheduled record active: %(zone)s"), False),
    "record_expired": Event(
        _("A record expired and was removed"), _("Record expired: %(zone)s"), False),
    "schedule_failed": Event(
        _("A scheduled change failed"), _("Scheduled change failed: %(zone)s"), True),
    "certificate_failed": Event(
        _("A certificate could not be renewed"),
        _("Certificate renewal failed: %(certificate)s"), True),
    "certificate_expiring": Event(
        _("A certificate that is not renewed automatically is about to expire"),
        _("Certificate expires soon: %(certificate)s"), True),
}
