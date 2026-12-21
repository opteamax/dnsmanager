"""Errors the service layer raises, mapped to HTTP by the API layers.

Keeping these distinct from Django's own exceptions is what lets the record
editor show "MX content must be '<preference> <host>'" instead of a generic
500 — the API knows a ValidationFailed is the caller's problem and a
BackendError is ours.
"""

from django.utils.translation import gettext as _


class DnsManagerError(Exception):
    """Base class for everything this application raises deliberately."""

    http_status = 400


class ValidationFailed(DnsManagerError):
    """The submitted data is not valid for the record type or zone."""

    http_status = 400


class PermissionDenied(DnsManagerError):
    """The actor may not perform this operation on this object."""

    http_status = 403


class NotFound(DnsManagerError):
    """The zone, record or key does not exist."""

    http_status = 404


class Conflict(DnsManagerError):
    """The change collides with existing state (duplicate, CNAME clash, …)."""

    http_status = 409


class ApprovalRequired(DnsManagerError):
    """The change was recorded as a pending request instead of being applied."""

    http_status = 202


class BackendError(DnsManagerError):
    """PowerDNS, NetBox or another downstream system failed."""

    http_status = 502


# Errors whose text this application wrote for the person who caused them.
# BackendError is not one of them: it carries what a downstream system said,
# which may be an internal URL, a response body or a stack of library text.
_USER_FACING = (ValidationFailed, PermissionDenied, NotFound, Conflict, ApprovalRequired)


def public_error(exc: Exception, what: str) -> str:
    """The text of ``exc`` that a client may see.

    Our own user-facing errors keep their message. Anything else is logged
    with its traceback under a short reference, and the client gets a generic
    message naming that reference, so support can find the log line.
    """
    if isinstance(exc, _USER_FACING):
        return str(exc)

    import logging
    import secrets

    ref = secrets.token_hex(4)
    logging.getLogger("dnsmanager.errors").error(
        "%s failed (ref %s)", what, ref, exc_info=(type(exc), exc, exc.__traceback__)
    )
    if isinstance(exc, BackendError):
        return _("A backend system failed (reference %(ref)s).") % {"ref": ref}
    return _("Internal error (reference %(ref)s).") % {"ref": ref}
