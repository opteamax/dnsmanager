"""Scheduled certificate work.

Renewal is the part nobody watches until it breaks, so it runs daily, tries
early (30 days before expiry by default, which leaves two more chances), and
records every attempt on the certificate's own timeline.
"""

from __future__ import annotations

import logging

from celery import shared_task
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext as _

from apps.core import audit
from apps.core.middleware import acting_as
from apps.tls import acme_sh, nginx, service
from apps.tls.models import Certificate, CertificateEvent

logger = logging.getLogger(__name__)

# DNS-01 waits up to 10 minutes for the nameservers and 10 more for the CA. The
# soft limit still lets the order clean up its TXT records; both stay below
# models.ISSUE_TIMEOUT, after which an attempt counts as lost.
ISSUE_SOFT_LIMIT = 25 * 60
ISSUE_HARD_LIMIT = 30 * 60


@shared_task(name="tls.issue", soft_time_limit=ISSUE_SOFT_LIMIT, time_limit=ISSUE_HARD_LIMIT)
def issue_certificate(certificate_id: int, user_id: int | None = None,
                      force: bool = False, claim: str | None = None) -> dict:
    """Issue or renew one certificate, marked by :func:`service.request_issue`."""
    from apps.accounts.models import User

    certificate = Certificate.objects.filter(pk=certificate_id).first()
    if certificate is None:
        return {"certificate": certificate_id, "error": "deleted"}
    user = User.objects.filter(pk=user_id).first() if user_id else None

    with acting_as(user):
        try:
            service.issue(user, certificate, force=force,
                          claim=parse_datetime(claim) if claim else None)
        except Exception as exc:
            # Recorded on the certificate, where the operator looks.
            logger.warning("issuing %s failed: %s", certificate.name, exc)
            return {"certificate": certificate.name, "error": str(exc)}
    return {"certificate": certificate.name, "state": certificate.state}


@shared_task(name="tls.renew_due")
def renew_due() -> dict:
    """Start a renewal for every automatic certificate close enough to expiry.

    One task each: a certificate that waits for a dead nameserver until its
    time is up must not take the time of the others.
    """
    service.refresh_all_states()
    due = service.due_for_renewal()

    started, failed = [], []
    for certificate in due:
        try:
            service.request_issue(None, certificate)
            started.append(certificate.name)
        except Exception as exc:
            failed.append({"certificate": certificate.name, "error": str(exc)})
            logger.warning("renewal of %s could not be started: %s", certificate.name, exc)

    result = {"checked": Certificate.objects.count(), "due": len(due),
              "started": started, "failed": failed}
    if due:
        audit.record("sync", "certificate", summary=_("Certificate renewal run"),
                     after=result, success=not failed, detail=str(result))
    return result


@shared_task(name="tls.check_expiry")
def check_expiry() -> dict:
    """Notice certificates that are running out and that nothing here renews.

    A manually managed certificate cannot be renewed here, but letting it
    expire silently is exactly the failure this page exists to prevent — so it
    still gets an entry on its timeline, once per expiry date.
    """
    # Runs soon after an upgrade, also where nothing is due for months.
    try:
        acme_sh.split_shared_home()
    except OSError:
        logger.exception("could not split up the shared acme.sh home")
    counts = service.refresh_all_states()

    for certificate in Certificate.objects.filter(
        state__in=[Certificate.State.EXPIRING, Certificate.State.EXPIRED],
        not_after__isnull=False,
    ):
        if certificate.is_automatic and certificate.auto_renew:
            continue
        if certificate.expiry_warned_for == certificate.not_after:
            continue
        Certificate.objects.filter(pk=certificate.pk).update(
            expiry_warned_for=certificate.not_after
        )
        CertificateEvent.objects.create(
            certificate=certificate,
            kind=CertificateEvent.Kind.FAILED,
            message=_("Expires in %(days)d day(s) and is not renewed automatically")
            % {"days": max(certificate.days_remaining or 0, 0)},
            detail=_("Upload a replacement, or switch this certificate to an "
                     "automatic mode."),
        )
        service.notify_about("certificate_expiring", certificate)
    return counts


@shared_task(name="tls.deploy")
def deploy() -> dict:
    """Rewrite the web server configuration — used after a restore or a manual fix."""
    return {"server_blocks": nginx.deploy()}
