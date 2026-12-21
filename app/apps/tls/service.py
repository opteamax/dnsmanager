"""Certificate operations.

The one entry point for everything that changes certificate state, so the
interface, the API and the renewal task cannot drift apart — and so every
outcome lands in the certificate's own timeline as well as the audit log.
"""

from __future__ import annotations

import logging
import shutil
from datetime import datetime

from django.db import transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from apps.core import audit
from apps.core.exceptions import BackendError, Conflict, PermissionDenied, ValidationFailed
from apps.notifications import service as notifications
from apps.tls import acme_client, acme_sh, keys, nginx, storage
from apps.tls.models import ISSUE_TIMEOUT, AcmeAccount, Certificate, CertificateEvent

logger = logging.getLogger(__name__)

# What an operator configures, as opposed to what issuing writes.
SETTINGS_FIELDS = (
    "primary_domain", "additional_domains", "mode", "key_type", "acme_account_id",
    "challenge", "acme_sh_ca", "acme_sh_email", "acme_sh_dns_plugin",
    "acme_sh_env_encrypted", "acme_sh_env_keys", "auto_renew", "renew_before_days",
    "is_default",
)
# What installing a certificate writes. Named, because issuing takes minutes
# and must not write back settings as they were when it started.
ISSUED_FIELDS = (
    "serial", "fingerprint_sha256", "issuer", "not_before", "not_after",
    "last_issued_at", "last_error", "state", "updated_at",
)


def require_admin(user) -> None:
    """Certificates are installation-wide, so they are an administrator's job."""
    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may manage certificates."))


def _event(certificate, kind: str, message: str, *, detail: str = "", actor=None):
    return CertificateEvent.objects.create(
        certificate=certificate, kind=kind, message=message[:500],
        detail=detail[:5000], actor=actor if getattr(actor, "pk", None) else None,
    )


# ─────────────────────────────────────────────────────────────────────────────
# ACME accounts
# ─────────────────────────────────────────────────────────────────────────────

def save_account(user, account: AcmeAccount, *, hmac: str | None = None) -> AcmeAccount:
    require_admin(user)
    if hmac is not None and hmac != "":
        account.eab_hmac = hmac
    created = account.pk is None
    account.save()
    audit.record("create" if created else "update", "acme_account",
                 summary=_("ACME account %(name)s saved") % {"name": account.name},
                 object_id=account.pk)
    return account


def register_account(user, account: AcmeAccount) -> AcmeAccount:
    require_admin(user)
    try:
        acme_client.register(account)
    except (BackendError, ValidationFailed) as exc:
        account.last_error = str(exc)
        account.save(update_fields=["last_error"])
        audit.record("error", "acme_account",
                     summary=_("Registration at %(ca)s failed") % {"ca": account.ca_label},
                     object_id=account.pk, success=False, detail=str(exc))
        raise
    audit.record("create", "acme_account",
                 summary=_("Registered at %(ca)s") % {"ca": account.ca_label},
                 object_id=account.pk, after={"uri": account.account_uri})
    return account


# ─────────────────────────────────────────────────────────────────────────────
# Certificates
# ─────────────────────────────────────────────────────────────────────────────

@transaction.atomic
def create_certificate(user, **fields) -> Certificate:
    require_admin(user)
    certificate = Certificate(created_by=user, **fields)
    certificate.full_clean(exclude=["created_by"])
    certificate.save()
    _event(certificate, CertificateEvent.Kind.CREATED,
           _("Created for %(domains)s") % {"domains": ", ".join(certificate.domains)},
           actor=user)
    audit.record("create", "certificate",
                 summary=_("Certificate %(name)s created") % {"name": certificate.name},
                 object_id=certificate.pk, after={"domains": certificate.domains,
                                                  "mode": certificate.mode})
    return certificate


def update_certificate(user, certificate: Certificate) -> Certificate:
    """Save changed settings, record them, and bring the web server in line."""
    require_admin(user)
    stored = Certificate.objects.get(pk=certificate.pk)
    changed = [f for f in SETTINGS_FIELDS if getattr(stored, f) != getattr(certificate, f)]
    if not changed:
        return certificate
    certificate.save(update_fields=[*changed, "updated_at"])

    # That credentials were replaced belongs in the log, their value does not.
    shown = [f for f in changed if f != "acme_sh_env_encrypted"]
    after = {f: getattr(certificate, f) for f in shown}
    if "acme_sh_env_encrypted" in changed:
        after["acme_sh_credentials"] = "replaced"
    audit.record("update", "certificate",
                 summary=_("Certificate %(name)s changed") % {"name": certificate.name},
                 object_id=certificate.pk, before={f: getattr(stored, f) for f in shown},
                 after=after)
    deploy(certificate)
    return certificate


def _refuse_while_issuing(certificate: Certificate) -> None:
    """Two writers would leave the key of one with the certificate of the other."""
    current = Certificate.objects.filter(pk=certificate.pk).first()
    if current is not None and current.is_issuing:
        raise ValidationFailed(
            _("%(name)s is being issued right now. Wait until that has finished.")
            % {"name": certificate.name}
        )


def delete_certificate(user, certificate: Certificate) -> None:
    """Remove a certificate, its files and its server block."""
    require_admin(user)
    remove_certificate(certificate)


def remove_certificate(certificate: Certificate) -> None:
    """The removal itself, for callers with a permission check of their own."""
    _refuse_while_issuing(certificate)
    name, domains = certificate.name, certificate.domains

    with storage.locked():
        directory = certificate.directory
        certificate.delete()
        # acme.sh keeps a copy of the key, and the credentials.
        for path in (directory, storage.acme_sh_dir(name)):
            if path.exists():
                shutil.rmtree(path)
        nginx.deploy()

    audit.record("delete", "certificate",
                 summary=_("Certificate %(name)s deleted") % {"name": name},
                 object_id=name, before={"domains": domains})


def _claim(certificate: Certificate) -> None:
    """Mark the certificate as being issued, unless somebody else is at it."""
    now = timezone.now()
    claimed = (
        Certificate.objects.filter(pk=certificate.pk)
        .exclude(state=Certificate.State.ISSUING, last_attempt_at__gt=now - ISSUE_TIMEOUT)
        .update(state=Certificate.State.ISSUING, last_attempt_at=now)
    )
    if not claimed:
        raise ValidationFailed(
            _("%(name)s is being issued right now. Wait until that has finished.")
            % {"name": certificate.name}
        )
    certificate.state = Certificate.State.ISSUING
    certificate.last_attempt_at = now


def _require_issuable(user, certificate: Certificate) -> None:
    if user is not None:
        require_admin(user)
    if not certificate.is_automatic:
        raise ValidationFailed(
            _("This certificate is managed by hand — upload the signed certificate "
              "instead of requesting one.")
        )


def request_issue(user, certificate: Certificate, *, force: bool = False) -> Certificate:
    """Start issuing in the background.

    Waiting for nameservers and the CA can take many minutes, which no web
    request survives. The outcome is on the certificate: its state, its last
    error and its timeline.
    """
    from apps.tls.tasks import issue_certificate

    _require_issuable(user, certificate)
    _claim(certificate)
    try:
        issue_certificate.delay(certificate.pk, getattr(user, "pk", None), force,
                                certificate.last_attempt_at.isoformat())
    except Exception as exc:
        _record_failure(certificate, exc, user)
        raise BackendError(
            _("The background worker could not be reached: %(error)s") % {"error": exc}
        ) from exc
    return certificate


def issue(user, certificate: Certificate, *, force: bool = False,
          claim: datetime | None = None) -> Certificate:
    """Obtain (or renew) a certificate, whichever way it is configured.

    Blocks until the CA has answered; :func:`request_issue` is the one for web
    requests and passes its claim, the time it marked the attempt with. A claim
    starts one attempt: a task that was delivered twice, or that waited until
    somebody else took over, raises :class:`Conflict`.
    """
    _require_issuable(user, certificate)
    if claim is not None:
        # The wait in the queue does not count against the attempt.
        now = timezone.now()
        if not (Certificate.objects.filter(pk=certificate.pk, last_attempt_at=claim,
                                           state=Certificate.State.ISSUING)
                .update(last_attempt_at=now)):
            raise Conflict(_("This attempt has already been made or replaced by a later one."))
        certificate.state = Certificate.State.ISSUING
        certificate.last_attempt_at = now
    else:
        _claim(certificate)

    try:
        if certificate.mode == Certificate.Mode.ACME:
            key, chain = _issue_acme(certificate)
        else:
            key, chain = acme_sh.issue(certificate, force=force)
        fingerprint = keys.describe(keys.load_certificates(chain)[0])["fingerprint_sha256"]
        unchanged = (certificate.has_certificate
                     and fingerprint == certificate.fingerprint_sha256)
        _install_pair(certificate, key, chain)
    except Exception as exc:
        _record_failure(certificate, exc, user)
        raise

    if unchanged:
        # acme.sh found it not due yet: nothing was renewed, nothing failed.
        certificate.state = Certificate.State.ACTIVE
        certificate.last_error = ""
        certificate.refresh_state()
        certificate.save(update_fields=["state", "last_error"])
        deploy()
        return certificate

    renewed = bool(certificate.last_issued_at)
    _record_certificate(certificate, chain)
    _event(certificate,
           CertificateEvent.Kind.RENEWED if renewed else CertificateEvent.Kind.ISSUED,
           _("Valid until %(date)s") % {"date": certificate.not_after.strftime("%Y-%m-%d")},
           actor=user)
    audit.record("update", "certificate",
                 summary=_("Certificate %(name)s issued") % {"name": certificate.name},
                 object_id=certificate.pk,
                 after={"not_after": certificate.not_after.isoformat(),
                        "issuer": certificate.issuer})
    deploy(certificate)
    return certificate


def _record_failure(certificate: Certificate, exc: Exception, user) -> None:
    certificate.state = Certificate.State.FAILED
    certificate.last_error = (str(exc) or type(exc).__name__)[:5000]
    certificate.save(update_fields=["state", "last_error"])
    _event(certificate, CertificateEvent.Kind.FAILED,
           _("Issuing failed"), detail=certificate.last_error, actor=user)
    audit.record("error", "certificate",
                 summary=_("Issuing %(name)s failed") % {"name": certificate.name},
                 object_id=certificate.pk, success=False, detail=certificate.last_error)
    if user is None:
        # Nobody is watching: the daily renewal.
        notify_about("certificate_failed", certificate)


def notify_about(event: str, certificate: Certificate) -> None:
    """Without the error text: it is the CA's or acme.sh's, and on the page."""
    expires = certificate.not_after
    notifications.notify(
        event, certificate=certificate.name,
        path=reverse("tls:detail", args=[certificate.pk]),
        facts=[(gettext_lazy("Domains"), ", ".join(certificate.domains)),
               (gettext_lazy("Valid until"), expires and expires.strftime("%Y-%m-%d"))])


def _issue_acme(certificate: Certificate) -> tuple[bytes, bytes]:
    """Built-in ACME: our own key, our own CSR, the library's protocol."""
    # A fresh key on every renewal. Reusing one is convenient for pinning and
    # unhelpful for everything else; the cost here is milliseconds.
    key = keys.generate_private_key(certificate.key_type)
    csr = keys.build_csr(key, certificate.domains)

    chain = acme_client.issue(certificate, csr_pem=csr)
    return keys.private_key_pem(key), keys.order_chain(chain)


def _install_pair(certificate: Certificate, key_pem, chain) -> None:
    """Put a key and its certificate where nginx reads them — only together.

    Written from what was parsed, never as it came in: PEM allows any text
    around its blocks, and such a file would mean something else to whoever
    reads it as something else.
    """
    key = keys.load_private_key(key_pem)
    ordered = keys.order_chain(chain)
    certificates = keys.load_certificates(ordered)
    if not keys.key_matches_certificate(key, certificates[0]):
        raise BackendError(_("The issued certificate does not match its private key."))
    keys.check_loadable(key, certificates)
    with storage.locked():
        storage.certificate_dir(certificate.name, create=True)
        storage.write_private(certificate.key_path, keys.private_key_pem(key))
        storage.write_public(certificate.certificate_path, ordered)


def _record_certificate(certificate: Certificate, chain: bytes) -> None:
    info = keys.describe(keys.load_certificates(chain)[0])
    certificate.serial = info["serial"]
    certificate.fingerprint_sha256 = info["fingerprint_sha256"]
    certificate.issuer = info["issuer"][:255]
    certificate.not_before = info["not_before"]
    certificate.not_after = info["not_after"]
    certificate.last_issued_at = timezone.now()
    certificate.last_error = ""
    certificate.state = Certificate.State.ACTIVE
    certificate.refresh_state()
    certificate.save(update_fields=ISSUED_FIELDS)


# ─────────────────────────────────────────────────────────────────────────────
# Manual paths
# ─────────────────────────────────────────────────────────────────────────────

def generate_csr(user, certificate: Certificate, **subject) -> bytes:
    """Create a private key here and hand out the CSR to be signed elsewhere.

    The key never leaves this host — which is the entire reason to generate a
    CSR rather than accept a key and certificate by mail.
    """
    require_admin(user)
    _refuse_while_issuing(certificate)
    storage.certificate_dir(certificate.name, create=True)

    key = keys.generate_private_key(certificate.key_type)
    csr = keys.build_csr(key, certificate.domains, **subject)

    path = certificate.pending_key_path if certificate.has_certificate else certificate.key_path
    storage.write_private(path, keys.private_key_pem(key))
    storage.write_public(certificate.csr_path, csr)

    certificate.mode = Certificate.Mode.CSR
    certificate.state = Certificate.State.AWAITING_CERTIFICATE
    certificate.refresh_state()
    certificate.save(update_fields=["mode", "state"])

    _event(certificate, CertificateEvent.Kind.CSR_CREATED,
           _("Key and CSR created for %(domains)s")
           % {"domains": ", ".join(certificate.domains)}, actor=user)
    audit.record("create", "certificate_csr",
                 summary=_("CSR created for %(name)s") % {"name": certificate.name},
                 object_id=certificate.pk, after={"domains": certificate.domains})
    return csr


def upload_certificate(user, certificate: Certificate, *, certificate_pem: str,
                       key_pem: str | None = None) -> Certificate:
    """Install a certificate signed elsewhere.

    With a key: both are stored. Without: the key generated for the CSR is
    used (or the current one, for a certificate reissued with the same key),
    and the certificate has to match it — which is checked before anything is
    written, because an installed mismatch takes the site down at the next
    reload.
    """
    require_admin(user)
    _refuse_while_issuing(certificate)

    pending = certificate.pending_key_path
    candidates = [path.read_text() for path in (pending, certificate.key_path)
                  if path.exists()]
    if key_pem:
        keys.load_private_key(key_pem)          # parse before trusting it
        key = key_pem
    elif candidates:
        leaf = keys.load_certificates(keys.order_chain(certificate_pem))[0]
        key = next(
            (k for k in candidates
             if keys.key_matches_certificate(keys.load_private_key(k), leaf)),
            candidates[0],
        )
    else:
        raise ValidationFailed(
            _("There is no private key for this certificate. Upload the key as well, "
              "or create a key and CSR here first.")
        )

    keys.validate_certificate_for(certificate_pem, key_pem=key,
                                  domains=certificate.domains)
    ordered = keys.order_chain(certificate_pem)

    _install_pair(certificate, key, ordered)
    if pending.exists() and keys.key_matches_certificate(
            keys.load_private_key(pending.read_text()), keys.load_certificates(ordered)[0]):
        pending.unlink()

    certificate.mode = (Certificate.Mode.UPLOAD if key_pem
                        else Certificate.Mode.CSR)
    certificate.save(update_fields=["mode"])
    _record_certificate(certificate, ordered)

    _event(certificate, CertificateEvent.Kind.UPLOADED,
           _("Certificate uploaded, valid until %(date)s")
           % {"date": certificate.not_after.strftime("%Y-%m-%d")}, actor=user)
    audit.record("update", "certificate",
                 summary=_("Certificate %(name)s uploaded") % {"name": certificate.name},
                 object_id=certificate.pk,
                 after={"not_after": certificate.not_after.isoformat(),
                        "issuer": certificate.issuer})
    deploy(certificate)
    return certificate


# ─────────────────────────────────────────────────────────────────────────────
# Deployment and renewal
# ─────────────────────────────────────────────────────────────────────────────

def deploy(certificate: Certificate | None = None) -> int:
    """Write the server blocks and ask nginx to reload."""
    count = nginx.deploy()
    if certificate is not None:
        _event(certificate, CertificateEvent.Kind.DEPLOYED,
               _("Web server configuration updated"))
    return count


def set_default(user, certificate: Certificate) -> Certificate:
    require_admin(user)
    certificate.is_default = True
    certificate.save()
    deploy(certificate)
    audit.record("update", "certificate",
                 summary=_("%(name)s is now the default certificate")
                 % {"name": certificate.name}, object_id=certificate.pk)
    return certificate


def refresh_all_states() -> dict:
    """Recompute every certificate's state from what is on disk."""
    counts = {"active": 0, "expiring": 0, "expired": 0, "other": 0}
    for certificate in Certificate.objects.all():
        before = certificate.state
        state = certificate.refresh_state()
        if state != before:
            # Only if nobody changed it meanwhile — a worker may just have
            # finished (or started) with this certificate.
            Certificate.objects.filter(pk=certificate.pk, state=before).update(
                state=state, last_error=certificate.last_error
            )
        counts[state if state in counts else "other"] += 1
    return counts


def due_for_renewal() -> list[Certificate]:
    return [c for c in Certificate.objects.filter(auto_renew=True) if c.is_due_for_renewal]
