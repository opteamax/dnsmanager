"""Certificates, and where they come from.

Three ways to get one, because deployments differ:

* **Built-in ACME** — the stack talks to Let's Encrypt (or any ACME CA)
  itself. HTTP-01 through the bundled nginx, or DNS-01 answered by the very
  PowerDNS this application manages, which needs no plugin and no third-party
  credentials at all.
* **acme.sh** — for the operators who already have it, with its DNS API for a
  provider we do not speak. The stack ships the binary and drives it.
* **Manual** — generate a key and a CSR here and upload the signed
  certificate, or upload an existing key and certificate. For an internal CA,
  or a certificate somebody else buys.

Private keys are **files on the certificate volume**, mode 0600, never rows in
this database. What is stored here is metadata, plus the acme.sh DNS
credentials that have nowhere else to live — those are encrypted
(:mod:`apps.core.crypto`).
"""

from __future__ import annotations

import re as _re
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.core.crypto import decrypt, encrypt

# A certificate name, optionally a wildcard: letters, digits and inner hyphens
# per label, IDN in its xn-- form. The value is written into nginx
# configuration and handed to acme.sh, so nothing else may pass — a ';' or a
# newline in a server_name is a configuration directive of its own.
DOMAIN_RE = _re.compile(
    r"^(\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)
CERT_NAME_RE = _re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
CA_RE = _re.compile(r"^(?:[a-z0-9_]{1,40}|https://[A-Za-z0-9.:/_-]{1,200})$")
ENV_NAME_RE = _re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
# Variables that change how a process starts, what it executes or where
# acme.sh keeps its state. A DNS provider credential is never one of these.
# apps.tls.acme_sh refuses more: whatever the installed acme.sh reads itself.
ENV_NAME_DENIED = _re.compile(
    r"^(?:PATH|HOME|USER|USER_PATH|SHELL|ENV|BASH_ENV|IFS|PS4|CDPATH|GLOBIGNORE|PYTHON\w*|"
    r"LD_\w*|DYLD_\w*|GLIBC_\w*|MALLOC_\w*|GCONV_PATH|NLSPATH|LOCPATH|LC_\w*|LANG|TMPDIR|"
    r"HOSTALIASES|LOCALDOMAIN|RES_OPTIONS|POSIXLY_CORRECT|GREP_\w*|"
    r"OPENSSL_\w*|SSL_\w*|SSLKEYLOGFILE|CURL_\w*|WGETRC|SYSTEM_WGETRC|NETRC|"
    r"LE_\w*|ACME_\w*|CERT_\w*|CA_\w*|ACCOUNT_\w*|DOMAIN_\w*|LOG_\w*|"
    # The dns_oci plugin runs lines of this file through the shell's eval.
    r"OCI_CLI_CONFIG_FILE)$",
    _re.IGNORECASE,
)


def validate_domain(value: str) -> str:
    from apps.core.exceptions import ValidationFailed

    domain = (value or "").strip().lower().rstrip(".")
    if len(domain) > 253 or not DOMAIN_RE.match(domain):
        raise ValidationFailed(_("'%(value)s' is not a valid host name.") % {"value": value})
    return domain


def validate_env_name(name: str) -> str:
    from apps.core.exceptions import ValidationFailed

    name = (name or "").strip()
    if not ENV_NAME_RE.match(name) or ENV_NAME_DENIED.match(name):
        raise ValidationFailed(
            _("'%(name)s' cannot be used as an acme.sh credential name.") % {"name": name[:40]}
        )
    return name


def validate_env_value(name: str, value: str) -> str:
    """acme.sh keeps credentials in line-based files that its shell executes."""
    from apps.core.exceptions import ValidationFailed

    if any(ord(c) < 32 and c != "\t" for c in value):
        raise ValidationFailed(
            _("The value of '%(name)s' contains a line break or a control character.")
            % {"name": name}
        )
    return value


LETSENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"

# How long an attempt may stay in "issuing" before it counts as lost. The
# background task is stopped before that (apps.tls.tasks), so nothing is
# running any more when this has passed.
ISSUE_TIMEOUT = timedelta(minutes=35)


class AcmeAccount(models.Model):
    """An account at an ACME certificate authority.

    The account key lives on the certificate volume; only its location and the
    account URI the CA handed back are stored here.
    """

    name = models.CharField(max_length=100, unique=True)
    directory_url = models.URLField(
        default=LETSENCRYPT_PRODUCTION,
        help_text=_("ACME directory URL. Use the staging URL while testing — "
                    "production has rate limits that a debugging session hits fast."),
    )
    email = models.EmailField(
        help_text=_("Where the CA sends expiry warnings if renewal ever stops working."),
    )
    # External Account Binding — required by ZeroSSL, Sectigo, DigiCert and
    # most commercial ACME endpoints; unused by Let's Encrypt.
    eab_kid = models.CharField(max_length=255, blank=True, verbose_name=_("EAB key identifier"))
    eab_hmac_encrypted = models.TextField(blank=True)

    account_uri = models.URLField(blank=True, editable=False)
    registered_at = models.DateTimeField(null=True, blank=True, editable=False)
    tos_agreed = models.BooleanField(
        default=False,
        help_text=_("The CA's terms of service must be accepted before it will issue."),
    )
    is_default = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)
    last_error = models.TextField(blank=True)

    class Meta:
        verbose_name = _("ACME account")
        verbose_name_plural = _("ACME accounts")
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.ca_label})"

    def save(self, *args, **kwargs):
        if self.pk and kwargs.get("update_fields") is None:
            previous = AcmeAccount.objects.filter(pk=self.pk).values_list(
                "directory_url", flat=True
            ).first()
            if previous is not None and previous != self.directory_url:
                # The account URI belongs to the CA that issued it; at another
                # one this account still has to be registered.
                self.account_uri = ""
                self.registered_at = None
                self.last_error = ""
        super().save(*args, **kwargs)
        if self.is_default:
            AcmeAccount.objects.exclude(pk=self.pk).filter(is_default=True).update(
                is_default=False
            )

    @property
    def ca_label(self) -> str:
        if self.directory_url == LETSENCRYPT_PRODUCTION:
            return "Let's Encrypt"
        if self.directory_url == LETSENCRYPT_STAGING:
            return "Let's Encrypt (staging)"
        if "//" not in self.directory_url:
            return self.directory_url
        return self.directory_url.split("/")[2]

    @property
    def is_staging(self) -> bool:
        return self.directory_url == LETSENCRYPT_STAGING

    @property
    def is_registered(self) -> bool:
        return bool(self.account_uri)

    @property
    def eab_hmac(self) -> str:
        return decrypt(self.eab_hmac_encrypted)

    @eab_hmac.setter
    def eab_hmac(self, value: str) -> None:
        self.eab_hmac_encrypted = encrypt(value)



class Certificate(models.Model):
    """One certificate, however it is obtained."""

    class Mode(models.TextChoices):
        ACME = "acme", _("Automatic (ACME / Let's Encrypt)")
        ACME_SH = "acme_sh", _("Automatic via acme.sh")
        CSR = "csr", _("Key and CSR here, certificate uploaded")
        UPLOAD = "upload", _("Key and certificate uploaded")

    class Challenge(models.TextChoices):
        HTTP01 = "http-01", _("HTTP — this server answers on port 80")
        DNS01 = "dns-01", _("DNS — a TXT record proves control")

    class KeyType(models.TextChoices):
        ECDSA_P256 = "ecdsa-p256", _("ECDSA P-256 — small and fast, the sensible default")
        RSA_2048 = "rsa-2048", _("RSA 2048 — for clients too old for ECDSA")
        RSA_4096 = "rsa-4096", _("RSA 4096")

    class State(models.TextChoices):
        NEW = "new", _("Not issued yet")
        AWAITING_CERTIFICATE = "awaiting", _("Waiting for the signed certificate")
        ISSUING = "issuing", _("Issuing")
        ACTIVE = "active", _("Active")
        EXPIRING = "expiring", _("Expiring soon")
        EXPIRED = "expired", _("Expired")
        FAILED = "failed", _("Last attempt failed")

    name = models.SlugField(
        max_length=100, unique=True,
        help_text=_("Short name. Also the directory the files are written to."),
    )
    primary_domain = models.CharField(max_length=253)
    additional_domains = models.JSONField(
        default=list, blank=True,
        help_text=_("Further names the certificate should cover."),
    )

    mode = models.CharField(max_length=16, choices=Mode.choices, default=Mode.ACME)
    key_type = models.CharField(max_length=16, choices=KeyType.choices, default=KeyType.ECDSA_P256)

    # ── ACME (built-in) ──
    acme_account = models.ForeignKey(AcmeAccount, null=True, blank=True,
                                     on_delete=models.PROTECT, related_name="certificates")
    challenge = models.CharField(max_length=16, choices=Challenge.choices, default=Challenge.HTTP01)

    # ── acme.sh ──
    acme_sh_ca = models.CharField(
        max_length=64, default="letsencrypt", blank=True,
        help_text=_("acme.sh CA shorthand: letsencrypt, letsencrypt_test, zerossl…, "
                    "or an https directory URL."),
    )
    acme_sh_email = models.EmailField(
        blank=True, verbose_name=_("CA account email"),
        help_text=_("Address acme.sh registers at the CA with. Required by ZeroSSL."),
    )
    acme_sh_dns_plugin = models.CharField(
        max_length=64, blank=True,
        help_text=_("acme.sh DNS API, e.g. dns_cf or dns_hetzner. Empty uses HTTP-01 "
                    "through this server."),
    )
    acme_sh_env_encrypted = models.TextField(blank=True, editable=False)
    # Names only, so the form can show which credentials are set without ever
    # showing their values.
    acme_sh_env_keys = models.JSONField(default=list, blank=True, editable=False)

    # ── Renewal ──
    auto_renew = models.BooleanField(default=True)
    renew_before_days = models.PositiveSmallIntegerField(
        default=30,
        help_text=_("Renew this many days before expiry. Let's Encrypt certificates "
                    "last 90 days, so 30 leaves two more chances if one fails."),
    )

    # ── State ──
    state = models.CharField(max_length=16, choices=State.choices, default=State.NEW,
                             db_index=True)
    is_default = models.BooleanField(
        default=False,
        help_text=_("The certificate the web interface is served with."),
    )
    serial = models.CharField(max_length=64, blank=True, editable=False)
    fingerprint_sha256 = models.CharField(max_length=95, blank=True, editable=False)
    issuer = models.CharField(max_length=255, blank=True, editable=False)
    not_before = models.DateTimeField(null=True, blank=True, editable=False)
    not_after = models.DateTimeField(null=True, blank=True, editable=False)
    last_issued_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_attempt_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_error = models.TextField(blank=True, editable=False)
    # The expiry date the operator was already warned about. A replacement has
    # another one, and gets a warning of its own.
    expiry_warned_for = models.DateTimeField(null=True, blank=True, editable=False)

    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("certificate")
        verbose_name_plural = _("certificates")
        ordering = ["primary_domain"]

    def __str__(self):
        return f"{self.primary_domain} ({self.get_state_display()})"

    def save(self, *args, **kwargs):
        self.validate_identifiers()
        super().save(*args, **kwargs)
        fields = kwargs.get("update_fields")
        # Only a save that writes the flag may take it from the others: a
        # worker finishing a long order holds an instance from its start.
        if self.is_default and (fields is None or "is_default" in fields):
            Certificate.objects.exclude(pk=self.pk).filter(is_default=True).update(is_default=False)

    def validate_identifiers(self) -> None:
        """Check every value that reaches nginx configuration or acme.sh.

        Run on every save, not only in forms: the API, the edit form (which
        sets the domains after validation) and any later caller all end here.
        """
        from apps.core.exceptions import ValidationFailed
        from apps.tls.acme_sh import validate_plugin

        if not CERT_NAME_RE.match(self.name or ""):
            raise ValidationFailed(
                _("A certificate name is lower-case letters, digits and hyphens.")
            )
        self.primary_domain = validate_domain(self.primary_domain)
        self.additional_domains = [validate_domain(d) for d in (self.additional_domains or [])]
        self.acme_sh_dns_plugin = validate_plugin(self.acme_sh_dns_plugin)
        if self.acme_sh_ca and not CA_RE.match(self.acme_sh_ca):
            raise ValidationFailed(
                _("The acme.sh CA is a short name such as 'letsencrypt', or an https URL.")
            )

    def clean(self):
        from django.core.exceptions import ValidationError

        from apps.core.exceptions import ValidationFailed

        super().clean()
        if not self.primary_domain:
            # Reported by the field itself; a second message about '' helps nobody.
            return
        try:
            self.validate_identifiers()
        except ValidationFailed as exc:
            raise ValidationError(str(exc)) from None

    # ── domains ─────────────────────────────────────────────────────────────

    @property
    def domains(self) -> list[str]:
        return [self.primary_domain, *(self.additional_domains or [])]

    # ── files ───────────────────────────────────────────────────────────────

    @property
    def directory(self):
        from apps.tls.storage import certificate_dir

        return certificate_dir(self.name)

    @property
    def key_path(self):
        return self.directory / "privkey.pem"

    @property
    def certificate_path(self):
        return self.directory / "fullchain.pem"

    @property
    def csr_path(self):
        return self.directory / "request.csr"

    @property
    def pending_key_path(self):
        """Key of an open CSR, while another certificate is still in use.

        It must not touch privkey.pem before its certificate has arrived: nginx
        refuses to start with a key and a certificate that do not match.
        """
        return self.directory / "request.key"

    @property
    def has_key(self) -> bool:
        return self.key_path.exists()

    @property
    def has_certificate(self) -> bool:
        return self.certificate_path.exists()

    # ── lifecycle ───────────────────────────────────────────────────────────

    @property
    def days_remaining(self) -> int | None:
        if not self.not_after:
            return None
        return (self.not_after - timezone.now()).days

    @property
    def is_due_for_renewal(self) -> bool:
        if not self.auto_renew or self.mode in (self.Mode.CSR, self.Mode.UPLOAD):
            return False
        if not self.not_after:
            return self.state in (self.State.NEW, self.State.FAILED)
        return timezone.now() >= self.not_after - timedelta(days=self.renew_before_days)

    @property
    def is_issuing(self) -> bool:
        """Is an attempt running (or queued) right now?"""
        return (
            self.state == self.State.ISSUING
            and self.last_attempt_at is not None
            and timezone.now() - self.last_attempt_at < ISSUE_TIMEOUT
        )

    @property
    def key_type_name(self) -> str:
        """The key type without the advice that goes with it in the form."""
        return self.get_key_type_display().split(" — ")[0]

    @property
    def is_automatic(self) -> bool:
        return self.mode in (self.Mode.ACME, self.Mode.ACME_SH)

    def refresh_state(self) -> str:
        """Recompute the state from the certificate on disk."""
        if self.is_issuing:
            return self.state
        if self.state == self.State.ISSUING and not self.last_error:
            self.last_error = str(_("The last attempt was interrupted before it finished."))
        if not self.has_certificate:
            if self.state == self.State.AWAITING_CERTIFICATE:
                return self.state
            self.state = self.State.FAILED if self.last_error else self.State.NEW
        elif self.not_after and self.not_after <= timezone.now():
            self.state = self.State.EXPIRED
        elif self.days_remaining is not None and self.days_remaining <= self.renew_before_days:
            self.state = self.State.EXPIRING
        else:
            self.state = self.State.ACTIVE
        return self.state

    # ── acme.sh credentials ─────────────────────────────────────────────────

    @property
    def acme_sh_env(self) -> dict:
        import json

        raw = decrypt(self.acme_sh_env_encrypted)
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except ValueError:
            return {}

    def set_acme_sh_env(self, values: dict) -> None:
        import json

        cleaned = {validate_env_name(k): validate_env_value(k, str(v))
                   for k, v in (values or {}).items() if k.strip()}
        self.acme_sh_env_encrypted = encrypt(json.dumps(cleaned)) if cleaned else ""
        self.acme_sh_env_keys = sorted(cleaned)


class CertificateEvent(models.Model):
    """What happened to a certificate, and when.

    Separate from the general audit log because this is the timeline an
    operator wants when a renewal has been failing quietly for three weeks:
    every attempt, its outcome, and the CA's own words.
    """

    class Kind(models.TextChoices):
        CREATED = "created", _("Created")
        ISSUED = "issued", _("Issued")
        RENEWED = "renewed", _("Renewed")
        UPLOADED = "uploaded", _("Uploaded")
        CSR_CREATED = "csr", _("Key and CSR created")
        FAILED = "failed", _("Failed")
        REVOKED = "revoked", _("Revoked")
        DEPLOYED = "deployed", _("Deployed to the web server")

    certificate = models.ForeignKey(Certificate, on_delete=models.CASCADE, related_name="events")
    at = models.DateTimeField(auto_now_add=True, db_index=True)
    kind = models.CharField(max_length=16, choices=Kind.choices)
    message = models.CharField(max_length=500)
    detail = models.TextField(blank=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                              on_delete=models.SET_NULL, related_name="+")

    class Meta:
        verbose_name = _("certificate event")
        verbose_name_plural = _("certificate events")
        ordering = ["-at"]

    def __str__(self):
        return f"{self.certificate.primary_domain}: {self.message}"
