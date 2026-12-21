"""Users, groups and API tokens.

Authentication and authorisation are deliberately separate here:

* **Authentication** answers "who is this?" and may come from anywhere — a
  local password with TOTP, Entra ID, another OIDC provider, LDAP or SAML.
  A provider may also gate access entirely (Entra ID's ``DNSAdmin`` group).
* **Authorisation** — which zones you may see and change — is always
  dnsmanager's own: users belong to groups, groups (and users) hold
  assignments on zones. That way a customer whose IdP has no useful groups,
  and one whose IdP has all of them, are both administered the same way.
"""

from __future__ import annotations

import secrets
import time
from hashlib import sha256

from django.contrib.auth.models import AbstractUser
from django.contrib.auth.models import UserManager as DjangoUserManager
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.core.crypto import decrypt, encrypt


class AuthProvider(models.TextChoices):
    LOCAL = "local", _("Local account")
    OIDC = "oidc", _("OIDC / Entra ID")
    LDAP = "ldap", _("LDAP / Active Directory")
    SAML = "saml", _("SAML")


def matching_totp_step(secret: str, code: str, *, after: int | None = None) -> int | None:
    """The time step ``code`` belongs to, or None when it is not valid.

    One step either side is accepted for clock drift; steps up to ``after``
    have been used already.
    """
    import pyotp

    code = (code or "").strip().replace(" ", "")
    if not secret or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // totp.interval
    for step in (now_step - 1, now_step, now_step + 1):
        if after is not None and step <= after:
            continue
        if pyotp.utils.strings_equal(totp.generate_otp(step), code):
            return step
    return None


class UserManager(DjangoUserManager):
    use_in_migrations = False

    def create_superuser(self, username, email=None, password=None, **extra_fields):
        # ``manage.py createsuperuser`` makes the first account of many an
        # installation, and without this it could do nothing in the interface.
        extra_fields.setdefault("is_dns_admin", True)
        return super().create_superuser(username, email, password, **extra_fields)


class User(AbstractUser):
    """An account, whatever authenticated it.

    ``is_dns_admin`` is the global administrator flag used throughout the
    application. Django's ``is_superuser`` is kept for the Django admin only,
    so that access to the raw database views can be granted separately from
    the ability to run DNS operations.
    """

    display_name = models.CharField(max_length=200, blank=True)
    auth_provider = models.CharField(
        max_length=16, choices=AuthProvider.choices, default=AuthProvider.LOCAL, db_index=True
    )
    # Stable identifier from the IdP: ``sub`` for OIDC, ``attribute:value`` for
    # LDAP (objectGUID, entryUUID, …) and for SAML with SAML_ID_ATTRIBUTE. Where
    # no such attribute exists it is the DN or the NameID. Matching on this
    # rather than on the name or mail address means a rename at the IdP does
    # not silently create a second account.
    external_id = models.CharField(max_length=255, blank=True, db_index=True)

    totp_secret_encrypted = models.TextField(blank=True, editable=False)
    totp_confirmed_at = models.DateTimeField(null=True, blank=True)
    # The last 30-second time step a code was accepted for. A code is valid for
    # up to three steps (clock drift); remembering the step makes each code
    # usable once, so one shoulder-surfed or phished code is not a session.
    totp_last_step = models.BigIntegerField(null=True, blank=True, editable=False)

    language = models.CharField(max_length=10, blank=True, default="",
                                help_text=_("Interface language. Empty follows the browser."))
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)

    # Set while the identity provider says that this person may not use the
    # application (no longer in the required group). API tokens rest until a
    # sign-in succeeds again. Not ``is_active``: that is an administrator's
    # decision, and nothing but an administrator reverses it.
    access_suspended_at = models.DateTimeField(null=True, blank=True, editable=False)

    is_dns_admin = models.BooleanField(
        default=False,
        verbose_name=_("DNS administrator"),
        help_text=_("May create and delete zones, manage users, groups and global settings."),
    )

    objects = UserManager()

    class Meta(AbstractUser.Meta):
        verbose_name = _("user")
        verbose_name_plural = _("users")

    def __str__(self):
        return self.display_name or self.get_username()

    def save(self, *args, **kwargs):
        if self.access_suspended_at and self.auth_provider == AuthProvider.LOCAL:
            # Only a sign-in through the provider ends a suspension, and a
            # local account has none.
            self.access_suspended_at = None
            if kwargs.get("update_fields") is not None:
                kwargs["update_fields"] = {*kwargs["update_fields"], "access_suspended_at"}
        super().save(*args, **kwargs)

    @property
    def totp_secret(self) -> str:
        """The secret in clear, or "" — also when it can no longer be read."""
        return decrypt(self.totp_secret_encrypted)

    @totp_secret.setter
    def totp_secret(self, value: str) -> None:
        self.totp_secret_encrypted = encrypt(value)

    @property
    def has_totp(self) -> bool:
        # Asks for the stored value, not the readable one: after a change of
        # SECRET_KEY the factor cannot be checked any more, and that has to
        # keep the account out, not let it in with the password alone.
        return bool(self.totp_secret_encrypted and self.totp_confirmed_at)

    @property
    def factor_marker(self) -> str:
        """Names the factor a sign-in has to pass; "" when there is none.

        Sessions and JWTs keep the marker they were created under. One that is
        older than the current factor has not passed it.
        """
        if self.auth_provider != AuthProvider.LOCAL or not self.has_totp:
            return ""
        return self.totp_confirmed_at.isoformat()

    @property
    def totp_unreadable(self) -> bool:
        return self.has_totp and not self.totp_secret

    def verify_totp(self, code: str) -> bool:
        """Check a TOTP code, accepting each time step at most once."""
        step = matching_totp_step(self.totp_secret, code, after=self.totp_last_step)
        if step is None:
            return False
        # One conditional UPDATE decides. Two requests with the same code both
        # get this far on the step they loaded; only one of them changes a row.
        claimed = (type(self).objects.filter(pk=self.pk)
                   .filter(models.Q(totp_last_step__isnull=True)
                           | models.Q(totp_last_step__lt=step))
                   .update(totp_last_step=step))
        if not claimed:
            return False
        self.totp_last_step = step
        return True

    def set_totp(self, secret: str, *, used_step: int | None) -> None:
        """Make ``secret`` the confirmed factor; its enrolment code is spent."""
        self.totp_secret = secret
        self.totp_confirmed_at = timezone.now()
        self.totp_last_step = used_step
        self.save(update_fields=self._TOTP_FIELDS)

    def clear_totp(self) -> None:
        self.totp_secret = ""
        self.totp_confirmed_at = None
        self.totp_last_step = None
        self.save(update_fields=self._TOTP_FIELDS)

    _TOTP_FIELDS = ("totp_secret_encrypted", "totp_confirmed_at", "totp_last_step")

    @property
    def group_ids(self) -> list[int]:
        return list(self.group_memberships.values_list("group_id", flat=True))


class Group(models.Model):
    """A group of users that zones can be assigned to.

    This is dnsmanager's own group, not ``django.contrib.auth``'s: it carries
    zone assignments rather than model permissions, and it can be fed from an
    IdP (``external_id``) or maintained by hand.
    """

    name = models.CharField(max_length=150, unique=True)
    description = models.TextField(blank=True)
    # Set when the group mirrors an IdP group; membership is then refreshed on
    # every login and manual edits would be overwritten.
    external_id = models.CharField(max_length=255, blank=True, db_index=True)
    source = models.CharField(max_length=16, choices=AuthProvider.choices, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    members = models.ManyToManyField(
        "accounts.User", through="accounts.GroupMembership", related_name="dns_groups"
    )

    class Meta:
        verbose_name = _("group")
        verbose_name_plural = _("groups")
        ordering = ["name"]

    def __str__(self):
        return self.name

    @property
    def is_managed_externally(self) -> bool:
        return bool(self.external_id)


class GroupMembership(models.Model):
    class Role(models.TextChoices):
        MEMBER = "member", _("Member")
        MANAGER = "manager", _("Manager")

    user = models.ForeignKey("accounts.User", on_delete=models.CASCADE,
                             related_name="group_memberships")
    group = models.ForeignKey(Group, on_delete=models.CASCADE, related_name="memberships")
    role = models.CharField(max_length=16, choices=Role.choices, default=Role.MEMBER,
                            help_text=_("Managers may add and remove members of this group."))
    joined_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("user", "group")]
        verbose_name = _("group membership")
        verbose_name_plural = _("group memberships")

    def __str__(self):
        return f"{self.user} in {self.group}"


class ApiToken(models.Model):
    """A bearer token for machine access.

    Only the hash is stored — the token itself is shown once, at creation.
    A token never grants more than its owner has; it is an authentication
    method, not a permission grant.
    """

    user = models.ForeignKey("accounts.User", on_delete=models.CASCADE, related_name="api_tokens")
    name = models.CharField(max_length=100, help_text=_("What uses this token."))
    prefix = models.CharField(max_length=12, db_index=True, editable=False)
    token_hash = models.CharField(max_length=64, unique=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    # Restricts a token to read-only calls — useful for monitoring and
    # inventory tooling that has no business changing a zone.
    read_only = models.BooleanField(default=False)

    class Meta:
        verbose_name = _("API token")
        verbose_name_plural = _("API tokens")
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.name} ({self.prefix}…)"

    @property
    def is_valid(self) -> bool:
        if self.revoked_at:
            return False
        return not (self.expires_at and self.expires_at <= timezone.now())

    @staticmethod
    def hash_token(raw: str) -> str:
        return sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def issue(cls, user, name: str, *, expires_at=None, read_only: bool = False):
        """Create a token and return ``(instance, raw_token)``."""
        raw = f"dnsm_{secrets.token_urlsafe(32)}"
        token = cls.objects.create(
            user=user,
            name=name,
            prefix=raw[:12],
            token_hash=cls.hash_token(raw),
            expires_at=expires_at,
            read_only=read_only,
        )
        return token, raw

    @classmethod
    def resolve(cls, raw: str):
        """Return the valid token for ``raw``, or None."""
        if not raw:
            return None
        token = cls.objects.filter(token_hash=cls.hash_token(raw)).select_related("user").first()
        if (token and token.is_valid and token.user.is_active
                and token.user.access_suspended_at is None):
            return token
        return None
