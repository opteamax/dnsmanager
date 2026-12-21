"""Where notifications go, and what is on its way there."""

from __future__ import annotations

import uuid
from urllib.parse import urlsplit

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.core.crypto import decrypt, encrypt
from apps.core.models import TimestampedModel


class Channel(TimestampedModel):
    class Kind(models.TextChoices):
        EMAIL = "email", _("Email")
        MATRIX = "matrix", "Matrix"
        TEAMS = "teams", "Microsoft Teams"
        WEBHOOK = "webhook", _("Webhook")

    name = models.CharField(max_length=100, unique=True, verbose_name=_("Name"))
    kind = models.CharField(max_length=16, choices=Kind.choices, editable=False)
    enabled = models.BooleanField(default=True, verbose_name=_("Enabled"))
    language = models.CharField(max_length=10, choices=settings.LANGUAGES, default="en",
                                verbose_name=_("Language of the messages"))
    # Keys of events.EVENTS.
    events = models.JSONField(default=list)
    group = models.ForeignKey(
        "accounts.Group", null=True, blank=True, on_delete=models.CASCADE, related_name="+",
        verbose_name=_("Only zones of this group"),
        help_text=_("Reports only on zones assigned to this group, and not on certificates. "
                    "Empty: everything."),
    )

    # Email
    recipients = models.TextField(blank=True, verbose_name=_("Recipients"),
                                  help_text=_("Email addresses, one per line."))
    include_people = models.BooleanField(
        default=False, verbose_name=_("Also the people concerned"),
        help_text=_("Whoever may approve a waiting change; whoever requested a change or "
                    "scheduled a record. Uses the email address in their account."),
    )
    # Matrix
    homeserver = models.URLField(
        blank=True, verbose_name=_("Homeserver"),
        help_text=_("Base URL of the server the account is on, for example "
                    "https://matrix.example.com."))
    room_id = models.CharField(
        max_length=255, blank=True, verbose_name=_("Room ID"),
        help_text=_("The internal ID that starts with an exclamation mark, not the #address. "
                    "The account has to be a member of the room."))
    # Matrix: the access token. Teams and webhooks: the URL, which may carry a token.
    secret_encrypted = models.TextField(blank=True, editable=False)
    # Webhook: the key that signs each request, if the receiver checks signatures.
    signing_key_encrypted = models.TextField(blank=True, editable=False)

    # A worker is sending for this channel. A time and not a flag, so that a
    # worker that died does not hold the channel for good.
    busy_until = models.DateTimeField(null=True, blank=True, editable=False)
    # The target itself fails: how often in a row, and when to try it again.
    failures = models.PositiveIntegerField(default=0, editable=False)
    retry_at = models.DateTimeField(null=True, blank=True, editable=False)

    class Meta:
        verbose_name = _("notification channel")
        verbose_name_plural = _("notification channels")
        ordering = ["name"]

    def __str__(self):
        return self.name

    @property
    def secret(self) -> str:
        return decrypt(self.secret_encrypted)

    @secret.setter
    def secret(self, value: str) -> None:
        self.secret_encrypted = encrypt(value)

    @property
    def signing_key(self) -> str:
        return decrypt(self.signing_key_encrypted)

    @signing_key.setter
    def signing_key(self, value: str) -> None:
        self.signing_key_encrypted = encrypt(value)

    @property
    def addresses(self) -> list[str]:
        return [line.strip() for line in self.recipients.splitlines() if line.strip()]

    @property
    def target(self) -> str:
        """Where this goes, without anything secret."""
        if self.kind == self.Kind.WEBHOOK:
            # The host only: path and query may hold a token.
            return urlsplit(self.secret).hostname or ""
        return self.room_id or ", ".join(self.addresses)


class Delivery(models.Model):
    """One message to one recipient. Written with the change it reports, sent afterwards."""

    class State(models.TextChoices):
        PENDING = "pending", _("Waiting")
        SENT = "sent", _("Sent")
        FAILED = "failed", _("Failed")

    channel = models.ForeignKey(Channel, on_delete=models.CASCADE, related_name="deliveries")
    event = models.CharField(max_length=32)
    recipient = models.CharField(max_length=254, blank=True)
    # Whose address that is, if it is not one of the channel's own.
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.SET_NULL, related_name="+")
    # {"title", "facts": [[label, value]], "lines": [], "url"}, in the channel's language.
    message = models.JSONField()
    # Lets a Matrix server recognise a message it has already taken.
    token = models.UUIDField(default=uuid.uuid4, editable=False)

    state = models.CharField(max_length=8, choices=State.choices, default=State.PENDING)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(default=timezone.now)
    last_error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    sent_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("notification")
        verbose_name_plural = _("notifications")
        ordering = ["-created_at", "-pk"]
        indexes = [models.Index(fields=["next_attempt_at"], name="notification_due",
                                condition=models.Q(state="pending"))]

    def __str__(self):
        return f"{self.event} → {self.recipient or self.channel}"

    @property
    def title(self) -> str:
        return self.message.get("title", "")

    @property
    def due_at(self):
        """When it is tried next: its own time, or later that of the channel."""
        return max(self.next_attempt_at, self.channel.retry_at or self.next_attempt_at)
