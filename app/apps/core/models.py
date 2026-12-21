"""Cross-cutting models: the audit log and the branding/theme record."""

from django.conf import settings
from django.core.validators import FileExtensionValidator, RegexValidator
from django.db import models
from django.utils.translation import gettext_lazy as _


class TimestampedModel(models.Model):
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class AuditEntry(models.Model):
    """One recorded change.

    Written for everything that leaves the application: zone and record
    changes pushed to PowerDNS, DNSSEC operations, IPAM writes, permission
    changes and logins. ``before``/``after`` hold the JSON shape of the object
    so a reviewer can see the actual difference years later, when the record
    itself has changed several times over.

    Entries are never updated and never deleted by the application. A
    retention policy, if any, belongs to the operator.
    """

    class Action(models.TextChoices):
        CREATE = "create", _("Created")
        UPDATE = "update", _("Updated")
        DELETE = "delete", _("Deleted")
        APPROVE = "approve", _("Approved")
        REJECT = "reject", _("Rejected")
        LOGIN = "login", _("Signed in")
        LOGIN_FAILED = "login_failed", _("Sign-in failed")
        LOGOUT = "logout", _("Signed out")
        SYNC = "sync", _("Synchronised")
        ERROR = "error", _("Failed")
        # Time-limited records (apps.records.schedule). Planning and withdrawing
        # a window is somebody's doing; the other three are the scheduler's.
        RECORD_SCHEDULE = "record_schedule", _("Record scheduled")
        RECORD_UNSCHEDULE = "record_unschedule", _("Schedule withdrawn")
        RECORD_ACTIVATE = "record_activate", _("Scheduled record activated")
        RECORD_EXPIRE = "record_expire", _("Record expired")
        RECORD_SCHEDULE_FAILED = "record_schedule_failed", _("Scheduled change failed")

    class Source(models.TextChoices):
        UI = "ui", _("Web interface")
        API = "api", _("API")
        TASK = "task", _("Background task")
        CLI = "cli", _("Command line")
        SYSTEM = "system", _("System")

    at = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_entries",
    )
    # Kept as text as well: the log has to stay readable after the account is
    # deleted, which is exactly when someone is likely to be reading it.
    actor_label = models.CharField(max_length=255, blank=True)
    source = models.CharField(max_length=16, choices=Source.choices, default=Source.SYSTEM)
    action = models.CharField(max_length=32, choices=Action.choices)

    # What was touched. Free-form on purpose: zones, records, users, keys and
    # IPAM objects do not share a table, and a GenericForeignKey would tie the
    # log to rows that later disappear.
    object_type = models.CharField(max_length=64, db_index=True)
    object_id = models.CharField(max_length=255, blank=True, db_index=True)
    zone = models.CharField(max_length=255, blank=True, db_index=True)

    summary = models.CharField(max_length=500)
    before = models.JSONField(null=True, blank=True)
    after = models.JSONField(null=True, blank=True)
    success = models.BooleanField(default=True)
    detail = models.TextField(blank=True)
    client_ip = models.GenericIPAddressField(null=True, blank=True)

    class Meta:
        verbose_name = _("audit entry")
        verbose_name_plural = _("audit entries")
        ordering = ["-at"]
        indexes = [
            models.Index(fields=["zone", "-at"]),
            models.Index(fields=["object_type", "object_id", "-at"]),
        ]

    def __str__(self):
        actor = self.actor_label or "system"
        return f"{self.at:%Y-%m-%d %H:%M} {actor} {self.action} {self.object_type}"


class Branding(models.Model):
    """The whitelabel record — one active row, edited in the UI.

    Everything a rebrand needs is data: product name, colour tokens, fonts and
    logo files. The stylesheet reads these as CSS custom properties, so a new
    look never requires a rebuild or a redeploy.
    """

    name = models.CharField(max_length=100, default="Default")
    is_active = models.BooleanField(default=False, db_index=True)

    product_name = models.CharField(max_length=100, default="dnsmanager")
    tagline = models.CharField(max_length=200, blank=True)

    logo_light = models.ImageField(
        upload_to="branding/", blank=True, null=True,
        help_text=_("Shown on light backgrounds. PNG, JPEG, GIF or WebP."),
    )
    logo_dark = models.ImageField(
        upload_to="branding/", blank=True, null=True,
        help_text=_("Shown on dark backgrounds. Falls back to the light logo."),
    )
    # Served from this origin: anything but an icon (an HTML page, an SVG
    # with script, a shared library) would be a file the application hands
    # out as its own.
    favicon = models.FileField(upload_to="branding/", blank=True, null=True,
                               validators=[FileExtensionValidator(["ico", "png"])])

    hex_validator = RegexValidator(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$",
                                   _("Enter a hex colour such as #1a1a1a."))

    color_bg = models.CharField(max_length=7, default="#ffffff", validators=[hex_validator])
    color_surface = models.CharField(max_length=7, default="#f6f6f6", validators=[hex_validator])
    color_text = models.CharField(max_length=7, default="#111111", validators=[hex_validator])
    color_muted = models.CharField(max_length=7, default="#6b6b6b", validators=[hex_validator])
    color_accent = models.CharField(max_length=7, default="#111111", validators=[hex_validator])
    color_accent_text = models.CharField(max_length=7, default="#ffffff",
                                         validators=[hex_validator])
    color_border = models.CharField(max_length=7, default="#dcdcdc", validators=[hex_validator])
    color_success = models.CharField(max_length=7, default="#1f7a4d", validators=[hex_validator])
    color_warning = models.CharField(max_length=7, default="#a86400", validators=[hex_validator])
    color_danger = models.CharField(max_length=7, default="#b3261e", validators=[hex_validator])

    font_family = models.CharField(
        max_length=200,
        # Deliberately does NOT name Helvetica. On Linux, fontconfig answers a
        # request for "Helvetica" with a substitute, and on a common desktop
        # setup that substitute is a SERIF face — so a stack written to be
        # sans-serif renders as the opposite of what it says. system-ui picks
        # the platform's own interface font, which is the intent anyway.
        default=(
            'system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", Arial, sans-serif'
        ),
        help_text=_("CSS font stack. Only fonts you are licensed to serve. Avoid naming "
                    "Helvetica: where it is missing, it is substituted — sometimes by a "
                    "serif face."),
    )
    heading_transform = models.CharField(
        max_length=12,
        default="uppercase",
        choices=[("none", _("None")), ("uppercase", _("Uppercase")), ("lowercase", _("Lowercase"))],
    )
    heading_letter_spacing = models.CharField(max_length=12, default="0.08em")
    radius = models.CharField(max_length=12, default="0px",
                              help_text=_("Corner radius applied to buttons, inputs and cards."))

    # Anything the tokens above cannot express. Injected last, so it wins.
    custom_css = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("branding")
        verbose_name_plural = _("branding")

    def __str__(self):
        return f"{self.name}{' (active)' if self.is_active else ''}"

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        if self.is_active:
            # Exactly one active theme; switching is a single click in the UI.
            Branding.objects.exclude(pk=self.pk).filter(is_active=True).update(is_active=False)

    @classmethod
    def active(cls):
        return cls.objects.filter(is_active=True).first() or cls(name="Default")

    def as_css_variables(self) -> str:
        """Render the theme as the ``:root`` custom properties the CSS uses."""
        tokens = {
            "--color-bg": self.color_bg,
            "--color-surface": self.color_surface,
            "--color-text": self.color_text,
            "--color-muted": self.color_muted,
            "--color-accent": self.color_accent,
            "--color-accent-text": self.color_accent_text,
            "--color-border": self.color_border,
            "--color-success": self.color_success,
            "--color-warning": self.color_warning,
            "--color-danger": self.color_danger,
            "--font-family": self.font_family,
            "--heading-transform": self.heading_transform,
            "--heading-letter-spacing": self.heading_letter_spacing,
            "--radius": self.radius,
        }
        return "\n".join(f"  {k}: {v};" for k, v in tokens.items())
