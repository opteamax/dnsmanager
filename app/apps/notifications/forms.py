"""One form per kind of channel."""

from __future__ import annotations

import binascii
from urllib.parse import urlsplit

from django import forms
from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.utils.translation import gettext_lazy as _

from apps.notifications.events import EVENTS
from apps.notifications.models import Channel
from apps.notifications.senders import signing_key_bytes

KIND_FIELDS = {
    Channel.Kind.EMAIL: ["recipients", "include_people"],
    Channel.Kind.MATRIX: ["homeserver", "room_id", "secret"],
    Channel.Kind.TEAMS: ["secret"],
    Channel.Kind.WEBHOOK: ["secret", "signing_key", "remove_signing_key"],
}


def _scheme(url: str) -> str:
    """The scheme of a URL that a request can be sent to, "" for any other."""
    try:
        parts = urlsplit(url)
        host, _port = parts.hostname or "", parts.port
        host.encode("idna")  # as the connection does: refuses empty and overlong labels
    except ValueError:
        return ""
    if not host or any(c.isspace() or not c.isprintable() for c in url):
        return ""
    return parts.scheme


def _require_https(url: str) -> str:
    if _scheme(url) != "https":
        raise ValidationError(_("Enter a valid URL that starts with https://."))
    return url


def _require_http(url: str) -> str:
    if _scheme(url) not in ("http", "https"):
        raise ValidationError(_("Enter a valid URL that starts with https:// or http://."))
    return url


class ChannelForm(forms.ModelForm):
    events = forms.MultipleChoiceField(
        label=_("Report when"), widget=forms.CheckboxSelectMultiple,
        choices=[(key, event.label) for key, event in EVENTS.items()])
    secret = forms.CharField(
        label=_("Access token"), required=False,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "off"}))
    signing_key = forms.CharField(
        label=_("Signing key"), required=False,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "off"}))
    remove_signing_key = forms.BooleanField(label=_("Send unsigned from now on"), required=False)

    class Meta:
        model = Channel
        fields = ["name", "enabled", "language", "group", "events",
                  "recipients", "include_people", "homeserver", "room_id"]
        widgets = {"recipients": forms.Textarea(attrs={"rows": 4, "spellcheck": "false"})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        kind = self.instance.kind
        for names in KIND_FIELDS.values():
            for name in names:
                if name not in KIND_FIELDS[kind]:
                    self.fields.pop(name, None)
        self.fields["group"].empty_label = _("— all zones —")
        if not self.instance.pk:
            self.initial["events"] = [key for key, event in EVENTS.items() if event.urgent]
            self.initial["language"] = settings.LANGUAGE_CODE
        for name in ("homeserver", "room_id"):
            if name in self.fields:
                self.fields[name].required = True
        if secret := self.fields.get("secret"):
            if kind == Channel.Kind.TEAMS:
                secret.label = _("Webhook URL")
            elif kind == Channel.Kind.WEBHOOK:
                secret.label = _("URL")
            secret.required = not self.instance.secret
            secret.help_text = (
                _("Stored encrypted. Leave empty to keep the current one.")
                if self.instance.secret else _("Stored encrypted; never shown again."))
        if signing_key := self.fields.get("signing_key"):
            signing_key.help_text = (
                _("Optional. Signs every request with HMAC-SHA256 as Standard Webhooks "
                  "describes. Stored encrypted. Leave empty to keep the current one.")
                if self.instance.signing_key_encrypted else
                _("Optional. Signs every request with HMAC-SHA256 as Standard Webhooks "
                  "describes. Stored encrypted; never shown again."))
            if not self.instance.signing_key_encrypted:
                self.fields.pop("remove_signing_key")
        # Last: a bound field copies label and help text when it is made.
        self.kind_fields = [self[name] for name in KIND_FIELDS[kind]
                            if name not in ("include_people", "remove_signing_key")]

    def clean_recipients(self):
        lines = [line.strip() for line in self.cleaned_data["recipients"].splitlines()]
        addresses = list(dict.fromkeys(line for line in lines if line))
        for address in addresses:
            try:
                validate_email(address)
            except ValidationError:
                raise ValidationError(_("'%(address)s' is not an email address.")
                                      % {"address": address}) from None
        return "\n".join(addresses)

    def clean_homeserver(self):
        return _require_https(self.cleaned_data["homeserver"]).rstrip("/")

    def clean_room_id(self):
        room = self.cleaned_data["room_id"].strip()
        if not room.startswith("!"):
            raise ValidationError(_("A room ID starts with an exclamation mark."))
        return room

    def clean_secret(self):
        secret = self.cleaned_data["secret"].strip()
        if secret and self.instance.kind == Channel.Kind.TEAMS:
            _require_https(secret)
        elif secret and self.instance.kind == Channel.Kind.WEBHOOK:
            _require_http(secret)
        elif not (secret.isascii() and secret.isprintable()):
            raise ValidationError(_("The token contains characters that no token has. Copy it "
                                    "again."))
        return secret

    def clean_signing_key(self):
        key = self.cleaned_data["signing_key"].strip()
        if not key:
            return key
        try:
            length = len(signing_key_bytes(key))
        except (binascii.Error, ValueError):
            message = _("A key that starts with whsec_ has to be base64 after it.")
            raise ValidationError(message) from None
        if length < 16:
            raise ValidationError(_("Use a key of at least 16 bytes."))
        return key

    @property
    def new_signing_key(self) -> str | None:
        """What to store: None keeps the key, "" removes it."""
        if self.instance.kind != Channel.Kind.WEBHOOK:
            return None
        if key := self.cleaned_data.get("signing_key"):
            return key
        return "" if self.cleaned_data.get("remove_signing_key") else None

    def clean(self):
        cleaned = super().clean()
        kind = self.instance.kind
        if (kind == Channel.Kind.EMAIL and not self.errors
                and not cleaned.get("recipients") and not cleaned.get("include_people")):
            self.add_error("recipients", _("Enter a recipient, or include the people concerned."))
        if (kind == Channel.Kind.MATRIX and self.instance.pk and not cleaned.get("secret")
                and "homeserver" in self.changed_data):
            # The stored token belongs to the server it was entered for.
            self.add_error("secret", _("Enter the access token again for another homeserver."))
        return cleaned
