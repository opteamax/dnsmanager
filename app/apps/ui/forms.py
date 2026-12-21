"""Forms for the web interface.

The record form is built at runtime from the record-type catalogue — one
Django form class per type, generated on demand — so a new record type needs
no form code at all.
"""

from __future__ import annotations

from django import forms
from django.utils.translation import gettext_lazy as _

from apps.core.models import Branding
from apps.records.fields import (
    KIND_BASE64,
    KIND_CHOICE,
    KIND_DURATION,
    KIND_HEX,
    KIND_INTEGER,
    KIND_TEXTAREA,
)
from apps.records.split_horizon import SUPPORTED_TYPES as SPLIT_TYPES
from apps.records.types import RecordType, get_type
from apps.zones.forms import NameserverRowForm, NameserverRowFormSet
from apps.zones.models import AccessLevel, Nameserver, NameserverSet, Zone

TTL_CHOICES = [
    (60, _("1 minute — for a change you are about to make again")),
    (300, _("5 minutes")),
    (3600, _("1 hour — a good default")),
    (14400, _("4 hours")),
    (86400, _("1 day — for records that never move")),
]


class WindowForm(forms.Form):
    """The validity window. The service layer reads the values, for every surface alike."""

    active_from = forms.CharField(
        label=_("Valid from"), required=False, help_text=_("Empty: at once."),
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
    )
    expires_at = forms.CharField(
        label=_("Valid until"), required=False, help_text=_("Empty: for good."),
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
    )
    valid_for = forms.CharField(
        label=_("or lifetime"), required=False, help_text=_("Instead of an end."),
        widget=forms.TextInput(attrs={"placeholder": _("10 = 10 min, 2h, 7d"),
                                      "autocomplete": "off"}),
    )

    def window(self) -> dict:
        return {key: self.cleaned_data.get(key) or None
                for key in ("active_from", "expires_at", "valid_for")}

    def show_served_ttl(self, served: int) -> None:
        """Explain a TTL that is lower in the zone than what the field shows."""
        if served != self.initial.get("ttl"):
            self.fields["ttl"].help_text = _(
                "It is lowered to %(ttl)s at the moment, because a record in this set expires. "
                "Afterwards the value entered here applies again.") % {"ttl": served}


class ReplacementForm(forms.Form):
    """Replace one record at a set time, by another type if need be."""

    type = forms.ChoiceField(label=_("Type"))
    content = forms.CharField(label=_("New content"),
                              widget=forms.TextInput(attrs={"autocomplete": "off"}))
    active_from = forms.CharField(
        label=_("from"), widget=forms.DateTimeInput(attrs={"type": "datetime-local"}))

    def __init__(self, *args, types: list[str], **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["type"].choices = [(t, t) for t in types]


class RecordForm(WindowForm):
    """Fields common to every record, plus the type's own fields."""

    name = forms.CharField(
        label=_("Name"), required=False,
        help_text=_("Left of the zone name. Leave empty or use @ for the zone itself."),
        widget=forms.TextInput(attrs={"placeholder": "www", "autocomplete": "off"}),
    )
    ttl = forms.IntegerField(
        label=_("TTL"), initial=3600, min_value=1, max_value=2147483647,
        help_text=_("How long resolvers may cache this record, in seconds."),
    )
    # With its initial value in the page: see new_comment.
    comment = forms.CharField(label=_("Comment"), required=False, show_hidden_initial=True,
                              help_text=_("Why this record exists. Shown next to it."))

    def __init__(self, *args, record_type: RecordType | str, zone: Zone | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.record_type = (get_type(record_type) if isinstance(record_type, str)
                            else record_type)
        self.zone = zone

        for spec in self.record_type.fields:
            self.fields[f"f_{spec.name}"] = _django_field(spec)

        # A reverse zone's PTR editor has its own form; here the name field is
        # simply less useful, so it says so.
        if zone is not None and zone.is_reverse:
            self.fields["name"].help_text = _(
                "Reverse name, for example 10 for …10.2.0.192.in-addr.arpa."
            )

    def field_specs(self):
        """Pairs of (bound field, catalogue spec) for the template."""
        return [(self[f"f_{spec.name}"], spec) for spec in self.record_type.fields]

    @property
    def new_comment(self) -> str | None:
        """What to store: "" removes the comment, None leaves the one of the set alone.

        Only emptying the field removes it. A field that was empty before says
        nothing about the comment of the set a record is moved to.
        """
        comment = self.cleaned_data["comment"]
        return comment if comment or "comment" in self.changed_data else None

    def values(self) -> dict:
        return {spec.name: self.cleaned_data.get(f"f_{spec.name}")
                for spec in self.record_type.fields}


def _django_field(spec) -> forms.Field:
    attrs = {"placeholder": spec.placeholder} if spec.placeholder else {}
    common = {
        "label": spec.label,
        "required": spec.required,
        "help_text": spec.help_text,
        "initial": spec.default,
    }
    if spec.kind == KIND_CHOICE:
        return forms.ChoiceField(choices=list(spec.choices), **common)
    if spec.kind in (KIND_INTEGER, KIND_DURATION):
        return forms.IntegerField(min_value=spec.min_value, max_value=spec.max_value,
                                  widget=forms.NumberInput(attrs=attrs), **common)
    if spec.kind in (KIND_TEXTAREA, KIND_BASE64, KIND_HEX):
        return forms.CharField(widget=forms.Textarea(attrs={**attrs, "rows": 3}), **common)
    return forms.CharField(widget=forms.TextInput(attrs=attrs), **common)


class PtrForm(forms.Form):
    address = forms.GenericIPAddressField(
        label=_("IP address"),
        help_text=_("IPv4 or IPv6. The reverse zone is found automatically."),
        widget=forms.TextInput(attrs={"placeholder": "192.0.2.10"}),
    )
    hostname = forms.CharField(
        label=_("Host name"),
        help_text=_("The name this address should resolve back to."),
        widget=forms.TextInput(attrs={"placeholder": "host.example.com"}),
    )
    ttl = forms.IntegerField(label=_("TTL"), initial=3600, min_value=1)
    create_forward = forms.BooleanField(
        label=_("Create the matching forward record"), required=False, initial=True,
        help_text=_("When the forward zone is hosted here and the A/AAAA record is missing."),
    )
    force = forms.BooleanField(
        label=_("Skip the forward-record check"), required=False,
        help_text=_("Only for names whose forward record is managed elsewhere and "
                    "not yet published."),
    )


class ZoneForm(forms.Form):
    name = forms.CharField(label=_("Zone name"),
                           help_text=_("For example example.com or 2.0.192.in-addr.arpa."))
    nameserver_set = forms.ModelChoiceField(
        label=_("Nameserver set"), queryset=NameserverSet.objects.all(), required=False,
        empty_label=_("— none —"),
        help_text=_("Decides the NS records, who gets NOTIFY, and who may transfer "
                    "the zone."),
    )
    nameservers = forms.CharField(
        label=_("Nameservers (override)"), required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text=_("One per line. Only for a zone that does not follow its set — "
                    "normally leave this empty."),
    )
    description = forms.CharField(label=_("Description"), required=False,
                                  widget=forms.Textarea(attrs={"rows": 2}))
    approval_required = forms.BooleanField(
        label=_("Require four-eyes approval"), required=False,
        help_text=_("Changes are reviewed by a second person before they go live."),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        default = NameserverSet.get_default()
        if default and not self.is_bound:
            self.fields["nameserver_set"].initial = default.pk

    def clean_nameservers(self):
        raw = self.cleaned_data.get("nameservers") or ""
        return [line.strip() for line in raw.splitlines() if line.strip()]

    def clean(self):
        cleaned = super().clean()
        if not cleaned.get("nameserver_set") and not cleaned.get("nameservers"):
            raise forms.ValidationError(
                _("Choose a nameserver set, or name the nameservers explicitly — a zone "
                  "with no NS records is not served by anybody.")
            )
        return cleaned


class ZoneSettingsForm(forms.ModelForm):
    update_ns_records = forms.BooleanField(
        label=_("Also rewrite the NS records at the apex"), required=False,
        help_text=_("The NS records are what the world is told to query, so they are never "
                    "rewritten silently."),
    )

    class Meta:
        model = Zone
        fields = ["description", "nameserver_set", "approval_required",
                  "acme_without_approval", "ipam_sync_enabled", "lua_records_enabled"]
        labels = {"description": _("Description")}

    def clean(self):
        cleaned = super().clean()
        if "nameserver_set" not in cleaned:
            return cleaned
        chosen = cleaned["nameserver_set"]
        if chosen is None and self.instance.nameserver_set_id:
            self.add_error("nameserver_set", _(
                "A zone cannot give up its nameserver set, only change to another one."))
        elif cleaned.get("update_ns_records") and chosen is None:
            self.add_error("nameserver_set", _(
                "Choose the nameserver set the NS records are to be rewritten from."))
        return cleaned


class NameserverSetForm(forms.ModelForm):
    """The set itself. Its nameservers are edited by the formset below."""

    master_addresses = forms.CharField(
        label=_("This primary's addresses"), required=False,
        widget=forms.Textarea(attrs={"rows": 2, "spellcheck": "false"}),
        help_text=_("Addresses the secondaries transfer FROM, one per line. On a hidden "
                    "primary these are its real addresses, which appear nowhere in DNS. "
                    "Required for secondaries provisioned through their API."),
    )
    allow_axfr = forms.CharField(
        label=_("Allow zone transfer from"), required=False,
        widget=forms.Textarea(attrs={"rows": 4, "spellcheck": "false"}),
        help_text=_("Addresses or prefixes, one per line."),
    )
    tsig_keys = forms.CharField(
        label=_("TSIG keys allowed to transfer"), required=False,
        widget=forms.Textarea(attrs={"rows": 2, "spellcheck": "false"}),
        help_text=_("TSIG key names, one per line."),
    )
    apply_to_zones = forms.BooleanField(
        label=_("Apply to every zone using this set"), required=False,
        help_text=_("Pushes the NOTIFY targets and transfer ACL to those zones now. "
                    "NS records are left alone."),
    )
    delete_placed_zones = forms.BooleanField(
        label=_("Delete our zones on servers that are removed"), required=False,
        help_text=_("Only needed when you remove a server that is managed through its API, or "
                    "enter another machine in its place. Every zone dnsmanager put there is "
                    "deleted on it at once: whoever still asks this server gets no answer. Change "
                    "the NS records and the delegations first."),
    )

    class Meta:
        model = NameserverSet
        fields = ["name", "description", "is_default", "primary_role", "primary_hostname",
                  "soa_primary", "soa_mail"]
        labels = {
            "name": _("Name"), "description": _("Description"),
            "is_default": _("Default set"),
            "soa_primary": _("SOA primary"), "soa_mail": _("SOA contact address"),
        }

    _LIST_FIELDS = ("master_addresses", "allow_axfr", "tsig_keys")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            for field in self._LIST_FIELDS:
                self.fields[field].initial = "\n".join(getattr(self.instance, field) or [])

    def _lines(self, field: str) -> list[str]:
        raw = self.cleaned_data.get(field) or ""
        return [line.strip() for line in raw.splitlines() if line.strip()]

    def clean_master_addresses(self):
        return self._lines("master_addresses")

    def clean(self):
        cleaned = super().clean()
        if (cleaned.get("primary_role") == NameserverSet.PrimaryRole.PUBLIC
                and not cleaned.get("primary_hostname")):
            self.add_error(
                "primary_hostname",
                _("A public primary is published as an NS record, so it needs a name."),
            )
        return cleaned

    def clean_allow_axfr(self):
        return self._lines("allow_axfr")

    def clean_tsig_keys(self):
        return self._lines("tsig_keys")

    def save(self, commit=True):
        nameserver_set = super().save(commit=False)
        for field in self._LIST_FIELDS:
            setattr(nameserver_set, field, self.cleaned_data[field])
        if commit:
            nameserver_set.save()
        return nameserver_set


class TransferSettingsForm(forms.Form):
    also_notify = forms.CharField(
        label=_("Also notify"), required=False, widget=forms.Textarea(attrs={"rows": 3}),
        help_text=_("Extra addresses to send NOTIFY to, one per line."),
    )
    allow_axfr_from = forms.CharField(
        label=_("Allow zone transfer from"), required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text=_("Addresses or prefixes allowed to AXFR this zone, one per line."),
    )
    tsig_allow_axfr = forms.CharField(
        label=_("TSIG keys allowed to transfer"), required=False,
        widget=forms.Textarea(attrs={"rows": 2}),
        help_text=_("TSIG key names, one per line."),
    )


class ImportForm(forms.Form):
    """One form for both shapes of import: a single zone, or an archive of them."""

    file = forms.FileField(
        label=_("Zone file or archive"), required=False,
        help_text=_("A single zone file, or a zip / tar archive (.zip, .tar, .tar.gz, "
                    ".tar.bz2, .tar.xz) containing many. Each file in the archive is "
                    "matched to its zone by its $ORIGIN, its SOA record, or its name."),
    )
    content = forms.CharField(
        label=_("or paste a single zone file"), required=False,
        widget=forms.Textarea(attrs={"rows": 12, "spellcheck": "false"}),
    )
    zone = forms.CharField(
        label=_("Zone name"), required=False,
        help_text=_("Needed only for a single file whose zone cannot be derived from its "
                    "content — archives work it out per file."),
    )
    replace_existing = forms.BooleanField(
        label=_("Replace: delete records that are not in the file"), required=False,
        initial=True,
        help_text=_("On for a migration, where the file is the truth. Off to merge the "
                    "file into what the zone already holds."),
    )

    def clean(self):
        cleaned = super().clean()
        if not cleaned.get("file") and not (cleaned.get("content") or "").strip():
            raise forms.ValidationError(_("Upload a file or paste its content."))
        if not cleaned.get("file") and not (cleaned.get("zone") or "").strip():
            # Pasted text has no file name to fall back on, so the origin must
            # come from the text itself or from this field.
            from apps.zones.archive import guess_zone_name

            derived = guess_zone_name("", cleaned.get("content") or "")
            if not derived:
                raise forms.ValidationError(
                    _("Enter the zone name — it could not be derived from the pasted text "
                      "(no $ORIGIN and no SOA record).")
                )
            cleaned["zone"] = derived
        return cleaned


class DnssecEnableForm(forms.Form):
    algorithm = forms.ChoiceField(label=_("Algorithm"))
    key_style = forms.ChoiceField(
        label=_("Key layout"),
        choices=[("csk", _("One combined key (CSK) — simplest")),
                 ("split", _("Separate KSK and ZSK — roll the ZSK without the registrar"))],
        initial="csk",
    )
    nsec3 = forms.BooleanField(
        label=_("Use NSEC3"), required=False,
        help_text=_("Hashes names so the zone cannot simply be listed. Slightly more work "
                    "per query."),
    )
    nsec3_iterations = forms.IntegerField(label=_("NSEC3 iterations"), initial=0, min_value=0,
                                          max_value=100, required=False)
    nsec3_salt = forms.CharField(label=_("NSEC3 salt"), required=False, initial="-")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        from apps.dnssec.service import OFFERED_ALGORITHMS

        self.fields["algorithm"].choices = list(OFFERED_ALGORITHMS)
        self.fields["algorithm"].initial = "ECDSAP256SHA256"


class AssignmentForm(forms.Form):
    target = forms.ChoiceField(label=_("Group or user"))
    level = forms.ChoiceField(label=_("Access level"), choices=AccessLevel.choices,
                              initial=AccessLevel.EDIT)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        from apps.accounts.models import Group, User

        choices = [(f"g:{g.pk}", _("Group: %(name)s") % {"name": g.name})
                   for g in Group.objects.order_by("name")]
        choices += [(f"u:{u.pk}", _("User: %(name)s") % {"name": u})
                    for u in User.objects.filter(is_active=True).order_by("username")]
        self.fields["target"].choices = choices


class BrandingForm(forms.ModelForm):
    """The whitelabel editor — colours, type and logos, no code."""

    class Meta:
        model = Branding
        fields = [
            "name", "product_name", "tagline",
            "logo_light", "logo_dark", "favicon",
            "color_bg", "color_surface", "color_text", "color_muted",
            "color_accent", "color_accent_text", "color_border",
            "color_success", "color_warning", "color_danger",
            "font_family", "heading_transform", "heading_letter_spacing", "radius",
            "custom_css",
        ]
        labels = {
            "name": _("Name"), "product_name": _("Product name"), "tagline": _("Tagline"),
            "logo_light": _("Logo, light"), "logo_dark": _("Logo, dark"),
            "favicon": _("Favicon"),
            "color_bg": _("Background"), "color_surface": _("Surfaces"),
            "color_text": _("Text"), "color_muted": _("Muted text"),
            "color_accent": _("Accent"), "color_accent_text": _("Text on accent"),
            "color_border": _("Borders"), "color_success": _("Success"),
            "color_warning": _("Warning"), "color_danger": _("Danger"),
            "font_family": _("Font family"), "heading_transform": _("Heading case"),
            "heading_letter_spacing": _("Heading letter spacing"),
            "radius": _("Corner radius"), "custom_css": _("Custom CSS"),
        }
        help_texts = {
            "logo_light": _("Shown on light backgrounds. PNG, JPEG, GIF or WebP."),
            "logo_dark": _("Shown on dark backgrounds, in the same formats. Falls back to the "
                           "light logo."),
            "favicon": _("ICO or PNG."),
        }
        widgets = {
            **{f"color_{name}": forms.TextInput(attrs={"type": "color"})
               for name in ("bg", "surface", "text", "muted", "accent", "accent_text",
                            "border", "success", "warning", "danger")},
            "custom_css": forms.Textarea(attrs={"rows": 8, "spellcheck": "false"}),
        }


class NameserverForm(NameserverRowForm):
    """One secondary: where it is, and how a zone gets onto it."""

    api_key = forms.CharField(
        label=_("API key"), required=False,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}),
        help_text=_("Stored encrypted. Leave empty to keep the existing key."),
    )

    class Meta:
        model = Nameserver
        fields = ["hostname", "address", "include_in_ns", "provisioning",
                  "api_url", "api_server_id", "api_verify_tls", "position", "notes"]
        labels = {
            "hostname": _("Host name"), "address": _("Address"),
            "api_server_id": _("API server id"), "position": _("Position"),
            "notes": _("Notes"),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk and self.instance.api_key_encrypted:
            self.fields["api_key"].help_text = _("A key is stored. Leave empty to keep it.")

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("provisioning") == Nameserver.Provisioning.API:
            if not cleaned.get("api_url"):
                self.add_error("api_url", _("Needed to create zones through the API."))
            has_key = cleaned.get("api_key") or (
                self.instance.pk and self.instance.api_key_encrypted
            )
            if not has_key:
                self.add_error("api_key", _("Needed to create zones through the API."))
            elif (self.instance.pk and not cleaned.get("api_key")
                  and cleaned.get("api_url") != self.instance.api_url):
                # The stored key goes wherever the URL points. A new URL with
                # the old key would hand that key to the new host.
                self.add_error("api_key", _("Enter the key again when the API URL changes."))
        return cleaned

    def save(self, commit=True):
        nameserver = super().save(commit=False)
        key = self.cleaned_data.get("api_key")
        if key:
            nameserver.api_key = key
        if nameserver.provisioning != Nameserver.Provisioning.API:
            # Do not keep credentials for a mode that does not use them.
            nameserver.api_url = ""
            nameserver.api_key_encrypted = ""
        if commit:
            nameserver.save()
        return nameserver


NameserverFormSet = forms.inlineformset_factory(
    NameserverSet, Nameserver, form=NameserverForm, formset=NameserverRowFormSet,
    extra=2, can_delete=True,
)


class SplitRecordForm(WindowForm):
    """A name that answers differently depending on who asks."""

    name = forms.CharField(
        label=_("Name"), required=False,
        help_text=_("Left of the zone name. Leave empty or use @ for the zone itself."),
        widget=forms.TextInput(attrs={"placeholder": "intranet", "autocomplete": "off"}),
    )
    query_type = forms.ChoiceField(
        label=_("Record type"),
        choices=[(t, t) for t in SPLIT_TYPES],
        help_text=_("What the name answers with. The same type applies to every rule."),
    )
    ttl = forms.IntegerField(
        label=_("TTL"), initial=60, min_value=1,
        help_text=_("Keep it short. A resolver that cached the internal answer serves "
                    "it to outside clients until the TTL expires."),
    )
    default_answers = forms.CharField(
        label=_("Answer for everybody else"),
        widget=forms.Textarea(attrs={"rows": 2, "spellcheck": "false"}),
        help_text=_("One per line. Used for every client that matches no rule — "
                    "without it, anybody outside your networks gets no answer at all."),
    )
    comment = forms.CharField(label=_("Comment"), required=False)

    def clean_name(self):
        return (self.cleaned_data.get("name") or "").strip()

    def clean_default_answers(self):
        return _lines(self.cleaned_data.get("default_answers"))


class SplitRuleForm(forms.Form):
    """One branch of a split-horizon record."""

    networks = forms.CharField(
        label=_("Client networks"), required=False,
        widget=forms.Textarea(attrs={"rows": 2, "spellcheck": "false",
                                     "placeholder": "10.0.0.0/8\n192.168.0.0/16"}),
        help_text=_("One per line."),
    )
    answers = forms.CharField(
        label=_("They get"), required=False,
        widget=forms.Textarea(attrs={"rows": 2, "spellcheck": "false",
                                     "placeholder": "10.1.2.3"}),
        help_text=_("One per line."),
    )

    def clean_networks(self):
        return _lines(self.cleaned_data.get("networks"))

    def clean_answers(self):
        return _lines(self.cleaned_data.get("answers"))

    def clean(self):
        cleaned = super().clean()
        networks, answers = cleaned.get("networks"), cleaned.get("answers")
        if bool(networks) != bool(answers):
            raise forms.ValidationError(
                _("A rule needs both networks and answers — or neither, to be ignored.")
            )
        return cleaned

    @property
    def is_filled(self) -> bool:
        return bool(self.cleaned_data.get("networks") and self.cleaned_data.get("answers"))


SplitRuleFormSet = forms.formset_factory(SplitRuleForm, extra=3, max_num=20)


def _lines(raw: str | None) -> list[str]:
    return [line.strip() for line in (raw or "").splitlines() if line.strip()]
