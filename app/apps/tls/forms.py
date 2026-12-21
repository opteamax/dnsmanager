"""Forms for certificate management."""

from __future__ import annotations

from django import forms
from django.utils.translation import gettext_lazy as _

from apps.core.exceptions import ValidationFailed
from apps.tls import acme_sh
from apps.tls.models import (
    LETSENCRYPT_PRODUCTION,
    LETSENCRYPT_STAGING,
    AcmeAccount,
    Certificate,
    validate_domain,
    validate_env_name,
    validate_env_value,
)


class AcmeAccountForm(forms.ModelForm):
    directory_preset = forms.ChoiceField(
        label=_("Certificate authority"),
        choices=[
            (LETSENCRYPT_PRODUCTION, _("Let's Encrypt")),
            (LETSENCRYPT_STAGING, _("Let's Encrypt — staging (for testing)")),
            ("custom", _("Another ACME CA")),
        ],
        initial=LETSENCRYPT_PRODUCTION,
        help_text=_("Test with staging first: production refuses further orders after "
                    "a handful of failures per week."),
    )
    eab_hmac = forms.CharField(
        label=_("EAB HMAC key"), required=False, widget=forms.PasswordInput(render_value=False),
        help_text=_("Only for CAs that require external account binding (ZeroSSL, "
                    "Sectigo, most commercial ones). Leave empty for Let's Encrypt."),
    )

    class Meta:
        model = AcmeAccount
        fields = ["name", "email", "directory_url", "eab_kid", "tos_agreed", "is_default"]
        labels = {
            "name": _("Name"), "email": _("Email address"),
            "directory_url": _("ACME directory URL"),
            "tos_agreed": _("I accept the CA's terms of service"),
            "is_default": _("Default account"),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        current = self.instance.directory_url if self.instance.pk else LETSENCRYPT_PRODUCTION
        known = {LETSENCRYPT_PRODUCTION, LETSENCRYPT_STAGING}
        self.fields["directory_preset"].initial = current if current in known else "custom"
        self.fields["directory_url"].required = False
        self.fields["directory_url"].help_text = _(
            "Only used when 'Another ACME CA' is selected."
        )

    def clean(self):
        cleaned = super().clean()
        preset = cleaned.get("directory_preset")
        if preset != "custom":
            cleaned["directory_url"] = preset
        elif not cleaned.get("directory_url"):
            raise forms.ValidationError(_("Enter the ACME directory URL."))
        if not cleaned.get("tos_agreed"):
            raise forms.ValidationError(
                _("The CA will not issue anything until its terms are accepted.")
            )
        return cleaned

    def save(self, commit=True):
        account = super().save(commit=False)
        account.directory_url = self.cleaned_data["directory_url"]
        if commit:
            account.save()
        return account


class CertificateForm(forms.ModelForm):
    domains = forms.CharField(
        label=_("Domains"),
        widget=forms.Textarea(attrs={"rows": 3, "spellcheck": "false"}),
        help_text=_("One per line. The first is the primary name. A wildcard such as "
                    "*.example.com needs the DNS challenge."),
    )
    acme_sh_env = forms.CharField(
        label=_("DNS API credentials"), required=False,
        widget=forms.Textarea(attrs={"rows": 4, "spellcheck": "false",
                                     "placeholder": "CF_Token=…\nCF_Account_ID=…"}),
        help_text=_("One NAME=value per line, as the acme.sh DNS API expects. Stored "
                    "encrypted; never shown again."),
    )

    class Meta:
        model = Certificate
        fields = ["name", "mode", "key_type", "acme_account", "challenge",
                  "acme_sh_ca", "acme_sh_email", "acme_sh_dns_plugin", "auto_renew",
                  "renew_before_days", "is_default"]
        labels = {
            "name": _("Name"), "mode": _("Mode"), "key_type": _("Key type"),
            "acme_account": _("ACME account"), "challenge": _("Validation"),
            "acme_sh_ca": _("acme.sh CA"), "acme_sh_dns_plugin": _("acme.sh DNS API"),
            "auto_renew": _("Renew automatically"),
            "renew_before_days": _("Renew before expiry (days)"),
            "is_default": _("Default certificate"),
        }
        help_texts = {
            "name": _("Short identifier, also the directory the files are written to."),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["acme_account"].queryset = AcmeAccount.objects.all()
        self.fields["acme_account"].empty_label = _("— none —")
        if self.instance.pk:
            self.fields["domains"].initial = "\n".join(self.instance.domains)
            self.fields["name"].disabled = True
            if self.instance.acme_sh_env_keys:
                self.fields["acme_sh_env"].help_text = _(
                    "Currently set: %(keys)s. Leave empty to keep them."
                ) % {"keys": ", ".join(self.instance.acme_sh_env_keys)}

    def clean_domains(self):
        raw = self.cleaned_data["domains"]
        try:
            domains = [validate_domain(line) for line in raw.splitlines() if line.strip()]
        except ValidationFailed as exc:
            raise forms.ValidationError(str(exc)) from None
        if not domains:
            raise forms.ValidationError(_("Enter at least one domain."))
        seen, unique = set(), []
        for domain in domains:
            if domain not in seen:
                seen.add(domain)
                unique.append(domain)
        return unique

    def clean_acme_sh_dns_plugin(self):
        try:
            return acme_sh.validate_plugin(self.cleaned_data.get("acme_sh_dns_plugin", ""))
        except ValidationFailed as exc:
            raise forms.ValidationError(str(exc)) from None

    def clean_acme_sh_env(self):
        raw = self.cleaned_data.get("acme_sh_env", "")
        values = {}
        for line in raw.replace("\r\n", "\n").split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise forms.ValidationError(
                    _("Each line must look like NAME=value — '%(line)s' does not.")
                    % {"line": line[:40]}
                )
            name, value = line.split("=", 1)
            try:
                values[validate_env_name(name)] = validate_env_value(name.strip(), value.strip())
            except ValidationFailed as exc:
                raise forms.ValidationError(str(exc)) from None
        return values

    def clean(self):
        cleaned = super().clean()
        mode = cleaned.get("mode")
        domains = cleaned.get("domains") or []
        wildcard = any(d.startswith("*.") for d in domains)

        if mode == Certificate.Mode.ACME:
            if not cleaned.get("acme_account"):
                raise forms.ValidationError(
                    _("Automatic issuing needs an ACME account. Create one first.")
                )
            if wildcard and cleaned.get("challenge") != Certificate.Challenge.DNS01:
                raise forms.ValidationError(
                    _("A wildcard certificate can only be validated over DNS — no CA "
                      "will accept HTTP-01 for *.example.com.")
                )
        if (mode == Certificate.Mode.ACME_SH and not cleaned.get("acme_sh_email")
                and "acme_sh_email" not in self.errors
                and cleaned.get("acme_sh_ca") in acme_sh.EMAIL_REQUIRED):
            self.add_error("acme_sh_email",
                           _("This CA registers accounts only with an email address."))
        if mode == Certificate.Mode.ACME_SH and cleaned.get("acme_sh_dns_plugin"):
            plugin = cleaned["acme_sh_dns_plugin"]
            try:
                acme_sh.require_remote_plugin(plugin)
            except ValidationFailed as exc:
                self.add_error("acme_sh_dns_plugin", str(exc))
            unknown = acme_sh.refused_credentials(plugin, cleaned.get("acme_sh_env") or {})
            if unknown:
                self.add_error("acme_sh_env", _(
                    "%(plugin)s does not read %(names)s, or acme.sh uses it for itself."
                ) % {"plugin": plugin, "names": ", ".join(unknown)})
        if mode == Certificate.Mode.ACME_SH and wildcard and not cleaned.get(
            "acme_sh_dns_plugin"
        ):
            raise forms.ValidationError(
                _("A wildcard certificate needs a DNS API; HTTP-01 cannot validate one.")
            )
        return cleaned

    def _post_clean(self):
        # The model checks its names in clean(), and they come from a field
        # the ModelForm knows nothing about.
        domains = self.cleaned_data.get("domains")
        if domains:
            self.instance.primary_domain = domains[0]
            self.instance.additional_domains = domains[1:]
        super()._post_clean()

    def save(self, commit=True):
        certificate = super().save(commit=False)
        env = self.cleaned_data.get("acme_sh_env")
        if env:
            certificate.set_acme_sh_env(env)
        if commit:
            certificate.save()
        return certificate


class CsrForm(forms.Form):
    """Subject fields some internal and commercial CAs still insist on."""

    organisation = forms.CharField(label=_("Organisation"), required=False)
    organisational_unit = forms.CharField(label=_("Organisational unit"), required=False)
    locality = forms.CharField(label=_("City"), required=False)
    state = forms.CharField(label=_("State or province"), required=False)
    country = forms.CharField(
        label=_("Country"), required=False, max_length=2,
        help_text=_("Two-letter code, e.g. DE."),
    )

    def clean_country(self):
        value = (self.cleaned_data.get("country") or "").strip().upper()
        if value and len(value) != 2:
            raise forms.ValidationError(_("Use the two-letter country code, e.g. DE."))
        return value


class UploadForm(forms.Form):
    certificate_file = forms.FileField(
        label=_("Certificate"), required=False,
        help_text=_("PEM. Include the intermediate certificates — a leaf on its own "
                    "fails validation on many clients."),
    )
    certificate_pem = forms.CharField(
        label=_("or paste the certificate"), required=False,
        widget=forms.Textarea(attrs={"rows": 8, "spellcheck": "false"}),
    )
    key_file = forms.FileField(
        label=_("Private key"), required=False,
        help_text=_("Only when the key was not generated here. Must be unencrypted PEM."),
    )
    key_pem = forms.CharField(
        label=_("or paste the private key"), required=False,
        widget=forms.Textarea(attrs={"rows": 6, "spellcheck": "false"}),
    )

    def clean(self):
        cleaned = super().clean()
        certificate = self._read(cleaned, "certificate_file", "certificate_pem")
        if not certificate:
            raise forms.ValidationError(_("Upload or paste the certificate."))
        cleaned["certificate"] = certificate
        cleaned["key"] = self._read(cleaned, "key_file", "key_pem")
        return cleaned

    @staticmethod
    def _read(cleaned, file_field: str, text_field: str) -> str:
        upload = cleaned.get(file_field)
        if upload:
            return upload.read().decode("utf-8", "replace")
        return (cleaned.get(text_field) or "").strip()
