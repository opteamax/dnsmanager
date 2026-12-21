from django import forms
from django.conf import settings
from django.utils.formats import date_format
from django.utils.timezone import localtime
from django.utils.translation import gettext_lazy as _

from apps.accounts.models import ApiToken, Group, User
from apps.accounts.permissions import may_manage
from apps.core.middleware import get_current_actor
from apps.core.throttle import fold_username


class LoginForm(forms.Form):
    username = forms.CharField(label=_("User name"), max_length=150)
    password = forms.CharField(label=_("Password"), widget=forms.PasswordInput)


class TotpVerifyForm(forms.Form):
    code = forms.CharField(label=_("Authentication code"), max_length=8,
                           widget=forms.TextInput(attrs={"inputmode": "numeric",
                                                         "autocomplete": "one-time-code",
                                                         "autofocus": "autofocus"}))


class TotpSetupForm(TotpVerifyForm):
    """The code of the new device and, when there is one, of the device it replaces."""

    current_code = forms.CharField(
        label=_("Code from the authenticator app you have used so far"), max_length=8,
        widget=forms.TextInput(attrs={"inputmode": "numeric", "autocomplete": "off"}))

    def __init__(self, *args, replacing: bool, **kwargs):
        super().__init__(*args, **kwargs)
        if not replacing:
            del self.fields["current_code"]


class UserForm(forms.ModelForm):
    password1 = forms.CharField(label=_("Password"), widget=forms.PasswordInput, required=False,
                                help_text=_("Leave empty to keep the current password."))

    class Meta:
        model = User
        fields = ["username", "display_name", "email", "is_active", "is_dns_admin", "language"]
        labels = {"display_name": _("Display name")}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["language"] = forms.ChoiceField(
            label=_("Language"), required=False,
            choices=[("", _("Follow the browser")), *settings.LANGUAGES])
        if self.instance.access_suspended_at:
            # Otherwise nothing says why the tokens of an active account fail.
            self.fields["is_active"].help_text = _(
                "Access suspended since %(when)s: the identity provider did not name the group "
                "required to sign in. API tokens do not work until this person has signed in "
                "successfully again.") % {"when": date_format(
                    localtime(self.instance.access_suspended_at), "SHORT_DATETIME_FORMAT")}

    def clean(self):
        # Whoever sets the password of a superuser is one a minute later.
        if not may_manage(get_current_actor(), self.instance):
            self.add_error("username", _("This account is a superuser. Only another superuser "
                                         "can change it."))
        return super().clean()

    def clean_username(self):
        username = self.cleaned_data["username"]
        if username != self.initial.get("username"):
            # Signing in ignores upper and lower case, so two accounts that
            # differ in nothing else could not be told apart.
            others = User.objects.exclude(pk=self.instance.pk).filter(username__iexact=username)
            if any(fold_username(u.username) == fold_username(username) for u in others):
                raise forms.ValidationError(_("There is already an account with this name."))
        return username

    def clean_password1(self):
        from django.contrib.auth.password_validation import validate_password

        password = self.cleaned_data.get("password1")
        if password:
            # The same rules as everywhere else; an administrator setting a
            # password is no reason for a weaker one.
            validate_password(password, user=self.instance)
        return password

    def save(self, commit=True):
        user = super().save(commit=False)
        password = self.cleaned_data.get("password1")
        if password:
            user.set_password(password)
        elif not user.pk:
            user.set_unusable_password()
        if commit:
            user.save()
        return user


class GroupForm(forms.ModelForm):
    class Meta:
        model = Group
        fields = ["name", "description"]
        labels = {"name": _("Name"), "description": _("Description")}


class ApiTokenForm(forms.ModelForm):
    class Meta:
        model = ApiToken
        fields = ["name", "expires_at", "read_only"]
        labels = {"name": _("Name"), "expires_at": _("Expires"),
                  "read_only": _("Read only")}
        widgets = {"expires_at": forms.DateTimeInput(attrs={"type": "datetime-local"})}
