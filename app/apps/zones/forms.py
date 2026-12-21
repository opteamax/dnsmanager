"""The rows of a nameserver set, for the interface and the Django admin."""

from django import forms
from django.forms.formsets import DELETION_FIELD_NAME
from django.utils.translation import gettext as _

from apps.pdns.client import canonical
from apps.zones.models import Nameserver


class NameserverRowForm(forms.ModelForm):
    """One server of a set."""

    def clean_hostname(self):
        # As it is stored, so that what is checked is what is written.
        return canonical(self.cleaned_data["hostname"])

    def _get_validation_exclusions(self):
        # A stored row may be about to give up its name to this one. Only
        # NameserverRowFormSet sees all of them, and compares the names itself.
        return super()._get_validation_exclusions() | {"nameserver_set"}


class NameserverRowFormSet(forms.BaseInlineFormSet):
    """The servers of a set, each name once, in whatever way the names move."""

    def clean(self):
        super().clean()
        seen = set()
        for form in self.forms:
            values = getattr(form, "cleaned_data", {})
            hostname = values.get("hostname")
            if not hostname or values.get(DELETION_FIELD_NAME):
                continue
            if hostname in seen:
                form.add_error("hostname", _("Another entry of this set has this host name."))
            seen.add(hostname)

    def save(self, commit=True):
        if commit:
            # The rows are written one by one, and the database compares the names
            # after each of them. So names that change hands are given up first.
            for form in self.initial_forms:
                if form in self.deleted_forms or "hostname" in form.changed_data:
                    Nameserver.objects.filter(pk=form.instance.pk).update(
                        hostname=f"{form.instance.pk}.renaming.invalid.")
        return super().save(commit)
