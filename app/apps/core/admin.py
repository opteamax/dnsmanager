import json

from django.contrib import admin
from django.utils.translation import gettext as _

from apps.core import audit
from apps.core.models import AuditEntry, Branding


class AuditedAdmin(admin.ModelAdmin):
    """Records what is changed in the Django admin in our own audit log as well.

    Django keeps a history of its own, which nobody sees who looks at ours.
    """

    audit_type = ""

    def _record(self, action, obj, message=""):
        summaries = {"create": _("%(object)s created in the Django admin"),
                     "update": _("%(object)s changed in the Django admin"),
                     "delete": _("%(object)s deleted in the Django admin")}
        audit.record(action, self.audit_type or self.model._meta.model_name,
                     summary=summaries[action] % {"object": obj}, object_id=obj.pk,
                     detail=(message if isinstance(message, str)
                             else json.dumps(message, default=str)))

    def log_addition(self, request, obj, message):
        self._record("create", obj, message)
        return super().log_addition(request, obj, message)

    def log_change(self, request, obj, message):
        self._record("update", obj, message)
        return super().log_change(request, obj, message)

    def log_deletions(self, request, queryset):
        for obj in queryset:
            self._record("delete", obj)
        return super().log_deletions(request, queryset)


@admin.register(AuditEntry)
class AuditEntryAdmin(admin.ModelAdmin):
    list_display = ("at", "actor_label", "action", "object_type", "zone", "success", "summary")
    list_filter = ("action", "object_type", "success", "source")
    search_fields = ("actor_label", "zone", "object_id", "summary", "detail")
    date_hierarchy = "at"

    # The log is evidence: the admin may read it, never write it.
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Branding)
class BrandingAdmin(AuditedAdmin):
    list_display = ("name", "product_name", "is_active", "updated_at")
    list_filter = ("is_active",)
