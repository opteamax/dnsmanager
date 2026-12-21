from django.contrib import admin

from apps.zones.forms import NameserverRowForm, NameserverRowFormSet
from apps.zones.models import (
    ChangeRequest,
    Nameserver,
    NameserverSet,
    SlaveZoneState,
    Zone,
    ZoneAssignment,
    ZoneImport,
)


class ReadOnlyMixin:
    """For rows that carry rights or approvals.

    The rules about them — who may switch approval off, that nobody approves
    their own change — live in the service layer, and so does the audit log.
    A form that writes the row directly knows neither.
    """

    def has_add_permission(self, request, obj=None):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


class ZoneAssignmentInline(ReadOnlyMixin, admin.TabularInline):
    model = ZoneAssignment
    extra = 0


class NameserverInline(admin.TabularInline):
    model = Nameserver
    form = NameserverRowForm
    formset = NameserverRowFormSet
    extra = 0
    fields = ("hostname", "address", "include_in_ns", "provisioning", "api_url",
              "api_server_id", "position")
    # The stored key is sent to whatever this points at. The interface asks for
    # the key again when it changes; this form cannot.
    readonly_fields = ("api_url",)


@admin.register(NameserverSet)
class NameserverSetAdmin(admin.ModelAdmin):
    list_display = ("name", "is_default", "zone_count", "updated_at")
    list_filter = ("is_default",)
    search_fields = ("name", "description")
    inlines = [NameserverInline]


@admin.register(SlaveZoneState)
class SlaveZoneStateAdmin(admin.ModelAdmin):
    list_display = ("zone", "nameserver", "state", "serial", "checked_at")
    list_filter = ("state",)
    search_fields = ("zone__name", "nameserver__hostname")
    readonly_fields = ("zone", "nameserver", "state", "serial", "checked_at", "message")


@admin.register(Zone)
class ZoneAdmin(ReadOnlyMixin, admin.ModelAdmin):
    list_display = ("name", "is_reverse", "nameserver_set", "serial", "record_count",
                    "dnssec_enabled", "approval_required", "last_synced_at", "missing_since")
    list_filter = ("is_reverse", "dnssec_enabled", "approval_required",
                   "lua_records_enabled", "nameserver_set")
    search_fields = ("name", "description")
    inlines = [ZoneAssignmentInline]


@admin.register(ChangeRequest)
class ChangeRequestAdmin(ReadOnlyMixin, admin.ModelAdmin):
    list_display = ("zone", "summary", "state", "requested_by", "requested_at", "reviewed_by")
    list_filter = ("state",)
    search_fields = ("zone__name", "summary")


@admin.register(ZoneImport)
class ZoneImportAdmin(admin.ModelAdmin):
    list_display = ("zone_name", "state", "created_by", "created_at", "applied_at")
    list_filter = ("state",)
    search_fields = ("zone_name",)

    # Deleting an import is housekeeping. Editing one would change what is
    # applied after it was reviewed, or whose import it is.
    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
