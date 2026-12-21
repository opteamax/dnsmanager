from django.contrib import admin

from apps.dnssec.models import DelegationState, KeyRollover


class ReadOnlyAdmin(admin.ModelAdmin):
    """To look at. What stands here decides which key change is safe, so it
    changes only together with the keys, on the zone's DNSSEC page."""

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(DelegationState)
class DelegationStateAdmin(ReadOnlyAdmin):
    list_display = ("zone", "registrar", "confirmed_at", "confirmed_by")
    search_fields = ("zone__name", "registrar")


@admin.register(KeyRollover)
class KeyRolloverAdmin(ReadOnlyAdmin):
    list_display = ("zone", "kind", "stage", "started_by", "started_at", "completed_at")
    list_filter = ("kind", "stage")
    search_fields = ("zone__name",)
