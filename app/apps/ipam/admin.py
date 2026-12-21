from django.contrib import admin
from django.utils.translation import gettext_lazy as _

from apps.ipam import service
from apps.ipam.models import AddressSync


@admin.register(AddressSync)
class AddressSyncAdmin(admin.ModelAdmin):
    list_display = ("address", "dns_name", "ipam_name", "last_change_origin", "conflict",
                    "push_pending", "pull_pending", "last_synced_at")
    list_filter = ("conflict", "push_pending", "pull_pending", "last_change_origin")
    search_fields = ("address", "dns_name", "ipam_name")
    raw_id_fields = ("change_request",)
    actions = ("acknowledge",)

    @admin.action(description=_("Mark conflicts as seen"))
    def acknowledge(self, request, queryset):
        for state in queryset.filter(conflict=True):
            service.acknowledge_conflict(state)
