from django.contrib import admin

from apps.records.models import RecordSchedule
from apps.zones.admin import ReadOnlyMixin


@admin.register(RecordSchedule)
class RecordScheduleAdmin(ReadOnlyMixin, admin.ModelAdmin):
    """View only: withdrawing a window also has to put the TTL back."""

    list_display = ("zone", "rtype", "name", "state", "active_from", "expires_at",
                    "created_by_label")
    list_filter = ("state", "kind")
    search_fields = ("zone__name", "name", "content")
