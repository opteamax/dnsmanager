from django.contrib import admin

from apps.notifications.models import Channel, Delivery
from apps.zones.admin import ReadOnlyMixin


@admin.register(Channel)
class ChannelAdmin(ReadOnlyMixin, admin.ModelAdmin):
    # Edited in the administration area, which validates and audits.
    list_display = ("name", "kind", "enabled")


@admin.register(Delivery)
class DeliveryAdmin(ReadOnlyMixin, admin.ModelAdmin):
    list_display = ("created_at", "channel", "event", "recipient", "state", "attempts")
    list_filter = ("state", "event")
