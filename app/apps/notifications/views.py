"""Administration of the notification channels."""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods

from apps.core.exceptions import DnsManagerError
from apps.notifications import service
from apps.notifications.events import EVENTS
from apps.notifications.forms import ChannelForm
from apps.notifications.models import Channel, Delivery

admin_required = user_passes_test(lambda u: u.is_authenticated and u.is_dns_admin)


@login_required
@admin_required
def channel_list(request):
    channels = list(Channel.objects.select_related("group"))
    for channel in channels:
        channel.event_labels = [EVENTS[key].label for key in channel.events if key in EVENTS]
        channel.latest = channel.deliveries.first()
    return render(request, "notifications/list.html", {
        "channels": channels,
        "kinds": Channel.Kind.choices,
        "deliveries": Delivery.objects.select_related("channel")[:50],
        "mail_missing": not (settings.EMAIL_HOST and settings.DEFAULT_FROM_EMAIL),
        "public_url": settings.PUBLIC_URL,
        "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["GET", "POST"])
def channel_edit(request, channel_id: int | None = None, kind: str = ""):
    if channel_id:
        channel = get_object_or_404(Channel, pk=channel_id)
    elif kind in Channel.Kind.values:
        channel = Channel(kind=kind)
    else:
        raise Http404
    title = channel.name
    form = ChannelForm(request.POST or None, instance=channel)
    if request.method == "POST" and form.is_valid():
        service.save_channel(form.save(commit=False), secret=form.cleaned_data.get("secret", ""),
                             signing_key=form.new_signing_key)
        messages.success(request, _("Channel saved. Send a test message to check it."))
        return redirect("notifications:list")
    return render(request, "notifications/form.html", {
        "form": form, "channel": channel, "title": title, "active": "admin",
    })


@login_required
@admin_required
@require_http_methods(["POST"])
def channel_test(request, channel_id: int):
    channel = get_object_or_404(Channel, pk=channel_id)
    try:
        service.send_test(request.user, channel)
    except DnsManagerError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, _("Test message sent via %(name)s.") % {"name": channel.name})
    return redirect("notifications:list")


@login_required
@admin_required
@require_http_methods(["POST"])
def channel_delete(request, channel_id: int):
    channel = get_object_or_404(Channel, pk=channel_id)
    service.delete_channel(channel)
    messages.success(request, _("Channel deleted."))
    return redirect("notifications:list")
