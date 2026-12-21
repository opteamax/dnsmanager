from django.urls import reverse
from django.utils.translation import gettext_lazy as _


def navigation(request):
    """Top-level navigation, filtered by what the user may actually reach."""
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {"nav_items": []}

    items = [
        {"label": _("Zones"), "url": reverse("ui:zone_list"), "key": "zones"},
        {"label": _("Reverse DNS"), "url": reverse("ui:reverse_list"), "key": "reverse"},
        {"label": _("Approvals"), "url": reverse("ui:approvals"), "key": "approvals"},
        {"label": _("Audit log"), "url": reverse("ui:audit"), "key": "audit"},
    ]
    if user.is_dns_admin:
        items.append({"label": _("Administration"), "url": reverse("ui:admin_home"),
                      "key": "admin"})
    return {"nav_items": items}
