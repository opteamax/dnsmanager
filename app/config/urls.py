"""URL map.

Two surfaces share one project:

* ``/``         — the operator UI (server-rendered).
* ``/api/v2/``  — the documented JSON API (django-ninja, OpenAPI at
                  ``/api/v2/docs``).
"""

from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.urls import include, path

from apps.accounts.views import admin_login
from apps.api.v2 import api as api_v2

urlpatterns = [
    # Before the admin's own URLs, so that this one wins.
    path("admin/login/", admin_login),
    path("admin/", admin.site.urls),
    path("api/v2/", api_v2.urls),
    path("", include("apps.accounts.urls")),
    path("", include("apps.tls.urls")),
    path("admin-area/notifications/", include("apps.notifications.urls")),
    path("", include("apps.ui.urls")),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
