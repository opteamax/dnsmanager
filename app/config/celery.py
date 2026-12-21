"""Celery application.

Periodic work (NetBox pull sync, zone-mirror refresh, DNSSEC key checks) is
scheduled through django-celery-beat so an operator can retune intervals in
the admin without a redeploy; ``manage.py seed_dnsmanager`` adds the jobs that
are missing and leaves the schedule of the others alone. The NetBox pull is the
exception: it follows ``NETBOX_POLL_INTERVAL`` until somebody gives it another
schedule in the admin.
"""

import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.production")

app = Celery("dnsmanager")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
