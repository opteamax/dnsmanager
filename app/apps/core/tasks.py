"""Housekeeping that belongs to no single feature."""

from __future__ import annotations

from celery import shared_task
from django.core.management import call_command


@shared_task(name="core.clear_sessions")
def clear_sessions() -> None:
    """Delete expired sessions.

    Starting a sign-in with OIDC creates one before anybody is signed in, and
    Django never removes them by itself.
    """
    call_command("clearsessions")
