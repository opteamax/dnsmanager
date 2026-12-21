"""Small request helpers that security decisions depend on."""

from __future__ import annotations

from django.conf import settings
from django.utils.http import url_has_allowed_host_and_scheme


def client_ip(request) -> str | None:
    """The address of the client, as the trusted proxy in front of us saw it.

    nginx sets ``X-Real-IP`` to the connecting address and *appends* to
    ``X-Forwarded-For`` — so the first entry of the latter is whatever the
    client chose to send, and must never be trusted. Without a proxy header
    the socket address is the client.
    """
    real_ip = (request.META.get("HTTP_X_REAL_IP") or "").strip()
    if real_ip and settings.TRUST_X_REAL_IP:
        return real_ip
    return request.META.get("REMOTE_ADDR")


def safe_next(request, value: str | None, default: str = "/") -> str:
    """``value`` if it is a local URL, otherwise ``default``.

    A ``?next=`` that is followed blindly turns the login page into a
    redirector to anywhere — the classic phishing link that starts on the
    real sign-in page.
    """
    if value and url_has_allowed_host_and_scheme(
        value, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return value
    return default
