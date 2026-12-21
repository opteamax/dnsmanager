"""Request-scoped actor tracking.

The audit log has to name the human (or API token) behind every change, but
the code that performs a change is a service function several layers below the
view — and the same function is also called from Celery tasks and management
commands, where there is no request at all. Passing an ``actor`` argument
through every one of those call sites would be noise on the 90% of calls that
never touch the log.

So the current actor is kept in a context variable: set here for requests, set
explicitly by tasks that act on someone's behalf, and simply absent for
system-initiated work — which the log then records as "system".
"""

from contextlib import contextmanager
from contextvars import ContextVar

from django.shortcuts import render

from apps.core.exceptions import DnsManagerError, public_error

_current_actor: ContextVar = ContextVar("dnsmanager_current_actor", default=None)
_current_source: ContextVar = ContextVar("dnsmanager_current_source", default="system")


def get_current_actor():
    """Return the acting user, or None for system-initiated work."""
    return _current_actor.get()


def get_current_source() -> str:
    """Return where the current change came from: ui, api, task, cli, system."""
    return _current_source.get()


@contextmanager
def acting_as(user, source: str = "task"):
    """Run a block attributed to ``user`` — used by tasks and management commands."""
    actor_token = _current_actor.set(user)
    source_token = _current_source.set(source)
    try:
        yield
    finally:
        _current_actor.reset(actor_token)
        _current_source.reset(source_token)


class CurrentActorMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        actor = user if (user is not None and user.is_authenticated) else None
        source = "api" if request.path.startswith("/api/") else "ui"

        actor_token = _current_actor.set(actor)
        source_token = _current_source.set(source)
        try:
            return self.get_response(request)
        finally:
            _current_actor.reset(actor_token)
            _current_source.reset(source_token)


# No inline script anywhere: confirmations and small helpers live in
# static/js/dnsmanager.js. Inline *styles* stay allowed, because the theme is
# rendered into a <style> element and templates use style attributes.
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
])


class DnsManagerErrorMiddleware:
    """Show a deliberate refusal as a page with its own status.

    Views turn the errors of an action into flash messages. Those raised
    before a page exists — no access to the zone, an unknown record type,
    PowerDNS down during an export — would otherwise end as a server error.
    The APIs have their own error formats and handle these errors themselves.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        if not isinstance(exception, DnsManagerError):
            return None
        return render(request, "error.html", {
            "reason": public_error(exception, request.path),
        }, status=exception.http_status)


class ContentSecurityPolicyMiddleware:
    """Send the CSP with every response, the API documentation included."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if "Content-Security-Policy" not in response:
            response["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        return response
