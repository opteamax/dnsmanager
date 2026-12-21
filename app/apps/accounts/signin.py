"""Checking a password or a code the same way on every surface.

The login page and the API both take a password.
What surrounds the check — the failure budget before it, the audit entry after
a failure — lives here once, so no surface is a quieter place to guess on.
"""

from __future__ import annotations

from django.contrib.auth import authenticate
from django.utils.translation import gettext as _

from apps.core import audit, throttle
from apps.core.http import client_ip

# As long as the column; an API caller may send any length.
_MAX_USERNAME = 150


def _can_match(text: str) -> bool:
    """Can this be a stored name or password at all?

    PostgreSQL has no NUL character, and half a surrogate pair, which JSON can
    express, cannot be encoded for a query or a hash.
    """
    try:
        text.encode()
    except UnicodeEncodeError:
        return False
    return "\x00" not in text


def check_password(request, username: str, password: str):
    """Return the user these credentials belong to, or None.

    Over budget the password is not even checked, and the caller cannot tell:
    both give None and the same audit entry.
    """
    username, password = str(username), str(password)
    ip = client_ip(request)
    user = None
    if (_can_match(username) and _can_match(password)
            and throttle.attempt("login", username=username, ip=ip)):
        user = authenticate(request, username=username, password=password)
    if user is None:
        shown = username[:_MAX_USERNAME]
        audit.record("login_failed", "user",
                     summary=_("Failed sign-in for %(user)s") % {"user": shown},
                     object_id=shown, success=False, client_ip=ip)
        return None
    throttle.succeeded("login", username=username, ip=ip)
    return user


def check_code(request, user, code: str) -> bool:
    """Check a code from the second factor of ``user``."""
    username, ip = user.get_username(), client_ip(request)
    if throttle.attempt("totp", username=username, ip=ip) and user.verify_totp(code):
        throttle.succeeded("totp", username=username, ip=ip)
        return True
    audit.record("login_failed", "user", summary=_("Wrong second factor"),
                 object_id=user.pk, actor=user, success=False, client_ip=ip)
    return False
