"""Interface language and second-factor enforcement.

The TOTP challenge happens after the password check, so the session exists but
is marked incomplete. Until it is verified, every page except the challenge
itself, the logout and the static files redirects back to the challenge —
otherwise "required" would mean "required unless you type a different URL".
"""

from urllib.parse import urlencode

from django.conf import settings
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import translation

# Holds ``User.factor_marker`` of the factor this session has passed.
SESSION_KEY = "totp_verified"

# Paths that must stay reachable mid-challenge. Only the challenge itself —
# not the rest of /2fa/: setting up a new factor or removing the existing one
# with nothing but the password would make the second factor decorative.
_ALLOWED_PREFIXES = ("/static/", "/media/", "/login/", "/logout/", "/2fa/verify/", "/health")
# Additionally reachable when the policy demands a factor the account has not
# enrolled yet — enrolment is then the only way forward.
_ENROLMENT_PREFIXES = ("/2fa/setup/", "/2fa/qr.svg")


class UserLanguageMiddleware:
    """Show the interface in the language set in the account.

    ``LocaleMiddleware`` has followed the browser before this; without a
    language in the account that stands.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        language = getattr(user, "language", "")
        if language in dict(settings.LANGUAGES):
            translation.activate(language)
            request.LANGUAGE_CODE = translation.get_language()
        return self.get_response(request)


class TwoFactorEnforcementMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is None or not user.is_authenticated:
            return self.get_response(request)

        path = request.path
        if any(path.startswith(prefix) for prefix in _ALLOWED_PREFIXES):
            return self.get_response(request)

        # Machine clients authenticate per request with a bearer token; there
        # is no interactive session to challenge. The API's session-cookie
        # authentication applies the same rule itself (apps.api.auth).
        if path.startswith("/api/"):
            return self.get_response(request)

        if session_needs_totp(request):
            return redirect(f"{reverse('accounts:totp_verify')}?{urlencode({'next': path})}")

        if needs_enrolment(user):
            if any(path.startswith(prefix) for prefix in _ENROLMENT_PREFIXES):
                return self.get_response(request)
            return redirect(reverse("accounts:totp_setup"))

        return self.get_response(request)


def session_needs_totp(request) -> bool:
    """Is this session still waiting for the second factor?"""
    marker = request.user.factor_marker
    return bool(marker) and request.session.get(SESSION_KEY) != marker


def needs_enrolment(user) -> bool:
    """Does the policy demand a factor this local account has not set up?"""
    from apps.accounts.providers import totp_policy

    # An external IdP owns its own MFA policy; a second TOTP here would be
    # ours to reset and theirs to enforce, which pleases nobody.
    return user.auth_provider == "local" and not user.has_totp and totp_policy() == "required"


def session_fully_authenticated(request) -> bool:
    user = getattr(request, "user", None)
    return bool(user is not None and user.is_authenticated and user.is_active
                and not session_needs_totp(request) and not needs_enrolment(user))
