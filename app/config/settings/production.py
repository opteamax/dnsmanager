"""Deployed settings: everything hardened that can be hardened from here."""

from django.core.exceptions import ImproperlyConfigured

from .base import *  # noqa: F403
from .base import SECRET_KEY, env

DEBUG = False

if not SECRET_KEY:
    raise ImproperlyConfigured("SECRET_KEY must be set in the environment.")
# SECRET_KEY signs sessions and API tokens and keys the encryption of stored
# credentials. A short one can be guessed; a value from an example file is
# already published.
if len(SECRET_KEY) < 50 or len(set(SECRET_KEY)) < 10 or "change-me" in SECRET_KEY.lower():
    raise ImproperlyConfigured(
        "SECRET_KEY must be at least 50 random characters, not a placeholder."
    )
if not env("DATABASE_URL", default=""):
    raise ImproperlyConfigured("DATABASE_URL must be set in the environment.")

# Cookies are TLS-only, which is correct everywhere the application is
# reachable over HTTPS — and fatal to the sign-in form where it is not: the
# browser never gets the CSRF cookie, and every POST is rejected. A test
# instance without a certificate can turn this off deliberately, which is
# better than discovering it as "login is broken".
SECURE_COOKIES = env.bool("SECURE_COOKIES", default=True)

SESSION_COOKIE_SECURE = SECURE_COOKIES
CSRF_COOKIE_SECURE = SECURE_COOKIES
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

# HSTS is set by the TLS-terminating proxy in most deployments; setting it here
# too is harmless and covers the case where this app *is* the edge. Sending it
# from a host that has no certificate would lock browsers out of it, so it
# follows the same switch.
SECURE_HSTS_SECONDS = 31536000 if SECURE_COOKIES else 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = SECURE_COOKIES
SECURE_HSTS_PRELOAD = False
