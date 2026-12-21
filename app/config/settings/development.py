"""Local development: verbose, insecure, no external TLS assumptions."""

from .base import *  # noqa: F403
from .base import env

DEBUG = True
ALLOWED_HOSTS = ["*"]
INTERNAL_IPS = ["127.0.0.1"]

# A dev checkout should start without a secret in the environment.
SECRET_KEY = env("SECRET_KEY", default="dev-only-insecure-secret-key-change-me")

EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"

# Static files straight off disk — no manifest, so an un-collected file does
# not 500 the page while you are editing it.
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}
