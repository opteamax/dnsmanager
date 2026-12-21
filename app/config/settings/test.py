"""Test settings: no external services, fast password hashing.

SQLite by default, so the tests run anywhere. Set ``TEST_DATABASE_URL`` to run
them on PostgreSQL, as CI does: SQLite enforces neither column lengths nor row
locks, and hides what they break.
"""

from .base import *  # noqa: F403

SECRET_KEY = "test-only-secret-key"
DEBUG = False

DATABASES = {"default": env.db("TEST_DATABASE_URL", default="sqlite://:memory:")}  # noqa: F405

PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]

CELERY_TASK_ALWAYS_EAGER = True
CELERY_TASK_EAGER_PROPAGATES = True

# The pdns and NetBox clients are stubbed in tests; point them somewhere that
# fails loudly if a test forgets to patch.
PDNS = {**PDNS, "api_url": "http://pdns.invalid", "api_key": "test"}  # noqa: F405
NETBOX = {**NETBOX, "enabled": False, "url": "http://netbox.invalid"}  # noqa: F405

STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.InMemoryStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}

CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
