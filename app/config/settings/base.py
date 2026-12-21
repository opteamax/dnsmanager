"""Settings shared by every environment.

Configuration is read from the environment (12-factor) so the same image runs
unchanged in development, in CI and on a deployed host. Anything that a
deployment must be able to change without rebuilding lives here as an env var;
anything that is a property of the software itself is hard-coded.
"""

import os
from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parent.parent.parent


class _Literal(dict):
    """The environment, with every ``$`` escaped.

    django-environ takes a value that begins with ``$`` for the name of another
    variable. Here it is the start of a password, not a reference.
    """

    def __contains__(self, name):
        return name in os.environ

    def __getitem__(self, name):
        return os.environ[name].replace("$", r"\$")


class _Env(environ.Env):
    ENVIRON = _Literal()

    def __init__(self, **scheme):
        super().__init__(**scheme)
        self.escape_proxy = True


env = _Env(
    DEBUG=(bool, False),
    ALLOWED_HOSTS=(list, ["localhost", "127.0.0.1"]),
    CSRF_TRUSTED_ORIGINS=(list, []),
    SECURE_PROXY_SSL_HEADER=(bool, False),
    TIME_ZONE=(str, "Europe/Berlin"),
    LANGUAGE_CODE=(str, "en"),
    LOG_LEVEL=(str, "INFO"),
    # PowerDNS
    PDNS_API_URL=(str, "http://pdns:8081"),
    PDNS_API_KEY=(str, ""),
    PDNS_SERVER_ID=(str, "localhost"),
    PDNS_DEFAULT_NAMESERVERS=(list, []),
    PDNS_DEFAULT_SOA_MAIL=(str, ""),
    PDNS_TIMEOUT=(int, 15),
    # NetBox
    NETBOX_ENABLED=(bool, False),
    NETBOX_URL=(str, ""),
    NETBOX_TOKEN=(str, ""),
    NETBOX_POLL_INTERVAL=(int, 300),
    NETBOX_TIMEOUT=(int, 15),
    # Authentication
    AUTH_PROVIDERS=(list, ["local"]),
    LOCAL_TOTP_POLICY=(str, "optional"),
    OIDC_DISPLAY_NAME=(str, "Single sign-on"),
    OIDC_ISSUER=(str, ""),
    OIDC_CLIENT_ID=(str, ""),
    OIDC_CLIENT_SECRET=(str, ""),
    OIDC_SCOPES=(str, "openid profile email"),
    OIDC_GROUPS_CLAIM=(str, "groups"),
    OIDC_REQUIRED_GROUP=(str, ""),
    # Not a list: an LDAP group is a DN, and a list would be split at its
    # commas. provisioning.parse_group_map reads these.
    OIDC_GROUP_MAP=(str, ""),
    LDAP_SERVER_URI=(str, ""),
    LDAP_START_TLS=(bool, True),
    LDAP_BIND_DN=(str, ""),
    LDAP_BIND_PASSWORD=(str, ""),
    LDAP_USER_SEARCH_BASE=(str, ""),
    LDAP_USER_FILTER=(str, "(uid=%(user)s)"),
    LDAP_ID_ATTRIBUTE=(str, ""),
    LDAP_REQUIRED_GROUP_DN=(str, ""),
    LDAP_GROUP_MAP=(str, ""),
    SAML_IDP_METADATA_URL=(str, ""),
    SAML_SP_ENTITY_ID=(str, ""),
    SAML_NAME_ID_FORMAT=(str, "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"),
    SAML_ID_ATTRIBUTE=(str, ""),
    SAML_REQUIRED_GROUP=(str, ""),
    SAML_GROUP_MAP=(str, ""),
    # TLS
    TLS_DIR=(str, "/etc/dnsmanager/tls"),
    ACME_SH_PATH=(str, "/opt/acme.sh/acme.sh"),
    # Notifications
    PUBLIC_URL=(str, ""),
    EMAIL_HOST=(str, ""),
    EMAIL_PORT=(int, 587),
    EMAIL_HOST_USER=(str, ""),
    EMAIL_HOST_PASSWORD=(str, ""),
    EMAIL_USE_TLS=(bool, True),
    EMAIL_USE_SSL=(bool, False),
    EMAIL_FROM=(str, ""),
    # Misc
    DEEPL_API_KEY=(str, ""),
    REDIS_URL=(str, "redis://redis:6379/0"),
    # Security
    TRUST_X_REAL_IP=(bool, True),
    THROTTLE_FAILURES_PER_USER=(int, 10),
    THROTTLE_FAILURES_PER_IP=(int, 50),
    EXTERNAL_ADOPT_LOCAL_USERS=(bool, False),
)

# .env is read only when present — deployed containers get real env vars.
# Checked both next to manage.py and one level up, where the compose file and
# its .env live, so `python manage.py …` works from a plain checkout too.
for _candidate in (BASE_DIR / ".env", BASE_DIR.parent / ".env"):
    if _candidate.exists():
        environ.Env.read_env(_candidate)
        break

# Read with a permissive default so `manage.py` works in a checkout and in
# tests; production.py refuses to start without a real one.
SECRET_KEY = env("SECRET_KEY", default="")
DEBUG = env("DEBUG")
ALLOWED_HOSTS = env("ALLOWED_HOSTS")
CSRF_TRUSTED_ORIGINS = env("CSRF_TRUSTED_ORIGINS")

# ── Applications ─────────────────────────────────────────────────────────────
DJANGO_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
]

THIRD_PARTY_APPS = [
    # Serves the viewer of the API documentation from here instead of a CDN.
    "ninja",
    "django_celery_beat",
]

LOCAL_APPS = [
    "apps.core",          # audit log, branding/theme, shared base models
    "apps.accounts",      # users, groups, memberships, auth providers, API tokens
    "apps.zones",         # zone mirror, assignments, approvals, imports
    "apps.records",       # record type catalogue, forms, validation
    "apps.dnssec",        # keys, DS hand-off, rollovers
    "apps.pdns",          # PowerDNS HTTP API client and sync
    "apps.ipam",          # NetBox (and future IPAM) integration
    "apps.tls",           # certificates: ACME, acme.sh, manual
    "apps.notifications", # email, Matrix and Teams messages
    "apps.api",           # django-ninja v2 API
    "apps.ui",            # server-rendered frontend
]

INSTALLED_APPS = DJANGO_APPS + THIRD_PARTY_APPS + LOCAL_APPS

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.locale.LocaleMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    # The language set in the account wins over the browser's.
    "apps.accounts.middleware.UserLanguageMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "apps.core.middleware.ContentSecurityPolicyMiddleware",
    "apps.core.middleware.DnsManagerErrorMiddleware",
    # Puts the acting user on the current thread so model-level auditing can
    # record *who* made a change without threading a request through every
    # service call.
    "apps.core.middleware.CurrentActorMiddleware",
    # Enforces the second factor for local accounts whose policy demands one.
    "apps.accounts.middleware.TwoFactorEnforcementMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "django.template.context_processors.i18n",
                # Makes the active theme (colours, logos, product name)
                # available to every template — the whitelabel mechanism.
                "apps.core.context_processors.branding",
                "apps.ui.context_processors.navigation",
            ],
        },
    },
]

# ── Database ─────────────────────────────────────────────────────────────────
# sqlite fallback keeps `manage.py check` and the test settings usable without
# a database URL in the environment; every deployment sets DATABASE_URL.
DATABASES = {"default": env.db("DATABASE_URL", default="sqlite:///dnsmanager-local.sqlite3")}
DATABASES["default"].setdefault("CONN_MAX_AGE", 60)
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ── Authentication ───────────────────────────────────────────────────────────
AUTH_USER_MODEL = "accounts.User"

# Which login methods are offered, in display order. The registry in
# apps.accounts.providers turns these names into configured provider objects;
# an entry whose configuration is incomplete is reported at startup rather
# than silently ignored, because a missing SSO button looks like an outage.
AUTH_PROVIDERS = env("AUTH_PROVIDERS")

AUTHENTICATION_BACKENDS = [
    "apps.accounts.backends.LocalBackend",
    "apps.accounts.backends.OIDCBackend",
    "apps.accounts.backends.LDAPBackend",
    "apps.accounts.backends.SAMLBackend",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/login/"
SESSION_COOKIE_NAME = "dnsmanager_session"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"

# Shared by every worker: the sign-in throttle counts failures here, and a
# per-process cache would multiply its budget by the number of workers.
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": env("REDIS_URL"),
    }
}

# The web container is reachable only through the bundled nginx, which sets
# X-Real-IP to the connecting address. Turn this off when something else —
# or nothing — sits in front of the application.
TRUST_X_REAL_IP = env("TRUST_X_REAL_IP")
# Failed secrets (password, TOTP code) per account / per client address in a
# 15-minute window before further attempts are refused unchecked.
THROTTLE_FAILURES_PER_USER = env("THROTTLE_FAILURES_PER_USER")
THROTTLE_FAILURES_PER_IP = env("THROTTLE_FAILURES_PER_IP")
# Let the first SSO/LDAP sign-in take over a *local, non-administrator*
# account of the same user name. Off by default: with it on, whoever controls
# that name at the identity provider gets the local account.
EXTERNAL_ADOPT_LOCAL_USERS = env("EXTERNAL_ADOPT_LOCAL_USERS")

# Provider configuration, normalised into one dict so the rest of the code
# never reads env vars directly.
AUTH_PROVIDER_CONFIG = {
    "local": {
        "display_name": "Username and password",
        "totp_policy": env("LOCAL_TOTP_POLICY"),   # off | optional | required
    },
    "oidc": {
        "display_name": env("OIDC_DISPLAY_NAME"),
        "issuer": env("OIDC_ISSUER"),
        "client_id": env("OIDC_CLIENT_ID"),
        "client_secret": env("OIDC_CLIENT_SECRET"),
        "scopes": env("OIDC_SCOPES"),
        "groups_claim": env("OIDC_GROUPS_CLAIM"),
        "required_group": env("OIDC_REQUIRED_GROUP"),
        "group_map": env("OIDC_GROUP_MAP"),
    },
    "ldap": {
        "display_name": "LDAP / Active Directory",
        "server_uri": env("LDAP_SERVER_URI"),
        # Passwords cross an ldap:// connection, so it is encrypted with
        # StartTLS unless an operator explicitly says otherwise.
        "start_tls": env("LDAP_START_TLS"),
        "bind_dn": env("LDAP_BIND_DN"),
        "bind_password": env("LDAP_BIND_PASSWORD"),
        "user_search_base": env("LDAP_USER_SEARCH_BASE"),
        "user_filter": env("LDAP_USER_FILTER"),
        # Empty: whichever permanent identifier the directory offers.
        "id_attribute": env("LDAP_ID_ATTRIBUTE"),
        "required_group_dn": env("LDAP_REQUIRED_GROUP_DN"),
        "group_map": env("LDAP_GROUP_MAP"),
    },
    "saml": {
        "display_name": "SAML",
        "idp_metadata_url": env("SAML_IDP_METADATA_URL"),
        "sp_entity_id": env("SAML_SP_ENTITY_ID"),
        "name_id_format": env("SAML_NAME_ID_FORMAT"),
        # Empty: the name id itself identifies the account.
        "id_attribute": env("SAML_ID_ATTRIBUTE"),
        "required_group": env("SAML_REQUIRED_GROUP"),
        "group_map": env("SAML_GROUP_MAP"),
    },
}

# ── PowerDNS ─────────────────────────────────────────────────────────────────
PDNS = {
    "api_url": env("PDNS_API_URL").rstrip("/"),
    "api_key": env("PDNS_API_KEY"),
    "server_id": env("PDNS_SERVER_ID"),
    "timeout": env("PDNS_TIMEOUT"),
    "default_nameservers": env("PDNS_DEFAULT_NAMESERVERS"),
    "default_soa_mail": env("PDNS_DEFAULT_SOA_MAIL"),
}

# ── IPAM (NetBox) ────────────────────────────────────────────────────────────
NETBOX = {
    "enabled": env("NETBOX_ENABLED"),
    "url": env("NETBOX_URL").rstrip("/"),
    "token": env("NETBOX_TOKEN"),
    "timeout": env("NETBOX_TIMEOUT"),
    "poll_interval": env("NETBOX_POLL_INTERVAL"),
}

# ── TLS ──────────────────────────────────────────────────────────────────────
# Certificates and keys live on a volume shared read-write with the workers and
# read-only with nginx. Nothing here is ever written to the database.
TLS = {
    "directory": env("TLS_DIR"),
    "acme_sh_path": env("ACME_SH_PATH"),
}

# ── Notifications ────────────────────────────────────────────────────────────
# Where this installation is reached, for the links in messages. Without it, the
# first trusted origin, which is the same address in most deployments.
PUBLIC_URL = (env("PUBLIC_URL") or next(
    (origin for origin in CSRF_TRUSTED_ORIGINS if "*" not in origin), "")).rstrip("/")
EMAIL_HOST = env("EMAIL_HOST")
EMAIL_PORT = env("EMAIL_PORT")
EMAIL_HOST_USER = env("EMAIL_HOST_USER")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD")
# TLS from the first byte (port 465) or STARTTLS; Django refuses both at once.
EMAIL_USE_SSL = env("EMAIL_USE_SSL")
EMAIL_USE_TLS = env("EMAIL_USE_TLS") and not EMAIL_USE_SSL
EMAIL_TIMEOUT = 15
DEFAULT_FROM_EMAIL = env("EMAIL_FROM")

# ── Celery ───────────────────────────────────────────────────────────────────
CELERY_BROKER_URL = env("REDIS_URL")
CELERY_RESULT_BACKEND = env("REDIS_URL")
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_TIME_LIMIT = 900
CELERY_TIMEZONE = env("TIME_ZONE")

# ── i18n / l10n ──────────────────────────────────────────────────────────────
LANGUAGE_CODE = env("LANGUAGE_CODE")
TIME_ZONE = env("TIME_ZONE")
USE_I18N = True
USE_TZ = True
LANGUAGES = [("en", "English"), ("de", "Deutsch")]
LOCALE_PATHS = [BASE_DIR / "locale"]

DEEPL_API_KEY = env("DEEPL_API_KEY")

# ── Static / media ───────────────────────────────────────────────────────────
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "mediafiles"

STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

# ── Logging ──────────────────────────────────────────────────────────────────
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {"format": "%(asctime)s %(levelname)-8s %(name)s %(message)s"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "formatter": "standard"},
    },
    "root": {"handlers": ["console"], "level": env("LOG_LEVEL")},
    "loggers": {
        "django.db.backends": {"level": "WARNING", "handlers": ["console"], "propagate": False},
        # Its warnings contain request URLs, and at DEBUG every request is
        # one. The URL of a webhook is a secret.
        "urllib3": {"level": "ERROR"},
        # Every write that reaches PowerDNS or NetBox is logged here; keep it
        # at INFO even when the rest is quieter.
        "dnsmanager.audit": {"level": "INFO", "handlers": ["console"], "propagate": False},
    },
}

if env("SECURE_PROXY_SSL_HEADER"):
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
