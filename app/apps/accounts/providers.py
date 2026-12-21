"""Which sign-in methods this installation offers.

Authentication is pluggable because the same product has to serve a company
that lives in Entra ID, one that runs OpenLDAP, and an operator on a laptop
who just needs an account. What none of them get to change is authorisation:
zones are assigned to dnsmanager's own users and groups regardless of who
vouched for the identity.
"""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings
from django.urls import reverse
from django.utils.translation import gettext_lazy as _


@dataclass(frozen=True)
class Provider:
    name: str
    display_name: str
    login_url: str
    configured: bool
    problem: str = ""

    @property
    def is_local(self) -> bool:
        return self.name == "local"


def _config(name: str) -> dict:
    return settings.AUTH_PROVIDER_CONFIG.get(name, {})


def _validate(name: str) -> str:
    """Return a human-readable problem, or '' when the provider can be used."""
    conf = _config(name)
    if name == "local":
        policy = conf.get("totp_policy", "optional")
        if policy not in ("off", "optional", "required"):
            return _("LOCAL_TOTP_POLICY must be off, optional or required.")
        return ""
    if name == "oidc":
        missing = [key for key in ("issuer", "client_id", "client_secret") if not conf.get(key)]
        if missing:
            return _("Missing configuration: %(keys)s") % {
                "keys": ", ".join(f"OIDC_{k.upper()}" for k in missing)
            }
        return ""
    if name == "ldap":
        if not conf.get("server_uri"):
            return _("Missing configuration: LDAP_SERVER_URI")
        if not conf.get("user_search_base"):
            return _("Missing configuration: LDAP_USER_SEARCH_BASE")
        schemes = {uri.split(":", 1)[0].lower() for uri in conf["server_uri"].split()}
        if conf.get("start_tls", True) and {"ldap", "ldaps"} <= schemes:
            # The library applies StartTLS to every server of the list, and it
            # fails on a connection that is encrypted already.
            return _("LDAP_SERVER_URI mixes ldap:// and ldaps://. Use one of them for all "
                     "servers.")
        return ""
    if name == "saml":
        missing = [key for key in ("idp_metadata_url", "sp_entity_id") if not conf.get(key)]
        if missing:
            return _("Missing configuration: %(keys)s") % {
                "keys": ", ".join(f"SAML_{k.upper()}" for k in missing)
            }
        return ""
    return _("Unknown authentication provider '%(name)s'.") % {"name": name}


LOGIN_URL_NAMES = {
    "local": "accounts:login",
    "oidc": "accounts:oidc_start",
    "ldap": "accounts:login",       # LDAP shares the username/password form
    "saml": "accounts:saml_start",
}


def enabled_providers() -> list[Provider]:
    """Providers listed in AUTH_PROVIDERS, in configured order.

    A misconfigured provider is returned with ``configured=False`` and a
    reason rather than dropped: a login button that silently disappears looks
    like an outage to everyone who used it yesterday.
    """
    providers = []
    for name in settings.AUTH_PROVIDERS:
        name = name.strip().lower()
        if not name:
            continue
        problem = _validate(name)
        conf = _config(name)
        providers.append(Provider(
            name=name,
            display_name=str(conf.get("display_name") or name.upper()),
            login_url=reverse(LOGIN_URL_NAMES.get(name, "accounts:login")),
            configured=not problem,
            problem=str(problem),
        ))
    return providers


def is_enabled(name: str) -> bool:
    return any(p.name == name and p.configured for p in enabled_providers())


def password_providers() -> list[Provider]:
    """Providers driven by the username/password form (local and LDAP)."""
    return [p for p in enabled_providers() if p.name in ("local", "ldap")]


def ldap_needs_start_tls() -> bool:
    """Is the connection unencrypted unless we ask for TLS?"""
    conf = _config("ldap")
    plain = any(uri.lower().startswith("ldap://") for uri in conf.get("server_uri", "").split())
    return plain and conf.get("start_tls", True)


def totp_policy() -> str:
    return _config("local").get("totp_policy", "optional")
