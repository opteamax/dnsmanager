"""Authentication backends.

Each backend answers only for its own provider, so a local account can never
be logged into with an LDAP password and vice versa. The second factor is not
checked here — Django's session is established first, and the TOTP middleware
holds the user at the challenge until it is satisfied.
"""

from __future__ import annotations

import logging
import uuid

from django.contrib.auth.backends import BaseBackend
from django.db.models import Q
from django.utils.translation import gettext as _

from apps.accounts import providers
from apps.accounts.models import AuthProvider, User
from apps.core import throttle

logger = logging.getLogger(__name__)

# Seconds for each step of the conversation with a directory.
LDAP_TIMEOUT = 10


class _ProviderBackend(BaseBackend):
    provider: str = ""

    def get_user(self, user_id):
        try:
            return User.objects.get(pk=user_id, is_active=True)
        except User.DoesNotExist:
            return None

    def _enabled(self) -> bool:
        return providers.is_enabled(self.provider)


class LocalBackend(_ProviderBackend):
    """Username and password against the local user table."""

    provider = "local"

    def authenticate(self, request, username=None, password=None, **kwargs):
        if not username or not password or not self._enabled():
            return None
        user = self._find(username)
        if user is None:
            # Hash anyway so a wrong username and a wrong password take the
            # same time to answer.
            User().set_password(password)
            return None
        if not user.check_password(password) or not user.is_active:
            return None
        return user

    @staticmethod
    def _find(username: str) -> User | None:
        """The account of that name, spelled exactly or in another case."""
        folded = throttle.fold_username(username)
        candidates = User.objects.filter(
            Q(username__iexact=username) | Q(username__iexact=folded),
            auth_provider=AuthProvider.LOCAL).order_by("pk")
        # The database has rules of its own for upper and lower case: for
        # PostgreSQL a dotless i is an i.
        matching = [u for u in candidates if throttle.fold_username(u.username) == folded]
        return next((u for u in matching if u.username == username),
                    matching[0] if matching else None)


class LDAPBackend(_ProviderBackend):
    """Username and password against LDAP / Active Directory."""

    provider = "ldap"

    def authenticate(self, request, username=None, password=None, **kwargs):
        if not username or not password or not self._enabled():
            return None

        try:
            import ldap
            import ldap.filter  # not loaded by "import ldap"
        except ImportError:  # pragma: no cover - dependency present in the image
            logger.error("python-ldap is not installed; LDAP sign-in unavailable")
            return None

        from django.conf import settings

        from apps.accounts.provisioning import sync_user
        from apps.core.exceptions import PermissionDenied

        conf = settings.AUTH_PROVIDER_CONFIG["ldap"]
        connection = ldap.initialize(conf["server_uri"])
        connection.set_option(ldap.OPT_REFERRALS, 0)
        connection.set_option(ldap.OPT_NETWORK_TIMEOUT, LDAP_TIMEOUT)
        # The former covers connecting. A server that accepts and then says
        # nothing is only covered by these: the first for StartTLS, the second
        # for what python-ldap waits for itself.
        connection.set_option(ldap.OPT_TIMEOUT, LDAP_TIMEOUT)
        connection.timeout = LDAP_TIMEOUT

        try:
            if providers.ldap_needs_start_tls():
                # Before the first bind, which sends a password. If it fails
                # nothing is sent at all — there is no fallback to clear text.
                connection.start_tls_s()
            if conf.get("bind_dn"):
                connection.simple_bind_s(conf["bind_dn"], conf["bind_password"])

            escaped = ldap.filter.escape_filter_chars(username)
            search_filter = conf["user_filter"] % {"user": escaped}
            results = connection.search_s(
                conf["user_search_base"], ldap.SCOPE_SUBTREE, search_filter,
                ["mail", "displayName", "cn", "memberOf", "sAMAccountName", "uid",
                 *_ldap_id_attributes(conf)],
            )
            entries = [(dn, attrs) for dn, attrs in results if dn]
            if not entries:
                return None
            dn, attrs = entries[0]

            # A directory knows more spellings of a name than we do: spaces and
            # accents may not count, and a filter can accept a mail address as
            # well. So the entry has a budget too, whatever it was found by.
            if not throttle.attempt("ldap", username=dn):
                return None
            # The password is verified by binding as the user — the directory
            # decides, we never see a hash.
            connection.simple_bind_s(dn, password)
            throttle.succeeded("ldap", username=dn)

            external_id = _ldap_external_id(conf, dn, attrs)
            return sync_user(
                provider=AuthProvider.LDAP,
                external_id=external_id,
                # Accounts used to be stored under the DN.
                legacy_external_id=dn,
                username=_first(attrs, "sAMAccountName", "uid") or username,
                email=_first(attrs, "mail") or "",
                display_name=_first(attrs, "displayName", "cn") or username,
                groups=[g.decode("utf-8", "replace") for g in attrs.get("memberOf", [])],
            )
        except ldap.INVALID_CREDENTIALS:
            return None
        except PermissionDenied as exc:
            logger.info("LDAP sign-in refused for %s: %s", username, exc)
            return None
        except ldap.LDAPError as exc:
            logger.warning("LDAP error for %s: %s", username, exc)
            return None
        finally:
            try:
                connection.unbind_s()
            except Exception:
                pass


class OIDCBackend(_ProviderBackend):
    """Accepts claims the OIDC view has already verified.

    The token exchange and signature validation happen in the view (Authlib);
    by the time this runs, ``claims`` is trustworthy. Keeping it in a backend
    means ``django.contrib.auth.login`` is reached the same way for every
    provider.
    """

    provider = "oidc"

    def authenticate(self, request, oidc_claims=None, **kwargs):
        if not oidc_claims or not self._enabled():
            return None

        from django.conf import settings

        from apps.accounts.provisioning import sync_user

        conf = settings.AUTH_PROVIDER_CONFIG["oidc"]
        claims = oidc_claims
        groups = claims.get(conf.get("groups_claim") or "groups") or []
        if isinstance(groups, str):
            groups = [groups]

        return sync_user(
            provider=AuthProvider.OIDC,
            external_id=str(claims.get("sub") or ""),
            username=(claims.get("preferred_username") or claims.get("email")
                      or str(claims.get("sub"))),
            email=claims.get("email") or "",
            display_name=claims.get("name") or "",
            groups=[str(g) for g in groups],
        )


class SAMLBackend(_ProviderBackend):
    """Accepts attributes the SAML ACS view has already validated."""

    provider = "saml"

    def authenticate(self, request, saml_attributes=None, saml_name_id=None, **kwargs):
        if not saml_attributes or not self._enabled():
            return None

        from django.conf import settings

        from apps.accounts.provisioning import sync_user

        attrs = saml_attributes
        name_id = str(saml_name_id or _saml_first(attrs, "nameId") or "")
        external_id, legacy_external_id = _saml_external_id(
            settings.AUTH_PROVIDER_CONFIG["saml"].get("id_attribute", ""), attrs, name_id)
        groups = attrs.get("groups") or attrs.get("memberOf") or []
        if isinstance(groups, str):
            groups = [groups]

        return sync_user(
            provider=AuthProvider.SAML,
            external_id=external_id,
            legacy_external_id=legacy_external_id,
            username=(_saml_first(attrs, "uid", "username", "sAMAccountName")
                      or _saml_first(attrs, "email") or str(saml_name_id)),
            email=_saml_first(attrs, "email", "mail") or "",
            display_name=_saml_first(attrs, "displayName", "cn") or "",
            groups=[str(g) for g in groups],
        )


# Identifiers directories assign themselves and never change, whatever happens
# to the name or the place of an entry: Active Directory, RFC 4530 (OpenLDAP
# and others), 389 Directory Server, FreeIPA.
_LDAP_ID_ATTRIBUTES = ("objectGUID", "entryUUID", "nsUniqueId", "ipaUniqueID")


def _ldap_id_attributes(conf: dict) -> tuple[str, ...]:
    configured = (conf.get("id_attribute") or "").strip().lower()
    if not configured:
        return _LDAP_ID_ATTRIBUTES
    # The name becomes part of the stored identifier. Spelled in another case
    # in the settings, it must not turn everybody into somebody new.
    known = {name.lower(): name for name in _LDAP_ID_ATTRIBUTES}
    return (known.get(configured, configured),)


def _ldap_external_id(conf: dict, dn: str, attrs: dict) -> str:
    """``attribute:value`` of the entry's permanent identifier."""
    from apps.core.exceptions import PermissionDenied

    # Attribute names are case-insensitive, and servers answer in their own case.
    present = {name.lower(): values for name, values in attrs.items()}
    for attribute in _ldap_id_attributes(conf):
        values = present.get(attribute.lower())
        if not values:
            continue
        raw = values[0]
        if attribute.lower() == "objectguid" and len(raw) == 16:
            value = str(uuid.UUID(bytes_le=raw))
        else:
            value = raw.decode("utf-8", "backslashreplace")
        return f"{attribute}:{value}"

    if (conf.get("id_attribute") or "").strip():
        # Going on with the DN would create a second account for this person.
        logger.error("LDAP entry %s has no readable %s (LDAP_ID_ATTRIBUTE)", dn,
                     conf["id_attribute"])
        raise PermissionDenied(_("The identity provider did not identify the account."))
    logger.warning("LDAP entry %s has no permanent identifier; its DN is used, so moving or "
                   "renaming it creates a new account. Set LDAP_ID_ATTRIBUTE.", dn)
    return dn


def _saml_external_id(attribute: str, attrs: dict, name_id: str) -> tuple[str, str]:
    """``(identifier, identifier the account may still be stored under)``."""
    from apps.core.exceptions import PermissionDenied

    attribute = attribute.strip()
    if not attribute:
        return name_id, ""
    value = _saml_first(attrs, attribute)
    if not value:
        logger.error("SAML assertion for %s has no %s (SAML_ID_ATTRIBUTE)", name_id, attribute)
        raise PermissionDenied(_("The identity provider did not identify the account."))
    prefix = f"{attribute}:"
    # A name id is not always the provider's to choose. One written like a
    # permanent identifier must not find the account that has it.
    return prefix + value, "" if name_id.startswith(prefix) else name_id


def _first(attrs: dict, *keys: str) -> str:
    for key in keys:
        values = attrs.get(key)
        if values:
            value = values[0]
            return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    return ""


def _saml_first(attrs: dict, *keys: str) -> str:
    for key in keys:
        values = attrs.get(key)
        if values:
            return str(values[0]) if isinstance(values, (list, tuple)) else str(values)
    return ""
