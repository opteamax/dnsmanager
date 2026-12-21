"""Turning an external identity into a local account.

Two decisions live here, and both are deliberate:

* **Match on the IdP's stable identifier**, not on the mail address. People
  change name and address; if a rename created a second account, its owner
  would lose every zone assignment they had.
* **Never grant access as a side effect of provisioning.** A newly seen user
  arrives with no groups and no assignments, and sees an empty zone list until
  an administrator gives them something — unless the IdP's groups are mapped,
  which is an explicit configuration.
"""

from __future__ import annotations

import json
import logging
from hashlib import sha256

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.accounts.models import AuthProvider, Group, GroupMembership, User
from apps.core import audit
from apps.core.exceptions import PermissionDenied

logger = logging.getLogger(__name__)


def parse_group_map(raw: list[str] | str) -> dict[str, str]:
    """Parse ``idp-value:dnsmanager-group`` pairs into a mapping.

    Pairs are separated by ``;``. An LDAP group is a DN and has commas of its
    own, so a comma separates pairs only where it cannot be part of one — the
    form ``a:b,c:d`` has always been accepted and still is. A value that has a
    colon in it needs the JSON form: ``{"urn:example:dns": "Hostmasters"}``.
    """
    if isinstance(raw, str):
        if raw.strip().startswith("{"):
            return _parse_json_group_map(raw)
        raw = raw.split(";") if ";" in raw else _split_at_commas(raw)
    mapping = {}
    for item in raw or []:
        if not item.strip():
            continue
        if ":" not in item:
            logger.warning("ignoring malformed group mapping %r", item)
            continue
        source, target = item.split(":", 1)
        mapping[source.strip()] = target.strip()
    return mapping


def _parse_json_group_map(raw: str) -> dict[str, str]:
    try:
        return {str(k).strip(): str(v).strip() for k, v in json.loads(raw).items()}
    except ValueError:
        logger.error("ignoring a group mapping that is not valid JSON: %r", raw)
        return {}


def _split_at_commas(raw: str) -> list[str]:
    """Split ``a:b,CN=c,DC=d:e`` into its pairs, leaving DNs in one piece."""
    items, dn_parts = [], []
    for part in raw.split(","):
        if ":" not in part and "=" in part:
            dn_parts.append(part)
            continue
        items.append(",".join([*dn_parts, part]))
        dn_parts = []
    if dn_parts:
        items.append(",".join(dn_parts))
    return items


def _group_key(provider: str, value) -> str:
    """``value`` in the form groups are compared in."""
    value = str(value).strip()
    # DNs are case-insensitive, and directories return them in their own case.
    return value.casefold() if provider == AuthProvider.LDAP else value


def check_required_group(provider: str, groups: list[str]) -> None:
    """Enforce the provider's 'must be in this group' rule."""
    conf = settings.AUTH_PROVIDER_CONFIG.get(provider, {})
    required = (conf.get("required_group") or conf.get("required_group_dn") or "").strip()
    if not required:
        return
    if _group_key(provider, required) not in {_group_key(provider, g) for g in groups}:
        raise PermissionDenied(
            _("Your account is not a member of the group required to use this "
              "application. Ask your administrator for access.")
        )


def sync_user(*, provider: str, external_id: str, username: str, email: str = "",
              display_name: str = "", groups: list[str] | None = None,
              is_admin: bool | None = None, legacy_external_id: str = "") -> User:
    """Find or create the local account for an external identity.

    ``legacy_external_id`` is what earlier versions stored for this identity.
    It finds an account only while that account has no permanent identifier
    yet; finding it stores the permanent one, so the name it goes by is worth
    nothing to whoever gets it next.
    """
    groups = groups or []
    try:
        check_required_group(provider, groups)
    except PermissionDenied:
        # Not in the transaction below, which this error would undo.
        _suspend_access(provider, external_id, legacy_external_id)
        raise

    if not external_id:
        raise PermissionDenied(_("The identity provider did not identify the account."))

    with transaction.atomic():
        return _sync_account(provider, external_id, legacy_external_id, username, email,
                             display_name, groups, is_admin)


def _find_account(provider: str, external_id: str, legacy_external_id: str) -> User | None:
    for identifier in (_fitting_external_id(external_id), legacy_external_id):
        if identifier:
            user = User.objects.filter(auth_provider=provider, external_id=identifier).first()
            if user is not None:
                return user
    return None


def _suspend_access(provider: str, external_id: str, legacy_external_id: str) -> None:
    """End what an account can still do that may no longer sign in.

    Its sessions and JWTs end, its API tokens rest. The next sign-in that
    succeeds brings the tokens back, so a group that was missing by mistake
    costs nobody their account.
    """
    user = _find_account(provider, external_id, legacy_external_id)
    if user is None or user.access_suspended_at:
        return
    # Sessions and JWTs are tied to the password hash. An external account has
    # no password; another unusable one is all it takes.
    user.set_unusable_password()
    user.access_suspended_at = timezone.now()
    user.save(update_fields=["password", "access_suspended_at"])
    audit.record("update", "user",
                 summary=_("Access suspended: not in the group required to sign in"),
                 object_id=user.pk, after={"username": user.username, "provider": provider})


def _sync_account(provider, external_id, legacy_external_id, username, email, display_name,
                  groups, is_admin) -> User:
    external_id = _fitting_external_id(external_id)
    user = _find_account(provider, external_id, legacy_external_id)
    if user is not None and user.external_id != external_id:
        user.external_id = external_id
        audit.record("update", "user",
                     summary=_("Account linked to its permanent identifier"),
                     object_id=user.pk, before={"external_id": legacy_external_id},
                     after={"external_id": external_id})
    created = False
    if user is None:
        user = _adoptable_local_user(username)
        if user is None:
            user = User(username=_unique_username(username))
            created = True
        else:
            logger.warning("adopting local account %r for %s identity %r",
                           user.username, provider, external_id)
            audit.record("update", "user",
                         summary=_("Local account taken over by %(provider)s sign-in")
                         % {"provider": provider},
                         object_id=user.pk, before={"auth_provider": user.auth_provider},
                         after={"auth_provider": provider})
        user.auth_provider = provider
        user.external_id = external_id

    # An account an administrator switched off stays off, whatever the
    # identity provider thinks of the person.
    if not created and not user.is_active:
        raise PermissionDenied(_("This account has been deactivated."))

    # What a provider sends need not fit. A shortened name still names the
    # person, a shortened address is somebody else's.
    if len(email) <= User._meta.get_field("email").max_length:
        user.email = email or user.email
    user.display_name = (display_name or user.display_name or username)[
        :User._meta.get_field("display_name").max_length]
    user.access_suspended_at = None
    if is_admin is not None:
        user.is_dns_admin = is_admin
    if created:
        user.set_unusable_password()
        user.save()
    else:
        # Only these: an administrator may be switching the account off or
        # taking a right away at this very moment.
        fields = ["auth_provider", "external_id", "email", "display_name", "access_suspended_at"]
        user.save(update_fields=[*fields, "is_dns_admin"] if is_admin is not None else fields)

    _apply_group_map(user, provider, groups)

    if created:
        audit.record("create", "user",
                     summary=_("Account created from %(provider)s sign-in")
                     % {"provider": provider},
                     object_id=user.pk, after={"username": user.username, "provider": provider})
    return user


def _fitting_external_id(value: str) -> str:
    """``value``, or a digest of it where it is longer than the column."""
    if len(value) <= User._meta.get_field("external_id").max_length:
        return value
    return f"sha256:{sha256(value.encode()).hexdigest()}"


def _adoptable_local_user(username: str) -> User | None:
    """A local account an external identity of the same name may take over.

    Matching by name hands the account to whoever holds that name at the
    identity provider — so it happens only where an operator switched it on
    (to migrate accounts created before SSO), never for a DNS administrator,
    and never for an account that already belongs to another provider.
    """
    if not settings.EXTERNAL_ADOPT_LOCAL_USERS or not username:
        return None
    return User.objects.filter(username=username, external_id="", auth_provider="local",
                               is_dns_admin=False, is_superuser=False).first()


def _apply_group_map(user: User, provider: str, idp_groups: list[str]) -> None:
    """Mirror mapped IdP groups onto dnsmanager groups.

    Only groups that appear in the map are touched. Memberships an
    administrator granted by hand are left alone — an IdP that says nothing
    about a group is not saying "remove them from it".
    """
    conf = settings.AUTH_PROVIDER_CONFIG.get(provider, {})
    mapping = parse_group_map(conf.get("group_map") or [])
    if not mapping:
        return

    idp_values = {_group_key(provider, g) for g in idp_groups}
    managed_names = set(mapping.values())

    should_be_in = {target for source, target in mapping.items()
                    if _group_key(provider, source) in idp_values}

    for name in should_be_in:
        group, created = Group.objects.get_or_create(
            name=name,
            defaults={
                "source": provider,
                "description": _("Mapped from %(provider)s.") % {"provider": provider},
            },
        )
        if created:
            audit.record("create", "group", summary=_("Group %(name)s saved") % {"name": name},
                         object_id=group.pk, after={"name": name, "provider": provider})
        _membership, added = GroupMembership.objects.get_or_create(user=user, group=group)
        if added:
            _record_membership("create", _("%(name)s added to group %(group)s"), user, name,
                               provider)

    stale = managed_names - should_be_in
    if stale:
        for membership in GroupMembership.objects.filter(
                user=user, group__name__in=stale).select_related("group"):
            membership.delete()
            _record_membership("delete", _("%(name)s removed from group %(group)s"), user,
                               membership.group.name, provider)


def _record_membership(action: str, summary: str, user: User, group: str, provider: str) -> None:
    audit.record(action, "group_membership",
                 summary=summary % {"name": user, "group": group},
                 object_id=user.pk, after={"group": group, "provider": provider})


def _unique_username(candidate: str) -> str:
    base = (candidate or "user").strip()[:140] or "user"
    username = base
    suffix = 1
    while User.objects.filter(username=username).exists():
        suffix += 1
        username = f"{base}{suffix}"
    return username
