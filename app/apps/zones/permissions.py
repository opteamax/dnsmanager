"""Who may do what to a zone.

One function decides everything: :func:`effective_level`. Views, the API and
the service layer all ask it rather than re-implementing the rules, so a zone
cannot be editable through the API but read-only in the UI.

Rules, in order:

1. A DNS administrator has ``manage`` on every zone.
2. Otherwise the highest level from all assignments that apply — the user's
   own, plus every group they are a member of.
3. No assignment means no access, and no visibility: a zone a user cannot see
   does not appear in their list at all, and asking for it gets the same answer
   as asking for one that does not exist.
"""

from __future__ import annotations

from django.db.models import Exists, OuterRef, Q, QuerySet
from django.utils.translation import gettext as _

from apps.core.exceptions import NotFound, PermissionDenied
from apps.zones.models import LEVEL_RANK, AccessLevel, ChangeRequest, Zone


def effective_level(user, zone: Zone) -> str | None:
    """Return the highest access level ``user`` holds on ``zone``, or None."""
    if not user or not user.is_authenticated or not user.is_active:
        return None
    if user.is_dns_admin:
        return AccessLevel.MANAGE

    levels = set(
        zone.assignments.filter(
            Q(user=user) | Q(group__memberships__user=user)
        ).values_list("level", flat=True)
    )
    if not levels:
        return None
    # MANAGE > EDIT/APPROVE > READ. Where a user holds both EDIT and APPROVE,
    # MANAGE is not implied — they are peers, and both are reported by
    # has_level() below. EDIT is the one named here.
    return max(levels, key=lambda level: (LEVEL_RANK.get(level, 0), level == AccessLevel.EDIT))


def held_levels(user, zone: Zone) -> set[str]:
    """Return every level ``user`` holds on ``zone`` (expanded by implication)."""
    if not user or not user.is_authenticated or not user.is_active:
        return set()
    if user.is_dns_admin:
        return {AccessLevel.READ, AccessLevel.EDIT, AccessLevel.APPROVE, AccessLevel.MANAGE}

    granted = set(
        zone.assignments.filter(
            Q(user=user) | Q(group__memberships__user=user)
        ).values_list("level", flat=True)
    )
    expanded = set(granted)
    if AccessLevel.MANAGE in granted:
        expanded |= {AccessLevel.READ, AccessLevel.EDIT, AccessLevel.APPROVE}
    if AccessLevel.EDIT in granted or AccessLevel.APPROVE in granted:
        expanded.add(AccessLevel.READ)
    return expanded


def has_level(user, zone: Zone, level: str) -> bool:
    return level in held_levels(user, zone)


def zone_not_found() -> NotFound:
    """The one answer for a zone that is missing and for one a user may not see."""
    return NotFound(_("That zone does not exist."))


def get_zone(user, zone_id: int, level: str = AccessLevel.READ) -> Zone:
    """The zone with this id, if ``user`` holds ``level`` on it; see :func:`require`."""
    zone = Zone.objects.filter(pk=zone_id).first()
    if zone is None:
        raise zone_not_found()
    require(user, zone, level)
    return zone


def require(user, zone: Zone, level: str) -> None:
    """Raise unless ``user`` holds ``level``.

    :class:`PermissionDenied` for somebody who can see the zone. Everybody else
    gets :class:`NotFound`: a refusal would tell them that the zone, and its
    name, is here.
    """
    held = held_levels(user, zone)
    if AccessLevel.READ not in held:
        raise zone_not_found()
    if level not in held:
        raise PermissionDenied(
            _("You do not have '%(level)s' access to %(zone)s.")
            % {"level": AccessLevel(level).label, "zone": zone.display_name}
        )


def visible_zones(user) -> QuerySet[Zone]:
    """Every zone ``user`` may at least see."""
    if not user or not user.is_authenticated or not user.is_active:
        return Zone.objects.none()
    if user.is_dns_admin:
        return Zone.objects.all()
    return Zone.objects.filter(
        Q(assignments__user=user) | Q(assignments__group__memberships__user=user)
    ).distinct()


def editable_zones(user) -> QuerySet[Zone]:
    """Zones the user may change records in."""
    if not user or not user.is_authenticated or not user.is_active:
        return Zone.objects.none()
    if user.is_dns_admin:
        return Zone.objects.all()
    return Zone.objects.filter(
        Q(assignments__level__in=[AccessLevel.EDIT, AccessLevel.MANAGE])
        & (Q(assignments__user=user) | Q(assignments__group__memberships__user=user))
    ).distinct()


def pending_review_zones(user) -> QuerySet[Zone]:
    """Zones where the user may approve other people's changes."""
    if not user or not user.is_authenticated or not user.is_active:
        return Zone.objects.none()
    if user.is_dns_admin:
        # Requests outlive the switch: they still wait for a decision, or are
        # the record of one, after approval was turned off.
        return Zone.objects.filter(Q(approval_required=True) | Exists(
            ChangeRequest.objects.filter(zone=OuterRef("pk"))))
    return Zone.objects.filter(
        Q(assignments__level__in=[AccessLevel.APPROVE, AccessLevel.MANAGE])
        & (Q(assignments__user=user) | Q(assignments__group__memberships__user=user))
    ).distinct()


def can_edit_record_type(user, zone: Zone, rtype: str) -> bool:
    """Extra guard for the record types that are not ordinary content.

    SOA and NS shape the zone itself, DNSSEC material shapes its trust, and a
    LUA record runs code inside the nameserver. Holding ``edit`` on a zone is
    not enough for any of them.
    """
    rtype = (rtype or "").upper()
    if rtype in {"SOA", "NS", "DS", "DNSKEY", "CDS", "CDNSKEY", "NSEC3PARAM",
                 "RRSIG", "NSEC", "NSEC3"}:
        return has_level(user, zone, AccessLevel.MANAGE)
    if rtype == "LUA":
        # Both the zone must allow it and the actor must be a global admin:
        # the opt-in marks the zone as one where scripted answers are
        # acceptable, it does not hand the capability to every editor.
        return zone.lua_records_enabled and bool(getattr(user, "is_dns_admin", False))
    return has_level(user, zone, AccessLevel.EDIT)
