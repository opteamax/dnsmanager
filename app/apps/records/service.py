"""The write path for records.

Everything that changes DNS data goes through here, and this module is the
only place that decides whether a change is applied straight away or queued
for approval. Views and the API layers stay thin on purpose: the same rules
must hold whichever surface a change arrives on.

PowerDNS works in RRsets — all records sharing a name and a type are replaced
as a unit. Operators think in single records ("delete that one A record"), so
every function here reads the current set, edits it, and writes the whole set
back.
"""

from __future__ import annotations

import base64
import logging
import re
import time
from contextlib import contextmanager
from datetime import timedelta
from functools import partial, wraps
from typing import Any

from django.db import connection, transaction
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from apps.core import audit
from apps.core.exceptions import (
    BackendError,
    Conflict,
    DnsManagerError,
    NotFound,
    PermissionDenied,
    ValidationFailed,
    public_error,
)
from apps.notifications import service as notifications
from apps.pdns.client import ascii_name, canonical, get_client
from apps.records import schedule
from apps.records.fields import refuse_unstorable, unquote_strings
from apps.records.types import get_type
from apps.zones.models import AccessLevel, ChangeRequest, Zone
from apps.zones.permissions import can_edit_record_type, has_level, require

logger = logging.getLogger(__name__)

# Types PowerDNS maintains itself. They are listed in the UI but never written
# through the record editor, because the next rectify would overwrite the edit
# anyway — and an operator who thinks they changed a signature has been misled.
READ_ONLY_TYPES = {"RRSIG", "NSEC", "NSEC3", "TKEY", "TSIG"}

DEFAULT_TTL = 3600

# The names PowerDNS stores: a "*" is a whole label, and the first one.
_NAME_RE = re.compile(r"(?=.{1,254}$)(?:\*\.)?(?:[a-z0-9_/-]{1,63}\.)+")

# First key of the advisory locks taken here, so that they cannot collide with
# advisory locks another part of the application may take one day.
_ZONE_LOCK_CLASS = 0x646E73
ZONE_LOCK_TIMEOUT = 30  # seconds


class ZoneBusy(Conflict):
    """Somebody else holds the zone's write lock."""


# How long an approved change may take to be written before it counts as
# interrupted. Longer than any request or task is allowed to run.
INTERRUPTED_AFTER = timedelta(minutes=5)


# ─────────────────────────────────────────────────────────────────────────────
# Identity
# ─────────────────────────────────────────────────────────────────────────────

def record_id(name: str, rtype: str, content: str) -> str:
    """A stable, URL-safe id for one record.

    PowerDNS has no per-record identifier — records are addressed by their
    content. Encoding (name, type, content) keeps links and API calls valid
    for exactly as long as the record itself is unchanged, which is the
    correct lifetime: an edited record is a different record.
    """
    raw = f"{canonical(name)}|{rtype.upper()}|{content}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def parse_record_id(value: str) -> tuple[str, str, str]:
    try:
        padded = value + "=" * (-len(value) % 4)
        name, rtype, content = base64.urlsafe_b64decode(padded.encode()).decode().split("|", 2)
        refuse_unstorable(name, rtype, content)
        return name, rtype, content
    except Exception:
        raise ValidationFailed(_("Malformed record identifier.")) from None


# ─────────────────────────────────────────────────────────────────────────────
# Reading
# ─────────────────────────────────────────────────────────────────────────────

def list_records(zone: Zone, *, search: str = "", rtype: str = "") -> list[dict]:
    """Return every record of a zone, flattened from its RRsets.

    Reads straight from PowerDNS — the local mirror deliberately holds no
    record data, so what is displayed is what the server will answer with. Only
    the TTL can be lower for a while, ahead of an expiry: ``ttl`` is the one that
    was asked for, so that it can be sent back, and ``ttl_served`` the present one.
    """
    records: list[dict] = []

    for rrset in _read_zone(zone):
        set_type = rrset.get("type", "")
        if rtype and set_type.upper() != rtype.upper():
            continue
        comments = rrset.get("comments") or []
        comment = comments[0].get("content", "") if comments else ""
        for entry in rrset.get("records", []):
            content = entry.get("content", "")
            name = rrset.get("name", "")
            if search:
                needle = search.lower()
                if needle not in name.lower() and needle not in content.lower():
                    continue
            records.append({
                "id": record_id(name, set_type, content),
                "name": name,
                "short_name": relative_name(name, zone.name),
                "type": set_type,
                "ttl": rrset.get("ttl", 3600),
                "ttl_served": served(rrset),
                "content": content,
                "disabled": bool(entry.get("disabled", False)),
                "comment": comment,
                "read_only": set_type.upper() in READ_ONLY_TYPES,
            })

    records.sort(key=lambda r: (_sort_key(r["short_name"]), r["type"], r["content"]))
    return records


def get_rrset(zone: Zone, name: str, rtype: str) -> dict | None:
    """Return one RRset, or None; its TTL as in :func:`_read_zone`."""
    return _find(_read_zone(zone), name, rtype)


def _read_zone(zone: Zone) -> list[dict]:
    """The RRsets of a zone as PowerDNS holds them, but each with the TTL it is meant
    to have. For one that is lowered at the moment, :func:`served` tells how far."""
    return schedule.with_meant_ttls(
        zone, get_client().get_zone(zone.name, with_records=True).get("rrsets", []))


def served(rrset: dict) -> int:
    """The TTL that PowerDNS answers with."""
    return rrset.get("served_ttl", rrset.get("ttl", DEFAULT_TTL))


def _find(rrsets: list[dict], name: str, rtype: str) -> dict | None:
    wanted_name, wanted_type = canonical(name), rtype.upper()
    for rrset in rrsets:
        if rrset.get("name") == wanted_name and rrset.get("type", "").upper() == wanted_type:
            return rrset
    return None


def relative_name(name: str, zone_name: str) -> str:
    """Render ``name`` the way an operator writes it inside the zone."""
    name, zone_name = canonical(name), canonical(zone_name)
    if name == zone_name:
        return "@"
    if name.endswith("." + zone_name):
        return name[: -(len(zone_name) + 1)]
    return name


def absolute_name(name: str, zone_name: str) -> str:
    """Expand ``@``/``www`` into the fully qualified name, as the DNS carries it."""
    name = (name or "").strip().lower()
    refuse_unstorable(name)
    try:
        name = ascii_name(name)
    except UnicodeError:
        raise _invalid_name(name) from None
    zone_name = canonical(zone_name)
    if name in ("", "@"):
        return zone_name
    if name.endswith("."):
        return name
    return f"{name}.{zone_name}"


def _invalid_name(name: str) -> ValidationFailed:
    return ValidationFailed(
        _("'%(name)s' is not a valid record name: labels are 1 to 63 letters, digits, hyphens, "
          "underscores or slashes, separated by dots, and only the first one can be a '*'.")
        % {"name": name.rstrip(".").encode("ascii", "backslashreplace").decode()[:300]})


def _check_in_zone(zone: Zone, fqdn: str, rtype: str, rrsets: list[dict], *,
                   user=None) -> None:
    """Refuse a name that is not this zone's to hold, or that PowerDNS cannot hold.

    A planned record reaches PowerDNS much later, when nobody is there to read
    its refusal.

    Outside the zone, PowerDNS refuses it anyway. Below a child zone that is
    hosted here, it does not: the record lands in the parent, is never
    answered while the child exists, and surfaces the day the child is
    deleted — a record nobody remembers writing.

    What does belong to the parent is the delegation itself: NS and DS at the
    child's name, and the addresses of nameservers that live inside the child.

    The child is named only to a ``user`` who may see it.
    """
    fqdn, zone_name = canonical(fqdn), canonical(zone.name)
    if not _NAME_RE.fullmatch(fqdn):
        raise _invalid_name(fqdn)
    if not get_type(rtype).supported:
        raise ValidationFailed(
            _("PowerDNS does not store %(type)s records.") % {"type": rtype})
    if fqdn != zone_name and not fqdn.endswith("." + zone_name):
        raise ValidationFailed(
            _("%(name)s is not inside the zone %(zone)s.")
            % {"name": fqdn.rstrip("."), "zone": zone.display_name}
        )
    _check_not_in_child(zone, fqdn, rtype, rrsets, user)


def _check_not_in_child(zone: Zone, fqdn: str, rtype: str, rrsets: list[dict], user) -> None:
    zone_name = canonical(zone.name)
    labels = fqdn.rstrip(".").split(".")
    candidates = [".".join(labels[i:]) + "." for i in range(len(labels))]
    children = list(Zone.objects.filter(name__in=candidates).exclude(pk=zone.pk)
                    .filter(name__endswith="." + zone_name))
    if not children:
        return
    # The delegation is cut at the topmost child; a zone below that one is
    # delegated from there.
    child = min(children, key=lambda z: len(z.name))
    if fqdn == child.name and rtype in ("NS", "DS"):
        return
    if rtype in ("A", "AAAA"):
        delegation = _find(rrsets, child.name, "NS") or {}
        if fqdn in {canonical(r["content"]) for r in delegation.get("records", [])}:
            return
    if not has_level(user, child, AccessLevel.READ):
        raise ValidationFailed(
            _("%(name)s cannot be written in %(zone)s, because a part of the zone that contains "
              "it is a zone of its own.")
            % {"name": fqdn.rstrip("."), "zone": zone.display_name}
        )
    raise ValidationFailed(
        _("%(name)s belongs to the zone %(child)s, which is hosted here. Edit it there.")
        % {"name": fqdn.rstrip("."), "child": child.display_name}
    )


def _check_added_names(zone: Zone, operations: list[dict], user) -> None:
    """Refuse what operations add below a child zone that is hosted here.

    For a request that has waited: the child may have been created since.
    """
    if not Zone.objects.filter(name__endswith="." + canonical(zone.name)).exists():
        return
    rrsets = _read_zone(zone)
    # A request may bring a delegation along with its glue.
    after = _after(rrsets, operations)
    for op in operations:
        name, rtype = _key(op)
        there = {r["content"] for r in (_find(rrsets, name, rtype) or {}).get("records", [])}
        added = {r["content"] for r in op.get("records") or []} - there
        # Without new records it only cleans up.
        for answered in {_lua_type(content) if rtype == "LUA" else rtype for content in added}:
            _check_not_in_child(zone, name, answered, after, user)


def _sort_key(short_name: str):
    # "@" first, then names by their labels read right to left, so
    # a.sub / b.sub group together rather than sorting by first letter.
    if short_name == "@":
        return ("",)
    return tuple(reversed(short_name.split(".")))


# ─────────────────────────────────────────────────────────────────────────────
# Writing
# ─────────────────────────────────────────────────────────────────────────────

def build_content(rtype: str, values: dict | None = None, content: str | None = None) -> str:
    """Turn submitted fields (or a raw content string) into wire format."""
    record_type = get_type(rtype)
    if content is not None and not values:
        # A caller that already has wire format — an import, a scripted
        # client. Round-tripping it through parse/compose
        # still validates it and normalises the spelling.
        return record_type.compose(record_type.parse(content))
    return record_type.compose(values or {})


@contextmanager
def zone_write_lock(zone: Zone):
    """Serialise the writers of one zone, across all processes.

    PowerDNS replaces whole rrsets, so a write is always read, edit, write
    back. Two of those interleaved lose one of the edits, and both callers are
    told it worked. Anything that reads a zone in order to write it has to
    hold this lock around both. It may be taken again by whoever holds it.

    A PostgreSQL advisory lock: it exists only in memory, needs no open
    transaction — an approval has to commit its state before the write goes
    out — and is gone as soon as the connection of a killed worker is. SQLite
    serves a single developer's process and is not locked.
    """
    if connection.vendor != "postgresql":
        yield
        return

    # Inside a transaction the lock is tied to it. A session lock would
    # survive a rollback, and could not be released in a failed transaction.
    scoped = connection.in_atomic_block
    function = "pg_try_advisory_xact_lock" if scoped else "pg_try_advisory_lock"
    key = [_ZONE_LOCK_CLASS, zone.pk]
    # Polled, because a wait inside the database can only be limited by an
    # error that would take the caller's transaction with it.
    deadline = time.monotonic() + ZONE_LOCK_TIMEOUT
    with connection.cursor() as cursor:
        while True:
            cursor.execute(f"SELECT {function}(%s, %s)", key)
            if cursor.fetchone()[0]:
                break
            if time.monotonic() >= deadline:
                raise ZoneBusy(
                    _("Another change to %(zone)s is still being written. Try again in a moment.")
                    % {"zone": zone.display_name}
                )
            time.sleep(0.05)
    try:
        yield
    finally:
        if not scoped:
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_unlock(%s, %s)", key)
            except Exception:
                # Closing the connection releases the lock as well; keeping it
                # would leave the zone locked for as long as the worker lives.
                logger.warning("could not unlock %s", zone.name, exc_info=True)
                connection.close()


def _locks_zone(func):
    """Run a ``(user, zone, …)`` function under the zone's write lock."""
    @wraps(func)
    def wrapper(user, zone, *args, **kwargs):
        with zone_write_lock(zone):
            return func(user, zone, *args, **kwargs)
    return wrapper


@_locks_zone
def add_record(user, zone: Zone, *, name: str, rtype: str, ttl: int | None = None,
               values: dict | None = None, content: str | None = None,
               comment: str | None = None, window: dict | None = None) -> dict:
    """Add one record to a name, keeping the rest of its RRset intact.

    ``ttl=None`` keeps the TTL the RRset has, here and in the functions below,
    and ``comment=None`` its comment. An empty comment clears it when a record
    is edited or a set replaced; adding a record never takes one away.
    ``window`` limits the record in time, see :mod:`apps.records.schedule`.
    """
    rtype = rtype.upper()
    _guard(user, zone, rtype)

    comment = comment or None
    fqdn = absolute_name(name, zone.name)
    new_content = build_content(rtype, values, content)
    start, end = schedule.window_from(window)
    rrsets = _read_zone(zone)
    schedule.settle(zone, rrsets)

    record = schedule.identify(fqdn, rtype, new_content)
    stored = rrsets
    lost = schedule.answer_lost(zone, record, new_content) if start is None else None
    if lost and schedule.holds(rrsets, record):
        # Tried again after an error, but the first attempt had arrived. Write it
        # as if it had not: what is asked for now counts, not a conflict.
        rrsets = schedule.without(rrsets, record)
        ttl = lost.base_ttl if ttl is None else ttl
    split = _split_at(rrsets, fqdn, rtype)
    if start is not None:
        return schedule.add_later(user, zone, rrsets, record, content=new_content, ttl=ttl,
                                  comment=comment, window=window, start=start, end=end)
    if end is not None and schedule.holds(rrsets, record):
        # It is there already: what is asked for is its end.
        return {**schedule.set_end(user, zone, rrsets, record, window=window, end=end),
                "unchanged": True}
    plan = schedule.plan_write(zone, rrsets, record, window=window, end=end)
    if lost and plan is None:
        plan = schedule.permanent(record)
    if split is not None:
        return _update_split_public(user, zone, fqdn, rtype, split, add=[new_content],
                                    ttl=ttl, plan=plan)

    existing = _find(stored, fqdn, rtype)
    return _submit(
        user, zone,
        _add_operations(zone, rrsets, fqdn, rtype, new_content, ttl=ttl, comment=comment,
                        user=user),
        plan=plan, before=[existing] if existing else [],
        summary=_("Add %(type)s %(name)s → %(content)s")
        % {"type": rtype, "name": relative_name(fqdn, zone.name), "content": new_content},
        zone_name=zone.name, rrsets=rrsets,
    )


@_locks_zone
def update_record(user, zone: Zone, record_ref: str, *, ttl: int | None = None,
                  values: dict | None = None, content: str | None = None,
                  name: str | None = None, comment: str | None = None,
                  rtype: str | None = None, window: dict | None = None) -> dict:
    """Replace one existing record.

    Moving a record to a different name or type is a delete plus an add — done
    here as one operation so the two halves cannot drift apart if the second
    fails.

    With a ``window`` that starts in the future nothing changes now: the
    record ends then, and the new one takes its place in the same write.
    """
    old_name, old_type, old_content = parse_record_id(record_ref)
    old_name, old_type = canonical(old_name), old_type.upper()
    new_type = (rtype or old_type).strip().upper()
    _guard(user, zone, old_type)
    if new_type != old_type:
        _guard(user, zone, new_type)

    new_content = build_content(new_type, values, content)
    new_name = absolute_name(name, zone.name) if name is not None else old_name
    if (new_name, new_type) != (old_name, old_type):
        # The set it joins has a comment of its own, which nobody was shown.
        comment = comment or None
    start, end = schedule.window_from(window)

    rrsets = _read_zone(zone)
    existing = _find(rrsets, old_name, old_type)
    remaining = [_plain(r) for r in (existing or {}).get("records", [])
                 if r["content"] != old_content]
    record = schedule.identify(new_name, new_type, new_content)
    schedule.settle(zone, rrsets)
    if not existing or len(remaining) == len(existing["records"]):
        stored = next((r["content"] for r in (_find(rrsets, new_name, new_type) or {})
                       .get("records", []) if _normal(new_type, r["content"]) == new_content), None)
        if start is None and stored and schedule.answer_lost(zone, record, new_content):
            # Tried again after an error, but the first attempt had arrived. The
            # record is edited once more, and keeps the end that came along.
            return update_record(
                user, zone, record_id(new_name, new_type, stored), ttl=ttl, content=new_content,
                comment=comment, window=window)
        raise NotFound(_("That record no longer exists — it may have been changed meanwhile."))

    old = schedule.identify(old_name, old_type, old_content)
    if ttl == existing.get("ttl"):
        ttl = None  # sent back as it was shown, which is no request for another one
    if start is not None:
        return schedule.add_later(user, zone, rrsets, record, content=new_content, ttl=ttl,
                                  comment=comment, window=window, start=start, end=end,
                                  replaces=old)
    plan = schedule.plan_write(zone, rrsets, record, window=window, end=end, moved=old)

    if (new_name, new_type) == (old_name, old_type):
        _check_in_zone(zone, new_name, new_type, rrsets, user=user)
        if _holds({"records": remaining}, new_type, new_content):
            raise Conflict(_("That record already exists."))
        records = [{**_plain(r), "content": new_content} if r["content"] == old_content
                   else _plain(r) for r in existing["records"]]
        return _submit(
            user, zone, [_rrset_op(new_name, new_type, _ttl(ttl, existing), records, comment)],
            before=[existing],
            summary=_("Change %(type)s %(name)s → %(content)s")
            % {"type": new_type, "name": relative_name(new_name, zone.name),
               "content": new_content},
            zone_name=zone.name, plan=plan, rrsets=rrsets,
        )

    if _split_at(rrsets, new_name, new_type) is not None:
        raise Conflict(
            _("%(name)s answers %(type)s through split horizon. Change its answers on the "
              "split-horizon page instead.")
            % {"name": relative_name(new_name, zone.name), "type": new_type}
        )

    _check_in_zone(zone, new_name, new_type, rrsets, user=user)

    # Remove from the old set, add to the new one, in one PATCH. The records
    # that stay behind keep their TTL and comment.
    target = _find(rrsets, new_name, new_type)
    moved = next(r for r in existing["records"] if r["content"] == old_content)
    records = _with_added(target, new_name, new_type, new_content, zone,
                          disabled=bool(moved.get("disabled")))
    removal = (_rrset_op(old_name, old_type, _ttl(None, existing), remaining) if remaining
               else _delete_op(old_name, old_type))
    _check_cname_conflicts(zone, _after(rrsets, [removal]), new_name, new_type)

    return _submit(
        user, zone,
        # PowerDNS checks one change after the other: the old set has to be
        # gone before a CNAME can take its place.
        [removal, _rrset_op(new_name, new_type, _ttl(ttl, target or existing), records, comment)],
        summary=_("Move %(type)s %(old)s → %(new)s")
        % {"type": old_type, "old": relative_name(old_name, zone.name),
           "new": (relative_name(new_name, zone.name) if new_type == old_type
                   else f"{new_type} {relative_name(new_name, zone.name)}")},
        before=[existing, target] if target else [existing],
        zone_name=zone.name, plan=plan, rrsets=rrsets,
    )


@_locks_zone
def delete_record(user, zone: Zone, record_ref: str) -> dict:
    """Remove one record, leaving the rest of its RRset in place."""
    name, rtype, content = parse_record_id(record_ref)
    rtype = rtype.upper()
    _guard(user, zone, rtype)

    rrsets = _read_zone(zone)
    existing = _find(rrsets, name, rtype)
    if not existing:
        # Deleting what is not there is success: retry-until-success clients
        # otherwise loop forever on a record an earlier attempt removed.
        return {"deleted": False, "applied": True}
    remaining = [_plain(r) for r in existing.get("records", []) if r["content"] != content]
    if len(remaining) == len(existing.get("records", [])):
        return {"deleted": False, "applied": True}

    return _submit(
        user, zone,
        [_rrset_op(name, rtype, _ttl(None, existing), remaining) if remaining
         else _delete_op(name, rtype)],
        summary=_("Delete %(type)s %(name)s → %(content)s")
        % {"type": rtype, "name": relative_name(name, zone.name), "content": content},
        before=[existing], zone_name=zone.name, rrsets=rrsets,
    )


@_locks_zone
def set_rrset(user, zone: Zone, *, name: str, rtype: str, ttl: int | None = None,
              contents: list[str], comment: str | None = None,
              enable: str | None = None) -> dict:
    """Replace a whole RRset — used by imports and bulk edits.

    A record that stays and was disabled stays disabled, except for ``enable``.
    """
    return _submit(user, zone, **_replacing_rrset(user, zone, name, rtype, ttl, contents,
                                                  comment, enable))


@_locks_zone
def check_rrset(user, zone: Zone, *, name: str, rtype: str, ttl: int | None = None,
                contents: list[str], enable: str | None = None) -> None:
    """Raise what :func:`set_rrset` would raise, without writing anything."""
    change = _replacing_rrset(user, zone, name, rtype, ttl, contents, None, enable)
    _check_operations(zone, change["operations"], change["plan"], change["rrsets"])


def _replacing_rrset(user, zone: Zone, name: str, rtype: str, ttl: int | None,
                     contents: list[str], comment: str | None, enable: str | None) -> dict:
    """The arguments of :func:`_submit` that replace a whole RRset."""
    rtype = rtype.upper()
    _guard(user, zone, rtype)
    fqdn = absolute_name(name, zone.name)
    normalised = list(dict.fromkeys(build_content(rtype, content=c) for c in contents))
    rrsets = _read_zone(zone)
    split = _split_at(rrsets, fqdn, rtype)
    # After an error, what the set is to hold now counts, not the earlier attempt.
    written = {schedule.identify(fqdn, rtype, content) for content in normalised}
    lost = schedule.answers_lost(zone, fqdn) & written
    plan = schedule.permanent(*lost) if lost else None
    if split is not None:
        return _split_public_change(user, zone, fqdn, rtype, split, replace=normalised,
                                    ttl=ttl) | {"rrsets": rrsets, "plan": plan}
    if normalised:
        _check_in_zone(zone, fqdn, rtype, rrsets, user=user)
        _check_cname_conflicts(zone, rrsets, fqdn, rtype)
    before = _find(rrsets, fqdn, rtype)
    disabled = {_normal(rtype, r["content"]) for r in (before or {}).get("records", [])
                if r.get("disabled")} - {enable and _normal(rtype, enable)}
    return {
        "operations": [_rrset_op(
            fqdn, rtype, _ttl(ttl, before),
            [{"content": c, "disabled": c in disabled} for c in normalised], comment)],
        "before": [before] if before else [],
        "summary": _("Replace %(type)s %(name)s (%(count)d record(s))")
        % {"type": rtype, "name": relative_name(fqdn, zone.name), "count": len(normalised)},
        "zone_name": zone.name, "rrsets": rrsets, "plan": plan,
    }


@_locks_zone
def delete_rrset(user, zone: Zone, *, name: str, rtype: str) -> dict:
    """Remove every record of one (name, type) in a single write."""
    rtype = rtype.upper()
    _guard(user, zone, rtype)
    fqdn = absolute_name(name, zone.name)
    existing = get_rrset(zone, fqdn, rtype)
    if not existing:
        return {"deleted": False, "applied": True}
    return _submit(
        user, zone, [_delete_op(fqdn, rtype)],
        summary=_("Delete %(type)s %(name)s (%(count)d record(s))")
        % {"type": rtype, "name": relative_name(fqdn, zone.name),
           "count": len(existing.get("records", []))},
        before=[existing], zone_name=zone.name,
    )


@_locks_zone
def write_split(user, zone: Zone, *, name: str, query_type: str, content: str,
                public: list[str], ttl: int | None = None, comment: str | None = None,
                replaces: str | None = None, replaces_type: str = "",
                window: dict | None = None) -> dict:
    """Write one split-horizon record; see :func:`split_horizon.save`."""
    _guard(user, zone, "LUA")
    # The set can hold answers for other types, and the form does not show its
    # comment: an empty one is no request to clear it.
    comment = comment or None
    start, end = schedule.window_from(window)
    fqdn = absolute_name(name, zone.name)
    rrsets = _read_zone(zone)
    if _find(rrsets, fqdn, query_type):
        _guard(user, zone, query_type)
    schedule.settle(zone, rrsets)

    record = schedule.identify(fqdn, "LUA", content)
    old = None
    if replaces is not None:
        old_name = absolute_name(replaces, zone.name)
        gone = _replaced_split(rrsets, old_name, replaces_type or query_type,
                               exact=bool(replaces_type))
        old = schedule.identify(old_name, "LUA", gone[0]["content"])
        if ttl == _find(rrsets, old_name, "LUA").get("ttl"):
            ttl = None  # sent back as it was shown, which is no request for another one
    if start is not None:
        return schedule.add_later(user, zone, rrsets, record, content=content, ttl=ttl,
                                  comment=comment, window=window, start=start, end=end,
                                  replaces=old)
    plan = schedule.plan_write(zone, rrsets, record, window=window, end=end, moved=old)
    if plan is None and schedule.answer_lost(zone, record, content):
        plan = schedule.permanent(record)
    operations = _split_operations(
        zone, rrsets, user=user, fqdn=fqdn, query_type=query_type, content=content, public=public,
        ttl=ttl, comment=comment, replaces=replaces, replaces_type=replaces_type)
    touched = {_key(op) for op in operations}
    return _submit(
        user, zone, operations,
        summary=_("Set split %(type)s answers of %(name)s")
        % {"type": query_type, "name": relative_name(fqdn, zone.name)},
        before=[r for r in rrsets if _key(r) in touched],
        zone_name=zone.name, plan=plan, rrsets=rrsets,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Internals
# ─────────────────────────────────────────────────────────────────────────────

def _add_operations(zone: Zone, rrsets: list[dict], fqdn: str, rtype: str, content: str, *,
                    ttl: int | None, comment: str | None = None, user=None) -> list[dict]:
    """What adds one plain record to a zone that looks like ``rrsets``."""
    _check_in_zone(zone, fqdn, rtype, rrsets, user=user)
    existing = _find(rrsets, fqdn, rtype)
    records = _with_added(existing, fqdn, rtype, content, zone)
    _check_cname_conflicts(zone, rrsets, fqdn, rtype)
    return [_rrset_op(fqdn, rtype, _ttl(ttl, existing), records, comment)]


def _replaced_split(rrsets: list[dict], name: str, rtype: str, *, exact: bool) -> list[dict]:
    """The LUA records that were the split answers being edited."""
    records = (_find(rrsets, name, "LUA") or {}).get("records", [])
    gone = _split_entries(records, rtype)
    if not gone and not exact:
        # The type was changed along with it. Clear as long as there is only
        # one record this can have been.
        gone = records if len(records) == 1 else []
    if not gone:
        raise NotFound(_("That record no longer exists — it may have been changed meanwhile."))
    return gone


def _split_operations(zone: Zone, rrsets: list[dict], *, fqdn: str, query_type: str,
                      content: str, public: list[str], ttl: int | None,
                      comment: str | None = None, replaces: str | None = None,
                      replaces_type: str = "", user=None) -> list[dict]:
    """What writes one split-horizon record to a zone that looks like ``rrsets``.

    The name's LUA set may hold records for other types, which stay. A plain
    set of the same type has to go, or PowerDNS serves its records to the
    internal networks as well.
    """
    from apps.records import split_horizon

    _check_in_zone(zone, fqdn, query_type, rrsets, user=user)

    old_name = fqdn if replaces is None else absolute_name(replaces, zone.name)
    old_lua = _find(rrsets, old_name, "LUA")
    old_records = (old_lua or {}).get("records", [])
    gone: list[dict] = []
    if replaces is not None:
        gone = _replaced_split(rrsets, old_name, replaces_type or query_type,
                               exact=bool(replaces_type))

    operations = []
    if old_name != fqdn:
        left = [_plain(r) for r in old_records if r not in gone]
        operations.append(_rrset_op(old_name, "LUA", _ttl(None, old_lua), left) if left
                          else _delete_op(old_name, "LUA"))

    target = _find(rrsets, fqdn, "LUA")
    same_type = _split_entries((target or {}).get("records", []), query_type)
    if replaces is not None and same_type and any(r not in gone for r in same_type):
        raise Conflict(
            _("%(name)s already has split answers for %(type)s. Edit those instead.")
            % {"name": relative_name(fqdn, zone.name), "type": query_type}
        )
    replaced = [*gone, *same_type] if old_name == fqdn else same_type
    kept = [_plain(r) for r in (target or {}).get("records", []) if r not in replaced]
    if any(_lua_type(r["content"]) == query_type for r in kept):
        raise Conflict(
            _("%(name)s has a LUA record for %(type)s that was written by hand. Remove it "
              "first, or both would answer.")
            % {"name": relative_name(fqdn, zone.name), "type": query_type}
        )

    plain = _find(rrsets, fqdn, query_type)
    if plain:
        answers = {_split_value(query_type, get_type(query_type).compose(
            {get_type(query_type).fields[0].name: a})) for a in public}
        lost = [r["content"] for r in plain.get("records", []) if not r.get("disabled")
                and _split_value(query_type, _normal(query_type, r["content"])) not in answers]
        if lost:
            raise Conflict(
                _("%(name)s has ordinary %(type)s records, which every client would go on "
                  "getting: %(contents)s. Add them to the answer for everybody else, or "
                  "delete them first.")
                % {"name": relative_name(fqdn, zone.name), "type": query_type,
                   "contents": ", ".join(lost)}
            )
        # Not served, so nothing is mixed up: somebody switched them off and
        # may want them back.
        off = [_plain(r) for r in plain.get("records", []) if r.get("disabled")]
        operations.append(_rrset_op(fqdn, query_type, _ttl(None, plain), off) if off
                          else _delete_op(fqdn, query_type))

    _check_cname_conflicts(zone, _after([r for r in rrsets if r is not target], operations),
                           fqdn, query_type)
    if kept and "CNAME" in {query_type, *(_lua_type(r["content"]) for r in kept)}:
        raise Conflict(
            _("%(name)s already has other records. A name with a CNAME may hold nothing else.")
            % {"name": relative_name(fqdn, zone.name)}
        )

    # Taking the place of records that are served, it has to be served itself.
    takes_over = any(not r.get("disabled") for r in (plain or {}).get("records", []))
    entry = {"content": content,
             "disabled": (bool(replaced) and all(r.get("disabled") for r in replaced)
                          and not takes_over)}
    ttl = _ttl(ttl, target or old_lua or {"ttl": split_horizon.DEFAULT_TTL})
    operations.append(_rrset_op(fqdn, "LUA", ttl, [*kept, entry], comment))
    return operations


def _ttl(ttl: int | None, rrset: dict | None) -> int:
    """The TTL to write: the one asked for, else the one the RRset has."""
    if ttl is not None:
        return int(ttl)
    stored = (rrset or {}).get("ttl")
    return DEFAULT_TTL if stored is None else int(stored)


def _plain(record: dict) -> dict:
    return {"content": record["content"], "disabled": bool(record.get("disabled", False))}


def _normal(rtype: str, content: str) -> str:
    """``content`` spelled the way this module writes it.

    The same data can be stored in more than one spelling — "é" in a TXT
    record as itself or as \\195\\169 — and has to compare as equal.
    """
    try:
        return build_content(rtype, content=content)
    except ValidationFailed:
        return content


def _holds(rrset: dict | None, rtype: str, content: str) -> bool:
    return content in {_normal(rtype, r["content"]) for r in (rrset or {}).get("records", [])}


def _with_added(rrset: dict | None, fqdn: str, rtype: str, content: str, zone: Zone, *,
                disabled: bool = False) -> list[dict]:
    """The records of ``rrset`` plus a new one, or Conflict if it cannot join them."""
    records = [_plain(r) for r in (rrset or {}).get("records", [])]
    if _holds(rrset, rtype, content):
        raise Conflict(_("%(name)s already has that record.")
                       % {"name": relative_name(fqdn, zone.name)})
    if records and get_type(rtype).singleton:
        raise Conflict(
            _("%(type)s allows only one record per name. Edit the existing one instead.")
            % {"type": rtype}
        )
    return [*records, {"content": content, "disabled": disabled}]


def _split_at(rrsets: list[dict], fqdn: str, rtype: str):
    """The split-horizon record answering ``rtype`` at ``fqdn``, if there is one.

    Returns ``(lua_rrset, lua_content, rules)`` or None.
    """
    from apps.records import split_horizon

    if rtype.upper() not in split_horizon.SUPPORTED_TYPES:
        return None
    lua = _find(rrsets, fqdn, "LUA")
    for entry in (lua or {}).get("records", []):
        if entry.get("disabled"):
            continue
        parsed = split_horizon.parse(entry.get("content", ""))
        if parsed and parsed[0] == rtype.upper():
            return lua, entry["content"], parsed[1]
    return None


def _lua_type(content: str) -> str:
    """The type a LUA record answers: the first word of its content."""
    return (content.split(None, 1) or [""])[0].upper()


def _lua_answers(lua: dict | None) -> set[str]:
    """The types the active records of a LUA set answer."""
    return {_lua_type(r["content"]) for r in (lua or {}).get("records", [])
            if not r.get("disabled")}


def _served_twice(rrsets: list[dict], name: str) -> set[str]:
    """Types of ``name`` that scripted and plain records answer side by side.

    PowerDNS serves both, so internal clients get the public value as well. A
    CNAME counts as soon as it has any neighbour, scripted or not.
    """
    here = [r for r in rrsets if canonical(r["name"]) == name]
    scripted = _lua_answers(_find(here, name, "LUA"))
    plain = {r["type"].upper() for r in here if r["type"].upper() != "LUA"
             and any(not record.get("disabled") for record in r.get("records", []))}
    types = scripted & plain
    if scripted and "CNAME" in scripted | plain and len(scripted | plain) > 1:
        types.add("CNAME")
    return types


def _check_scripted(zone: Zone, rrsets: list[dict], operations: list[dict]) -> None:
    """Refuse operations that put plain and scripted answers next to each other.

    What was mixed before may stay: refusing that would also refuse the write
    that begins to clean it up.
    """
    result = _after(rrsets, operations)
    for name in dict.fromkeys(_key(op)[0] for op in operations):
        new = _served_twice(result, name) - _served_twice(rrsets, name)
        if new:
            raise Conflict(
                _("%(name)s would answer %(types)s from a LUA record and from ordinary "
                  "records at the same time, and every client would get both. Remove one "
                  "of them first.")
                % {"name": relative_name(name, zone.name), "types": ", ".join(sorted(new))}
            )


def _split_entries(records: list[dict], rtype: str) -> list[dict]:
    """The records of a LUA set that are split answers for ``rtype``."""
    from apps.records import split_horizon

    return [r for r in records
            if (split_horizon.parse(r["content"]) or ("",))[0] == rtype.upper()]


def _split_value(rtype: str, content: str) -> str:
    """A plain record's content as a split answer (TXT loses its quotes)."""
    return unquote_strings(content.strip()) if rtype.upper() == "TXT" else content.strip()


def _update_split_public(user, zone: Zone, fqdn: str, rtype: str, split, *,
                         ttl: int | None, add: list[str] | None = None,
                         plan: dict | None = None) -> dict:
    return _submit(user, zone, plan=plan, **_split_public_change(
        user, zone, fqdn, rtype, split, ttl=ttl, add=add))


def _split_public_change(user, zone: Zone, fqdn: str, rtype: str, split, *, ttl: int | None,
                         add: list[str] | None = None, replace: list[str] | None = None) -> dict:
    """Change the public (default) answer of a split name, nothing else.

    A client that does not know about split horizon — an ACME plugin, say —
    sees the name as its public records and writes it as such.
    Written as an ordinary rrset next to the LUA record, PowerDNS would serve
    the union of both: the public value to the internal networks too.
    So the write goes into the default rule instead, and the internal answers
    stay as they are. Changing a LUA record needs the LUA right, so this is
    refused to everyone who could not edit the split record directly.
    """
    lua = split[0]
    operations, answers = _public_operations(user, zone, fqdn, rtype, split, ttl=ttl, add=add,
                                             replace=replace)
    return {
        "operations": operations, "before": [lua],
        "summary": _("Change public %(type)s answer of split name %(name)s → %(content)s")
        % {"type": rtype, "name": relative_name(fqdn, zone.name),
           "content": ", ".join(answers)},
        "zone_name": zone.name,
    }


def _public_operations(user, zone: Zone, fqdn: str, rtype: str, split, *, ttl: int | None,
                       add: list[str] | None = None, replace: list[str] | None = None,
                       ) -> tuple[list[dict], list[str]]:
    """What changes the public answer of a split name, and the new answer."""
    from apps.records import split_horizon

    if not can_edit_record_type(user, zone, "LUA"):
        raise PermissionDenied(
            _("%(name)s answers %(type)s through split horizon; its public answer is part "
              "of a LUA record, which only a DNS administrator may change.")
            % {"name": relative_name(fqdn, zone.name), "type": rtype}
        )
    lua, lua_content, rules = split
    default = rules[-1]
    if replace is not None:
        answers = [_split_value(rtype, c) for c in replace]
    else:
        answers = list(default.answers)
        for value in (_split_value(rtype, c) for c in add or []):
            if value in answers:
                raise Conflict(_("That record already exists."))
            answers.append(value)
    if not answers:
        raise ValidationFailed(
            _("The default answer of a split name cannot be empty — remove the split "
              "record on the split-horizon page instead.")
        )
    if len(answers) > 1 and get_type(rtype).singleton:
        raise Conflict(
            _("%(type)s allows only one record per name. Edit the existing one instead.")
            % {"type": rtype}
        )
    new_rules = [*rules[:-1], split_horizon.Rule(list(default.networks), answers)]
    new_content = split_horizon.compose(rtype, new_rules)
    records = [{**_plain(r), "content": new_content} if r["content"] == lua_content
               else _plain(r) for r in lua.get("records", [])]
    return [_rrset_op(fqdn, "LUA", _ttl(ttl, lua), records)], answers


def _guard(user, zone: Zone, rtype: str) -> None:
    if rtype in READ_ONLY_TYPES:
        raise ValidationFailed(
            _("%(type)s records are maintained by the nameserver and cannot be edited.")
            % {"type": rtype}
        )
    if not can_edit_record_type(user, zone, rtype):
        raise PermissionDenied(
            _("You may not edit %(type)s records in %(zone)s.")
            % {"type": rtype, "zone": zone.display_name}
        )


def _check_cname_conflicts(zone: Zone, rrsets: list[dict], fqdn: str, rtype: str) -> None:
    """Refuse the combinations DNS itself forbids.

    A name with a CNAME may hold nothing else. PowerDNS enforces this too, but
    its error arrives as a 422 with server wording; catching it here lets the
    editor say which record is in the way.
    """
    types_at_name = {
        rrset.get("type", "").upper()
        for rrset in rrsets
        if rrset.get("name") == canonical(fqdn) and rrset.get("records")
    }
    if rtype != "LUA":
        types_at_name |= _lua_answers(_find(rrsets, fqdn, "LUA"))
    if rtype == "CNAME" and types_at_name - {"CNAME"}:
        raise Conflict(
            _("%(name)s already has other records. A name with a CNAME may hold nothing else.")
            % {"name": relative_name(fqdn, zone.name)}
        )
    if rtype != "CNAME" and "CNAME" in types_at_name:
        raise Conflict(
            _("%(name)s is a CNAME. A name with a CNAME may hold no other records.")
            % {"name": relative_name(fqdn, zone.name)}
        )


def _rrset_op(name: str, rtype: str, ttl: int, records: list[dict],
              comment: str | None = None) -> dict:
    # Every write is made of these, whichever way it came in.
    refuse_unstorable(name, comment, *(r["content"] for r in records))
    op: dict[str, Any] = {
        "name": canonical(name),
        "type": rtype.upper(),
        "ttl": int(ttl),
        "changetype": "REPLACE",
        "records": records,
    }
    # Left out, PowerDNS keeps the comment the set has.
    if comment is not None:
        op["comments"] = [{"content": comment, "account": ""}] if comment else []
    return op


def _delete_op(name: str, rtype: str) -> dict:
    return {"name": canonical(name), "type": rtype.upper(), "changetype": "DELETE"}


def _after(rrsets: list[dict], operations: list[dict]) -> list[dict]:
    """The zone's rrsets as they would be with ``operations`` applied."""
    touched = {_key(op) for op in operations}
    return [r for r in rrsets if _key(r) not in touched] + [
        op for op in operations if op.get("changetype") != "DELETE" and op.get("records")
    ]


def _key(rrset: dict) -> tuple[str, str]:
    return canonical(rrset["name"]), rrset["type"].upper()


def _check_apex(zone: Zone, operations: list[dict]) -> None:
    """Refuse to take the SOA or the last NS record away from a zone.

    PowerDNS accepts both without a word. It then no longer serves the zone
    at all, or serves one that nobody is told to ask it for.
    """
    for op in operations:
        name, rtype = _key(op)
        if name != canonical(zone.name) or rtype not in ("SOA", "NS"):
            continue
        records = [] if op.get("changetype") == "DELETE" else op.get("records") or []
        if any(not r.get("disabled") for r in records):
            continue
        if rtype == "SOA":
            raise ValidationFailed(
                _("The SOA record of %(zone)s cannot be removed: without it the zone is no "
                  "longer served. Edit it instead.") % {"zone": zone.display_name}
            )
        raise ValidationFailed(
            _("%(zone)s needs at least one NS record. Add the new nameserver before "
              "removing the last one.") % {"zone": zone.display_name}
        )


@_locks_zone
def _submit(user, zone: Zone, operations: list[dict], *, summary: str,
            before: list, zone_name: str, plan: dict | None = None,
            rrsets: list[dict] | None = None) -> dict:
    """Apply the operations, or queue them when the zone needs approval.

    ``plan`` is what they mean for validity windows, see
    :mod:`apps.records.schedule`. ``rrsets`` is the zone, if the caller has
    just read it.
    """
    _check_operations(zone, operations, plan, rrsets)
    if needs_approval(zone, [_key(op) for op in operations]):
        return _queue(user, zone, operations, summary=summary, before=before, plan=plan)
    return apply_operations(user, zone, operations,
                            summary=_with_window(summary, plan), before=before, plan=plan)


def _check_operations(zone: Zone, operations: list[dict], plan: dict | None,
                      rrsets: list[dict] | None) -> None:
    """The rules for every write, whatever it was made from."""
    _check_apex(zone, operations)
    if any(op.get("records") for op in operations):
        _check_scripted(zone, _read_zone(zone) if rrsets is None else rrsets, operations)
    schedule.check_operations(zone, operations, plan)


def needs_approval(zone: Zone, touched: list[tuple[str, str]]) -> bool:
    """Whether a change of these (name, type) RRsets has to wait for a second person.

    Nobody bypasses four-eyes — not even an administrator. A flag that the most
    privileged account can ignore is not a control, and "the admin pushed it
    through" is precisely the event the zone owner turned this on to prevent.
    Administrators can switch the requirement off for a zone, which is visible
    and audited; they cannot step around it silently.

    The one exception belongs to the zone, not to a person: ACME clients need
    their challenge within seconds. It covers a change that touches nothing else.
    """
    if not zone.approval_required:
        return False
    return not (zone.acme_without_approval and touched
                and all(_is_acme_challenge(name, rtype) for name, rtype in touched))


def _is_acme_challenge(name: str, rtype: str) -> bool:
    return rtype.upper() == "TXT" and name.lower().startswith("_acme-challenge.")


def _with_window(summary: str, plan: dict | None, *, queued: bool = False,
                 longest: int = 0) -> str:
    """``summary`` with the validity window, shortened to ``longest`` characters."""
    words = schedule.describe_plan(plan, queued=queued)
    suffix = f" ({words})" if words else ""
    if longest and len(summary) + len(suffix) > longest:
        # The full content is in the request, which the reviewer sees.
        summary = summary[:longest - len(suffix) - 1] + "…"
    return summary + suffix


def _queue(user, zone: Zone, operations: list[dict], *, summary: str, before: list | None = None,
           plan: dict | None = None) -> dict:
    """File a change for somebody else to approve."""
    # Every rrset the operations touch is recorded as it is now, absent
    # ones included: approval is refused once any of them has changed.
    # What the caller passed beyond that is kept for the reviewer.
    extra = [b for b in before or [] if not _is_rrset(b)]
    summary = _with_window(summary, plan, queued=True,
                           longest=ChangeRequest._meta.get_field("summary").max_length)
    request = ChangeRequest.objects.create(
        zone=zone,
        summary=summary,
        operations=operations,
        before=_snapshot(zone, operations) + extra,
        schedule=plan,
        requested_by=user,
    )
    after = {"operations": operations}
    if schedule.describe_plan(plan):
        after["schedule"] = plan
    audit.record(
        "create", "change_request", summary=summary, object_id=request.pk,
        zone=zone.name, after=after, detail=_("Queued for approval."),
    )
    notifications.notify(
        "approval_requested", zone=zone, path=_request_path(request),
        facts=[(gettext_lazy("Change"), summary), (gettext_lazy("Requested by"), user)],
        people=partial(notifications.approvers, zone, but=user))
    return {"applied": False, "change_request_id": request.pk, "summary": summary}


def _request_path(request: ChangeRequest) -> str:
    return reverse("ui:approval_detail", args=[request.pk])


def _notify_decision(event: str, request: ChangeRequest, reason: str = "") -> None:
    """Tell the requester what became of a change. Why something failed is not
    part of it: that text can hold internal addresses, and the page has it."""
    notifications.notify(
        event, zone=request.zone, path=_request_path(request), people=[request.requested_by],
        facts=[(gettext_lazy("Change"), request.summary),
               (gettext_lazy("Requested by"), request.requested_by),
               (gettext_lazy("Decided by"), request.reviewed_by),
               (gettext_lazy("Comment"), reason or request.review_comment)])


def _is_rrset(value) -> bool:
    return isinstance(value, dict) and "name" in value and "type" in value


def _companions(operations: list[dict]) -> list[tuple[str, str]]:
    """RRsets that are not written, but must not have appeared or changed.

    A split-horizon record and a plain set of the same name and type are
    served together, so one turning up next to the other undoes the split.
    """
    from apps.records.split_horizon import SUPPORTED_TYPES

    keys = []
    for op in operations:
        name, rtype = _key(op)
        if rtype == "LUA":
            keys += [(name, _lua_type(r["content"])) for r in op.get("records", [])]
        elif rtype in SUPPORTED_TYPES:
            keys.append((name, "LUA"))
    written = {_key(op) for op in operations}
    return [key for key in dict.fromkeys(keys) if key not in written]


def _snapshot(zone: Zone, operations: list[dict]) -> list[dict]:
    current = {_key(r): r for r in _read_zone(zone)}
    written = [
        current.get(key) or {"name": key[0], "type": key[1], "absent": True, "records": []}
        for key in dict.fromkeys(_key(op) for op in operations)
    ]
    return written + [current[key] for key in _companions(operations) if key in current]


def apply_operations(user, zone: Zone, operations: list[dict], *,
                     summary: str, before=None, plan: dict | None = None) -> dict:
    """Send RRset operations to PowerDNS and record the outcome.

    They say which TTL each set is meant to have. What is sent can be lower for
    the moment, see :func:`schedule.fit_ttls`.
    """
    client = get_client()
    expected = None
    try:
        if schedule.has_unsettled(zone):
            # What arrived unnoticed has a window, which this write may concern.
            schedule.settle(zone, _read_zone(zone))
        sent = schedule.fit_ttls(zone, operations, plan)
        # Before the transaction, as this may be interrupted or get no answer.
        schedule.before_sending(zone, operations)
        # Noted before the write and kept if its answer is lost: a record that
        # arrived without its end would stay for good.
        expected = schedule.expect(user, zone, operations, plan)
        # The windows are undone if the write fails.
        with transaction.atomic():
            window = schedule.follow(user, zone, operations, plan, sent)
            client.patch_rrsets(zone.name, sent)
    except Exception as exc:
        if expected and isinstance(exc, DnsManagerError) and not isinstance(exc, BackendError):
            expected.undo()  # refused, so nothing has arrived
        audit.record("error", "record", summary=summary, zone=zone.name,
                     before=before, after={"operations": operations},
                     success=False, detail=public_error(exc, f"write to {zone.name}"))
        raise

    audit.record("update", "record", summary=summary, zone=zone.name,
                 before=before, after={"operations": operations})

    _announce(zone, operations, user)
    if window is None:
        return {"applied": True, "summary": summary}
    schedule.apply_now(zone)
    return {"applied": True, "summary": summary, **schedule.end_of(window)}


def _announce(zone: Zone, operations: list[dict], user) -> None:
    """Tell the secondaries and everything else that follows a write."""
    # PowerDNS does notify by itself, but only when its primary/secondary
    # communicator next comes round — measured at up to ~45 seconds. For
    # somebody who just pressed save that is a minute of wondering whether the
    # change took, so it is announced now. One call per operation, so a
    # 300-record import is still one NOTIFY.
    try:
        get_client().notify(zone.name)
    except Exception:
        logger.warning("could not notify the secondaries of %s", zone.name, exc_info=True)

    _post_change(zone, operations, user)


def _post_change(zone: Zone, operations: list[dict], user) -> None:
    """Follow-up work after a successful write.

    Kept out of the request path where it can be: refreshing the mirror is
    cheap, but IPAM writes talk to a third system and must not make a DNS
    change look like it failed when it did not.
    """
    from apps.zones.services import refresh_zone_mirror

    try:
        refresh_zone_mirror(zone)
    except Exception:
        logger.warning("could not refresh mirror for %s", zone.name, exc_info=True)

    if zone.is_reverse and zone.ipam_sync_enabled:
        from apps.ipam.service import dns_changed

        ptr_ops = [op for op in operations if op.get("type", "").upper() == "PTR"]
        if ptr_ops:
            try:
                dns_changed(zone, ptr_ops, user)
            except Exception:
                logger.warning("could not queue the IPAM update for %s", zone.name, exc_info=True)


# ─────────────────────────────────────────────────────────────────────────────
# Approval workflow
# ─────────────────────────────────────────────────────────────────────────────

def approve_change(user, request: ChangeRequest, comment: str = "") -> ChangeRequest:
    """Approve and apply a queued change.

    The requester may never approve their own request: that is the entire
    point of the four-eyes setting.
    """
    zone = request.zone
    require(user, zone, AccessLevel.APPROVE)
    refuse_unstorable(comment)

    # Held until the outcome is recorded: nothing can slip in between the
    # drift check and the write, and whoever gets the lock and still finds
    # the request APPROVED knows that the writer is gone.
    with zone_write_lock(zone):
        _settle_if_interrupted(request)
        if schedule.has_unsettled(zone):
            schedule.settle(zone, _read_zone(zone))

        # Decide under a row lock, so two people approving at once cannot both
        # see the request open and apply it twice.
        too_late = None
        with transaction.atomic():
            request = _lock_open(request)
            plan = request.schedule
            if request.requested_by_id == user.pk:
                raise PermissionDenied(_("You cannot approve your own change."))
            _check_apex(zone, request.operations)
            _check_added_names(zone, request.operations, user)
            drifted = _drifted_rrsets(zone, request)
            if drifted:
                # The operations replace whole rrsets as they were meant to look
                # when the request was made. Applied now, they would silently undo
                # whatever changed in between.
                raise Conflict(
                    _("%(names)s changed after this request was made. Reject it and "
                      "submit the change again.") % {"names": ", ".join(drifted)}
                )
            request.operations = _brought_up_to_date(zone, request)
            try:
                # A lifetime counts from now, and a start that has passed
                # means at once.
                plan = schedule.renew(plan)
            except schedule.ScheduleError as exc:
                too_late = exc
                request.state = ChangeRequest.State.REJECTED
                request.error = _("The validity window was over before this was approved: "
                                  "%(reason)s") % {"reason": exc}
            else:
                schedule.recheck(request.requested_by, zone, request.operations, plan)
                request.state = ChangeRequest.State.APPROVED
                request.schedule = plan
            request.save(update_fields=["operations", "schedule", "error"])
            _set_review(request, user, comment)
        if too_late is not None:
            audit.record("reject", "change_request", summary=request.summary,
                         object_id=request.pk, zone=zone.name, detail=request.error)
            _notify_decision("change_rejected", request, request.error)
            raise schedule.ScheduleError(request.error)

        # Outside the transaction: a failure must leave the request marked FAILED,
        # not roll that back along with everything else.
        try:
            if request.operations:
                apply_operations(request.requested_by, zone, request.operations,
                                 summary=request.summary, before=request.before, plan=plan)
            else:
                schedule.carry_out(request.requested_by, zone, plan)
        except Exception as exc:
            request.state = ChangeRequest.State.FAILED
            # Everybody who may read the zone sees it.
            request.error = public_error(exc, f"change request {request.pk}")
            request.save(update_fields=["state", "error"])
            audit.record("error", "change_request", summary=request.summary,
                         object_id=request.pk, zone=zone.name, success=False,
                         detail=request.error)
            _notify_decision("change_failed", request)
            raise

        request.state = ChangeRequest.State.APPLIED
        request.applied_at = timezone.now()
        request.save(update_fields=["state", "applied_at"])
    audit.record("approve", "change_request", summary=request.summary,
                 object_id=request.pk, zone=zone.name,
                 detail=comment or _("Approved and applied."))
    _notify_decision("change_approved", request)
    return request


def _lock_open(request: ChangeRequest) -> ChangeRequest:
    """The request as it is in the database, locked, if it can still be decided."""
    request = ChangeRequest.objects.select_for_update().get(pk=request.pk)
    if not request.is_open:
        raise Conflict(_("This change has already been decided."))
    return request


def _set_review(request: ChangeRequest, user, comment: str) -> None:
    request.reviewed_by = user
    request.reviewed_at = timezone.now()
    request.review_comment = comment
    request.save(update_fields=["state", "reviewed_by", "reviewed_at", "review_comment"])


def _drifted_rrsets(zone: Zone, request: ChangeRequest) -> list[str]:
    """Names whose rrsets no longer look the way the request recorded them.

    An rrset the request would write but has no snapshot of counts as changed:
    nobody can tell what it looked like.
    """
    snapshots = {_key(b): b for b in (request.before or []) if _is_rrset(b)}
    current = {_key(r): r for r in _read_zone(zone)}
    written = [_key(op) for op in request.operations]
    drifted = [name for name, rtype in written if (name, rtype) not in snapshots]
    drifted += [key[0] for key in dict.fromkeys([*written, *snapshots,
                                                 *_companions(request.operations)])
                if _fingerprint(snapshots.get(key), normalise=True)
                != _fingerprint(current.get(key), normalise=True)]
    return [relative_name(name, zone.name) for name in dict.fromkeys(drifted)]


def _brought_up_to_date(zone: Zone, request: ChangeRequest) -> list[dict]:
    """The operations of a request that has not drifted, with the serial of today."""
    snapshots = {_key(b): b for b in request.before or [] if _is_rrset(b)}
    current = {_key(r): r for r in _read_zone(zone)}
    result = []
    for op in request.operations:
        then, now = snapshots.get(_key(op)), current.get(_key(op))
        if then and now and op.get("records") and op["type"].upper() == "SOA":
            op = {**op, "records": [
                {**r, "content": _with_serial(r["content"], then["records"][0]["content"],
                                              now["records"][0]["content"])}
                for r in op["records"]]}
        result.append(op)
    return result


def _with_serial(asked: str, then: str, now: str) -> str:
    """``asked`` with a serial that does not fall behind the zone's: secondaries
    would stop transferring it."""
    parts, old, current = asked.split(), then.split()[2], now.split()[2]
    if old != current:
        parts[2] = current if parts[2] == old else str(max(int(parts[2]), int(current)))
    return " ".join(parts)


def _fingerprint(rrset: dict | None, *, normalise: bool = False):
    """Everything about an rrset that a write would overwrite, comparable.

    ``normalise`` leaves out what changes by itself: the serial, which every write
    to the zone raises, and different spellings.
    """
    records = (rrset or {}).get("records") or []
    if not records:
        return None
    rtype = rrset["type"].upper()
    contents = [r["content"] for r in records]
    if normalise:
        contents = [_normal(rtype, c) for c in contents]
        if rtype == "SOA":
            # PowerDNS raises the serial with the write itself.
            contents = [" ".join(c.split()[:2] + c.split()[3:]) for c in contents]
    return rrset.get("ttl"), sorted(
        (c, bool(r.get("disabled"))) for c, r in zip(contents, records, strict=True)
    )


def _is_live(zone: Zone, request: ChangeRequest) -> bool:
    """Does PowerDNS hold what the operations of a request write?

    The TTL may still be the earlier one if the records have changed: it is taken
    from the windows of a set, and these were not stored any more.
    """
    snapshots = {_key(b): b for b in request.before or [] if _is_rrset(b)}
    current = {_key(r): r for r in _read_zone(zone)}
    changed, ttls_differ = False, False
    for op in request.operations:
        asked = None if op.get("changetype") == "DELETE" else _fingerprint(op, normalise=True)
        now, then = (_fingerprint(rrsets.get(_key(op)), normalise=True)
                     for rrsets in (current, snapshots))
        if (asked and asked[1]) != (now and now[1]):
            return False
        changed |= (asked and asked[1]) != (then and then[1])
        if asked and asked[0] != now[0]:
            if not then or then[0] != now[0]:
                return False
            ttls_differ = True
    return changed or not ttls_differ


def _settle_if_interrupted(request: ChangeRequest) -> None:
    """Find out what became of a change whose writer died half-way.

    Such a request says APPROVED, and only PowerDNS knows whether the write
    went out. If it did, the request is applied. If nothing has changed, the
    request is open again and needs a new decision: an approval is used up by
    one attempt. Anything else cannot be told apart from a later edit and is
    left to a human. Call with the zone's write lock held.
    """
    with transaction.atomic():
        request = ChangeRequest.objects.select_for_update().get(pk=request.pk)
        if (request.state != ChangeRequest.State.APPROVED or request.reviewed_at is None
                or request.reviewed_at > timezone.now() - INTERRUPTED_AFTER):
            return
        if schedule.has_unsettled(request.zone):
            schedule.settle(request.zone, _read_zone(request.zone))
        windows = schedule.windows_since(request.zone, request.schedule, request.reviewed_at)
        if not request.operations and request.schedule:
            # Nothing but a plan, which is stored in one transaction. Asking
            # again is harmless if it was: the plan is refused as a duplicate.
            request.state = ChangeRequest.State.PENDING
            request.reviewed_by = request.reviewed_at = None
            request.review_comment = ""
            detail = _("The approval was interrupted. The request is waiting for approval again.")
        elif any(row.write_started_at for row in windows) or _is_live(request.zone, request):
            # The write went out. If its window is not known yet, it could not be
            # stored any more. One that is may have been changed since.
            if not windows:
                schedule.follow(request.requested_by, request.zone, request.operations,
                                request.schedule)
            request.state = ChangeRequest.State.APPLIED
            request.applied_at = timezone.now()
            detail = _("The write was interrupted, but the change had reached the nameserver.")
        elif not _drifted_rrsets(request.zone, request):
            request.state = ChangeRequest.State.PENDING
            request.reviewed_by = request.reviewed_at = None
            request.review_comment = ""
            detail = _("The write was interrupted before anything changed. The request is "
                       "waiting for approval again.")
        else:
            request.state = ChangeRequest.State.FAILED
            request.error = detail = _(
                "The write was interrupted and its outcome is unknown: the records match "
                "neither the state before nor after this change. Check them by hand."
            )
        request.save(update_fields=["state", "applied_at", "reviewed_by", "reviewed_at",
                                    "review_comment", "error"])
        audit.record("update", "change_request", summary=request.summary, object_id=request.pk,
                     zone=request.zone.name, detail=detail,
                     success=request.state != ChangeRequest.State.FAILED)
        if request.state == ChangeRequest.State.APPLIED:
            _notify_decision("change_approved", request)
        elif request.state == ChangeRequest.State.FAILED:
            _notify_decision("change_failed", request, detail)
    if request.state == ChangeRequest.State.APPLIED:
        # The writer died before it could do this.
        _announce(request.zone, request.operations, request.requested_by)


def settle_interrupted_changes() -> int:
    """Settle every approved change whose writer is gone. Returns how many."""
    stale = ChangeRequest.objects.filter(
        state=ChangeRequest.State.APPROVED,
        reviewed_at__lt=timezone.now() - INTERRUPTED_AFTER,
    ).select_related("zone")
    settled = 0
    for request in stale:
        try:
            with zone_write_lock(request.zone):
                _settle_if_interrupted(request)
            settled += 1
        except Exception:
            # PowerDNS is down, or somebody is writing to the zone: next time.
            logger.warning("could not settle change request %s", request.pk, exc_info=True)
    return settled


def reject_change(user, request: ChangeRequest, comment: str = "") -> ChangeRequest:
    zone = request.zone
    require(user, zone, AccessLevel.APPROVE)
    refuse_unstorable(comment)
    request = _close(request, ChangeRequest.State.REJECTED, reviewer=user, comment=comment)
    audit.record("reject", "change_request", summary=request.summary,
                 object_id=request.pk, zone=zone.name, detail=comment)
    _notify_decision("change_rejected", request)
    return request


def withdraw_change(user, request: ChangeRequest) -> ChangeRequest:
    if request.requested_by_id != user.pk and not has_level(user, request.zone, AccessLevel.MANAGE):
        raise PermissionDenied(_("Only the requester can withdraw this change."))
    request = _close(request, ChangeRequest.State.WITHDRAWN)
    audit.record("update", "change_request", summary=request.summary,
                 object_id=request.pk, zone=request.zone.name, detail=_("Withdrawn."))
    return request


def _close(request: ChangeRequest, state: str, *, reviewer=None,
           comment: str = "") -> ChangeRequest:
    """Decide an open request without applying it."""
    if request.state == ChangeRequest.State.APPROVED:
        with zone_write_lock(request.zone):
            _settle_if_interrupted(request)
    with transaction.atomic():
        request = _lock_open(request)
        request.state = state
        if reviewer is None:
            request.save(update_fields=["state"])
        else:
            _set_review(request, reviewer, comment)
    return request
