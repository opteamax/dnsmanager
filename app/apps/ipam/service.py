"""Bidirectional PTR ↔ IPAM synchronisation.

Both systems may legitimately change the name of an address: an operator fixes
a PTR here, someone else renames the device in NetBox. The rule is
last-writer-wins — the side whose change is newer prevails — with every
overruled change written to the audit log and flagged as a conflict, so
"NetBox overwrote my PTR" is a question that can be answered rather than
argued about.

NetBox only says when an *object* was last changed, not its name. So a change
is recognised by comparing with the name both sides last agreed on; the times
only decide when both have moved away from it.

The synchronisation only ever touches addresses that fall inside a reverse
zone hosted here and marked for IPAM sync. NetBox is large; the zones we serve
are the part of it we are entitled to have an opinion about.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from contextlib import contextmanager
from datetime import timedelta

from django.conf import settings
from django.db import connection
from django.db.models import Case, F, When
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext as _

from apps.core import audit
from apps.core.exceptions import Conflict, public_error
from apps.core.middleware import acting_as
from apps.ipam.models import AddressSync, PullState
from apps.ipam.netbox import NetBoxUnavailable, get_client
from apps.pdns.client import canonical
from apps.records import service as record_service
from apps.records.reverse import (
    address_from_reverse_name,
    candidate_zone_names,
    locate_ptr,
    reverse_name,
)
from apps.zones.models import ChangeRequest, Zone

logger = logging.getLogger(__name__)

# Every run asks for a little more than the time since the last one: NetBox'
# clock is not ours, and an object may be committed after its timestamp.
PULL_OVERLAP = timedelta(minutes=5)

# How long one run may work on addresses, in seconds. Together well below the
# time after which a worker is killed; what is left waits for the next run.
PULL_SECONDS = 400
PUSH_SECONDS = 300

# Key of the advisory lock that keeps two runs apart. The first part is only
# used here, see zone_write_lock() for the one of the zones.
_RUN_LOCK = (0x4950414D, 1)


class AmbiguousAddress(Conflict):
    """IPAM has the address more than once, and nothing says which one is meant."""


def enabled() -> bool:
    return bool(settings.NETBOX["enabled"] and settings.NETBOX["url"] and settings.NETBOX["token"])


@contextmanager
def only_run():
    """Yield whether this is the only synchronisation run that is going on.

    A session lock of PostgreSQL, which is gone with the connection: a run that
    was killed does not keep the next one out.
    """
    if connection.vendor != "postgresql":
        yield True
        return
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s, %s)", _RUN_LOCK)
        alone = cursor.fetchone()[0]
    try:
        yield alone
    finally:
        if alone:
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_unlock(%s, %s)", _RUN_LOCK)
            except Exception:
                # Closing the connection releases it as well.
                logger.warning("could not release the IPAM run lock", exc_info=True)
                connection.close()


def _open_work(flag: str) -> list[str]:
    """Addresses that still have ``flag`` set, those that failed before last.

    In no particular order beyond that. A run may end before it has seen all of
    them, and the same ones must not be the last every time.
    """
    return list(AddressSync.objects.filter(**{flag: True}).order_by(
        Case(When(last_error="", then=0), default=1), "?").values_list("address", flat=True))


def _find_object(client, address: str) -> dict | None:
    """The IPAM object that holds the name of ``address``, or None.

    Of several it is the one synchronised so far. Any other choice could take a
    name from one VRF and write it into another, a different one each time.
    """
    found = client.find_addresses(address)
    if len(found) < 2:
        return found[0] if found else None
    known = (AddressSync.objects.filter(address=address)
             .values_list("ipam_object_id", flat=True).first())
    for obj in found:
        if known and str(obj["id"]) == known:
            return obj
    raise AmbiguousAddress(
        _("IPAM has %(count)d objects for %(address)s, so neither side is changed until only "
          "one is left.") % {"count": len(found), "address": address})


def _is_unnamed_replacement(state: AddressSync, obj: dict) -> bool:
    """Is this another object than the one synchronised so far, without a name yet?

    Nobody has removed a name from it: it never had one.
    """
    return bool(state.ipam_object_id and str(obj["id"]) != state.ipam_object_id
                and not _ipam_name(obj))


# ─────────────────────────────────────────────────────────────────────────────
# dnsmanager → IPAM
# ─────────────────────────────────────────────────────────────────────────────

def dns_changed(zone, operations: list[dict], user=None) -> None:
    """Pass PTR changes that were just written on to IPAM, in the background.

    They are noted before the task is queued, so they reach IPAM with the next
    run even if the task is never delivered.
    """
    if not enabled():
        return
    from apps.ipam.tasks import push_ptr_changes

    changed_at = timezone.now()
    actor_id = user.pk if user and user.pk else None
    note_operations(operations, actor_id=actor_id, changed_at=changed_at)
    if actor_id == _sync_user().pk:
        return  # there is nothing to send back
    push_ptr_changes.delay(zone.pk, operations, actor_id, changed_at.isoformat())


def note_operations(operations: list[dict], *, actor_id: int | None = None,
                    changed_at=None) -> list[str]:
    """Remember PTR writes for IPAM. Returns the addresses to push."""
    from_ipam = actor_id is not None and actor_id == _sync_user().pk
    names_by_address: dict[str, str] = {}
    for op in operations:
        address = address_from_reverse_name(op.get("name", ""))
        if not address:
            continue
        names = [] if op.get("changetype") == "DELETE" else _enabled_names(op)
        name = names[0] if names else ""
        if from_ipam:
            # IPAM's own change, possibly approved only now. Sending it back
            # could overwrite what was entered there in the meantime.
            AddressSync.objects.filter(address=address).update(
                dns_name=name, ipam_name=F("requested_name"), change_request=None,
                push_pending=False, last_synced_at=timezone.now())
            continue
        names_by_address[address] = name

    # Not one by one: an import of a large reverse zone does this while
    # somebody waits for the page.
    changed_at = changed_at or timezone.now()
    addresses = list(names_by_address)
    for start in range(0, len(addresses), 1000):
        chunk = addresses[start:start + 1000]
        # Already noted, or a task that was overtaken by a later change.
        known = set(AddressSync.objects.filter(address__in=chunk, dns_changed_at__gte=changed_at)
                    .values_list("address", flat=True))
        AddressSync.objects.bulk_create(
            [AddressSync(address=address, dns_name=_plain_name(names_by_address[address]),
                         dns_changed_at=changed_at, push_pending=True,
                         last_change_origin=AddressSync.Origin.DNS)
             for address in chunk if address not in known],
            update_conflicts=True, unique_fields=["address"],
            update_fields=["dns_name", "dns_changed_at", "last_change_origin", "push_pending"],
        )
    return addresses


def note_dns_change(address: str, hostname: str, *, changed_at=None) -> AddressSync:
    """Record that dnsmanager changed a PTR and IPAM has to be told."""
    state, _created = AddressSync.objects.get_or_create(address=address)
    changed_at = changed_at or timezone.now()
    if state.dns_changed_at and state.dns_changed_at >= changed_at:
        # Already noted, or a task that was overtaken by a later change.
        return state
    state.dns_name = _plain_name(hostname)
    state.dns_changed_at = changed_at
    state.last_change_origin = AddressSync.Origin.DNS
    state.push_pending = True
    state.save(update_fields=["dns_name", "dns_changed_at", "last_change_origin", "push_pending"])
    return state


def push_dns_name(address: str, hostname: str, *, create_missing: bool = False) -> dict:
    """Write a PTR's host name into IPAM.

    A missing IP object is reported, not invented: creating one needs a status,
    a tenant and often a VRF that only the IPAM owner can decide, and a
    half-populated object is worse than none.
    """
    if not enabled():
        return {"status": "disabled"}
    return _push(note_dns_change(address, hostname), create_missing=create_missing)


def push_pending(addresses: list[str] | None = None) -> dict:
    """Deliver noted PTR changes: those of ``addresses``, or all that are open.

    What :data:`PUSH_SECONDS` do not suffice for stays noted.
    """
    if not enabled():
        return {"status": "disabled"}
    deadline = time.monotonic() + PUSH_SECONDS
    wanted = None if addresses is None else set(addresses)

    pushed = failed = 0
    for address in _open_work("push_pending"):
        if wanted is not None and address not in wanted:
            continue
        if time.monotonic() >= deadline:
            return {"status": "unfinished", "pushed": pushed, "failed": failed}
        state = AddressSync.objects.filter(address=address, push_pending=True).first()
        if state is None:
            continue  # delivered by somebody else in the meantime
        try:
            zone, _name = locate_ptr(address)
            if zone is None or not zone.ipam_sync_enabled:
                # Switched off or moved away since: no longer ours to tell.
                AddressSync.objects.filter(pk=state.pk).update(push_pending=False)
                continue
            _push(state)
            pushed += 1
        except Exception as exc:
            failed += 1
            _note_error(address, exc)
            if isinstance(exc, NetBoxUnavailable):
                # The others would fail the same way, each after a timeout.
                return {"status": "unavailable", "pushed": pushed, "failed": failed}
    return {"status": "ok", "pushed": pushed, "failed": failed}


def _push(state: AddressSync, *, create_missing: bool = False) -> dict:
    """Bring IPAM to the name noted in ``state``, unless IPAM has a newer one."""
    address, wanted = state.address, state.dns_name
    client = get_client()
    obj = _find_object(client, address)

    if obj is None:
        if not create_missing:
            _finish_push(state, last_error=_("No IP address object in IPAM."))
            return {"status": "missing_in_ipam",
                    "detail": _("%(address)s is not in IPAM — the PTR was set, "
                                "but nothing was updated there.") % {"address": address}}
        obj = client.create_address(_with_mask(address), dns_name=wanted)

    current = _ipam_name(obj)
    if current == wanted:
        _finish_push(state, ipam_name=wanted, object_id=obj["id"])
        return {"status": "unchanged", "object_id": obj["id"]}

    # Before the first synchronisation there is no common name to have moved
    # away from; the name set here is then simply the first one agreed on.
    both_changed = (bool(state.last_synced_at) and current != state.ipam_name
                    and not _is_unnamed_replacement(state, obj))
    if both_changed:
        changed_there = _changed_at(obj)
        if changed_there > state.dns_changed_at:
            AddressSync.objects.filter(pk=state.pk).update(push_pending=False, pull_pending=True)
            return {"status": "ipam_is_newer", "object_id": obj["id"]}

    client.set_dns_name(obj["id"], wanted)
    conflict = _(
        "IPAM had '%(ipam)s', dnsmanager had the newer '%(dns)s'; IPAM was updated."
    ) % {"ipam": current or "(empty)", "dns": wanted or "(empty)"} if both_changed else ""
    _finish_push(state, ipam_name=wanted, object_id=obj["id"], conflict=conflict)
    audit.record("sync", "ipam_address",
                 summary=_("IPAM name for %(address)s set to %(name)s")
                 % {"address": address, "name": wanted or "(empty)"},
                 object_id=address, before={"dns_name": current}, after={"dns_name": wanted},
                 detail=conflict)
    return {"status": "updated", "object_id": obj["id"], "previous": current}


def _finish_push(state: AddressSync, *, ipam_name: str | None = None, object_id="",
                 last_error: str = "", conflict: str = "") -> None:
    fields = {"last_error": last_error}
    if ipam_name is not None:
        fields |= {"ipam_name": ipam_name, "ipam_object_id": str(object_id),
                   "last_synced_at": timezone.now()}
    if conflict:
        fields |= {"conflict": True, "conflict_detail": conflict}
    rows = AddressSync.objects.filter(pk=state.pk)
    rows.update(**fields)
    # Another change may have been noted while IPAM was answering; that one
    # is still to be sent.
    rows.filter(dns_changed_at=state.dns_changed_at).update(push_pending=False)


def push_zone(zone) -> dict:
    """Push every PTR of a reverse zone into IPAM."""
    if not enabled():
        return {"status": "disabled"}

    addresses = []
    for record in record_service.list_records(zone, rtype="PTR"):
        address = address_from_reverse_name(record["name"])
        if address and not record["disabled"]:
            note_dns_change(address, record["content"])
            addresses.append(address)
    return push_pending(addresses)


# ─────────────────────────────────────────────────────────────────────────────
# IPAM → dnsmanager
# ─────────────────────────────────────────────────────────────────────────────

def pull_since():
    """Where the next pull has to start: at the last one that ran to its end."""
    state = PullState.objects.first()
    if state and state.last_complete_at:
        return state.last_complete_at - PULL_OVERLAP
    return timezone.now() - timedelta(seconds=2 * (settings.NETBOX["poll_interval"] or 300))


def pull_changes(*, since=None) -> dict:
    """Apply IPAM-side name changes to the PTR records we host.

    First every address that has changed is noted, which is quick, then they are
    worked through one by one for :data:`PULL_SECONDS`. A run that ends early,
    or is killed, leaves the rest noted for the next one instead of asking
    IPAM for all of them again.
    """
    if not enabled():
        return {"status": "disabled"}

    client = get_client()
    deadline = time.monotonic() + PULL_SECONDS
    counts = {"applied": 0, "queued": 0, "conflict": 0, "failed": 0,
              "skipped": _note_changed(client, since)}
    status = "ok"

    for address in _open_work("pull_pending"):
        if time.monotonic() >= deadline:
            status = "unfinished"
            break
        try:
            outcome = _pull_address(client, address)
        except Exception as exc:
            _note_error(address, exc)
            if isinstance(exc, NetBoxUnavailable):
                raise
            outcome = "failed"
        else:
            # A change made while this ran is newer than the start of the run,
            # so the next one is told about it again.
            AddressSync.objects.filter(address=address).update(pull_pending=False)
        counts[outcome] += 1

    # Addresses that were noted although no synchronised zone has their PTR.
    AddressSync.objects.filter(pull_pending=False, push_pending=False, dns_changed_at=None,
                               last_synced_at=None, change_request=None, ipam_object_id="",
                               dns_name="", conflict=False, last_error="").delete()

    result = {"status": status, "applied": counts["applied"], "skipped": counts["skipped"],
              "queued": counts["queued"], "conflicts": counts["conflict"],
              "failed": counts["failed"]}
    audit.record("sync", "ipam", summary=_("IPAM synchronisation completed") if status == "ok"
                 else _("IPAM synchronisation will go on with the next run"),
                 after=result, detail=str(result))
    return result


def _note_changed(client, since) -> int:
    """Note the addresses changed in IPAM since ``since``; return how many are not ours."""
    started_at = timezone.now()
    hosted = _reverse_zones_here()
    chunk, skipped = set(), 0

    def store() -> None:
        AddressSync.objects.bulk_create(
            [AddressSync(address=address, pull_pending=True) for address in sorted(chunk)],
            update_conflicts=True, unique_fields=["address"], update_fields=["pull_pending"])
        chunk.clear()

    for obj in client.iter_addresses(changed_since=since):
        try:
            address = str(ipaddress.ip_address((obj.get("address") or "").split("/")[0]))
        except ValueError:
            continue
        if not hosted(address):
            skipped += 1
            continue
        chunk.add(address)
        if len(chunk) >= 500:
            store()
    store()

    # Not reached when IPAM fails half-way: the next run then starts where
    # this one did. Nor after a look at the last few minutes only, which says
    # nothing about the time before.
    known = PullState.objects.first()
    if not (known and known.last_complete_at and since and since > known.last_complete_at):
        PullState.objects.update_or_create(pk=1, defaults={"last_complete_at": started_at})
    return skipped


def _reverse_zones_here():
    """A test for "could the PTR of this address be here", without a query per address."""
    if not Zone.objects.filter(ipam_sync_enabled=True).exists():
        return lambda address: False
    # Synchronised or not: a CNAME may lead from one zone to another.
    names = set(Zone.objects.filter(is_reverse=True).values_list("name", flat=True))
    # RFC 2317: the /24 a zone such as "0/26.2.0.192.in-addr.arpa." is a part of.
    split = {parent for label, _dot, parent in (name.partition(".") for name in names)
             if not label.isdigit()}
    return lambda address: (any(name in names for name in candidate_zone_names(address))
                            or reverse_name(address).split(".", 1)[1] in split)


def _pull_address(client, address: str) -> str:
    """Bring the PTR of one address to what IPAM says now; return what was done."""
    zone, name = locate_ptr(address)
    if zone is None or not zone.ipam_sync_enabled:
        return "skipped"
    obj = _find_object(client, address)
    if obj is None:
        return "skipped"
    AddressSync.objects.filter(address=address).update(last_error="")
    with record_service.zone_write_lock(zone):
        return _apply_under_lock(obj, address, zone, name)


def _apply_under_lock(obj: dict, address: str, zone, name: str) -> str:
    ipam_name = _ipam_name(obj)
    ipam_changed_at = _changed_at(obj)
    rrset = record_service.get_rrset(zone, name, "PTR")
    current = _enabled_names(rrset or {})
    current_name = current[0] if current else ""

    state, _created = AddressSync.objects.get_or_create(address=address)
    if _is_unnamed_replacement(state, obj):
        state.ipam_name, state.ipam_object_id = "", str(obj["id"])
        state.save(update_fields=["ipam_name", "ipam_object_id"])
    agreed = state.ipam_name

    if ipam_name in current or not (ipam_name or current):
        _withdraw_open_request(state)
        _mark_synced(state, dns_name=ipam_name, ipam_name=ipam_name, object_id=obj.get("id"))
        return "skipped"

    if ipam_name == agreed:
        # The object changed, its name did not. If the names differ, it is
        # ours that moved — or nobody's, when IPAM never had one.
        undelivered = state.dns_changed_at and (
            state.last_synced_at is None or state.last_synced_at < state.dns_changed_at)
        if undelivered or (ipam_name and current_name):
            if not undelivered:
                note_dns_change(address, current_name)
            AddressSync.objects.filter(pk=state.pk).update(push_pending=True)
            return "skipped"
        if not ipam_name:
            AddressSync.objects.filter(pk=state.pk).update(dns_name=current_name)
            return "skipped"

    if state.dns_changed_at and state.dns_changed_at > ipam_changed_at:
        # Ours is the newer fact. Pushing it records the conflict.
        AddressSync.objects.filter(pk=state.pk).update(push_pending=True)
        return "conflict"

    if not ipam_name and agreed not in current:
        # The name that was removed in IPAM is not the one in the PTR, so its
        # removal says nothing about the PTR.
        _mark_synced(state, dns_name=current_name, ipam_name="", object_id=obj.get("id"),
                     conflict=_("IPAM removed '%(ipam)s', but the PTR is '%(dns)s'. "
                                "It was left alone.") % {"ipam": agreed, "dns": current_name})
        return "conflict"

    if _already_requested(state, ipam_name):
        return "skipped"

    AddressSync.objects.filter(pk=state.pk).update(requested_name=ipam_name)
    result = _write_ptr(zone, name, rrset, replace=agreed if agreed in current else None,
                        hostname=ipam_name)
    if not result.get("applied", True):
        # DNS still has the old name. What IPAM has is noted once the change
        # is live, or the next run would take the two for agreed.
        AddressSync.objects.filter(pk=state.pk).update(
            change_request=result["change_request_id"], ipam_changed_at=ipam_changed_at,
            ipam_object_id=str(obj["id"]), last_error="")
        return "queued"

    conflict = ""
    if current_name and ipam_name and current_name != agreed:
        conflict = _("dnsmanager had '%(dns)s', IPAM's newer '%(ipam)s' won.") % {
            "dns": current_name, "ipam": ipam_name}
    _mark_synced(state, dns_name=ipam_name, ipam_name=ipam_name, object_id=obj.get("id"),
                 origin=AddressSync.Origin.IPAM, ipam_changed_at=ipam_changed_at,
                 conflict=conflict)
    audit.record("sync", "record",
                 summary=_("PTR for %(address)s set to %(name)s from IPAM")
                 % {"address": address, "name": ipam_name or "(removed)"},
                 zone=zone.name, object_id=address, detail=conflict,
                 before={"ptr": current_name}, after={"ptr": ipam_name})
    return "conflict" if conflict else "applied"


def _already_requested(state: AddressSync, ipam_name: str) -> bool:
    """Was this name already put up for approval — and not just overtaken?

    A request that was rejected is not made again; the next name entered in
    IPAM is a new question. An open request for an older name is withdrawn.
    """
    request = state.change_request
    if request is None:
        return False
    State = ChangeRequest.State
    same = state.requested_name == ipam_name
    if same and request.state in (State.PENDING, State.APPROVED):
        return True
    if same and request.state in (State.REJECTED, State.WITHDRAWN):
        detail = _("IPAM has '%(ipam)s'; changing the PTR to it was not approved.") % {
            "ipam": ipam_name or "(empty)"}
        if state.conflict_detail != detail:
            AddressSync.objects.filter(pk=state.pk).update(conflict=True, conflict_detail=detail)
        return True
    _withdraw_open_request(state)
    return False


def _withdraw_open_request(state: AddressSync) -> None:
    if state.change_request and state.change_request.is_open:
        user = _sync_user()
        with acting_as(user, source="task"):
            record_service.withdraw_change(user, state.change_request)


def _write_ptr(zone, name: str, rrset: dict | None, *, replace: str | None,
               hostname: str) -> dict:
    """Write a name from IPAM into the PTR set, subject to four-eyes approval.

    The zone's *Synchronise with IPAM* setting is what allows this, not the
    rights of an account: the one the change is attributed to is disabled and
    has none. With ``replace`` only that name is exchanged and other PTRs of
    the address stay; an empty ``hostname`` removes it.
    """
    content = record_service.build_content("PTR", content=canonical(hostname)) if hostname else ""
    old = [{"content": r["content"], "disabled": bool(r.get("disabled"))}
           for r in (rrset or {}).get("records", [])]
    if replace is None:
        records = [{"content": content, "disabled": False}] if content else []
    else:
        kept = [r for r in old if _plain_name(r["content"]) not in (replace, hostname.rstrip("."))]
        records = ([{"content": content, "disabled": False}] if content else []) + kept

    operation = {"name": name, "type": "PTR", "changetype": "DELETE"}
    if records:
        operation |= {"changetype": "REPLACE", "records": records,
                      "ttl": int((rrset or {}).get("ttl") or 3600)}
    user = _sync_user()
    with acting_as(user, source="task"):
        return record_service._submit(
            user, zone, [operation], before=[rrset] if rrset else [], zone_name=zone.name,
            summary=_("PTR %(name)s → %(host)s from IPAM")
            % {"name": name.rstrip("."), "host": hostname or "(removed)"},
        )


def _sync_user():
    """The account IPAM-driven changes are attributed to.

    Disabled and without any rights, so it can do nothing by itself and a
    change never looks as if a real person made it.
    """
    from apps.accounts.models import User

    user, created = User.objects.get_or_create(
        username="ipam-sync",
        defaults={"display_name": "IPAM synchronisation", "is_active": False},
    )
    if created:
        user.set_unusable_password()
        user.save(update_fields=["password"])
    elif user.is_dns_admin and not user.is_active:
        user.is_dns_admin = False
        user.save(update_fields=["is_dns_admin"])
    return user


def acknowledge_conflict(state: AddressSync) -> None:
    """Clear a conflict because somebody has seen it."""
    AddressSync.objects.filter(pk=state.pk).update(conflict=False, conflict_detail="")


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _mark_synced(state: AddressSync, *, dns_name: str, ipam_name: str, object_id=None,
                 origin: str | None = None, ipam_changed_at=None, conflict: str = "") -> None:
    fields = {"dns_name": dns_name, "ipam_name": ipam_name, "last_synced_at": timezone.now(),
              "last_error": "", "change_request": None, "push_pending": False}
    if object_id:
        fields["ipam_object_id"] = str(object_id)
    if origin:
        fields["last_change_origin"] = origin
    if ipam_changed_at:
        fields["ipam_changed_at"] = ipam_changed_at
    if conflict:
        # Never cleared here: only somebody who has read it can do that.
        fields |= {"conflict": True, "conflict_detail": conflict}
    AddressSync.objects.filter(pk=state.pk).update(**fields)


def _note_error(address: str, exc: Exception) -> None:
    AddressSync.objects.filter(address=address).update(
        last_error=public_error(exc, f"IPAM synchronisation of {address}"))


def _plain_name(content: str) -> str:
    return content.strip().rstrip(".").lower()


def _enabled_names(rrset: dict) -> list[str]:
    return [_plain_name(r["content"]) for r in rrset.get("records") or []
            if not r.get("disabled")]


def _ipam_name(obj: dict) -> str:
    return _plain_name(obj.get("dns_name") or "")


def _changed_at(obj: dict):
    return parse_datetime(obj.get("last_updated") or "") or timezone.now()


def _with_mask(address: str) -> str:
    ip = ipaddress.ip_address(address)
    return f"{ip}/32" if ip.version == 4 else f"{ip}/128"
