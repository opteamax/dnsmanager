"""The PTR editor's own logic.

A PTR is never just a PTR: it is one half of a pair, and the half that
receiving mail servers actually check is the forward record. So setting a PTR
here also makes sure the matching A/AAAA exists —

* forward zone hosted here → the record is created (or left alone if correct);
* forward zone elsewhere    → the name is resolved, and if it does not already
  point back at this address the change is refused with an explanation, rather
  than leaving behind a mismatched pair that fails every SPF-adjacent check.

IPAM follows by itself: every PTR written to a zone with IPAM synchronisation
is passed on in the background, whichever way it was changed.
"""

from __future__ import annotations

import ipaddress

from django.utils.translation import gettext as _

from apps.core import audit
from apps.core.exceptions import (
    Conflict,
    DnsManagerError,
    NotFound,
    ValidationFailed,
    public_error,
)
from apps.pdns.client import canonical
from apps.records import service as record_service
from apps.records.fields import refuse_unstorable
from apps.records.reverse import forward_zone_for, is_delegated, locate_ptr
from apps.zones.models import AccessLevel, ChangeRequest
from apps.zones.permissions import has_level, require

DEFAULT_PTR_TTL = 3600


def resolve_forward(hostname: str, address: str) -> bool:
    """Does ``hostname`` already resolve to ``address`` in the public DNS?"""
    import dns.resolver

    ip = ipaddress.ip_address(address)
    rtype = "A" if ip.version == 4 else "AAAA"
    try:
        answers = dns.resolver.resolve(hostname.rstrip("."), rtype, lifetime=5)
    except Exception:
        return False
    return any(str(rdata) == str(ip) for rdata in answers)


def set_ptr(user, address: str, hostname: str, *, ttl: int | None = DEFAULT_PTR_TTL,
            replace: bool = True, create_forward: bool = True, force: bool = False,
            sync_ipam: bool = True) -> dict:
    """Point ``address`` at ``hostname``, keeping the forward record honest.

    ``replace`` means "afterwards the address has exactly this one PTR".
    Without it an address that already has another PTR is refused.

    ``ttl`` of None means the caller named none: an existing rrset keeps its
    TTL, and only a new one gets the default. An explicit TTL that differs
    from the stored one is a change in its own right.

    ``sync_ipam`` only says whether the answer reports on IPAM. Whether IPAM
    follows is the zone's own setting.

    A refusal is recorded in the audit log as well as raised. A change that was
    rejected leaves nothing behind otherwise — the operator sees one flash
    message and, if they remember it differently ten minutes later, there is
    no way to find out what actually happened.
    """
    # Not even the refusal of such a value could be recorded.
    refuse_unstorable(address, hostname)
    try:
        return _set_ptr(user, address, hostname, ttl=ttl, replace=replace,
                        create_forward=create_forward, force=force, sync_ipam=sync_ipam)
    except DnsManagerError as exc:
        audit.record("error", "record",
                     summary=_("PTR for %(address)s → %(host)s refused")
                     % {"address": address, "host": hostname},
                     object_id=address[:255], success=False,
                     detail=public_error(exc, f"PTR for {address[:64]!r}"))
        raise


def _set_ptr(user, address: str, hostname: str, *, ttl: int | None, replace: bool,
             create_forward: bool, force: bool, sync_ipam: bool) -> dict:
    ip = _parse_address(address)
    # Checked before anything is written: the forward record comes first.
    hostname = canonical(record_service.build_content("PTR", content=canonical(hostname)))
    zone, name = _locate(user, ip)
    if zone is None:
        raise NotFound(
            _("No reverse zone here covers %(address)s. Create the zone, or ask "
              "whoever holds the delegation.") % {"address": ip}
        )
    require(user, zone, AccessLevel.EDIT)

    with record_service.zone_write_lock(zone):
        existing = record_service.get_rrset(zone, name, "PTR")
        existing_contents = [r["content"] for r in (existing or {}).get("records", [])]
        switched_off = any(r["content"] == hostname and r.get("disabled")
                           for r in (existing or {}).get("records", []))
        current_ttl = (existing or {}).get("ttl")
        # An omitted TTL is not a request to reset it: compare only what was asked.
        ttl_matches = ttl is None or current_ttl is None or int(current_ttl) == int(ttl)

        if replace or not existing_contents or existing_contents == [hostname]:
            wanted = [hostname]
        else:
            raise Conflict(
                _("%(address)s already points at %(current)s. Enable 'replace' to change it.")
                % {"address": ip, "current": ", ".join(existing_contents)}
            )

        # Nothing to write? A write would still bump the serial and make every
        # secondary transfer the zone — for clients that re-send the same PTR
        # on every run, that is a transfer storm for no change at all.
        unchanged = wanted == existing_contents and ttl_matches and not switched_off
        change = {
            "name": name, "rtype": "PTR", "contents": wanted, "enable": hostname,
            "ttl": next(t for t in (ttl, current_ttl, DEFAULT_PTR_TTL) if t is not None),
        }
        if not unchanged:
            record_service.check_rrset(user, zone, **change)

        # Only now: a refused PTR must not leave a forward record behind.
        forward_result = _ensure_forward(user, str(ip), hostname, create_forward=create_forward,
                                         force=force,
                                         ttl=DEFAULT_PTR_TTL if ttl is None else ttl)

        if unchanged:
            result = {"applied": True, "unchanged": True}
        else:
            # One rrset write, whatever has to go: one serial bump, one NOTIFY.
            result = record_service.set_rrset(user, zone, **change)
        result["name"] = name

    # Which zone it landed in is part of the answer, not a detail: the PTR for
    # an address goes into the most specific reverse zone that covers it, which
    # is not always the one the operator was looking at.
    result["zone"] = zone.name
    result["zone_id"] = zone.pk
    result["zone_display"] = zone.display_name
    result["forward"] = forward_result
    if sync_ipam:
        _report_ipam(zone, result)
    return result


def delete_ptr(user, address: str, *, sync_ipam: bool = True) -> dict:
    """Remove the PTR for an address. Absent is already the desired state."""
    zone, name = _locate(user, _parse_address(address))
    if zone is None:
        return {"applied": True, "deleted": False}
    require(user, zone, AccessLevel.EDIT)

    existing = record_service.get_rrset(zone, name, "PTR")
    if not existing:
        return {"applied": True, "deleted": False}

    # The whole set in one write: a record-by-record delete cost one serial
    # bump, one NOTIFY and one zone transfer per stale name.
    result = record_service.delete_rrset(user, zone, name=name, rtype="PTR")
    # Queued for approval is not deleted yet.
    result.update({"deleted": bool(result.get("applied", True)), "zone": zone.name,
                   "name": name})
    if sync_ipam:
        _report_ipam(zone, result)
    return result


def _locate(user, ip) -> tuple:
    """:func:`locate_ptr` for ``user``: a zone they may not see is not here for them."""
    zone, name = locate_ptr(str(ip))
    if zone is None or not has_level(user, zone, AccessLevel.READ):
        return None, ""
    return zone, name


def _parse_address(address: str):
    try:
        if "%" in address:  # a zone index, which only one machine understands
            raise ValueError
        return ipaddress.ip_address(address.strip())
    except ValueError:
        raise ValidationFailed(
            _("'%(value)s' is not a valid IP address.") % {"value": address}
        ) from None


def _ensure_forward(user, address: str, hostname: str, *, create_forward: bool,
                    force: bool, ttl: int) -> dict:
    """Make sure the forward record matching this PTR exists.

    Returns what happened so the UI can say "A record created" rather than
    leaving the operator to check by hand.
    """
    ip = ipaddress.ip_address(address)
    rtype = "A" if ip.version == 4 else "AAAA"
    forward_zone = forward_zone_for(hostname)
    if forward_zone is not None and not has_level(user, forward_zone, AccessLevel.READ):
        # Treated as hosted elsewhere, down to the wording.
        forward_zone = None

    if forward_zone is None or is_delegated(forward_zone, hostname):
        # Not ours: we can look, but we cannot fix.
        if force:
            return {"status": "skipped", "reason": _("Forward check overridden.")}
        if resolve_forward(hostname, address):
            return {"status": "external_ok",
                    "detail": _("%(host)s already resolves to %(address)s.")
                    % {"host": hostname.rstrip('.'), "address": address}}
        raise ValidationFailed(
            _("%(host)s is not hosted here and does not resolve to %(address)s. "
              "Create the %(type)s record in that zone first, then set the PTR.")
            % {"host": hostname.rstrip("."), "address": address, "type": rtype}
        )

    if not has_level(user, forward_zone, AccessLevel.EDIT):
        if resolve_forward(hostname, address):
            return {"status": "external_ok",
                    "detail": _("Forward record already exists.")}
        raise ValidationFailed(
            _("%(host)s has no %(type)s record for %(address)s, and you may not "
              "edit zone %(zone)s. Ask its owner to add the record first.")
            % {"host": hostname.rstrip("."), "type": rtype, "address": address,
               "zone": forward_zone.display_name}
        )

    existing = record_service.get_rrset(forward_zone, hostname, rtype)
    if _holds_address((existing or {}).get("records", []), ip):
        return {"status": "exists", "zone": forward_zone.name, "type": rtype}

    scripted = _scripted_answers(forward_zone, hostname, rtype)
    if scripted is not None:
        # Which clients may learn this address is a decision the PTR says
        # nothing about. Adding it to the default answer would show an
        # internal address to everybody.
        if _holds_address([{"content": a} for a in scripted], ip):
            return {"status": "exists", "zone": forward_zone.name, "type": rtype}
        if force:
            return {"status": "skipped", "reason": _("Forward check overridden.")}
        raise ValidationFailed(
            _("%(host)s answers different networks differently, and none of its %(type)s "
              "answers is %(address)s. Add the address for the right networks on the "
              "split-horizon page first, then set the PTR.")
            % {"host": hostname.rstrip("."), "address": address, "type": rtype}
        )

    if not create_forward:
        raise ValidationFailed(
            _("%(host)s has no %(type)s record for %(address)s.")
            % {"host": hostname.rstrip("."), "type": rtype, "address": address}
        )

    request_id = _queued_forward(forward_zone, hostname, rtype, ip)
    if request_id is None:
        # The TTL asked for is the PTR's; addresses already there keep theirs.
        result = record_service.add_record(user, forward_zone, name=hostname, rtype=rtype,
                                           ttl=None if existing else ttl,
                                           values={"address": address})
        if result.get("applied", True):
            return {"status": "created", "zone": forward_zone.name, "type": rtype,
                    "detail": _("%(type)s record created in %(zone)s.")
                    % {"type": rtype, "zone": forward_zone.display_name}}
        request_id = result.get("change_request_id")
    return {"status": "queued", "zone": forward_zone.name, "type": rtype,
            "change_request_id": request_id,
            "detail": _("The %(type)s record in %(zone)s waits for approval. Until it is "
                        "approved, %(host)s does not resolve to %(address)s.")
            % {"type": rtype, "zone": forward_zone.display_name,
               "host": hostname.rstrip("."), "address": address}}


def _holds_address(records: list[dict], ip) -> bool:
    """Do these address records contain ``ip``, however it is spelled?"""
    for record in records:
        try:
            if ipaddress.ip_address(record["content"]) == ip and not record.get("disabled"):
                return True
        except ValueError:
            continue
    return False


def _scripted_answers(zone, hostname: str, rtype: str) -> list[str] | None:
    """The answers of every rule of a split name, or None for an ordinary one.

    A LUA record somebody wrote by hand cannot be read; it counts as one
    without known answers.
    """
    from apps.records import split_horizon

    answers = None
    for record in (record_service.get_rrset(zone, hostname, "LUA") or {}).get("records", []):
        if record.get("disabled") or record["content"].split(None, 1)[0].upper() != rtype:
            continue
        parsed = split_horizon.parse(record["content"])
        answers = (answers or []) + [a for rule in (parsed[1] if parsed else [])
                                     for a in rule.answers]
    return answers


def _queued_forward(zone, hostname: str, rtype: str, ip) -> int | None:
    """An open change request that already adds this forward record."""
    for request in zone.change_requests.filter(state=ChangeRequest.State.PENDING):
        for op in request.operations:
            if (op.get("name") == hostname and op.get("type") == rtype
                    and _holds_address(op.get("records") or [], ip)):
                return request.pk
    return None


def _report_ipam(zone, result: dict) -> None:
    """Say whether IPAM will follow. It does so in the background, once the change is live."""
    from django.conf import settings

    if not settings.NETBOX["enabled"] or not zone.ipam_sync_enabled:
        result["ipam"] = {"status": "disabled"}
    elif result.get("applied", True):
        result["ipam"] = {"status": "unchanged" if result.get("unchanged") else "queued"}


def list_ptr_records(user, zone) -> list[dict]:
    """PTR records of a reverse zone, presented as address → host name."""
    require(user, zone, AccessLevel.READ)
    rows = []
    for record in record_service.list_records(zone, rtype="PTR"):
        from apps.records.reverse import address_from_reverse_name

        rows.append({
            **record,
            "address": address_from_reverse_name(record["name"]) or record["name"],
            "hostname": record["content"],
        })
    rows.sort(key=lambda r: _address_sort_key(r["address"]))
    return rows


def _address_sort_key(value: str):
    try:
        ip = ipaddress.ip_address(value)
        return (0, ip.version, int(ip))
    except ValueError:
        return (1, 0, 0)
