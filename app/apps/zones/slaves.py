"""Getting a zone onto the secondaries.

A hidden primary serves nothing to the public: the zone only exists as far as
the world is concerned once a secondary has it. How it gets there differs per
secondary, and that difference is what :class:`~apps.zones.models.Nameserver`
records:

* **autoprimary** — our NOTIFY is enough; the secondary creates the zone,
* **PowerDNS API** — we create it there, as a slave pointing back at us,
* **manual** — a person has to, and saying so is more useful than silence.

Everything here is best-effort per secondary and never fails the zone: a
secondary that is unreachable at 09:00 must not stop a zone from existing, and
the state it left behind is what the interface shows.
"""

from __future__ import annotations

import ipaddress
import logging
from urllib.parse import urlsplit

from django.utils import timezone
from django.utils.translation import gettext as _

from apps.core import audit
from apps.core.exceptions import Conflict, NotFound, ValidationFailed, public_error
from apps.pdns.client import PowerDNSClient, canonical, get_client
from apps.zones.models import Nameserver, SlaveZoneState, Zone

logger = logging.getLogger(__name__)

# A secondary that does not answer quickly is a secondary we report on, not one
# we wait for.
SLAVE_TIMEOUT = 10


def _client_for(nameserver: Nameserver) -> PowerDNSClient:
    if not nameserver.api_url or not nameserver.api_key:
        raise ValidationFailed(
            _("%(host)s is set to be provisioned through its API, but has no API URL "
              "or key.") % {"host": nameserver}
        )
    return PowerDNSClient(
        api_url=nameserver.api_url,
        api_key=nameserver.api_key,
        server_id=nameserver.api_server_id or "localhost",
        timeout=SLAVE_TIMEOUT,
        verify=nameserver.api_verify_tls,
    )


def _state_for(zone: Zone, nameserver: Nameserver) -> SlaveZoneState:
    state, _created = SlaveZoneState.objects.get_or_create(zone=zone, nameserver=nameserver)
    return state


def _same_server(one: Nameserver, other: Nameserver) -> bool:
    """Do two rows, from different sets, describe one machine?"""
    if canonical(one.hostname) == canonical(other.hostname):
        return True
    if one.address and one.address == other.address:
        return True
    return bool(one.api_url and one.api_url.rstrip("/") == other.api_url.rstrip("/")
                and one.api_server_id == other.api_server_id)


def _endpoint(server: Nameserver) -> tuple | None:
    """Where the API requests for this server go, in one spelling."""
    if not server.is_api_managed:
        return None
    server_id = server.api_server_id or "localhost"
    try:
        url = urlsplit(server.api_url.strip())
        port = url.port or {"http": 80, "https": 443}.get(url.scheme)
        return url.hostname, port, url.scheme, url.path.rstrip("/"), server_id
    except ValueError:  # no valid port: compared as it is written
        return server.api_url, server_id


def _same_endpoint(one: Nameserver, other: Nameserver) -> bool:
    return _endpoint(one) is not None and _endpoint(one) == _endpoint(other)


def _same_machine(old: Nameserver, new: Nameserver) -> bool:
    """Is the server a row had still the one that ``new`` describes?

    Stricter than :func:`_same_server`: a replacement often gets the name of the
    old server. What is asked here is whether the zones are still on it. Asking
    the server would not tell: every secondary of a set has the same zones.
    """
    if _same_endpoint(old, new):
        return True
    if old.address and new.address:
        return _addresses([old.address]) == _addresses([new.address])
    if old.is_api_managed and new.is_api_managed:
        return _endpoint(old)[0] == _endpoint(new)[0]
    return canonical(old.hostname) == canonical(new.hostname)


def leaving(before: list[Nameserver], after: list[Nameserver]) -> list[Nameserver]:
    """The servers of ``before`` whose row is gone, or describes another machine."""
    now = {server.pk: server for server in after}

    def stays(old: Nameserver) -> bool:
        new = now.get(old.pk)
        if new is None:
            return False
        if any(_same_endpoint(other, new) for other in before if other.pk != old.pk):
            # The way to a server that had a row of its own.
            return _same_endpoint(old, new)
        return _same_machine(old, new)

    return [server for server in before if not stays(server)]


def _addresses(values) -> set[str]:
    """Primary addresses in one spelling, without the default port."""
    found = set()
    for value in values or []:
        host = str(value).strip().lower()
        if host.startswith("[") or host.count(":") == 1:
            host = host.removesuffix(":53").strip("[]")
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            pass  # with another port: compared as it is written
        if host:
            found.add(host)
    return found


def _is_secondary(remote: dict) -> bool:
    return (remote.get("kind") or "").lower() in ("slave", "secondary")


def _is_ours(remote: dict, nameserver: Nameserver) -> bool:
    """Is a zone found on a secondary a copy of ours?"""
    masters = _addresses(remote.get("masters"))
    return (_is_secondary(remote) and bool(masters)
            and masters <= _addresses(nameserver.nameserver_set.master_addresses))


def _leftover_states(zone: Zone):
    """Secondaries that were given the zone by a set it no longer uses."""
    return (zone.slave_states.exclude(nameserver__nameserver_set_id=zone.nameserver_set_id)
            .select_related("nameserver"))


def remember_secondaries(zone: Zone) -> None:
    """Record every secondary of the zone's set before the zone leaves that set.

    The rows are what later says where the zone still has to be removed.
    """
    if zone.nameserver_set is not None:
        for nameserver in zone.nameserver_set.servers.all():
            _state_for(zone, nameserver)


def _retire_leftovers(zone: Zone) -> list[dict]:
    """Take the zone off secondaries that are no longer in its set.

    Not while the zone's own NS records still name them: resolvers are being
    sent there, and an old answer is better than none. They are removed the
    next time the secondaries are prepared after the NS records have changed.
    """
    leftovers = list(_leftover_states(zone))
    if not leftovers:
        return []

    current = list(zone.nameserver_set.servers.all()) if zone.nameserver_set else []
    try:
        rrsets = get_client().get_zone(zone.name).get("rrsets", [])
        published = {canonical(record["content"]) for rrset in rrsets
                     if rrset["type"] == "NS" and rrset["name"] == zone.name
                     for record in rrset["records"]}
    except Exception:
        logger.warning("could not read the NS records of %s", zone.name, exc_info=True)
        published = None

    results = []
    for state in leftovers:
        nameserver = state.nameserver
        if any(_same_server(nameserver, server) for server in current):
            state.delete()
            continue

        if published is None or nameserver.hostname in published:
            outcome = "leftover"
            state.message = _(
                "No longer in this zone's set, but its NS records may still send clients "
                "here, so the zone is kept. Once the NS records and the delegation have "
                "changed, prepare the secondaries again to have it removed."
            )
        else:
            outcome, state.message = _remove_from(zone, nameserver, placed=state.placed)
        if outcome in ("removed", "foreign"):
            state.delete()
        else:
            state.state = SlaveZoneState.State.LEFTOVER
            state.save()
        results.append({"nameserver": str(nameserver), "state": outcome,
                        "message": state.message})
    return results


def _remove_from(zone: Zone, nameserver: Nameserver, *, placed: bool) -> tuple[str, str]:
    """Delete the zone on one secondary, or say who has to.

    Only a copy of ours. A server may hold the same zone for another primary —
    during a migration it still answers the public from there — and being in our
    set does not make that copy ours to delete.
    """
    if not nameserver.is_api_managed:
        return "manual", _("Remove the zone on %(host)s by hand.") % {"host": nameserver}
    try:
        client = _client_for(nameserver)
        if not placed and not _is_ours(client.get_zone(zone.name, with_records=False),
                                       nameserver):
            return "foreign", (
                _("%(host)s has the zone from somewhere else, so it was left there.")
                % {"host": nameserver})
        client.delete_zone(zone.name)
    except NotFound:
        pass  # not there is what was wanted
    except Exception as exc:
        logger.warning("removing %s from %s failed: %s", zone.name, nameserver, exc)
        return "failed", (
            _("Could not be removed: %(error)s")
            % {"error": public_error(exc, f"removing {zone.name} from {nameserver}")})[:500]
    return "removed", ""


def provision_zone(zone: Zone, *, actor=None) -> list[dict]:
    """Make sure every secondary of the zone's set knows about the zone."""
    nameserver_set = zone.nameserver_set
    if nameserver_set is None:
        return []

    masters = [m for m in (nameserver_set.master_addresses or []) if str(m).strip()]
    results = []

    for nameserver in nameserver_set.servers.all():
        state = _state_for(zone, nameserver)
        try:
            result = _provision_one(zone, nameserver, masters, state)
        except Exception as exc:
            logger.warning("provisioning %s on %s failed: %s", zone.name, nameserver, exc)
            state.state = SlaveZoneState.State.FAILED
            state.message = public_error(exc, f"provisioning {zone.name} on {nameserver}")[:500]
            state.save()
            result = {"nameserver": str(nameserver), "state": state.state,
                      "message": state.message}
        results.append(result)

    results += _retire_leftovers(zone)

    # Notify AFTER provisioning, not before. PowerDNS sends its own NOTIFY the
    # moment a zone is created here — which is before any of this ran, so a
    # secondary that has just been given the zone was never told about it and
    # would sit idle until its refresh timer expired. Measured: both test
    # secondaries held an empty zone until this NOTIFY arrived.
    if any(r["state"] in (SlaveZoneState.State.CREATED, SlaveZoneState.State.NOTIFIED)
           for r in results):
        try:
            get_client().notify(zone.name)
            logger.info("NOTIFY sent for %s after provisioning", zone.name)
        except Exception:
            logger.warning("could not send NOTIFY for %s", zone.name, exc_info=True)

    if results:
        audit.record("update", "zone_secondaries",
                     summary=_("Secondaries prepared for %(zone)s")
                     % {"zone": zone.display_name},
                     object_id=zone.pk, zone=zone.name, after={"results": results},
                     actor=actor,
                     success=all(r["state"] != SlaveZoneState.State.FAILED for r in results))
    return results


def _provision_one(zone: Zone, nameserver: Nameserver, masters: list[str],
                   state: SlaveZoneState) -> dict:
    if nameserver.creates_zones_itself:
        # Nothing to send: PowerDNS delivers the NOTIFY, and an autoprimary
        # creates the zone from it. Whether it worked is answered by a check,
        # not by us assuming.
        state.state = SlaveZoneState.State.NOTIFIED
        state.message = _("Waiting for the secondary to create it from our NOTIFY.")

    elif nameserver.is_api_managed:
        if not masters:
            raise ValidationFailed(
                _("This set has no primary addresses, so a secondary created through "
                  "the API would have nothing to transfer from. Add them to the set.")
            )
        client = _client_for(nameserver)
        try:
            client.create_zone(zone.name, kind="Slave", masters=masters, nameservers=[])
            state.message = _("Created through the API, transferring from %(masters)s.") % {
                "masters": ", ".join(masters)
            }
            state.placed = True
        except Exception as exc:
            # Already there is success, as long as it follows this primary:
            # re-running provisioning has to be safe.
            if not (isinstance(exc, Conflict) or "already exists" in str(exc).lower()):
                raise
            state.message = _follow_us(client, zone, nameserver, masters, state)
            state.placed = True
        state.state = SlaveZoneState.State.CREATED

    elif state.placed:
        state.state = SlaveZoneState.State.MANUAL
        state.message = _("%(host)s was given this zone through its API, which is no longer used. "
                          "Changes there have to be made by hand.") % {"host": nameserver}

    else:
        state.state = SlaveZoneState.State.MANUAL
        state.message = _("Add this zone on %(host)s by hand, as a slave of %(masters)s.") % {
            "host": nameserver, "masters": ", ".join(masters) or _("this server")
        }

    state.save()
    return {"nameserver": str(nameserver), "state": state.state, "message": state.message}


def _follow_us(client: PowerDNSClient, zone: Zone, nameserver: Nameserver,
               masters: list[str], state: SlaveZoneState) -> str:
    """Point the zone a secondary already has at this primary; return what was done."""
    remote = client.get_zone(zone.name, with_records=False)
    if not _is_secondary(remote):
        # Only now: no answer says nothing about whose copy it is.
        state.placed = False
        raise Conflict(
            _("%(host)s has this zone as %(kind)s, with content of its own. Delete it there "
              "or make it a secondary zone, then prepare the secondaries again.")
            % {"host": nameserver, "kind": remote.get("kind") or "?"}
        )
    if _addresses(remote.get("masters")) == _addresses(masters):
        return _("Already present on the secondary.")
    client.update_zone(zone.name, masters=masters)
    return _("Already present on the secondary, and now transferring from %(masters)s.") % {
        "masters": ", ".join(masters)
    }


def deprovision_zone(zone: Zone, *, actor=None) -> list[dict]:
    """Remove a deleted zone from the secondaries we can reach.

    Only copies of ours on API-managed ones: an autoprimary keeps the zone until somebody
    removes it there, and a manual secondary was never ours to change. Both are
    reported so the deletion does not look complete when it is not. Secondaries
    of an earlier set that still have the zone are included.
    """
    nameservers = list(zone.nameserver_set.servers.all()) if zone.nameserver_set else []
    placed = set(zone.slave_states.filter(placed=True).values_list("nameserver_id", flat=True))
    for state in _leftover_states(zone):
        if not any(_same_server(state.nameserver, known) for known in nameservers):
            nameservers.append(state.nameserver)
    if not nameservers:
        return []

    results = []
    for nameserver in nameservers:
        outcome, message = _remove_from(zone, nameserver, placed=nameserver.pk in placed)
        results.append({"nameserver": str(nameserver), "state": outcome, "message": message})

    audit.record("delete", "zone_secondaries",
                 summary=_("Secondaries told about the removal of %(zone)s")
                 % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name, after={"results": results}, actor=actor)
    return results


def remove_placed(states: list[SlaveZoneState], deleted: dict[str, list[str]],
                  ) -> tuple[list[SlaveZoneState], list[SlaveZoneState]]:
    """Delete the zones :func:`placed_on` has found.

    The names of those deleted are added to ``deleted``, by server, one at a time:
    they are gone, whatever happens next. Returns the states of the zones that were
    left because the copy there is not ours, and of those nobody could ask about.
    Stops at the first zone known to be there that cannot be deleted.
    """
    foreign: list[SlaveZoneState] = []
    unasked: list[SlaveZoneState] = []
    silent = set()
    for state in states:
        host = str(state.nameserver)
        # A server that was never reached must not hold on to its place, nor make
        # us wait for it once per zone.
        doubtful = _knowledge(state) == MAYBE
        if doubtful and host in silent:
            unasked.append(state)
            continue
        outcome, message = _remove_from(state.zone, state.nameserver, placed=state.placed)
        if outcome == "failed" and doubtful:
            silent.add(host)
            unasked.append(state)
        elif outcome == "failed":
            raise Conflict(
                _("%(host)s keeps its place in the set, because %(zone)s could not be deleted "
                  "there. %(message)s Zones deleted there before that: %(count)d. Prepare the "
                  "secondaries in those zones to have them created again.")
                % {"host": host, "zone": state.zone.display_name,
                   "message": message, "count": len(deleted.get(host, []))})
        elif outcome == "removed":
            deleted.setdefault(host, []).append(state.zone.name)
        else:
            foreign.append(state)
    return foreign, unasked


# What a state says about the zone being on the server.
NOTHING, MAYBE, SEEN, PLACED = range(4)


def _knowledge(state: SlaveZoneState) -> int:
    """How much a state says about the zone being on the server.

    ``PLACED``: we put it there. ``SEEN``: a copy was seen there. ``MAYBE``:
    something failed, which may have been only the answer to a creation that was
    carried out. The last two are enough on a server with an API, where it can be
    looked at more closely.
    """
    State = SlaveZoneState.State
    if state.placed:
        return PLACED
    if state.state == State.FAILED:
        return MAYBE if state.serial is None else SEEN
    return SEEN if state.state in (State.CREATED, State.CONFIRMED, State.LEFTOVER) else NOTHING


def only_maybe(states: list[SlaveZoneState]) -> bool:
    """Is there no zone among these that is known to be on its server?"""
    return all(_knowledge(state) == MAYBE for state in states)


def placed_on(servers: list[Nameserver], before: list[Nameserver] = (),
              after: list[Nameserver] = ()) -> list[SlaveZoneState]:
    """The zones that would be left behind on these servers if they were forgotten.

    ``servers`` are of one set. ``before`` are all the servers it had, and
    ``after`` those it will have. A zone is not left behind where the same
    machine is in another row of them, or in the set the zone has moved to.
    """
    by_pk = {server.pk: server for server in servers
             if _new_row(server, before, after) is None}
    named = {None: []}
    found = []
    for state in (SlaveZoneState.objects.filter(nameserver__in=by_pk)
                  .select_related("zone").order_by("nameserver_id", "zone__name")):
        server = state.nameserver = by_pk[state.nameserver_id]
        if _knowledge(state) < (MAYBE if server.is_api_managed else PLACED):
            continue
        set_id = state.zone.nameserver_set_id
        if set_id != server.nameserver_set_id:
            if set_id not in named:
                named[set_id] = list(Nameserver.objects.filter(nameserver_set_id=set_id))
            if any(_same_server(server, other) for other in named[set_id]):
                continue
        found.append(state)
    return found


def _new_row(server: Nameserver, before: list[Nameserver],
             after: list[Nameserver]) -> Nameserver | None:
    """The other row of ``after`` that describes the machine ``server`` was.

    One host may run several servers, on different ports. So for two servers with
    an API only the same endpoint counts, and for two rows that were there side
    by side nothing less does.
    """
    had = {other.pk for other in before}
    for other in after:
        if other.pk == server.pk:
            continue
        if _same_endpoint(server, other):
            return other
        if (other.pk not in had and not (server.is_api_managed and other.is_api_managed)
                and _same_machine(server, other)):
            return other
    return None


def forget_moved(before: list[Nameserver], after: list[Nameserver]) -> list[tuple]:
    """Keep what is known about zones on a server from being told of another one.

    Where a server is in another row now, returns what :func:`carry_over` needs
    once that row is stored.
    """
    now = {server.pk: server for server in after}
    gone = {server.pk for server in leaving(before, after)}
    carried = []
    for old in before:
        states = SlaveZoneState.objects.filter(nameserver_id=old.pk)
        if old.pk not in gone:
            changed = [state for state in states if _fit(state, old, now[old.pk])]
            SlaveZoneState.objects.bulk_update(changed, ["state", "placed"], batch_size=500)
            continue
        new = _new_row(old, before, after)
        if new is not None:
            carried.append((old, new, list(states)))
        states.delete()
    return carried


def carry_over(carried: list[tuple]) -> None:
    """Note for the rows servers have now which zones they were given in the old ones."""
    for old, new, states in carried:
        own = {state.zone_id: state for state in new.zone_states.all()}
        better = []
        for state in states:
            _fit(state, old, new)
            known = own.get(state.zone_id)
            if known is None or _knowledge(state) > _knowledge(known):
                state.pk, state.nameserver = None, new
                better.append(state)
        new.zone_states.filter(zone_id__in=[state.zone_id for state in better]).delete()
        SlaveZoneState.objects.bulk_create(better, batch_size=500)


def _fit(state: SlaveZoneState, old: Nameserver, new: Nameserver) -> bool:
    """Fit a state to a new way of reaching its server; return whether it changed."""
    known = _knowledge(state)
    if new.is_api_managed and not _same_endpoint(old, new) and state.placed:
        # Whose copy it has is looked at again before anything is deleted there.
        state.placed = False
        if _knowledge(state) < SEEN:
            state.state = SlaveZoneState.State.CREATED
        return True
    if old.is_api_managed and not new.is_api_managed and known in (MAYBE, SEEN):
        # The state alone says it only as long as there is an API to look closer:
        # an autoprimary is "confirmed" with zones we never gave it.
        state.placed = True
        return True
    return False


def check_zone(zone: Zone) -> list[dict]:
    """Ask every secondary, over DNS, whether it actually serves the zone.

    This is the only honest answer to "is it live": the primary's own view is
    always healthy, an API call only says the zone object exists, and an
    autoprimary may have ignored the NOTIFY entirely.
    """
    nameservers = list(zone.nameserver_set.servers.all()) if zone.nameserver_set else []
    leftovers = list(_leftover_states(zone))
    if not nameservers and not leftovers:
        return []

    primary_serial = _served_serial(zone)
    results = []
    for nameserver in nameservers:
        state = _state_for(zone, nameserver)
        state.checked_at = timezone.now()
        state.primary_serial = primary_serial
        serial, error, _gone = _ask_soa(zone, nameserver)

        if serial is None:
            state.state = (SlaveZoneState.State.MANUAL if nameserver.needs_manual_work
                           else SlaveZoneState.State.FAILED)
            state.message = error[:500]
        else:
            state.serial = serial
            state.state = SlaveZoneState.State.CONFIRMED
            if state.is_behind:
                state.message = _("Serial %(theirs)s — behind this primary's %(ours)s.") % {
                    "theirs": serial, "ours": primary_serial
                }
            else:
                state.message = _("Serial %(serial)s.") % {"serial": serial}
        state.save()
        results.append(_result(nameserver, state))

    for state in leftovers:
        serial, error, gone = _ask_soa(zone, state.nameserver)
        if gone:
            # It answered and does not have the zone: nothing left to remind
            # anybody of.
            state.delete()
            continue
        state.checked_at = timezone.now()
        state.primary_serial = primary_serial
        state.state = SlaveZoneState.State.LEFTOVER
        if serial is None:
            state.message = error[:500]
        else:
            state.serial = serial
            state.message = _("Still answers with serial %(serial)s, although it is no longer "
                              "in this zone's set.") % {"serial": serial}
        state.save()
        results.append(_result(state.nameserver, state))

    return results


def _served_serial(zone: Zone) -> int | None:
    """The serial this primary hands out, which is what a secondary copies.

    ``default-soa-edit`` rewrites the stored serial as the zone is served, so
    comparing a secondary with the stored one calls a missed change up to date
    for as long as the rewritten serial is ahead of it.
    """
    try:
        data = get_client().get_zone(zone.name, with_records=False)
        serial = data.get("edited_serial") or data.get("serial")
        if serial:
            return int(serial)
    except Exception:
        logger.warning("could not read the served serial of %s", zone.name, exc_info=True)
    return zone.serial or None


def _ask_soa(zone: Zone, nameserver: Nameserver) -> tuple[int | None, str, bool]:
    """Ask one secondary for the zone's SOA: ``(serial, error, gone)``.

    ``gone`` is True only when it answered and has no such zone; silence says
    nothing about what it holds.
    """
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype

    addresses = _addresses_for(nameserver)
    if not addresses:
        return None, _("Could not resolve %(host)s.") % {"host": nameserver}, False

    error, gone = "", False
    for address in addresses:
        try:
            query = dns.message.make_query(canonical(zone.name), dns.rdatatype.SOA)
            answer = dns.query.udp(query, address, timeout=5)
        except Exception as exc:
            error = str(exc)
            continue
        for rrset in answer.answer:
            if rrset.rdtype == dns.rdatatype.SOA:
                return rrset[0].serial, "", False
        error = _("answered, but not authoritatively for this zone")
        # An expired copy answers SERVFAIL, and is still a copy.
        gone = answer.rcode() != dns.rcode.SERVFAIL
    return None, _("No answer for this zone: %(error)s") % {"error": error}, gone


def is_notify_address(target: str) -> bool:
    """Is this something PowerDNS uses in ALSO-NOTIFY: an address, maybe with a port?"""
    host, port = target, ""
    if target.startswith("["):
        host, _sep, port = target[1:].partition("]")
        port = port.removeprefix(":")
    elif target.count(":") == 1:
        host, _sep, port = target.partition(":")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return not port or (port.isascii() and port.isdigit() and 0 < int(port) < 65536)


def resolve_notify_targets(targets: list[str]) -> tuple[list[str], list[str]]:
    """Turn NOTIFY targets into addresses: ``(addresses, unresolved)``.

    PowerDNS wants literal addresses in ALSO-NOTIFY — a host name there is not
    resolved, it is ignored. Every place that writes ALSO-NOTIFY goes through
    here and has to report what is handed back as unresolved.
    """
    import dns.resolver

    addresses: list[str] = []
    unresolved: list[str] = []
    for target in targets:
        if is_notify_address(target):
            addresses.append(target)
            continue
        found = False
        for rdtype in ("A", "AAAA"):
            try:
                answer = dns.resolver.resolve(target.rstrip("."), rdtype, lifetime=5)
            except Exception:
                continue
            addresses.extend(str(rdata) for rdata in answer)
            found = True
        if not found:
            unresolved.append(target)

    # Two names on one host are one target.
    return list(dict.fromkeys(addresses)), unresolved


def _addresses_for(nameserver: Nameserver) -> list[str]:
    import dns.resolver

    if nameserver.address:
        return [nameserver.address]

    addresses = []
    for rdtype in ("A", "AAAA"):
        try:
            answer = dns.resolver.resolve(nameserver.hostname.rstrip("."), rdtype, lifetime=5)
            addresses.extend(str(rdata) for rdata in answer)
        except Exception:
            continue
    return addresses


def _result(nameserver: Nameserver, state: SlaveZoneState) -> dict:
    return {
        "nameserver": str(nameserver),
        "provisioning": nameserver.provisioning,
        "state": state.state,
        "serial": state.serial,
        "message": state.message,
    }


def test_api(nameserver: Nameserver) -> dict:
    """Check that a secondary's API answers before a zone depends on it."""
    info = _client_for(nameserver).server_info()
    return {"version": info.get("version", "unknown"), "id": info.get("id", "")}
