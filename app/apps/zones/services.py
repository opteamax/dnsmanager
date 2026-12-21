"""Zone-level operations: create, delete, mirror, transfers, settings.

Record editing lives in :mod:`apps.records.service`; everything that concerns
the zone as an object is here.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
import uuid
from contextlib import contextmanager

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.core import audit
from apps.core.exceptions import (
    BackendError,
    Conflict,
    NotFound,
    PermissionDenied,
    ValidationFailed,
    public_error,
)
from apps.pdns.client import ascii_name, canonical, get_client
from apps.records.fields import refuse_unstorable
from apps.zones.models import (
    AccessLevel,
    Nameserver,
    NameserverSet,
    SlaveZoneState,
    Zone,
    ZoneAssignment,
    ZoneImport,
)
from apps.zones.permissions import require

logger = logging.getLogger(__name__)

REVERSE_SUFFIXES = (".in-addr.arpa.", ".ip6.arpa.")


def is_reverse_name(name: str) -> bool:
    return canonical(name).endswith(REVERSE_SUFFIXES)


# Letters, digits, hyphen and underscore (service labels such as _domainkey);
# a slash only inside reverse zones, for RFC 2317 classless delegation
# ("0/26.2.0.192.in-addr.arpa").
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_ARPA_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_/-]{0,61}[a-z0-9_])?$")


def normalise_zone_name(raw: str) -> str:
    """Return ``raw`` as a canonical zone name, or say what is wrong with it.

    PowerDNS accepts names a resolver will never ask for — a space, an empty
    label, a 70-character label — and the zone then exists, answers nothing,
    and sits in every list. Unicode names are converted to their IDNA form,
    which is what the DNS actually carries.
    """
    text = (raw or "").strip().rstrip(".")
    if not text:
        raise ValidationFailed(_("Enter a zone name."))
    try:
        text = ascii_name(text)
    except UnicodeError:
        raise ValidationFailed(_("'%(name)s' is not a valid zone name.") % {"name": raw}) from None
    name = canonical(text)
    labels = name.rstrip(".").split(".")
    pattern = _ARPA_LABEL_RE if name.endswith(".arpa.") else _LABEL_RE
    if len(name) > 254 or not all(pattern.match(label) for label in labels):
        raise ValidationFailed(
            _("'%(name)s' is not a valid zone name: labels are 1 to 63 letters, digits, "
              "hyphens or underscores, separated by dots.") % {"name": raw}
        )
    return name


# ─────────────────────────────────────────────────────────────────────────────
# Create / delete
# ─────────────────────────────────────────────────────────────────────────────

# The kinds PowerDNS knows, old and new spelling.
ZONE_KINDS = frozenset({"Native", "Master", "Slave", "Primary", "Secondary",
                        "Producer", "Consumer"})


def create_zone(user, name: str, *, nameservers: list[str] | None = None,
                nameserver_set: NameserverSet | None = None,
                kind: str = "Master", description: str = "",
                assign_groups: list[int] | None = None,
                approval_required: bool = False,
                for_import: ZoneImport | None = None) -> Zone:
    """Create a zone in PowerDNS and its local metadata.

    Only a DNS administrator may create zones. Delegating "create a zone" to a
    group would let that group claim any name in the tree, including one that
    belongs to somebody else — so the capability stays global and audited.

    A zone PowerDNS already has is adopted as it is. Not with ``for_import``:
    the import was reviewed as the content of a new zone, so finding one is a
    :class:`Conflict`. The import is linked to the zone it created, and has to
    call :func:`announce_zone` once the content is there.

    A zone that is known here but missing from PowerDNS is created there again
    and keeps the settings and assignments it has.
    """
    from apps.accounts.models import Group

    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may create zones."))

    # Everything that can be refused is refused before PowerDNS hears of it.
    zone_name = normalise_zone_name(name)
    refuse_unstorable(description, *(nameservers or []))
    lost = Zone.objects.filter(name=zone_name).first()
    if lost is not None and lost.missing_since is None:
        raise Conflict(_("That zone already exists."))
    if kind not in ZONE_KINDS:
        raise ValidationFailed(_("Unknown zone kind '%(kind)s'.") % {"kind": kind})
    group_ids = set(assign_groups or [])
    unknown = group_ids - set(Group.objects.filter(pk__in=group_ids).values_list("pk", flat=True))
    if unknown:
        raise ValidationFailed(_("Unknown group: %(ids)s.")
                               % {"ids": ", ".join(str(pk) for pk in sorted(unknown))})

    # A zone gets its nameservers from a set unless the caller names them
    # outright. Falling back to the default set is what makes "create a zone"
    # a one-field operation for the 95% case.
    if lost is not None:
        nameserver_set, kind = lost.nameserver_set, lost.kind
    elif nameserver_set is None and not nameservers:
        nameserver_set = NameserverSet.get_default()
    if nameserver_set is not None and not nameservers:
        nameservers = list(nameserver_set.nameservers)
    nameservers = nameservers or None

    client = get_client()
    created = True
    # The local rows first: they are what can be rolled back. While they are
    # uncommitted, the periodic sync cannot adopt the new zone without its
    # settings either — its insert waits for this transaction.
    with transaction.atomic():
        try:
            with transaction.atomic():
                zone = lost or Zone.objects.create(
                    name=zone_name,
                    kind=kind,
                    is_reverse=is_reverse_name(zone_name),
                    description=description,
                    approval_required=approval_required,
                    nameserver_set=nameserver_set,
                )
        except IntegrityError:
            raise Conflict(_("That zone already exists.")) from None
        for group_id in sorted(group_ids):
            ZoneAssignment.objects.get_or_create(
                zone=zone, group_id=group_id,
                defaults={"level": AccessLevel.EDIT, "created_by": user})
        if for_import is not None:
            for_import.created_zone = zone
            for_import.save(update_fields=["created_zone"])
        try:
            client.create_zone(zone_name, kind=kind, nameservers=nameservers)
        except Conflict:
            if for_import is not None:
                raise Conflict(
                    _("%(zone)s already exists in PowerDNS, although it is not listed here "
                      "yet. Wait for the next synchronisation, then upload the file again to "
                      "compare it with what the zone holds.") % {"zone": zone.display_name}
                ) from None
            # Present in PowerDNS but not mirrored locally — adopt it rather than
            # refusing, which is what an operator wants after a restore.
            created = False
            logger.info("zone %s already exists in PowerDNS, adopting it", zone_name)

    # From here on the zone exists. Whatever fails now is reported, and does
    # not undo the local half of something that is already being served.
    if lost is not None:
        Zone.objects.filter(pk=zone.pk).update(missing_since=None, sync_error="")
    failed = _finish_zone(client, zone, created=created, nameservers=nameservers, actor=user,
                          last_serial=lost.serial if lost is not None else 0)
    if for_import is None:
        failed += announce_zone(zone, actor=user)
    zone.refresh_from_db()

    audit.record("create", "zone", summary=_("Create zone %(zone)s") % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name,
                 after={"kind": kind, "nameservers": nameservers,
                        "nameserver_set": nameserver_set.name if nameserver_set else None,
                        "adopted": not created, "restored": lost is not None,
                        "failed_steps": failed})
    return zone


def _finish_zone(client, zone: Zone, *, created: bool, nameservers: list[str] | None,
                 actor, last_serial: int = 0) -> list[str]:
    """Set up a zone PowerDNS has just been given; return the steps that failed.

    ``last_serial`` is the one a zone had that PowerDNS lost.
    """
    nameserver_set = zone.nameserver_set
    steps = [("serial", lambda: ensure_serial_updates(client, zone.name))]
    if created:
        # Never on an adopted zone: its SOA carries the serial the secondaries
        # have, and a lower one stops them from transferring.
        steps.append(("soa", lambda: _apply_default_soa(client, zone.name, nameservers,
                                                        nameserver_set)))
        if last_serial:
            steps.append(("serial of the lost zone",
                          lambda: _continue_serial(client, zone.name, last_serial)))
    if nameserver_set is not None:
        steps.append(("transfer settings",
                      lambda: _write_set_metadata(client, zone, nameserver_set)))
    steps.append(("mirror", lambda: refresh_zone_mirror(zone)))
    return _run_steps(zone, steps, actor)


def announce_zone(zone: Zone, *, actor) -> list[str]:
    """Tell the secondaries that a new zone exists — the ones that need telling.

    What each one did is on the zone's page.
    """
    from apps.zones import slaves

    if zone.nameserver_set is None:
        return []
    return _run_steps(
        zone, [("secondaries", lambda: slaves.provision_zone(zone, actor=actor))], actor)


def _run_steps(zone: Zone, steps: list[tuple], actor) -> list[str]:
    """Run every step, whatever becomes of the others; return those that failed."""
    failed = []
    for label, step in steps:
        try:
            # A savepoint, so that a database error in one step does not take
            # a surrounding transaction down with it.
            with transaction.atomic():
                step()
        except Exception as exc:
            failed.append(label)
            logger.warning("setting up %s: %s failed", zone.name, label, exc_info=True)
            audit.record("error", "zone",
                         summary=_("%(zone)s exists, but setting it up is incomplete: %(step)s")
                         % {"zone": zone.display_name, "step": label},
                         object_id=zone.pk, zone=zone.name, success=False, detail=str(exc),
                         actor=actor)
    return failed


def _apply_default_soa(client, zone_name: str, nameservers: list[str] | None,
                       nameserver_set: NameserverSet | None = None) -> None:
    """Give a new zone a usable SOA.

    PowerDNS writes ``a.misconfigured.dns.server.invalid`` as the primary when
    it has no default configured — which is honest, but it also ends up in
    every secondary's logs and in the first support ticket. When the
    deployment has told us its nameservers and hostmaster address, the SOA is
    written properly straight away.
    """
    from django.conf import settings

    servers = nameservers or settings.PDNS["default_nameservers"]
    mail = (nameserver_set.soa_mail if nameserver_set and nameserver_set.soa_mail
            else settings.PDNS["default_soa_mail"])
    primary_name = nameserver_set.primary if nameserver_set else ""
    if not primary_name:
        primary_name = servers[0] if servers else ""
    if not primary_name or not mail:
        return

    primary = canonical(primary_name)
    content = f"{primary} {canonical(mail)} 1 10800 3600 604800 3600"
    try:
        client.replace_rrset(zone_name, zone_name, "SOA", 3600, [{"content": content}])
    except Exception:
        logger.warning("could not set the initial SOA for %s", zone_name, exc_info=True)


def _continue_serial(client, zone_name: str, last_serial: int) -> None:
    """Let a zone that is created again go on above the serial it had.

    The secondaries still have the old copy, and ignore a lower serial.
    """
    for rrset in client.get_zone(zone_name).get("rrsets", []):
        if rrset["type"] != "SOA":
            continue
        content = soa_above(rrset["records"][0]["content"], last_serial)
        if content != rrset["records"][0]["content"]:
            client.replace_rrset(zone_name, zone_name, "SOA", rrset["ttl"],
                                 [{"content": content}])


def soa_above(content: str, last_serial: int) -> str:
    """The SOA with a serial higher than ``last_serial``, unless there is none."""
    parts = content.split()
    if len(parts) < 3 or not parts[2].isdigit() or int(parts[2]) > last_serial:
        return content
    parts[2] = str(min(last_serial + 1, 2**32 - 1))
    return " ".join(parts)


@transaction.atomic
def delete_zone(user, zone: Zone) -> list[dict]:
    """Delete a zone from PowerDNS and locally.

    An export is written to the audit entry first: deleting a zone by accident
    is one of the few genuinely unrecoverable operations here, and the audit
    log is where somebody will look for the pieces. Without one, nothing is
    deleted.

    Returns what became of the zone on each secondary, for :func:`left_behind`.
    """
    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may delete zones."))

    from apps.zones import slaves

    client = get_client()
    try:
        export = _export(client, zone)
    except NotFound:
        export = ""
    except Exception as exc:
        logger.warning("could not export %s before deletion", zone.name, exc_info=True)
        raise Conflict(
            _("%(zone)s was not deleted: its content could not be saved to the audit log "
              "first. Try again once PowerDNS answers.") % {"zone": zone.display_name}
        ) from exc

    # The primary first. The secondaries are what the public asks: taken off
    # them before this succeeds, a failure here would leave a zone that still
    # exists and that nobody answers for.
    try:
        client.delete_zone(zone.name)
    except NotFound:
        logger.info("zone %s is already gone from PowerDNS", zone.name)
    try:
        with transaction.atomic():
            secondaries = slaves.deprovision_zone(zone, actor=user)
    except Exception as exc:
        logger.warning("removing %s from its secondaries failed", zone.name, exc_info=True)
        secondaries = [{"nameserver": "", "state": "failed",
                        "message": public_error(exc, f"cleaning up {zone.name}")}]
    audit.record("delete", "zone", summary=_("Delete zone %(zone)s") % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name,
                 before={"zonefile": export}, after={"secondaries": secondaries})
    zone.delete()
    return secondaries


def left_behind(secondaries: list[dict]) -> list[str]:
    """Where a deleted zone may still be, in sentences, from :func:`delete_zone`."""
    return [f"{row['nameserver']}: {row['message']}" if row["state"] == "failed"
            and row["nameserver"] else row["message"]
            for row in secondaries if row["state"] != "removed"]


# ─────────────────────────────────────────────────────────────────────────────
# Mirror
# ─────────────────────────────────────────────────────────────────────────────

def refresh_zone_mirror(zone: Zone) -> Zone:
    """Update the cached serial, record count and DNSSEC flag for one zone.

    The zone's details are at hand here, so this is also where a zone whose
    serial cannot move is found and repaired.
    """
    client = get_client()
    data = client.get_zone(zone.name, with_records=True)
    try:
        ensure_serial_updates(client, zone.name, data)
    except Exception:
        logger.warning("could not repair SOA-EDIT-API on %s", zone.name, exc_info=True)
    rrsets = data.get("rrsets", [])
    serial = 0
    for rrset in rrsets:
        if rrset.get("type") == "SOA" and rrset.get("records"):
            parts = rrset["records"][0].get("content", "").split()
            if len(parts) >= 3 and parts[2].isdigit():
                serial = int(parts[2])
            break
    zone.mark_synced(
        serial=serial,
        record_count=sum(len(rrset.get("records", [])) for rrset in rrsets),
        dnssec=bool(data.get("dnssec")),
    )
    zone.refresh_from_db()
    return zone


def ensure_serial_updates(client, zone_name: str, zone_data: dict | None = None) -> bool:
    """Make sure a zone's serial actually moves when its records change.

    A zone whose SOA-EDIT-API is not one of the modes PowerDNS honours keeps
    its stored serial forever. Nothing looks wrong — the served SOA is
    rewritten by default-soa-edit and shows a plausible date — but no
    secondary ever sees a reason to transfer again, so they serve whatever
    they got the first time, indefinitely.

    ``zone_data`` is the zone's own object, if the caller has it. An entry of
    the zone *list* will not do: PowerDNS leaves the setting out there, and
    absent is not the same as empty.

    Returns True when the zone had to be repaired.
    """
    from apps.pdns.client import PowerDNSClient

    data = zone_data
    if data is None or "soa_edit_api" not in data:
        data = client.get_zone(zone_name, with_records=False)
    if "soa_edit_api" not in data or data.get("kind") in ("Slave", "Secondary", "Consumer"):
        # A zone that is transferred in has the serial of its primary.
        return False
    current = (data["soa_edit_api"] or "").upper()
    if current in PowerDNSClient.SOA_EDIT_API_MODES:
        return False

    client.update_zone(zone_name, soa_edit_api="DEFAULT")
    logger.warning("repaired SOA-EDIT-API on %s (was %r)", zone_name,
                   data.get("soa_edit_api"))
    audit.record("update", "zone",
                 summary=_("Serial updates repaired for %(zone)s")
                 % {"zone": zone_name.rstrip(".")},
                 zone=zone_name, before={"soa_edit_api": data.get("soa_edit_api")},
                 after={"soa_edit_api": "DEFAULT"},
                 detail=_("The zone's serial could not increase, so secondaries would "
                          "never have transferred a change."))
    return True


def sync_zone_list() -> dict:
    """Reconcile the local zone list with PowerDNS.

    A zone that exists only there is adopted with no assignments — visible to
    administrators until somebody assigns it.

    A zone that exists only here is marked as missing and otherwise left
    alone. PowerDNS is the source of truth for DNS data, but not for who may
    edit a zone or whether it needs approval: that exists nowhere else, and a
    server that came up without its database must not erase it. When the zone
    is back, the mark goes; if it is gone for good, an administrator deletes
    it here like any other zone.
    """
    client = get_client()
    # Local names first: a zone created while PowerDNS is being asked is then
    # new to both lists, rather than missing from one.
    local = {z.name: z for z in Zone.objects.all()}
    remote = {canonical(z["name"]): z for z in client.list_zones()}

    created, updated, repaired = 0, 0, 0

    for name, data in remote.items():
        zone = local.get(name)
        if zone is None:
            zone, is_new = Zone.objects.get_or_create(name=name, defaults={
                "kind": data.get("kind", "Master"),
                "is_reverse": is_reverse_name(name),
                "dnssec_enabled": bool(data.get("dnssec")),
                "serial": int(data.get("serial") or 0),
            })
            if not is_new:
                continue
            created += 1
            # Asked once per zone, when it is adopted. The mirror refresh looks
            # at every zone's details anyway and catches what changes later.
            try:
                if ensure_serial_updates(client, name):
                    repaired += 1
            except Exception:
                logger.warning("could not check SOA-EDIT-API on %s", name, exc_info=True)
        else:
            zone.kind = data.get("kind", zone.kind)
            zone.dnssec_enabled = bool(data.get("dnssec"))
            zone.serial = int(data.get("serial") or zone.serial)
            fields = ["kind", "dnssec_enabled", "serial"]
            if zone.missing_since is not None:
                zone.missing_since, zone.sync_error = None, ""
                fields += ["missing_since", "sync_error"]
            # Not save(): the zone may have been deleted here since it was read.
            Zone.objects.filter(pk=zone.pk).update(**{f: getattr(zone, f) for f in fields})
            updated += 1

    absent = [zone for name, zone in local.items() if name not in remote]
    # Asked again, because a zone may have been deleted here in the meantime.
    newly_missing = list(Zone.objects.filter(pk__in=[zone.pk for zone in absent],
                                             missing_since__isnull=True))
    if newly_missing:
        Zone.objects.filter(pk__in=[zone.pk for zone in newly_missing]).update(
            missing_since=timezone.now(), sync_error=_("PowerDNS does not have this zone."),
        )
        names = [zone.name for zone in newly_missing]
        logger.warning("%d zone(s) are missing from PowerDNS: %s", len(names),
                       ", ".join(names[:20]))
        audit.record("error", "zone", success=False,
                     summary=_("%(count)d zone(s) are missing from PowerDNS")
                     % {"count": len(names)},
                     after={"zones": names},
                     detail=_("Their settings and assignments are kept. Restore the zones in "
                              "PowerDNS, or delete them here if they are gone for good."))

    result = {"created": created, "updated": updated,
              "missing": len(absent), "serial_repairs": repaired}
    audit.record("sync", "zone", summary=_("Zone list synchronised"),
                 after=result, detail=str(result))
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Nameserver sets
# ─────────────────────────────────────────────────────────────────────────────

def _write_set_metadata(client, zone: Zone, nameserver_set: NameserverSet) -> dict:
    """Push a set's NOTIFY / AXFR / TSIG values onto a zone in PowerDNS.

    NOTIFY targets are resolved to addresses first: PowerDNS ignores a host
    name in ALSO-NOTIFY rather than resolving it, so leaving names in there
    produces a secondary that is never told anything and no error anywhere.
    """
    addresses, unresolved = nameserver_set.resolved_notify_targets()
    metadata = nameserver_set.as_metadata()
    metadata["ALLOW-AXFR-FROM"] = _networks(metadata["ALLOW-AXFR-FROM"])
    metadata["ALSO-NOTIFY"] = addresses

    for kind, values in metadata.items():
        client.set_metadata(zone.name, kind, _clean_list(values))

    if unresolved:
        logger.warning("NOTIFY targets that do not resolve for %s: %s",
                       zone.name, ", ".join(unresolved))
        audit.record("error", "zone_secondaries",
                     summary=_("NOTIFY targets that do not resolve: %(names)s")
                     % {"names": ", ".join(unresolved)},
                     object_id=zone.pk, zone=zone.name, success=False,
                     detail=_("PowerDNS ignores host names in ALSO-NOTIFY. Give these "
                              "secondaries an explicit address, or fix their DNS."))
        metadata["UNRESOLVED"] = unresolved
    return metadata


def save_nameserver_set(user, nameserver_set: NameserverSet, *,
                        apply_to_zones: bool = False) -> NameserverSet:
    """Create or update a set, optionally pushing it to every zone using it.

    The push runs in the background, see :func:`start_set_rollout`.

    Editing a set is a change to however many zones point at it, so applying it
    is a deliberate second step rather than a side effect: an operator fixing a
    typo in a description should not be rewriting NOTIFY targets on 300 zones.
    """
    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may manage nameserver sets."))
    # A set that exists must name at least one server. A set being created
    # cannot be checked yet — its servers are written in the same submission,
    # right after this — so the check runs on the second pass.
    if nameserver_set.pk is not None and not nameserver_set.servers.exists():
        raise ValidationFailed(_("A nameserver set needs at least one nameserver."))
    _check_set(nameserver_set)

    creating = nameserver_set.pk is None
    nameserver_set.save()
    audit.record("create" if creating else "update", "nameserver_set",
                 summary=_("Nameserver set %(name)s saved") % {"name": nameserver_set.name},
                 object_id=nameserver_set.pk,
                 after={"nameservers": nameserver_set.nameservers,
                        "notify_targets": nameserver_set.notify_targets,
                        "allow_axfr": nameserver_set.allow_axfr,
                        "tsig_keys": nameserver_set.tsig_keys,
                        "is_default": nameserver_set.is_default})

    if apply_to_zones:
        start_set_rollout(user, nameserver_set)
    return nameserver_set


def _check_set(nameserver_set: NameserverSet) -> None:
    if (nameserver_set.primary_role == NameserverSet.PrimaryRole.PUBLIC
            and not nameserver_set.primary_hostname):
        raise ValidationFailed(
            _("A public primary has to be published under a name — enter the name this "
              "server answers on, or set it back to hidden.")
        )
    nameserver_set.allow_axfr = _networks(nameserver_set.allow_axfr or [])
    try:
        nameserver_set.clean()
    except ValidationError as exc:
        raise ValidationFailed(" ".join(exc.messages)) from None


def delete_nameserver_set(user, nameserver_set: NameserverSet) -> list[str]:
    """Delete a set no zone uses.

    Returns, in sentences, where zones are left that have to be removed by hand.
    """
    from apps.zones import slaves

    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may manage nameserver sets."))
    in_use = nameserver_set.zone_count
    if in_use:
        raise Conflict(
            _("%(count)d zone(s) still use this set. Move them to another set first — "
              "deleting it would leave them with nothing describing their nameservers.")
            % {"count": in_use}
        )
    servers = stored_servers(nameserver_set)
    waiting = slaves.placed_on([server for server in servers if server.is_api_managed])
    if waiting:
        raise Conflict(
            _("%(host)s, a server of this set, still holds %(count)d zone(s) that have moved to "
              "another set, such as %(zone)s. Change the NS records of these zones so that they "
              "no longer name it, then prepare their secondaries or apply their new set. That "
              "removes them there, and this set can be deleted.")
            % _first_host(waiting))
    left = _left_there(slaves.placed_on(
        [server for server in servers if not server.is_api_managed]))
    name = nameserver_set.name
    nameserver_set.delete()
    audit.record("delete", "nameserver_set",
                 summary=_("Nameserver set %(name)s deleted") % {"name": name},
                 object_id=name)
    return left


def _first_host(waiting: list) -> dict:
    """The first server of :func:`slaves.placed_on`, for a message about it."""
    host = waiting[0].nameserver
    return {"host": host, "count": sum(s.nameserver_id == host.pk for s in waiting),
            "zone": waiting[0].zone.display_name}


def _left_there(states: list[SlaveZoneState], *, foreign: bool = False,
                unasked: bool = False) -> list[str]:
    """Say what stays, or may stay, on servers that are about to be forgotten."""
    zones: dict[str, list[str]] = {}
    for state in states:
        zones.setdefault(str(state.nameserver), []).append(state.zone.display_name)
    notes = []
    for host, names in zones.items():
        shown = ", ".join(names[:20]) + (", …" if len(names) > 20 else "")
        text = (_("%(host)s still has %(count)d zone(s) that do not transfer from the primary "
                  "addresses of this set, so they were left there. If nobody needs them, delete "
                  "them there by hand: %(zones)s") if foreign else
                _("%(host)s could not be asked about %(count)d zone(s) that could not be "
                  "created there before. Should they be there all the same, delete them there "
                  "by hand: %(zones)s") if unasked else
                _("%(host)s still has %(count)d zone(s) that were put there from here. "
                  "Delete them there by hand: %(zones)s"))
        notes.append(text % {"host": host, "count": len(names), "zones": shown})
        audit.record("update", "zone_secondaries",
                     summary=(_("%(host)s is no longer in a set, and may have %(count)d zone(s)")
                              if unasked else
                              _("%(host)s is no longer in a set, and still has %(count)d zone(s)"))
                     % {"host": host, "count": len(names)}, after={"zones": names})
    return notes


def stored_servers(nameserver_set: NameserverSet) -> list[Nameserver]:
    """The servers of a set as they are stored, for :func:`release_servers`."""
    if not nameserver_set.pk:
        return []
    return list(Nameserver.objects.filter(nameserver_set_id=nameserver_set.pk)
                .select_related("nameserver_set"))


def release_servers(user, nameserver_set: NameserverSet, before: list[Nameserver],
                    after: list[Nameserver], *, carried: ServerChanges,
                    delete_zones: bool) -> list[str]:
    """Prepare servers for leaving the set.

    ``before`` is what :func:`stored_servers` said before the change, ``after``
    every server the set will have. A row that now describes another machine is
    a server that leaves; one that only gets its zones in another way stays.

    With ``delete_zones`` our zones are deleted on the servers that go; without,
    one that has any, or may have, is refused. What stays there all the same is
    returned, in sentences: where we have no API access, copies that are not ours,
    and zones that may be on a server that cannot be asked.

    ``carried`` comes from :func:`changing_servers`. Call it there, before the
    rows are deleted and after everything else that can be refused: what is
    deleted on a server does not come back.
    """
    from apps.zones import slaves

    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may manage nameserver sets."))
    if not after:
        raise ValidationFailed(_("A nameserver set needs at least one nameserver."))
    _check_set(nameserver_set)
    leaving = slaves.leaving(before, after)
    managed = [server for server in leaving if server.is_api_managed]
    waiting = slaves.placed_on(managed, before, after)
    notes = []
    if delete_zones:
        foreign, unasked = slaves.remove_placed(waiting, carried.deleted)
        _record_release(carried.deleted)
        notes += _left_there(foreign, foreign=True) + _left_there(unasked, unasked=True)
    elif waiting:
        if slaves.only_maybe([state for state in waiting
                              if state.nameserver_id == waiting[0].nameserver_id]):
            raise Conflict(
                _("%(host)s may have %(count)d zone(s), such as %(zone)s: creating them there "
                  "failed, but the server may have done it without our seeing the answer. Ask "
                  "for the zones to be deleted there as well. If the server cannot be reached "
                  "then, the change is made all the same, and the zones are named.")
                % _first_host(waiting))
        if waiting[0].nameserver_id in {server.pk for server in after}:
            raise Conflict(
                _("%(host)s would become another machine. If it is still the same server, enter "
                  "its address and save, then change its API settings in a second step. If it is "
                  "another one: %(count)d zone(s) that were put on the old one from here, such as "
                  "%(zone)s, would go on being answered there. Add the new server as an entry of "
                  "its own, or ask for the zones on the old one to be deleted.")
                % _first_host(waiting))
        raise Conflict(
            _("%(host)s still holds %(count)d zone(s) that were put there from here, such as "
              "%(zone)s, and would go on answering for them. Ask for the zones to be deleted "
              "there as well, or keep the server.") % _first_host(waiting))
    notes += _left_there(slaves.placed_on(
        [server for server in leaving if not server.is_api_managed], before, after))
    carried += slaves.forget_moved(before, after)
    return notes


class ServerChanges(list):
    """What :func:`release_servers` leaves to :func:`changing_servers`.

    The list is what is known about servers that are in another row now,
    ``deleted`` the zones that are gone, by server.
    """

    def __init__(self):
        super().__init__()
        self.deleted: dict[str, list[str]] = {}


@contextmanager
def changing_servers():
    """A transaction in which the servers of a set are changed.

    Yields what :func:`release_servers` takes as ``carried``. What it says is known
    about a server that is in another row now is stored at the end, when that row
    exists.

    Nothing is taken back on the secondaries. If anything fails after zones were
    deleted there, the servers stay in their set, and the audit log has to show
    the zones although everything else is rolled back.
    """
    from apps.zones.slaves import carry_over

    carried = ServerChanges()
    try:
        with transaction.atomic():
            yield carried
            carry_over(carried)
    except Exception as exc:
        if carried.deleted:
            _record_release(carried.deleted, error=public_error(exc, "changing a nameserver set"))
        raise


def _record_release(deleted: dict[str, list[str]], *, error: str = "") -> None:
    for host, zones in deleted.items():
        audit.record("delete", "zone_secondaries",
                     summary=_("Deleted %(count)d zone(s) on %(host)s")
                     % {"count": len(zones), "host": host},
                     after={"zones": zones}, success=not error, detail=error)


def apply_nameserver_set(user, zone: Zone, nameserver_set: NameserverSet | None = None, *,
                         update_ns_records: bool = False) -> dict:
    """Apply a set to one zone.

    The metadata (NOTIFY, AXFR ACL, TSIG) is applied always — it is invisible
    from outside and safe to correct. Rewriting the apex **NS records** is
    opt-in, because that is what the world is told to query and replacing it
    wrongly takes the zone offline for as long as the old records are cached.
    """
    require(user, zone, AccessLevel.MANAGE)
    nameserver_set = nameserver_set or zone.nameserver_set
    if nameserver_set is None:
        raise ValidationFailed(_("This zone has no nameserver set."))
    if update_ns_records and not nameserver_set.nameservers:
        raise ValidationFailed(
            _("This set publishes no nameserver, so there are no NS records to write."))

    from apps.zones import slaves

    client = get_client()
    before = get_transfer_settings(zone)

    # Before the zone points elsewhere: its present secondaries have it, and
    # afterwards nothing would know that they do.
    stored = Zone.objects.select_related("nameserver_set").get(pk=zone.pk)
    if stored.nameserver_set_id != nameserver_set.pk:
        slaves.remember_secondaries(stored)

    # Written straight to the row rather than compared first: the caller may
    # hand over an instance a ModelForm has already mutated, in which case a
    # comparison against it would say "no change" and skip the save. Setting
    # it to the value it may already hold costs one UPDATE.
    Zone.objects.filter(pk=zone.pk).update(nameserver_set=nameserver_set,
                                           updated_at=timezone.now())
    zone.nameserver_set = nameserver_set

    metadata = _write_set_metadata(client, zone, nameserver_set)
    secondaries = slaves.provision_zone(zone, actor=user)

    ns_changed, ns_request = [], None
    if update_ns_records:
        from apps.records.service import set_rrset

        result = set_rrset(user, zone, name=zone.name, rtype="NS", ttl=3600,
                           contents=list(nameserver_set.nameservers))
        if result.get("applied", True):
            ns_changed = list(nameserver_set.nameservers)
        else:
            ns_request = result["change_request_id"]

    audit.record("update", "zone",
                 summary=_("Nameserver set %(set)s applied to %(zone)s")
                 % {"set": nameserver_set.name, "zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name, before=before,
                 after={"metadata": metadata, "ns_records": ns_changed,
                        "ns_change_request": ns_request, "secondaries": secondaries})
    # ns_records: what was written. On a zone with approval that is nothing yet.
    return {"metadata": metadata, "ns_records": ns_changed, "ns_change_request": ns_request,
            "secondaries": secondaries}


def apply_set_to_zones(user, nameserver_set: NameserverSet, *,
                       update_ns_records: bool = False) -> dict:
    """Apply a set to every zone that uses it, reporting what failed.

    One unreachable or broken zone must not stop the other 299 — the point of
    a bulk apply is that it finishes and then tells you where it did not.

    Takes seconds per zone. Inside a web request use :func:`start_set_rollout`.
    """
    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may apply a nameserver set."))

    applied, failed = 0, []
    for zone in nameserver_set.zones.all():
        error = _apply_set_to_one(user, zone, nameserver_set, update_ns_records)
        if error is None:
            applied += 1
        else:
            failed.append(error)
    return _record_set_rollout(nameserver_set, applied, failed, update_ns_records)


def _apply_set_to_one(user, zone: Zone, nameserver_set: NameserverSet,
                      update_ns_records: bool) -> dict | None:
    """Apply the set to one zone; None if it worked, what failed otherwise."""
    try:
        apply_nameserver_set(user, zone, nameserver_set,
                             update_ns_records=update_ns_records)
    except Exception as exc:
        logger.warning("applying %s to %s failed: %s", nameserver_set.name, zone.name, exc)
        return {"zone": zone.name, "error": public_error(exc, f"applying a set to {zone.name}")}
    return None


def _record_set_rollout(nameserver_set: NameserverSet, applied: int, failed: list[dict],
                        update_ns_records: bool) -> dict:
    result = {"applied": applied, "failed": failed,
              "ns_records_updated": update_ns_records}
    audit.record("update", "nameserver_set",
                 summary=_("Set %(name)s applied to %(count)d zone(s)")
                 % {"name": nameserver_set.name, "count": applied},
                 object_id=nameserver_set.pk, after=result, success=not failed)
    return result


def start_set_rollout(user, nameserver_set: NameserverSet, *,
                      update_ns_records: bool = False) -> dict:
    """Apply a set to every zone that uses it, in the background.

    Returns the progress record, which is also kept in
    ``nameserver_set.rollout``::

        {"run": str, "state": "running" | "done" | "failed",
         "total": int, "applied": int, "failed": [{"zone", "error"}, …],
         "update_ns_records": bool, "started_at": iso, "active_at": iso,
         "cursor": int}

    Starting again while one is running replaces it: the newer one covers
    every zone with the set as it is now.
    """
    from apps.zones.tasks import apply_nameserver_set_to_zones

    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only a DNS administrator may apply a nameserver set."))

    now = timezone.now().isoformat()
    run = uuid.uuid4().hex
    rollout = {"run": run, "state": "running", "total": nameserver_set.zones.count(),
               "applied": 0, "failed": [], "update_ns_records": update_ns_records,
               "started_at": now, "active_at": now, "cursor": 0}
    nameserver_set.rollout = rollout
    NameserverSet.objects.filter(pk=nameserver_set.pk).update(rollout=rollout)

    def enqueue():
        try:
            apply_nameserver_set_to_zones.delay(nameserver_set.pk, user.pk, run)
        except Exception as exc:
            NameserverSet.objects.filter(pk=nameserver_set.pk, rollout__run=run).update(
                rollout={**rollout, "state": "failed"})
            raise BackendError(f"Could not start the background task: {exc}") from exc

    transaction.on_commit(enqueue)
    return rollout


def continue_set_rollout(set_id: int, user, run: str, *, seconds: float) -> bool:
    """Work on a roll-out for at most ``seconds``; True if zones are left.

    The position is stored after every zone, so a task that is delivered again
    after a crash repeats at most one zone — which is harmless, because
    applying a set twice changes nothing.
    """
    deadline = time.monotonic() + seconds
    while True:
        nameserver_set = NameserverSet.objects.filter(pk=set_id).first()
        rollout = (nameserver_set.rollout or {}) if nameserver_set else {}
        if rollout.get("run") != run or rollout.get("state") != "running":
            return False  # finished, replaced by a newer one, or the set is gone
        if not user.is_active or not user.is_dns_admin:
            rollout["state"] = "failed"
        else:
            zone = (nameserver_set.zones.filter(pk__gt=rollout["cursor"])
                    .order_by("pk").first())
            if zone is None:
                rollout["state"] = "done"
                _record_set_rollout(nameserver_set, rollout["applied"], rollout["failed"],
                                    rollout["update_ns_records"])
            elif time.monotonic() >= deadline:
                return True
            else:
                error = _apply_set_to_one(user, zone, nameserver_set,
                                          rollout["update_ns_records"])
                if error is None:
                    rollout["applied"] += 1
                else:
                    rollout["failed"].append(error)
                rollout["cursor"] = zone.pk
        rollout["active_at"] = timezone.now().isoformat()
        # Only as long as no newer run has taken the field over.
        NameserverSet.objects.filter(pk=set_id, rollout__run=run).update(rollout=rollout)


# ─────────────────────────────────────────────────────────────────────────────
# Settings, assignments, transfers
# ─────────────────────────────────────────────────────────────────────────────

def update_zone_settings(user, zone: Zone, *, approval_required: bool | None = None,
                         acme_without_approval: bool | None = None,
                         ipam_sync_enabled: bool | None = None,
                         lua_records_enabled: bool | None = None,
                         description: str | None = None,
                         nameserver_set: NameserverSet | None = None,
                         update_ns_records: bool = False) -> Zone:
    require(user, zone, AccessLevel.MANAGE)

    # Compare against what is STORED, not against the object handed in. A
    # ModelForm writes the submitted values onto its instance while
    # validating, so a caller that passes that instance would have every
    # comparison below answer "unchanged" — and this function would report
    # success having written nothing.
    stored = Zone.objects.get(pk=zone.pk)

    # Every refusal comes before the first write: the nameserver set goes out to
    # PowerDNS at once and is not taken back.
    if not getattr(user, "is_dns_admin", False):
        # Switching four-eyes on is anyone's call who manages the zone;
        # switching it off is not. Otherwise a zone manager turns it off, makes
        # the change the control exists to catch, and turns it back on.
        if approval_required is False and stored.approval_required:
            raise PermissionDenied(
                _("Only a DNS administrator may switch off approval for a zone.")
            )
        # An exception from approval loosens the same control.
        if acme_without_approval and not stored.acme_without_approval:
            raise PermissionDenied(
                _("Only a DNS administrator may except ACME challenges from approval."))
        # Turning LUA on hands the zone's editors a way to run code inside the
        # nameserver, so it is an administrator decision, not a zone-manager one.
        if lua_records_enabled is not None and lua_records_enabled != stored.lua_records_enabled:
            raise PermissionDenied(_("Only a DNS administrator may allow LUA records."))

    refuse_unstorable(description)
    if update_ns_records and nameserver_set is None:
        nameserver_set = stored.nameserver_set
        if nameserver_set is None:
            raise ValidationFailed(
                _("This zone has no nameserver set to take the NS records from."))
    if nameserver_set is not None and (nameserver_set.pk != stored.nameserver_set_id
                                       or update_ns_records):
        # Changing the set is applied immediately — otherwise the zone would
        # claim a set whose NOTIFY targets it does not actually have.
        apply_nameserver_set(user, zone, nameserver_set,
                             update_ns_records=update_ns_records)
        zone.refresh_from_db()

    before = {
        "approval_required": stored.approval_required,
        "acme_without_approval": stored.acme_without_approval,
        "ipam_sync_enabled": stored.ipam_sync_enabled,
        "lua_records_enabled": stored.lua_records_enabled,
    }
    changed = []
    if approval_required is not None and approval_required != stored.approval_required:
        zone.approval_required = approval_required
        changed.append("approval_required")
    if (acme_without_approval is not None
            and acme_without_approval != stored.acme_without_approval):
        zone.acme_without_approval = acme_without_approval
        changed.append("acme_without_approval")
    if ipam_sync_enabled is not None and ipam_sync_enabled != stored.ipam_sync_enabled:
        zone.ipam_sync_enabled = ipam_sync_enabled
        changed.append("ipam_sync_enabled")
    if lua_records_enabled is not None and lua_records_enabled != stored.lua_records_enabled:
        zone.lua_records_enabled = lua_records_enabled
        changed.append("lua_records_enabled")
    if description is not None and description != stored.description:
        zone.description = description
        changed.append("description")

    if changed:
        zone.save(update_fields=[*changed, "updated_at"])
        audit.record("update", "zone",
                     summary=_("Zone settings changed: %(fields)s")
                     % {"fields": ", ".join(changed)},
                     object_id=zone.pk, zone=zone.name, before=before,
                     after={f: getattr(zone, f) for f in changed})
    return zone


def assign(user, zone: Zone, *, group=None, target_user=None,
           level: str = AccessLevel.EDIT) -> ZoneAssignment:
    require(user, zone, AccessLevel.MANAGE)
    if bool(group) == bool(target_user):
        raise ValidationFailed(_("Assign the zone either to a group or to a user."))
    if level not in AccessLevel.values:
        raise ValidationFailed(
            _("Unknown access level '%(level)s'. Use one of: %(levels)s.")
            % {"level": level, "levels": ", ".join(AccessLevel.values)}
        )

    assignment, created = ZoneAssignment.objects.get_or_create(
        zone=zone, group=group, user=target_user, level=level,
        defaults={"created_by": user},
    )
    if created:
        audit.record("create", "zone_assignment",
                     summary=_("%(target)s granted %(level)s on %(zone)s")
                     % {"target": group or target_user,
                        "level": AccessLevel(level).label, "zone": zone.display_name},
                     object_id=assignment.pk, zone=zone.name)
    return assignment


def unassign(user, zone: Zone, assignment_id: int) -> None:
    require(user, zone, AccessLevel.MANAGE)
    try:
        assignment = zone.assignments.get(pk=assignment_id)
    except ZoneAssignment.DoesNotExist:
        raise NotFound(_("That assignment does not exist.")) from None
    label = str(assignment)
    assignment.delete()
    audit.record("delete", "zone_assignment", summary=_("Removed: %(label)s") % {"label": label},
                 object_id=assignment_id, zone=zone.name)


def get_transfer_settings(zone: Zone) -> dict:
    """Read the zone's NOTIFY / AXFR / TSIG configuration from PowerDNS."""
    client = get_client()
    return {
        "also_notify": client.get_metadata(zone.name, "ALSO-NOTIFY"),
        "allow_axfr_from": client.get_metadata(zone.name, "ALLOW-AXFR-FROM"),
        "tsig_allow_axfr": client.get_metadata(zone.name, "TSIG-ALLOW-AXFR"),
        "axfr_source": client.get_metadata(zone.name, "AXFR-SOURCE"),
    }


def update_transfer_settings(user, zone: Zone, *, also_notify: list[str] | None = None,
                             allow_axfr_from: list[str] | None = None,
                             tsig_allow_axfr: list[str] | None = None) -> dict:
    """Set per-zone notify targets, AXFR ACL and TSIG keys.

    PowerDNS stores anything here and reports nothing: a host name among the
    NOTIFY targets is ignored, and so is an address it cannot read. So names
    are resolved, and what cannot be used is refused before anything is written.
    """
    from apps.zones.slaves import resolve_notify_targets

    require(user, zone, AccessLevel.MANAGE)
    refuse_unstorable(*(also_notify or []), *(allow_axfr_from or []), *(tsig_allow_axfr or []))
    if also_notify is not None:
        also_notify, unresolved = resolve_notify_targets(_clean_list(also_notify))
        if unresolved:
            raise ValidationFailed(
                _("NOTIFY targets that do not resolve: %(names)s. Enter their addresses.")
                % {"names": ", ".join(unresolved)}
            )
    if allow_axfr_from is not None:
        allow_axfr_from = _networks(allow_axfr_from)

    client = get_client()
    before = get_transfer_settings(zone)

    if also_notify is not None:
        client.set_metadata(zone.name, "ALSO-NOTIFY", also_notify)
    if allow_axfr_from is not None:
        client.set_metadata(zone.name, "ALLOW-AXFR-FROM", allow_axfr_from)
    if tsig_allow_axfr is not None:
        client.set_metadata(zone.name, "TSIG-ALLOW-AXFR", _clean_list(tsig_allow_axfr))

    after = get_transfer_settings(zone)
    audit.record("update", "zone_transfer",
                 summary=_("Transfer settings changed for %(zone)s") % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name, before=before, after=after)
    return after


def notify_secondaries(user, zone: Zone) -> None:
    require(user, zone, AccessLevel.MANAGE)
    get_client().notify(zone.name)
    audit.record("update", "zone",
                 summary=_("NOTIFY sent for %(zone)s") % {"zone": zone.display_name},
                 object_id=zone.pk, zone=zone.name)


def export_zonefile(user, zone: Zone) -> str:
    require(user, zone, AccessLevel.READ)
    return _export(get_client(), zone)


def _export(client, zone: Zone) -> str:
    """The zone file of PowerDNS, with the TTLs that the record sets are meant to have.

    One that is lowered ahead of an expiry would stay so after an import.
    """
    text = client.export_zone(zone.name)
    if not zone.record_schedules.exists():
        return text
    from apps.records import schedule

    rrsets = schedule.with_meant_ttls(
        zone, client.get_zone(zone.name, with_records=True).get("rrsets", []))
    meant = {(canonical(r["name"]), r["type"]): str(r["ttl"]) for r in rrsets
             if "served_ttl" in r}
    lines, quoted = text.split("\n"), False
    for index, line in enumerate(lines):
        # Name, TTL, class, type and content. A quoted text can go on in the next line.
        fields = line.split("\t", 4)
        if not quoted and len(fields) == 5:
            fields[1] = meant.get((canonical(fields[0]), fields[3]), fields[1])
            lines[index] = "\t".join(fields)
        quoted ^= len(re.findall(r'(?<!\\)(?:\\\\)*"', line)) % 2 == 1
    return "\n".join(lines)


def _clean_list(values: list[str]) -> list[str]:
    return [v.strip() for v in values if v and v.strip()]


def _networks(values: list[str]) -> list[str]:
    """Addresses and prefixes for ALLOW-AXFR-FROM, in the spelling PowerDNS reads.

    It stores anything. Of "192.0.2.0/255.255.255.0" it understands a single
    address, and the secondaries are refused.
    """
    result = []
    for value in _clean_list(values):
        if value.upper() == "AUTO-NS":  # "the addresses of the zone's own NS names"
            result.append(value)
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValidationFailed(
                _("'%(value)s' is not an address or prefix that can be allowed to transfer.")
                % {"value": value}
            ) from None
        result.append(str(network) if "/" in value else str(network.network_address))
    return result
