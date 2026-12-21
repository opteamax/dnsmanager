"""BIND zone-file import.

Import is deliberately two-step: parse and diff first, apply only after
somebody has looked at what would change. A zone file pasted from a ticket is
exactly the kind of input that quietly contains a wrong SOA, a stale NS set,
or three thousand records that were meant for a different zone.
"""

from __future__ import annotations

import logging
import time
from contextlib import nullcontext

from django.db import models, transaction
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
from apps.pdns.client import canonical, get_client
from apps.records import schedule
from apps.records import service as record_service
from apps.records.fields import refuse_unstorable
from apps.zones.models import AccessLevel, Zone, ZoneImport, ZoneImportBatch, work_lease
from apps.zones.permissions import has_level, require
from apps.zones.zonefile import SKIPPED_TYPES, Budget, TooMuchData, parse_zonefile

logger = logging.getLogger(__name__)


def build_diff(zone_name: str, rrsets: list[dict], *, replace_existing: bool,
               zone_exists: bool) -> dict:
    """Compare parsed RRsets with what PowerDNS currently holds."""
    current: dict[tuple[str, str], dict] = {}
    if zone_exists:
        rrsets_now = get_client().get_zone(zone_name, with_records=True).get("rrsets", [])
        zone = Zone.objects.filter(name=zone_name).first()
        if zone is not None:
            # A TTL that is lowered ahead of an expiry is not a difference.
            rrsets_now = schedule.with_meant_ttls(zone, rrsets_now)
        for rrset in rrsets_now:
            key = (rrset["name"], rrset["type"])
            current[key] = {
                "ttl": rrset.get("ttl"),
                "records": sorted(r["content"] for r in rrset.get("records", [])),
                "disabled": sorted(r["content"] for r in rrset.get("records", [])
                                   if r.get("disabled")),
            }

    added, changed, unchanged, removed = [], [], [], []

    for rrset in rrsets:
        key = (rrset["name"], rrset["type"])
        incoming = sorted(rrset["records"])
        existing = current.get(key)
        if existing is None:
            added.append({**rrset, "records": incoming})
        elif (existing["records"] != incoming or existing["ttl"] != rrset["ttl"]
                or existing["disabled"]):
            # A file knows no disabled records: the ones it has are switched on.
            changed.append({**rrset, "records": incoming, "previous": existing})
        else:
            unchanged.append({**rrset, "records": incoming})

    if replace_existing:
        incoming_keys = {(r["name"], r["type"]) for r in rrsets}
        for (name, rtype), existing in current.items():
            # The SOA is never deleted: a zone without one is broken, and the
            # serial PowerDNS maintains is more trustworthy than the file's.
            if rtype in {"SOA"} | SKIPPED_TYPES:
                continue
            if (name, rtype) not in incoming_keys:
                removed.append({"name": name, "type": rtype, "records": existing["records"],
                                "disabled": existing["disabled"]})

    return {
        "added": added,
        "changed": changed,
        "removed": removed,
        "unchanged_count": len(unchanged),
    }


def _check_unchanged(record: ZoneImport) -> bool:
    """Refuse an import whose zone no longer is what the file was compared with.

    Returns whether the zone has the content of the file already, as after an
    import that was interrupted before it could note that it was done.

    Whole record sets are replaced and deleted. What somebody has added to one
    since would be gone, and nobody was shown that it is there.
    """
    def essence(diff: dict) -> list:
        # Without the SOA, whose serial moves with every change. It stays as it is.
        return [sorted(([r["name"], r["type"], r["records"], r.get("disabled"), r.get("ttl"),
                         r.get("previous")]
                        for r in diff.get(part, []) if r["type"] != "SOA"),
                       key=lambda entry: entry[:2])
                for part in ("added", "changed", "removed")]

    now = build_diff(record.zone_name, record.parsed_rrsets or [],
                     replace_existing=record.replace_existing, zone_exists=True)
    if not any(essence(now)):
        return True
    if essence(now) != essence(record.diff or {}):
        raise Conflict(
            _("Zone %(zone)s was changed after this file was compared with it. Upload the file "
              "again to see what the import would do now.")
            % {"zone": record.zone_name.rstrip(".")}
        )
    return False


def _is_lost(zone: Zone | None) -> bool:
    """Is the zone known here, but gone from PowerDNS?

    The file is then the content of a new zone, while the settings and
    assignments of the old one are still there for it.
    """
    if zone is None:
        return False
    try:
        get_client().get_zone(zone.name, with_records=False)
    except NotFound:
        # The sync would find out as well, a few minutes later.
        Zone.objects.filter(pk=zone.pk, missing_since__isnull=True).update(
            missing_since=timezone.now(), sync_error=_("PowerDNS does not have this zone."))
        return True
    return False


def _find_zone(raw_name: str) -> tuple[str, Zone | None]:
    """The zone a file is for: its name, and the zone itself if it exists."""
    from apps.zones.services import normalise_zone_name

    name = canonical(raw_name)
    zone = Zone.objects.filter(name=name).first()
    if zone is None:
        name = normalise_zone_name(raw_name)
        zone = Zone.objects.filter(name=name).first()
    return name, zone


def stage_import(user, *, zone_name: str, content: str, filename: str = "",
                 replace_existing: bool = False) -> ZoneImport:
    """Parse an uploaded file and store the result for review."""
    if "\0" in content:
        raise ValidationFailed(_("This is not a text file."))
    refuse_unstorable(zone_name, filename)
    zone_name, zone = _find_zone(zone_name)

    if zone is None or not has_level(user, zone, AccessLevel.READ):
        # The same answer for a zone that is somebody else's: that it is here
        # is not for everybody to know.
        if not getattr(user, "is_dns_admin", False):
            raise PermissionDenied(
                _("Zone %(zone)s does not exist. Only a DNS administrator can create it.")
                % {"zone": zone_name.rstrip(".")}
            )
    else:
        require(user, zone, AccessLevel.EDIT)
    create = zone is None or _is_lost(zone)

    record = ZoneImport(
        zone_name=zone_name,
        raw_content=content,
        source_filename=filename[-255:],
        create_zone=create,
        replace_existing=replace_existing,
        created_by=user,
    )
    try:
        rrsets = parse_zonefile(content, zone_name)
        record.parsed_rrsets = rrsets
        record.diff = build_diff(zone_name, rrsets, replace_existing=replace_existing,
                                 zone_exists=not create)
    except ValidationFailed as exc:
        record.state = ZoneImport.State.FAILED
        record.error = str(exc)
        record.save()
        raise

    record.save()
    audit.record("create", "zone_import",
                 summary=_("Zone file parsed for %(zone)s") % {"zone": zone_name.rstrip(".")},
                 object_id=record.pk, zone=zone_name,
                 after={"added": len(record.diff["added"]),
                        "changed": len(record.diff["changed"]),
                        "removed": len(record.diff["removed"])})
    return record


def apply_import(user, record: ZoneImport) -> ZoneImport:
    """Apply a previously staged import.

    An import is a bulk edit and obeys the same rules as one edit at a time,
    whether or not it creates its zone: see :func:`_operations`. A zone with
    four-eyes approval gets a change request instead of a write.

    A refusal leaves everything as it was, and the import can be applied again
    once the reason is gone. A write that fails ends it.
    """
    from apps.zones.services import announce_zone, create_zone

    if record.created_by_id != getattr(user, "pk", None) \
            and not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only the person who uploaded this file can apply it."))
    if not record.claim():
        raise ValidationFailed(_("This import has already been processed."))

    created, restored = None, False
    state_on_error = ZoneImport.State.PARSED
    try:
        zone = _reviewed_zone(user, record)
        restored = (zone is not None and record.create_zone
                    and record.created_zone_id is None)
        if zone is None or restored:
            # Checked before the zone exists: creating it puts it on the public
            # nameservers, and a refusal after that leaves it there, empty.
            _operations(user, Zone(name=record.zone_name, lua_records_enabled=bool(
                zone and zone.lua_records_enabled)), record)
            zone = created = create_zone(user, record.zone_name,
                                         description=_("Created by zone-file import."),
                                         for_import=record)

        with record_service.zone_write_lock(zone):
            # As it is now that nobody else is writing.
            zone.refresh_from_db()
            # The exception is for ACME clients, which cannot wait. Only this
            # copy is changed, it is never saved.
            zone.acme_without_approval = False
            done = not record.create_zone and _check_unchanged(record)
            operations = _operations(user, zone, record)
            if done and zone.approval_required:
                operations = []  # nothing is left for anybody to approve
            # Otherwise written again although it is there: the audit entry and
            # what else follows a write may be missing.
            summary = (_("Import %(count)d record set(s) into %(zone)s")
                       % {"count": len(operations), "zone": zone.display_name})
            state_on_error = ZoneImport.State.FAILED
            # A change request exists only in this database, so it and the note
            # that there is one are stored together: carrying on after an
            # interruption must not submit a second one.
            with transaction.atomic() if zone.approval_required else nullcontext():
                result = {"applied": True}
                if operations:
                    result = record_service._submit(user, zone, operations, summary=summary,
                                                    before=[record.diff], zone_name=zone.name,
                                                    plan=schedule.UNCHECKED)
                # Its content is there. Whatever fails now is no reason to take
                # the zone away again.
                created = None
                if record.create_zone:
                    # Not before: a secondary that fetched the zone while it
                    # was empty may find the same serial on the full one.
                    announce_zone(zone, actor=user)
                if result.get("applied", True):
                    record.state = ZoneImport.State.APPLIED
                    record.applied_at = timezone.now()
                else:
                    record.state = ZoneImport.State.QUEUED
                record.save(update_fields=["state", "applied_at"])
    except Exception as exc:
        if created is not None:
            state_on_error = ZoneImport.State.FAILED
            _withdraw_zone(user, created, keep_settings=restored)
            record.created_zone = None
        record.state = state_on_error
        record.applied_at = None
        record.error = (public_error(exc, f"import of {record.zone_name}")
                        if state_on_error == ZoneImport.State.FAILED else "")
        record.save(update_fields=["state", "applied_at", "error"])
        raise
    return record


def _reviewed_zone(user, record: ZoneImport) -> Zone | None:
    """The existing zone to write to, or None if this import creates it.

    What was reviewed was a comparison with the zone as it was — or was not —
    at that moment. A zone that has appeared since belongs to somebody, may
    need approval, and has content nobody compared the file with.
    """
    if record.batch_id and (
        record.batch.imports.filter(zone_name=record.zone_name)
        .filter(state__in=[ZoneImport.State.APPLYING, ZoneImport.State.APPLIED,
                           ZoneImport.State.QUEUED])
        .exclude(pk=record.pk).exists()
    ):
        raise ValidationFailed(
            _("Another file of this archive has already been applied to %(zone)s.")
            % {"zone": record.zone_name.rstrip(".")}
        )

    zone = Zone.objects.filter(name=record.zone_name).first()
    if record.create_zone and zone is None:
        if not getattr(user, "is_dns_admin", False):
            raise PermissionDenied(_("Only a DNS administrator may create zones."))
        return None
    if zone is None:
        raise ValidationFailed(
            _("Zone %(zone)s was deleted after this file was compared with it. Upload the "
              "file again.") % {"zone": record.zone_name.rstrip(".")}
        )
    require(user, zone, AccessLevel.EDIT)
    if record.create_zone and record.created_zone_id is None and zone.missing_since:
        if not getattr(user, "is_dns_admin", False):
            raise PermissionDenied(_("Only a DNS administrator may create zones."))
        if zone.approval_required:
            raise ValidationFailed(
                _("%(zone)s needs approval for changes, and is missing from PowerDNS. Restoring "
                  "it writes its whole content at once: switch approval off in its settings, "
                  "import the file, and switch it on again.") % {"zone": zone.display_name}
            )
        return zone
    if record.create_zone and record.created_zone_id != zone.pk:
        raise ValidationFailed(
            _("Zone %(zone)s was created after this file was reviewed. Upload the file again "
              "to compare it with what the zone holds now.") % {"zone": zone.display_name}
        )
    return zone


def _operations(user, zone: Zone, record: ZoneImport) -> list[dict]:
    """What the import would write, checked against every rule an edit obeys.

    Every type it touches — written or deleted — needs the right to edit that
    type (NS and SOA need manage, LUA needs an administrator on a zone that
    allows it), and every name has to be this zone's to hold.

    ``zone`` may be one that is not stored yet.
    """
    # Deletions first: PowerDNS works through the list in order and refuses a
    # CNAME for as long as the record it replaces is there.
    from apps.zones.services import soa_above

    diff = record.diff or {}
    operations = [record_service._delete_op(rrset["name"], rrset["type"])
                  for rrset in diff.get("removed", [])]
    differs = {(rrset["name"], rrset["type"])
               for part in ("added", "changed") for rrset in diff.get(part, [])}
    for rrset in record.parsed_rrsets or []:
        if (rrset["name"], rrset["type"]) not in differs:
            continue
        if rrset["type"] == "SOA":
            if not record.create_zone:
                # Keep the running SOA: importing an old serial would stop every
                # secondary from transferring until the file's serial is passed.
                continue
            # The same for a zone that PowerDNS had lost, or has begun to count.
            rrset = {**rrset, "records": [soa_above(content, zone.serial)
                                          for content in rrset["records"]]}
        operations.append(record_service._rrset_op(
            rrset["name"], rrset["type"], rrset["ttl"],
            [{"content": content, "disabled": False} for content in rrset["records"]],
        ))

    for rtype in sorted({op["type"] for op in operations}):
        if rtype.startswith("TYPE") and rtype[4:].isdigit():
            # RFC 3597 generic syntax hides the type behind its number, and
            # would walk past every per-type rule.
            raise ValidationFailed(
                _("The file uses the generic type %(type)s, which cannot be imported. "
                  "Write the type by its name.") % {"type": rtype}
            )
        if rtype == "LUA" and not zone.lua_records_enabled:
            raise ValidationFailed(
                _("The import contains LUA records, which %(zone)s does not allow. A DNS "
                  "administrator has to create the zone if it does not exist, allow LUA "
                  "records in its settings, and import the file again.")
                % {"zone": zone.display_name}
            )
        record_service._guard(user, zone, rtype)

    _check_names(zone, operations, user=user)
    return operations


def _check_names(zone: Zone, operations: list[dict], *, user=None) -> None:
    """Refuse names that belong to a child zone, and plain records on split names."""
    current = record_service._read_zone(zone) if zone.pk else []
    # Judged by what the zone will look like: the file may bring a delegation
    # along with its glue, or delete the split record it replaces.
    result = record_service._after(current, operations)
    delegations = [rrset for rrset in result if rrset["type"] == "NS"]
    lua = [rrset for rrset in result if rrset["type"] == "LUA"]
    children = set(Zone.objects.filter(name__endswith="." + zone.name)
                   .values_list("name", flat=True))

    for op in operations:
        if op["changetype"] == "DELETE":
            continue
        name, rtype = op["name"], op["type"]
        # One query per name, so only for names that can fail.
        labels = name.split(".")
        if not ("." + name).endswith("." + zone.name) or any(
                ".".join(labels[i:]) in children for i in range(len(labels) - 1)):
            record_service._check_in_zone(zone, name, rtype, delegations, user=user)
        if lua and record_service._split_at(lua, name, rtype) is not None:
            raise ValidationFailed(
                _("%(name)s answers %(type)s through split horizon. A plain record next to "
                  "it would be given to the internal networks too. Remove the record from "
                  "the file, or delete the split record first.")
                % {"name": record_service.relative_name(name, zone.name), "type": rtype}
            )
    # Only names with a scripted answer can clash, and each one costs a look at
    # the whole zone.
    scripted = {rrset["name"] for rrset in lua}
    record_service._check_scripted(zone, current,
                                   [op for op in operations if op["name"] in scripted])


def _withdraw_zone(user, zone: Zone, *, keep_settings: bool) -> None:
    """Remove a zone again whose content could not be written."""
    try:
        # Not delete_zone(): the secondaries have not been told of this zone
        # yet. What they have under its name is somebody else's, in a migration
        # the copy that is answering the public.
        try:
            get_client().delete_zone(zone.name)
        except NotFound:
            pass
        if keep_settings:
            Zone.objects.filter(pk=zone.pk).update(missing_since=timezone.now())
        else:
            audit.record("delete", "zone", object_id=zone.pk, zone=zone.name, actor=user,
                         summary=_("Zone %(zone)s removed again: its import failed")
                         % {"zone": zone.display_name})
            zone.delete()
    except Exception as exc:
        logger.warning("could not remove %s after its import failed", zone.name, exc_info=True)
        audit.record("error", "zone", success=False, detail=str(exc),
                     summary=_("%(zone)s was created by an import that failed, and could not be "
                               "removed again") % {"zone": zone.display_name},
                     object_id=zone.pk, zone=zone.name, actor=user)


# ─────────────────────────────────────────────────────────────────────────────
# Bulk import: an archive of zone files
# ─────────────────────────────────────────────────────────────────────────────

def stage_bulk_import(user, *, filename: str, data: bytes,
                      replace_existing: bool = True) -> ZoneImportBatch:
    """Unpack an upload and stage one import per zone file it contains.

    Nothing is written to PowerDNS here. Every file is parsed and diffed
    against the zone it claims to be for, and the whole batch waits for a
    human to look at it — which for a migration means seeing, before anything
    happens, that 300 zones will be created and one existing zone will lose
    forty records.
    """
    refuse_unstorable(filename)
    batch = ZoneImportBatch(
        source_filename=filename[-255:],
        replace_existing=replace_existing,
        created_by=user,
    )
    # Read completely before anything is stored: an archive that is refused, or
    # whose request is cut short, must not look like one waiting to be applied.
    records = _read_files(user, batch, filename, data)
    with transaction.atomic():
        batch.save()
        for record in records:
            record.batch = batch
            record.save()

    audit.record("create", "zone_import_batch",
                 summary=_("Archive parsed: %(zones)d zone(s) from %(file)s")
                 % {"zones": len(records), "file": filename or "upload"},
                 object_id=batch.pk,
                 after={"zones": len(records), "skipped": len(batch.skipped)})
    return batch


def _read_files(user, batch: ZoneImportBatch, filename: str, data: bytes) -> list[ZoneImport]:
    """The imports an archive amounts to, not stored yet. Fills ``batch.skipped``."""
    from apps.zones.archive import extract, guess_zone_name

    files, skipped = extract(filename, data)
    batch.skipped = skipped
    if not files:
        raise ValidationFailed(_("The upload contained no zone files."))

    records: list[ZoneImport] = []
    staged: dict[str, list[ZoneImport]] = {}
    is_admin = bool(getattr(user, "is_dns_admin", False))
    budget = Budget()

    for item in files:
        zone_name = guess_zone_name(item.filename, item.content)
        if not zone_name:
            skipped.append({"file": item.filename,
                            "reason": str(_("could not tell which zone this file is for"))})
            continue

        try:
            canonical_name, zone = _find_zone(zone_name)
        except ValidationFailed as exc:
            skipped.append({"file": item.filename, "reason": str(exc)})
            continue

        # Permission is decided per zone, not per upload: a batch may legitimately
        # mix zones the user owns with zones they do not, and the ones they do
        # own should still import. A zone they cannot see gets the same reason as
        # one that is not here.
        if not is_admin and (zone is None or not has_level(user, zone, AccessLevel.READ)):
            skipped.append({"file": item.filename,
                            "reason": str(_("zone %(zone)s does not exist and you may not "
                                            "create it") % {"zone": zone_name})})
            continue
        if zone is not None and not has_level(user, zone, AccessLevel.EDIT):
            skipped.append({"file": item.filename,
                            "reason": str(_("you may not edit %(zone)s") % {"zone": zone_name})})
            continue

        create = zone is None or _is_lost(zone)
        record = ZoneImport(
            zone_name=canonical_name,
            raw_content=item.content,
            source_filename=item.filename[-255:],
            create_zone=create,
            replace_existing=batch.replace_existing,
            created_by=user,
        )
        try:
            rrsets = parse_zonefile(item.content, canonical_name, budget)
            record.parsed_rrsets = rrsets
            record.diff = build_diff(canonical_name, rrsets,
                                     replace_existing=batch.replace_existing,
                                     zone_exists=not create)
        except TooMuchData:
            raise
        except ValidationFailed as exc:
            record.state = ZoneImport.State.FAILED
            record.error = str(exc)
            record.selected = False
        records.append(record)
        if record.state == ZoneImport.State.PARSED:
            staged.setdefault(canonical_name, []).append(record)

    for same_zone in staged.values():
        if len(same_zone) > 1:
            # Typically the views of a BIND server: one internal, one external.
            # Which of them is meant cannot be told from here, and choosing the
            # wrong one publishes internal names.
            for record in same_zone:
                record.selected = False
                record.error = _(
                    "The archive has several files for this zone: %(files)s. Select the one "
                    "to import."
                ) % {"files": ", ".join(r.source_filename for r in same_zone)}
    return records


def apply_bulk_import(user, batch: ZoneImportBatch) -> ZoneImportBatch:
    """Apply every selected zone of a batch, and wait for it.

    Takes seconds per zone. Inside a web request use :func:`start_bulk_import`.
    """
    _take_batch(user, batch)
    continue_bulk_import(batch.pk, user)
    batch.refresh_from_db()
    return batch


def start_bulk_import(user, batch: ZoneImportBatch) -> ZoneImportBatch:
    """Apply every selected zone of a batch in the background.

    Returns at once with the batch in state APPLYING; ``batch.progress()``
    says how far it is. Ends as APPLIED or PARTIAL. May be called again for a
    batch whose worker has died (``batch.is_stalled``).
    """
    from apps.zones.tasks import apply_import_batch

    previous = _take_batch(user, batch)

    def enqueue():
        try:
            apply_import_batch.delay(batch.pk, user.pk)
        except Exception as exc:
            ZoneImportBatch.objects.filter(pk=batch.pk).update(state=previous,
                                                               last_activity_at=None)
            raise BackendError(f"Could not start the background task: {exc}") from exc

    transaction.on_commit(enqueue)
    return batch


def _take_batch(user, batch: ZoneImportBatch) -> str:
    """Move a batch to APPLYING for the caller, returning the state it had."""
    State = ZoneImportBatch.State
    if batch.created_by_id != user.pk and not getattr(user, "is_dns_admin", False):
        raise PermissionDenied(_("Only the person who uploaded this batch can apply it."))

    previous = batch.state
    with transaction.atomic():
        now = timezone.now()
        stalled = models.Q(state=State.APPLYING) & (
            models.Q(last_activity_at__isnull=True)
            | models.Q(last_activity_at__lt=now - work_lease()))
        # Conditional, so that of two clicks on "apply" only one starts it.
        if not (ZoneImportBatch.objects.filter(pk=batch.pk)
                .filter(models.Q(state__in=[State.PARSED, State.PARTIAL]) | stalled)
                .update(state=State.APPLYING, last_activity_at=now, error="")):
            raise ValidationFailed(_("This batch has already been processed."))
        # An interrupted batch may have nothing left but to be closed.
        if previous != State.APPLYING and not batch.imports.filter(selected=True, state__in=[
                ZoneImport.State.PARSED, ZoneImport.State.APPLYING]).exists():
            raise ValidationFailed(_("No zone is selected."))
    batch.refresh_from_db()
    return previous


def continue_bulk_import(batch_id: int, user, *, seconds: float | None = None) -> float | None:
    """Work on a batch in state APPLYING, for at most ``seconds``.

    One zone failing must not abandon the other three hundred — the whole
    point of a bulk import is that it finishes, and tells you afterwards which
    parts did not.

    Returns None when the batch is finished, otherwise the number of seconds
    after which to call this again. Every zone is claimed on its own, so a
    second call in parallel, or one after a crash, applies nothing twice.
    """
    batch = ZoneImportBatch.objects.filter(pk=batch_id).first()
    if batch is None or batch.state != ZoneImportBatch.State.APPLYING:
        return None
    if user is None or not user.is_active:
        ZoneImportBatch.objects.filter(pk=batch_id, state=batch.state).update(
            state=ZoneImportBatch.State.PARTIAL,
            error=_("The account that started this import is no longer active."),
        )
        return None

    deadline = None if seconds is None else time.monotonic() + seconds
    selected = batch.imports.filter(selected=True)
    while True:
        record = selected.filter(ZoneImport.claimable()).order_by("pk").first()
        if record is None:
            break
        if deadline is not None and time.monotonic() >= deadline:
            return 0
        ZoneImportBatch.objects.filter(pk=batch_id).update(last_activity_at=timezone.now())
        try:
            apply_import(user, record)
        except Exception as exc:
            logger.warning("import of %s failed: %s", record.zone_name, exc)
            # A refused import could be applied again on its own. In a batch it
            # is an outcome like any other. One that another worker holds is
            # not ours to judge.
            ZoneImport.objects.filter(ZoneImport.claimable(), pk=record.pk).update(
                state=ZoneImport.State.FAILED,
                error=public_error(exc, f"import of {record.zone_name}"),
            )

    if selected.filter(state=ZoneImport.State.APPLYING).exists():
        # Held by a worker that is still at it, or that died: then the claim
        # runs out, and one of the next calls takes the zone over.
        return 60

    progress = batch.progress()
    state = ZoneImportBatch.State.PARTIAL if progress["failed"] else ZoneImportBatch.State.APPLIED
    if ZoneImportBatch.objects.filter(pk=batch_id, state=batch.state).update(
            state=state, applied_at=timezone.now()):
        audit.record("update", "zone_import_batch",
                     summary=_("Archive applied: %(applied)d zone(s), %(failed)d failure(s)")
                     % {"applied": progress["applied"], "failed": progress["failed"]},
                     object_id=batch_id, success=not progress["failed"],
                     after={key: progress[key] for key in ("applied", "queued", "failed")})
    return None
