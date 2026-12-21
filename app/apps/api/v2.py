"""The documented JSON API.

Zones, records, DNSSEC, approvals, imports and certificates, through the same
service layer as the web interface — so automation is a first-class client
rather than a retrofit. Accounts, notifications, branding and the audit log are
managed in the interface only. OpenAPI documentation is served at
``/api/v2/docs``.
"""

from __future__ import annotations

import logging
from typing import Literal

from django.core.exceptions import NON_FIELD_ERRORS, ValidationError
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404
from ninja import File, NinjaAPI, Query, UploadedFile
from ninja.errors import HttpError

from apps.accounts.middleware import needs_enrolment
from apps.accounts.models import Group
from apps.accounts.signin import check_code, check_password
from apps.api import schemas
from apps.api.auth import AUTH, issue_jwt
from apps.api.domains import router as domains_router
from apps.api.text import StorableParser
from apps.core.exceptions import DnsManagerError, ValidationFailed, public_error
from apps.dnssec import service as dnssec_service
from apps.dnssec.models import KeyRollover
from apps.pdns.client import canonical
from apps.records import ptr as ptr_service
from apps.records import schedule as schedule_service
from apps.records import service as record_service
from apps.records.types import RECORD_TYPES, types_for_zone
from apps.zones import importer
from apps.zones import services as zone_services
from apps.zones.models import (
    AccessLevel,
    ChangeRequest,
    Nameserver,
    NameserverSet,
    SlaveZoneState,
    Zone,
)
from apps.zones.permissions import effective_level, has_level, require, visible_zones
from apps.zones.permissions import get_zone as visible_zone

logger = logging.getLogger(__name__)

api = NinjaAPI(
    title="dnsmanager API",
    version="2.0.0",
    description=(
        "Manage PowerDNS zones, records, DNSSEC and reverse delegation.\n\n"
        "Authenticate with a personal API token (`Authorization: Bearer dnsm_…`) "
        "or a JWT obtained from `POST /auth/token`."
    ),
    urls_namespace="api-v2",
    parser=StorableParser(),
)


@api.exception_handler(DnsManagerError)
def handle_domain_error(request, exc: DnsManagerError):
    """Report service-layer errors with the status the caller can act on."""
    return api.create_response(request, {"detail": public_error(exc, f"API {request.path}")},
                               status=exc.http_status)


@api.exception_handler(HttpError)
def handle_http_error(request, exc: HttpError):
    """Ninja calls every failure to read a body unparsable; ours says what is wrong."""
    if isinstance(exc.__cause__, DnsManagerError):
        return handle_domain_error(request, exc.__cause__)
    return api.create_response(request, {"detail": str(exc)}, status=exc.status_code)


@api.exception_handler(ValidationError)
def handle_invalid_model(request, exc: ValidationError):
    """What ``full_clean`` refused, in one line per field."""
    if hasattr(exc, "error_dict"):
        details = "; ".join(
            " ".join(messages) if field == NON_FIELD_ERRORS else f"{field}: {' '.join(messages)}"
            for field, messages in exc.message_dict.items())
        errors = [error for field_errors in exc.error_dict.values() for error in field_errors]
    else:
        details, errors = " ".join(exc.messages), exc.error_list
    duplicate = all(error.code in ("unique", "unique_together") for error in errors)
    return api.create_response(request, {"detail": details}, status=409 if duplicate else 400)


@api.exception_handler(IntegrityError)
def handle_integrity_error(request, exc: IntegrityError):
    """Two requests got past the same check; the database let one of them in."""
    logger.warning("API %s: refused by the database", request.path, exc_info=True)
    return api.create_response(
        request, {"detail": "The change conflicts with existing data."}, status=409)


def _zone_out(zone: Zone, user) -> dict:
    return {
        "id": zone.pk,
        "name": zone.name,
        "display_name": zone.display_name,
        "kind": zone.kind,
        "is_reverse": zone.is_reverse,
        "serial": zone.serial,
        "record_count": zone.record_count,
        "dnssec_enabled": zone.dnssec_enabled,
        "approval_required": zone.approval_required,
        "acme_without_approval": zone.acme_without_approval,
        "description": zone.description,
        "nameserver_set": zone.nameserver_set.name if zone.nameserver_set else None,
        "access_level": effective_level(user, zone),
    }


api.add_router("/dns/domains", domains_router, auth=AUTH)


# ── Authentication ──────────────────────────────────────────────────────────

@api.post("/auth/token", response={200: schemas.TokenResponse, 401: schemas.Message},
          auth=None, tags=["Authentication"], summary="Exchange credentials for a JWT")
def auth_token(request, payload: schemas.TokenRequest):
    user = check_password(request, payload.username, payload.password)
    if user is None:
        return 401, {"detail": "Wrong user name or password."}
    if (user.auth_provider == "local" and user.has_totp
            and not check_code(request, user, payload.code or "")):
        return 401, {"detail": "A valid authentication code is required."}
    if needs_enrolment(user):
        return 401, {"detail": "This installation requires two-factor authentication. "
                               "Set it up in the web interface first."}
    return 200, issue_jwt(user)


@api.get("/auth/whoami", auth=AUTH, tags=["Authentication"],
         summary="The account behind the current credentials")
def whoami(request):
    user = request.auth
    return {
        "username": user.get_username(),
        "display_name": user.display_name,
        "is_dns_admin": user.is_dns_admin,
        "auth_provider": user.auth_provider,
        "groups": [g.name for g in user.dns_groups.all()],
    }


# ── Record types ────────────────────────────────────────────────────────────

@api.get("/record-types", auth=AUTH, tags=["Record types"],
         summary="Every supported record type and its fields")
def list_record_types(request, zone_id: int | None = None):
    """The catalogue that drives the record editor.

    Passing a zone filters it to what that zone accepts — forward types are
    not offered in a reverse zone, and LUA only where it is enabled.
    """
    if zone_id:
        zone = visible_zone(request.auth, zone_id)
        types = types_for_zone(is_reverse=zone.is_reverse,
                               lua_enabled=zone.lua_records_enabled)
    else:
        types = list(RECORD_TYPES)
    return [rt.as_dict() for rt in types]


# ── Zones ───────────────────────────────────────────────────────────────────

@api.get("/zones", response=list[schemas.ZoneOut], auth=AUTH, tags=["Zones"],
         summary="Zones you have access to")
def list_zones(request, search: str = "", reverse: bool | None = None,
               limit: int = Query(default=200, ge=0, le=1000),
               offset: int = Query(default=0, ge=0, le=2**31 - 1)):
    queryset = visible_zones(request.auth)
    if search:
        queryset = queryset.filter(name__icontains=search.strip().lower())
    if reverse is not None:
        queryset = queryset.filter(is_reverse=reverse)
    return [_zone_out(z, request.auth) for z in queryset.order_by("name")[offset:offset + limit]]


@api.post("/zones", response={201: schemas.ZoneOut}, auth=AUTH, tags=["Zones"],
          summary="Create a zone")
def create_zone(request, payload: schemas.ZoneIn):
    nameserver_set = (get_object_or_404(NameserverSet, pk=payload.nameserver_set_id)
                      if payload.nameserver_set_id else None)
    wanted_groups = set(payload.assign_groups or [])
    if Group.objects.filter(pk__in=wanted_groups).count() != len(wanted_groups):
        # Checked first: the zone is created in PowerDNS before it is assigned.
        raise ValidationFailed("assign_groups names a group that does not exist.")
    zone = zone_services.create_zone(
        request.auth, payload.name, nameservers=payload.nameservers,
        nameserver_set=nameserver_set, kind=payload.kind.capitalize(),
        description=payload.description, assign_groups=payload.assign_groups,
        approval_required=payload.approval_required,
    )
    return 201, _zone_out(zone, request.auth)


@api.get("/zones/{zone_id}", response=schemas.ZoneOut, auth=AUTH, tags=["Zones"])
def get_zone(request, zone_id: int):
    return _zone_out(visible_zone(request.auth, zone_id), request.auth)


@api.patch("/zones/{zone_id}", response=schemas.ZoneOut, auth=AUTH, tags=["Zones"],
           summary="Change zone settings")
def update_zone(request, zone_id: int, payload: schemas.ZoneSettingsIn):
    zone = visible_zone(request.auth, zone_id)
    nameserver_set = (get_object_or_404(NameserverSet, pk=payload.nameserver_set_id)
                      if payload.nameserver_set_id else None)
    zone = zone_services.update_zone_settings(
        request.auth, zone,
        nameserver_set=nameserver_set,
        update_ns_records=payload.update_ns_records,
        approval_required=payload.approval_required,
        acme_without_approval=payload.acme_without_approval,
        ipam_sync_enabled=payload.ipam_sync_enabled,
        lua_records_enabled=payload.lua_records_enabled,
        description=payload.description,
    )
    return _zone_out(zone, request.auth)


@api.delete("/zones/{zone_id}", response={200: schemas.LeftBehindOut, 204: None}, auth=AUTH,
            tags=["Zones"], summary="Delete a zone and all its records")
def delete_zone(request, zone_id: int):
    """204 when nothing is left of it. 200 when it is deleted here, but may still be
    served by secondaries: ``left_behind`` says by which, and what to do."""
    zone = visible_zone(request.auth, zone_id)
    left = zone_services.left_behind(zone_services.delete_zone(request.auth, zone))
    return (200, {"left_behind": left}) if left else (204, None)


@api.get("/zones/{zone_id}/export", auth=AUTH, tags=["Zones"],
         summary="Export the zone in BIND format")
def export_zone(request, zone_id: int):
    zone = visible_zone(request.auth, zone_id)
    return {"zone": zone.name, "zonefile": zone_services.export_zonefile(request.auth, zone)}


@api.post("/zones/{zone_id}/notify", response={202: schemas.Message}, auth=AUTH, tags=["Zones"],
          summary="Send NOTIFY to the zone's secondaries")
def notify_zone(request, zone_id: int):
    zone = visible_zone(request.auth, zone_id)
    zone_services.notify_secondaries(request.auth, zone)
    return 202, {"detail": "NOTIFY sent."}


@api.get("/zones/{zone_id}/secondaries", auth=AUTH, tags=["Zones"],
         summary="What each secondary is doing with this zone")
def zone_secondaries(request, zone_id: int):
    zone = visible_zone(request.auth, zone_id)
    return _without_backend_errors(request.auth, zone, [
        {"nameserver": state.nameserver.hostname,
         "provisioning": state.nameserver.provisioning,
         "state": state.state, "serial": state.serial,
         "message": state.message, "checked_at": state.checked_at}
        for state in zone.slave_states.select_related("nameserver")
    ])


# In place of what a secondary's API or a library said, which names internal hosts.
HIDDEN_REASON = "Failed. The zone's managers can see the reason."


def _without_backend_errors(user, zone: Zone, rows: list[dict]) -> list[dict]:
    """Keep what a secondary's API or a library said from mere readers.

    A failure is stored with the original text, which names internal hosts.
    It helps the people who manage the zone, and nobody else.
    """
    if has_level(user, zone, AccessLevel.MANAGE):
        return rows
    return [{**row, "message": HIDDEN_REASON}
            if row.get("state") == SlaveZoneState.State.FAILED else row for row in rows]


@api.post("/zones/{zone_id}/secondaries/provision", auth=AUTH, tags=["Zones"],
          summary="Create the zone on the secondaries that need it")
def provision_secondaries(request, zone_id: int):
    from apps.zones import slaves

    zone = visible_zone(request.auth, zone_id)
    require(request.auth, zone, AccessLevel.MANAGE)
    return slaves.provision_zone(zone, actor=request.auth)


@api.post("/zones/{zone_id}/secondaries/check", auth=AUTH, tags=["Zones"],
          summary="Ask every secondary, over DNS, whether it serves the zone")
def check_secondaries(request, zone_id: int):
    from apps.zones import slaves

    zone = visible_zone(request.auth, zone_id)
    # Queries every secondary while the caller waits.
    require(request.auth, zone, AccessLevel.MANAGE)
    return slaves.check_zone(zone)


@api.get("/zones/{zone_id}/transfer", auth=AUTH, tags=["Zones"],
         summary="NOTIFY targets, AXFR ACL and TSIG keys")
def get_transfer(request, zone_id: int):
    zone = visible_zone(request.auth, zone_id)
    require(request.auth, zone, AccessLevel.MANAGE)
    return zone_services.get_transfer_settings(zone)


@api.put("/zones/{zone_id}/transfer", auth=AUTH, tags=["Zones"])
def set_transfer(request, zone_id: int, payload: schemas.TransferSettingsIn):
    zone = visible_zone(request.auth, zone_id)
    return zone_services.update_transfer_settings(
        request.auth, zone,
        also_notify=payload.also_notify,
        allow_axfr_from=payload.allow_axfr_from,
        tsig_allow_axfr=payload.tsig_allow_axfr,
    )


# ── Assignments ─────────────────────────────────────────────────────────────

@api.get("/zones/{zone_id}/assignments", auth=AUTH, tags=["Zones"],
         summary="Who has access to this zone")
def list_assignments(request, zone_id: int):
    zone = visible_zone(request.auth, zone_id)
    return [
        {"id": a.pk, "level": a.level,
         "group": a.group.name if a.group else None,
         "user": a.user.get_username() if a.user else None}
        for a in zone.assignments.select_related("group", "user")
    ]


@api.post("/zones/{zone_id}/assignments", response={201: schemas.Message}, auth=AUTH,
          tags=["Zones"], summary="Grant access to a group or user")
def add_assignment(request, zone_id: int, payload: schemas.AssignmentIn):
    from apps.accounts.models import User

    zone = visible_zone(request.auth, zone_id)
    group = Group.objects.filter(pk=payload.group_id).first() if payload.group_id else None
    user = User.objects.filter(pk=payload.user_id).first() if payload.user_id else None
    assignment = zone_services.assign(request.auth, zone, group=group, target_user=user,
                                      level=payload.level)
    return 201, {"detail": str(assignment)}


@api.delete("/zones/{zone_id}/assignments/{assignment_id}", response={204: None},
            auth=AUTH, tags=["Zones"])
def remove_assignment(request, zone_id: int, assignment_id: int):
    zone = visible_zone(request.auth, zone_id)
    zone_services.unassign(request.auth, zone, assignment_id)
    return 204, None


# ── Nameserver sets ─────────────────────────────────────────────────────────

def _nameserver_set_out(nameserver_set) -> dict:
    return {
        "id": nameserver_set.pk,
        "name": nameserver_set.name,
        "description": nameserver_set.description,
        "is_default": nameserver_set.is_default,
        "primary_role": nameserver_set.primary_role,
        "primary_hostname": nameserver_set.primary_hostname,
        "servers": [
            {
                "id": server.pk,
                "hostname": server.hostname,
                "address": server.address,
                "include_in_ns": server.include_in_ns,
                "provisioning": server.provisioning,
                "api_url": server.api_url,
                "api_key_set": bool(server.api_key_encrypted),
                "api_server_id": server.api_server_id,
                "api_verify_tls": server.api_verify_tls,
                "notes": server.notes,
            }
            for server in nameserver_set.servers.all()
        ],
        "nameservers": nameserver_set.nameservers,
        "notify_targets": nameserver_set.notify_targets,
        "allow_axfr": nameserver_set.allow_axfr,
        "tsig_keys": nameserver_set.tsig_keys,
        "master_addresses": nameserver_set.master_addresses,
        "soa_primary": nameserver_set.primary,
        "soa_mail": nameserver_set.soa_mail,
        "zone_count": nameserver_set.zone_count,
        "rollout": nameserver_set.rollout,
    }


def _write_servers(user, nameserver_set, servers, before, *, carried: list,
                   delete_zones: bool) -> list[str]:
    """Replace a set's nameservers with what the payload lists.

    Rows absent from the payload are removed, so the API describes the desired
    state rather than accumulating whatever was ever posted. An API key that is
    not sent is kept — otherwise every update without the secret would silently
    disable provisioning.

    ``before`` are the servers whose zones have to be dealt with if they go. What
    is left to do by hand on them is returned.
    """
    names = [canonical(payload.hostname) for payload in servers]
    for name in names:
        if names.count(name) > 1:
            raise ValidationFailed(f"{name}: listed more than once in servers.")

    keep = []
    for index, payload in enumerate(servers):
        existing = nameserver_set.servers.filter(hostname=canonical(payload.hostname)).first()
        uses_api = payload.provisioning == Nameserver.Provisioning.API
        if (uses_api and existing and existing.api_key_encrypted and not payload.api_key
                and payload.api_url != existing.api_url):
            # The stored key goes wherever the URL points; a new URL needs the
            # key sent again, or it would be handed to the new host.
            raise ValidationFailed(f"{payload.hostname}: send api_key again when api_url "
                                   "changes.")
        server = existing or Nameserver(nameserver_set=nameserver_set)
        server.hostname = canonical(payload.hostname)
        server.address = payload.address
        server.include_in_ns = payload.include_in_ns
        server.provisioning = payload.provisioning
        # No credentials are kept for a mode that does not use them.
        server.api_url = payload.api_url if uses_api else ""
        server.api_server_id = payload.api_server_id
        server.api_verify_tls = payload.api_verify_tls
        server.position = payload.position or index
        server.notes = payload.notes
        if not uses_api:
            server.api_key_encrypted = ""
        elif payload.api_key:
            server.api_key = payload.api_key
        # Not the URL's syntax: Django's rule refuses a host name without a
        # dot, which is how servers on an internal network are addressed.
        server.full_clean(exclude=["api_url"])
        server.save()
        keep.append(server)

    left = zone_services.release_servers(user, nameserver_set, before, keep,
                                         carried=carried, delete_zones=delete_zones)
    nameserver_set.servers.exclude(pk__in=[server.pk for server in keep]).delete()
    return left


@api.get("/nameserver-sets", auth=AUTH, tags=["Nameserver sets"],
         summary="Nameserver sets a zone can be created with")
def list_nameserver_sets(request):
    # Secondary API URLs, transfer ACLs and master addresses describe the
    # infrastructure; only the people who may change them need to see them.
    _require_dns_admin(request.auth)
    return [_nameserver_set_out(s) for s in NameserverSet.objects.all()]


def _require_dns_admin(user) -> None:
    from apps.core.exceptions import PermissionDenied

    if not getattr(user, "is_dns_admin", False):
        raise PermissionDenied("Only a DNS administrator may manage nameserver sets.")


@api.post("/nameserver-sets", response={201: dict}, auth=AUTH, tags=["Nameserver sets"])
def create_nameserver_set(request, payload: schemas.NameserverSetIn):
    _require_dns_admin(request.auth)
    with transaction.atomic():
        nameserver_set = NameserverSet(
            **payload.dict(exclude={"apply_to_zones", "delete_placed_zones", "servers"})
        )
        nameserver_set.full_clean()
        nameserver_set.save()
        _write_servers(request.auth, nameserver_set, payload.servers, [], carried=[],
                       delete_zones=False)
        zone_services.save_nameserver_set(request.auth, nameserver_set,
                                          apply_to_zones=payload.apply_to_zones)
    return 201, _nameserver_set_out(nameserver_set)


@api.put("/nameserver-sets/{set_id}", auth=AUTH, tags=["Nameserver sets"])
def update_nameserver_set(request, set_id: int, payload: schemas.NameserverSetIn):
    """A server that still has zones put there from here can only be left out, or
    replaced by another machine under the same name, with ``delete_placed_zones``:
    they are deleted on it first. ``left_behind`` in the answer says what has to be
    deleted by hand, on servers whose API is no longer used."""
    # Checked before anything is written: the service layer's own check comes
    # after the set and its servers are saved, which is too late to matter.
    _require_dns_admin(request.auth)
    nameserver_set = get_object_or_404(NameserverSet, pk=set_id)
    before = zone_services.stored_servers(nameserver_set)
    with zone_services.changing_servers() as carried:
        for field, value in payload.dict(
                exclude={"apply_to_zones", "delete_placed_zones", "servers"}).items():
            setattr(nameserver_set, field, value)
        nameserver_set.full_clean()
        nameserver_set.save()
        left = _write_servers(request.auth, nameserver_set, payload.servers, before,
                              carried=carried, delete_zones=payload.delete_placed_zones)
        zone_services.save_nameserver_set(request.auth, nameserver_set,
                                          apply_to_zones=payload.apply_to_zones)
    return {**_nameserver_set_out(nameserver_set), "left_behind": left}


@api.post("/nameserver-sets/{set_id}/apply", auth=AUTH, tags=["Nameserver sets"],
          response={202: dict},
          summary="Start pushing the set to every zone that uses it; its 'rollout' is the progress")
def apply_nameserver_set(request, set_id: int, update_ns_records: bool = False):
    nameserver_set = get_object_or_404(NameserverSet, pk=set_id)
    return 202, zone_services.start_set_rollout(request.auth, nameserver_set,
                                                update_ns_records=update_ns_records)


@api.delete("/nameserver-sets/{set_id}", response={200: schemas.LeftBehindOut, 204: None},
            auth=AUTH, tags=["Nameserver sets"])
def delete_nameserver_set(request, set_id: int):
    """204, or 200 when zones are left on servers whose API is no longer used:
    ``left_behind`` says what has to be deleted there by hand."""
    left = zone_services.delete_nameserver_set(request.auth,
                                               get_object_or_404(NameserverSet, pk=set_id))
    return (200, {"left_behind": left}) if left else (204, None)


# ── Records ─────────────────────────────────────────────────────────────────

@api.get("/zones/{zone_id}/records", response=list[schemas.RecordOut], auth=AUTH,
         tags=["Records"], summary="All records of a zone")
def list_records(request, zone_id: int, search: str = "", type: str = ""):
    zone = visible_zone(request.auth, zone_id)
    return schedule_service.annotate(
        zone, record_service.list_records(zone, search=search, rtype=type))


def _with_end(result: dict) -> dict:
    """Every written record says when it ends: null when it does not."""
    return {"expires_at": None, "schedule_id": None, **result}


@api.post("/zones/{zone_id}/records", auth=AUTH, tags=["Records"],
          summary="Add a record")
def add_record(request, zone_id: int, payload: schemas.RecordIn):
    """With ``active_from`` in the future nothing is written yet: the answer then
    has ``scheduled: true`` and a ``schedule_id``."""
    zone = visible_zone(request.auth, zone_id)
    return _with_end(record_service.add_record(
        request.auth, zone, name=payload.name, rtype=payload.type, ttl=payload.ttl,
        values=payload.values, content=payload.content, comment=payload.comment,
        window=payload.window(),
    ))


@api.put("/zones/{zone_id}/records/{record_id}", auth=AUTH, tags=["Records"],
         summary="Replace a record")
def update_record(request, zone_id: int, record_id: str, payload: schemas.RecordUpdateIn):
    """With ``active_from`` in the future the change itself is scheduled: the
    record ends at that time and the new one takes its place in the same write."""
    zone = visible_zone(request.auth, zone_id)
    return _with_end(record_service.update_record(
        request.auth, zone, record_id, ttl=payload.ttl, values=payload.values,
        content=payload.content, name=payload.name, comment=payload.comment,
        rtype=payload.type, window=payload.window(),
    ))


@api.delete("/zones/{zone_id}/records/{record_id}", auth=AUTH, tags=["Records"],
            summary="Delete a record")
def delete_record(request, zone_id: int, record_id: str):
    zone = visible_zone(request.auth, zone_id)
    return record_service.delete_record(request.auth, zone, record_id)


@api.put("/zones/{zone_id}/rrsets", auth=AUTH, tags=["Records"],
         summary="Replace a whole record set")
def put_rrset(request, zone_id: int, payload: schemas.RRsetIn):
    zone = visible_zone(request.auth, zone_id)
    if any(value is not None for value in payload.window().values()):
        raise ValidationFailed("A validity window belongs to one record. Set it on the records "
                               "endpoint instead.")
    return record_service.set_rrset(request.auth, zone, name=payload.name, rtype=payload.type,
                                    ttl=payload.ttl, contents=payload.contents,
                                    comment=payload.comment)


# ── Time-limited records ────────────────────────────────────────────────────

@api.put("/zones/{zone_id}/records/{record_id}/expiry", auth=AUTH, tags=["Schedules"],
         summary="Let a live record expire (expires_at or valid_for)")
def set_record_expiry(request, zone_id: int, record_id: str, payload: schemas.WindowIn):
    zone = visible_zone(request.auth, zone_id)
    return schedule_service.set_expiry(request.auth, zone, record_id, payload.window())


@api.get("/zones/{zone_id}/schedules", auth=AUTH, tags=["Schedules"],
         summary="Validity windows: pending and active, with history=true the ended ones too")
def list_schedules(request, zone_id: int, history: bool = False):
    zone = visible_zone(request.auth, zone_id)
    return [schedule_service.describe(row)
            for row in schedule_service.list_schedules(zone, history=history)]


@api.delete("/zones/{zone_id}/schedules/{schedule_id}", auth=AUTH, tags=["Schedules"],
            summary="Withdraw a window")
def cancel_schedule(request, zone_id: int, schedule_id: int,
                    state: Literal["", "pending", "active"] = ""):
    """A pending record is never written; an active one stays and no longer expires.

    With ``state=pending`` the call is refused if the record has started meanwhile.
    """
    zone = visible_zone(request.auth, zone_id)
    return schedule_service.cancel(request.auth, zone, schedule_id, seen=state)


# ── Split horizon ───────────────────────────────────────────────────────────

@api.get("/zones/{zone_id}/split-horizon", auth=AUTH, tags=["Split horizon"],
         summary="Names that answer differently per client network")
def list_split_records(request, zone_id: int):
    from apps.records import split_horizon

    zone = visible_zone(request.auth, zone_id)
    return [
        {"name": row["name"], "short_name": row["short_name"], "type": row["query_type"],
         "ttl": row["ttl"], "managed_here": row["parsed"],
         "rules": [{"networks": rule.networks, "answers": rule.answers,
                    "is_default": rule.is_default} for rule in row["rules"]],
         "content": row["content"], "expires_at": row["expires_at"],
         "schedule_id": row["schedule_id"]}
        for row in schedule_service.annotate(zone, split_horizon.list_split_records(zone))
    ]


@api.put("/zones/{zone_id}/split-horizon", auth=AUTH, tags=["Split horizon"],
         summary="Define the answers a name gives per client network")
def save_split_record(request, zone_id: int, payload: schemas.SplitRecordIn):
    from apps.records import split_horizon

    zone = visible_zone(request.auth, zone_id)
    rules = [split_horizon.Rule(rule.networks, rule.answers) for rule in payload.rules]
    rules.append(split_horizon.Rule(list(split_horizon.DEFAULT_NETWORKS),
                                    payload.default_answers))
    return _with_end(split_horizon.save(
        request.auth, zone, name=payload.name, query_type=payload.query_type, rules=rules,
        ttl=payload.ttl, comment=payload.comment, window=payload.window()))


@api.delete("/zones/{zone_id}/split-horizon/{name}", auth=AUTH, tags=["Split horizon"],
            summary="Remove split answers; query_type is needed where a name has several")
def delete_split_record(request, zone_id: int, name: str, query_type: str = ""):
    from apps.records import split_horizon

    zone = visible_zone(request.auth, zone_id)
    return split_horizon.delete(request.auth, zone, name, query_type)


# ── Reverse / PTR ───────────────────────────────────────────────────────────

@api.post("/ptr", auth=AUTH, tags=["Reverse DNS"],
          summary="Set the PTR for an address, creating the forward record if needed")
def set_ptr(request, payload: schemas.PtrIn):
    return ptr_service.set_ptr(request.auth, payload.address, payload.hostname,
                               ttl=payload.ttl, replace=payload.replace,
                               create_forward=payload.create_forward, force=payload.force)


@api.delete("/ptr/{address}", auth=AUTH, tags=["Reverse DNS"],
            summary="Remove the PTR for an address")
def delete_ptr(request, address: str):
    return ptr_service.delete_ptr(request.auth, address)


@api.get("/zones/{zone_id}/ptr", auth=AUTH, tags=["Reverse DNS"],
         summary="PTR records of a reverse zone, by address")
def list_ptr(request, zone_id: int):
    zone = visible_zone(request.auth, zone_id)
    return ptr_service.list_ptr_records(request.auth, zone)


# ── DNSSEC ──────────────────────────────────────────────────────────────────

@api.get("/zones/{zone_id}/dnssec", auth=AUTH, tags=["DNSSEC"],
         summary="Signing status, keys and DS records")
def dnssec_status(request, zone_id: int):
    zone = visible_zone(request.auth, zone_id)
    status = dnssec_service.zone_status(zone)
    rollover = status.pop("active_rollover", None)
    status["active_rollover"] = (
        {"id": rollover.pk, "kind": rollover.kind, "stage": rollover.stage,
         "next_step": dnssec_service.rollover_next_step(rollover)}
        if rollover else None
    )
    return status


@api.post("/zones/{zone_id}/dnssec", auth=AUTH, tags=["DNSSEC"], summary="Sign the zone")
def enable_dnssec(request, zone_id: int, payload: schemas.DnssecEnableIn):
    zone = visible_zone(request.auth, zone_id)
    return dnssec_service.enable_dnssec(
        request.auth, zone, algorithm=payload.algorithm, key_style=payload.key_style,
        nsec3=payload.nsec3, nsec3_iterations=payload.nsec3_iterations,
        nsec3_salt=payload.nsec3_salt, nsec3_narrow=payload.nsec3_narrow,
    )


@api.delete("/zones/{zone_id}/dnssec", response={204: None}, auth=AUTH, tags=["DNSSEC"],
            summary="Unsign the zone; force skips the wait after the DS was removed "
                    "(DNS administrators)")
def disable_dnssec(request, zone_id: int, force: bool = False):
    zone = visible_zone(request.auth, zone_id)
    dnssec_service.disable_dnssec(request.auth, zone, force=force)
    return 204, None


@api.post("/zones/{zone_id}/dnssec/keys", auth=AUTH, tags=["DNSSEC"], summary="Add a key")
def add_key(request, zone_id: int, payload: schemas.KeyIn):
    zone = visible_zone(request.auth, zone_id)
    return dnssec_service.add_key(request.auth, zone, keytype=payload.keytype,
                                  algorithm=payload.algorithm, bits=payload.bits,
                                  active=payload.active, published=payload.published)


@api.patch("/zones/{zone_id}/dnssec/keys/{key_id}", auth=AUTH, tags=["DNSSEC"],
           summary="Activate, deactivate, publish or withdraw a key")
def set_key_state(request, zone_id: int, key_id: int, payload: schemas.KeyStateIn):
    zone = visible_zone(request.auth, zone_id)
    return dnssec_service.set_key_state(request.auth, zone, key_id,
                                        active=payload.active, published=payload.published,
                                        force=payload.force)


@api.delete("/zones/{zone_id}/dnssec/keys/{key_id}", response={204: None}, auth=AUTH,
            tags=["DNSSEC"])
def delete_key(request, zone_id: int, key_id: int):
    zone = visible_zone(request.auth, zone_id)
    dnssec_service.delete_key(request.auth, zone, key_id)
    return 204, None


@api.post("/zones/{zone_id}/dnssec/ds-confirmation", auth=AUTH, tags=["DNSSEC"],
          summary="Record which DS records the parent publishes")
def confirm_ds(request, zone_id: int, payload: schemas.DsConfirmIn):
    zone = visible_zone(request.auth, zone_id)
    state = dnssec_service.record_ds_confirmation(
        request.auth, zone, ds_records=payload.ds_records,
        registrar=payload.registrar, notes=payload.notes,
    )
    return {"ds_published": state.ds_published, "confirmed_at": state.confirmed_at}


@api.post("/zones/{zone_id}/dnssec/rollovers", auth=AUTH, tags=["DNSSEC"],
          summary="Start a key rollover")
def start_rollover(request, zone_id: int, payload: schemas.RolloverIn):
    zone = visible_zone(request.auth, zone_id)
    rollover = dnssec_service.start_rollover(request.auth, zone, kind=payload.kind,
                                             algorithm=payload.algorithm)
    return {"id": rollover.pk, "stage": rollover.stage,
            "next_step": dnssec_service.rollover_next_step(rollover)}


@api.post("/zones/{zone_id}/dnssec/rollovers/{rollover_id}/steps", auth=AUTH, tags=["DNSSEC"],
          summary="Take the next rollover step")
def advance_rollover(request, zone_id: int, rollover_id: int, payload: schemas.RolloverStepIn):
    zone = visible_zone(request.auth, zone_id)
    rollover = get_object_or_404(KeyRollover, pk=rollover_id, zone=zone)
    rollover = dnssec_service.advance_rollover(request.auth, rollover, payload.action,
                                               force=payload.force)
    return {"id": rollover.pk, "stage": rollover.stage,
            "next_step": dnssec_service.rollover_next_step(rollover)}


@api.delete("/zones/{zone_id}/dnssec/rollovers/{rollover_id}", auth=AUTH, tags=["DNSSEC"],
            summary="Cancel a rollover")
def cancel_rollover(request, zone_id: int, rollover_id: int):
    zone = visible_zone(request.auth, zone_id)
    rollover = get_object_or_404(KeyRollover, pk=rollover_id, zone=zone)
    rollover = dnssec_service.cancel_rollover(request.auth, rollover)
    return {"id": rollover.pk, "stage": rollover.stage}


# ── Change requests ─────────────────────────────────────────────────────────

@api.get("/change-requests", response=list[schemas.ChangeRequestOut], auth=AUTH,
         tags=["Approvals"], summary="Changes waiting for review")
def list_change_requests(request, state: str = "pending"):
    queryset = ChangeRequest.objects.filter(zone__in=visible_zones(request.auth))
    if state:
        queryset = queryset.filter(state=state)
    return [_change_out(change) for change
            in queryset.select_related("zone", "requested_by", "reviewed_by")[:500]]


def _visible_change(user, request_id: int) -> ChangeRequest:
    """A change to a zone ``user`` may see; any other does not exist for them."""
    return get_object_or_404(ChangeRequest.objects.select_related("zone"), pk=request_id,
                             zone__in=visible_zones(user))


def _change_out(change: ChangeRequest) -> dict:
    return {
        "id": change.pk, "zone": change.zone.name, "zone_id": change.zone_id,
        "state": change.state, "summary": change.summary,
        "requested_by": str(change.requested_by), "requested_at": change.requested_at,
        "request_comment": change.request_comment, "schedule": change.schedule_text,
        "reviewed_by": str(change.reviewed_by) if change.reviewed_by else None,
        "reviewed_at": change.reviewed_at, "review_comment": change.review_comment,
    }


@api.get("/change-requests/{request_id}", response=schemas.ChangeRequestDetailOut, auth=AUTH,
         tags=["Approvals"], summary="One change, with the record sets before and after it")
def get_change_request(request, request_id: int):
    change = _visible_change(request.auth, request_id)
    error = change.error
    # Requests of earlier versions hold what PowerDNS said, internal addresses included.
    if error.startswith("PowerDNS ") and not request.auth.is_dns_admin:
        error = "Failed. DNS administrators can see the reason."
    return {**_change_out(change), "before": change.before or [],
            "operations": change.operations, "applied_at": change.applied_at, "error": error}


@api.post("/change-requests/{request_id}/approve", auth=AUTH, tags=["Approvals"])
def approve_change(request, request_id: int, payload: schemas.ReviewIn):
    change = _visible_change(request.auth, request_id)
    change = record_service.approve_change(request.auth, change, payload.comment)
    return {"id": change.pk, "state": change.state}


@api.post("/change-requests/{request_id}/reject", auth=AUTH, tags=["Approvals"])
def reject_change(request, request_id: int, payload: schemas.ReviewIn):
    change = _visible_change(request.auth, request_id)
    change = record_service.reject_change(request.auth, change, payload.comment)
    return {"id": change.pk, "state": change.state}


@api.post("/change-requests/{request_id}/withdraw", auth=AUTH, tags=["Approvals"],
          summary="Take back a change you requested")
def withdraw_change(request, request_id: int):
    change = record_service.withdraw_change(request.auth,
                                            _visible_change(request.auth, request_id))
    return {"id": change.pk, "state": change.state}


# ── Import ──────────────────────────────────────────────────────────────────

@api.post("/imports", auth=AUTH, tags=["Import"],
          summary="Parse a zone file and return the diff")
def stage_import(request, payload: schemas.ImportIn):
    record = importer.stage_import(request.auth, zone_name=payload.zone, content=payload.content,
                                   filename=payload.filename,
                                   replace_existing=payload.replace_existing)
    return {"id": record.pk, "zone": record.zone_name, "state": record.state,
            "diff": record.diff, "create_zone": record.create_zone}


@api.post("/imports/archive", auth=AUTH, tags=["Import"],
          summary="Upload an archive of zone files and return the per-zone diff")
def stage_archive(request, file: UploadedFile = File(...), replace_existing: bool = True):
    """Accepts a zip or tar archive (gz/bz2/xz) holding many zone files.

    Nothing is written: each file is matched to its zone, parsed and diffed,
    and the batch waits for an explicit apply.
    """
    batch = importer.stage_bulk_import(request.auth, filename=file.name, data=file.read(),
                                       replace_existing=replace_existing)
    return _batch_out(batch)


@api.get("/imports/batches/{batch_id}", auth=AUTH, tags=["Import"],
         summary="The parsed contents of an uploaded archive")
def get_batch(request, batch_id: int):
    from apps.zones.models import ZoneImportBatch

    batch = _own_upload(ZoneImportBatch, request.auth, batch_id)
    return _batch_out(batch)


@api.post("/imports/batches/{batch_id}/apply", auth=AUTH, tags=["Import"],
          response={202: dict},
          summary="Start importing every selected zone; poll the batch for progress")
def apply_batch(request, batch_id: int):
    from apps.zones.models import ZoneImportBatch

    batch = _own_upload(ZoneImportBatch, request.auth, batch_id)
    return 202, _batch_out(importer.start_bulk_import(request.auth, batch))


def _own_upload(model, user, pk: int):
    """An upload of ``user``; somebody else's exists for administrators only."""
    uploads = model.objects.all() if user.is_dns_admin else model.objects.filter(created_by=user)
    return get_object_or_404(uploads, pk=pk)


def _batch_out(batch) -> dict:
    return {
        "id": batch.pk,
        "state": batch.state,
        "progress": batch.progress(),
        "source_filename": batch.source_filename,
        "replace_existing": batch.replace_existing,
        "skipped": batch.skipped,
        "zones": [
            {"id": item.pk, "zone": item.zone_name, "state": item.state,
             "create_zone": item.create_zone, "selected": item.selected,
             "source_file": item.source_filename, "error": item.error,
             "diff": {"added": len((item.diff or {}).get("added", [])),
                      "changed": len((item.diff or {}).get("changed", [])),
                      "removed": len((item.diff or {}).get("removed", []))}}
            for item in batch.imports.order_by("zone_name")
        ],
    }


@api.post("/imports/{import_id}/apply", auth=AUTH, tags=["Import"],
          summary="Apply a previously parsed zone file")
def apply_import(request, import_id: int):
    from apps.zones.models import ZoneImport

    record = _own_upload(ZoneImport, request.auth, import_id)
    record = importer.apply_import(request.auth, record)
    return {"id": record.pk, "state": record.state, "applied_at": record.applied_at}


# ── Groups ──────────────────────────────────────────────────────────────────

@api.get("/groups", response=list[schemas.GroupOut], auth=AUTH, tags=["Users and groups"])
def list_groups(request):
    from django.db.models import Count

    if not request.auth.is_dns_admin:
        groups = Group.objects.filter(memberships__user=request.auth)
    else:
        groups = Group.objects.all()
    return [
        {"id": g.pk, "name": g.name, "description": g.description,
         "member_count": g.member_count}
        for g in groups.annotate(member_count=Count("memberships")).distinct()
    ]


# ── Certificates ────────────────────────────────────────────────────────────

def _require_tls_admin(user):
    from apps.tls.service import require_admin

    require_admin(user)


def _certificate_out(certificate) -> dict:
    return {
        "id": certificate.pk,
        "name": certificate.name,
        "domains": certificate.domains,
        "mode": certificate.mode,
        "state": certificate.state,
        "issuer": certificate.issuer,
        "not_after": certificate.not_after,
        "days_remaining": certificate.days_remaining,
        "auto_renew": certificate.auto_renew,
        "is_default": certificate.is_default,
        "last_error": certificate.last_error,
    }


@api.get("/tls/certificates", auth=AUTH, tags=["Certificates"],
         summary="Certificates known to this installation")
def list_certificates(request):
    from apps.tls.models import Certificate
    from apps.tls.service import refresh_all_states

    _require_tls_admin(request.auth)
    refresh_all_states()
    return [_certificate_out(c) for c in Certificate.objects.all()]


@api.get("/tls/certificates/{certificate_id}", auth=AUTH, tags=["Certificates"])
def get_certificate(request, certificate_id: int):
    from apps.tls.models import Certificate

    _require_tls_admin(request.auth)
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    certificate.refresh_state()
    return _certificate_out(certificate)


@api.post("/tls/certificates", response={201: dict}, auth=AUTH, tags=["Certificates"],
          summary="Define a certificate (nothing is requested yet)")
def create_certificate(request, payload: schemas.CertificateIn):
    from apps.tls.models import AcmeAccount
    from apps.tls.service import create_certificate as create

    _require_tls_admin(request.auth)
    account = (get_object_or_404(AcmeAccount, pk=payload.acme_account_id)
               if payload.acme_account_id else None)
    certificate = create(
        request.auth,
        name=payload.name,
        primary_domain=payload.domains[0],
        additional_domains=payload.domains[1:],
        mode=payload.mode,
        key_type=payload.key_type,
        challenge=payload.challenge,
        acme_account=account,
        acme_sh_ca=payload.acme_sh_ca,
        acme_sh_dns_plugin=payload.acme_sh_dns_plugin,
        acme_sh_email=payload.acme_sh_email,
        auto_renew=payload.auto_renew,
        renew_before_days=payload.renew_before_days,
        is_default=payload.is_default,
    )
    return 201, _certificate_out(certificate)


@api.post("/tls/certificates/{certificate_id}/issue", response={202: dict}, auth=AUTH,
          tags=["Certificates"],
          summary="Start requesting or renewing; the certificate's state says how it went")
def issue_certificate(request, certificate_id: int, force: bool = False):
    from apps.tls.models import Certificate
    from apps.tls.service import request_issue

    _require_tls_admin(request.auth)
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    return 202, _certificate_out(request_issue(request.auth, certificate, force=force))


@api.post("/tls/certificates/{certificate_id}/upload", auth=AUTH, tags=["Certificates"],
          summary="Install a certificate signed elsewhere")
def upload_certificate(request, certificate_id: int, payload: schemas.CertificateUploadIn):
    from apps.tls.models import Certificate
    from apps.tls.service import upload_certificate as upload

    _require_tls_admin(request.auth)
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    return _certificate_out(
        upload(request.auth, certificate, certificate_pem=payload.certificate,
               key_pem=payload.private_key)
    )


@api.post("/tls/certificates/{certificate_id}/csr", auth=AUTH, tags=["Certificates"],
          summary="Create a key here and return the CSR to be signed")
def create_csr(request, certificate_id: int, payload: schemas.CsrIn):
    from apps.tls.models import Certificate
    from apps.tls.service import generate_csr

    _require_tls_admin(request.auth)
    certificate = get_object_or_404(Certificate, pk=certificate_id)
    csr = generate_csr(request.auth, certificate, organisation=payload.organisation,
                       organisational_unit=payload.organisational_unit,
                       locality=payload.locality, state=payload.state,
                       country=payload.country)
    return {"csr": csr.decode()}


@api.delete("/tls/certificates/{certificate_id}", response={204: None}, auth=AUTH,
            tags=["Certificates"])
def delete_certificate(request, certificate_id: int):
    from apps.tls.models import Certificate
    from apps.tls.service import delete_certificate as delete

    _require_tls_admin(request.auth)
    delete(request.auth, get_object_or_404(Certificate, pk=certificate_id))
    return 204, None


# ── Health ──────────────────────────────────────────────────────────────────

@api.get("/health", auth=None, tags=["Operations"], summary="Liveness and backend reachability")
def health(request):
    from apps.pdns.client import get_client

    status = {"status": "ok", "powerdns": "ok"}
    try:
        get_client().server_info()
    except Exception:
        # Unauthenticated endpoint: say that it failed, not how — the reason
        # names internal hosts. It is in the log.
        logger.warning("health check: PowerDNS unreachable", exc_info=True)
        status["status"] = "degraded"
        status["powerdns"] = "unreachable"
    return status
