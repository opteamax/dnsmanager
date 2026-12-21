"""The record calls the published ACME plugins make.

The plugins for acme.sh (``dns_opteamax``) and certbot
(``certbot-dns-opteamax`` 3) can be pointed at any address, but speak one
protocol: ``/dns/domains/…`` with ``domain_id`` and ``data_id``. Answering it
makes both work with zones hosted here. Everything else has its own, richer
calls in :mod:`apps.api.v2`; this is deliberately no second complete API.
"""

from __future__ import annotations

from django.utils.translation import gettext as _
from ninja import Field, Router, Schema

from apps.api.schemas import Ttl, WindowIn
from apps.core.exceptions import Conflict
from apps.records import schedule as schedule_service
from apps.records import service as record_service
from apps.zones.models import Zone
from apps.zones.permissions import get_zone as visible_zone
from apps.zones.permissions import visible_zones

router = Router(tags=["ACME clients"])


class DomainOut(Schema):
    domain_id: int
    domain: str
    is_ptr: bool


class DomainRecordOut(Schema):
    data_id: str
    type: str
    name: str
    content: str
    ttl: int
    expires_at: str | None = None
    schedule_id: int | None = None


class DomainRecordIn(WindowIn):
    type: str
    name: str = Field(description="Relative to the zone, or complete with a trailing dot.")
    content: str
    ttl: Ttl | None = None


def _check_immediate(zone: Zone, name: str, rtype: str) -> None:
    """Refuse what would have to wait for approval.

    These clients need the record now. A request that waits for a person would
    only be found by them as a timeout, minutes later.
    """
    if record_service.needs_approval(zone, [(name, rtype)]):
        raise Conflict(
            _("Changes to %(zone)s need approval, so this call cannot write them. An "
              "administrator can except ACME challenges in the settings of the zone.")
            % {"zone": zone.display_name})


def _written_type(zone: Zone, name: str, rtype: str) -> str:
    """The type of the record set that adding a record at ``name`` changes.

    At a split-horizon name that is the LUA record, whatever type was sent.
    """
    if not zone.approval_required:
        return rtype
    lua = record_service.get_rrset(zone, name, "LUA")
    return "LUA" if lua and record_service._split_at([lua], name, rtype) else rtype


@router.get("/", response=list[DomainOut], summary="Zones you have access to")
def list_domains(request, with_ptr: bool = False):
    zones = visible_zones(request.auth).order_by("name")
    if not with_ptr:
        zones = zones.filter(is_reverse=False)
    return [{"domain_id": z.pk, "domain": z.name, "is_ptr": z.is_reverse} for z in zones]


@router.get("/{int:domain_id}/records/", response=list[DomainRecordOut],
            summary="Records of a zone")
def list_records(request, domain_id: int):
    zone = visible_zone(request.auth, domain_id)
    records = schedule_service.annotate(zone, record_service.list_records(zone))
    return [{**record, "data_id": record["id"]} for record in records if not record["disabled"]]


@router.post("/{int:domain_id}/records/", response=DomainRecordOut, summary="Add a record")
def create_record(request, domain_id: int, payload: DomainRecordIn):
    zone = visible_zone(request.auth, domain_id)
    rtype = payload.type.strip().upper()
    name = record_service.absolute_name(payload.name, zone.name)
    # Held around both: a name must not become a split one in between.
    with record_service.zone_write_lock(zone):
        _check_immediate(zone, name, _written_type(zone, name, rtype))
        result = record_service.add_record(
            request.auth, zone, name=payload.name, rtype=rtype, ttl=payload.ttl,
            content=payload.content, window=payload.window())
    content = record_service.build_content(rtype, None, payload.content)
    rrset = record_service.get_rrset(zone, name, rtype) or {}
    return {
        "data_id": record_service.record_id(name, rtype, content),
        "type": rtype, "name": name, "content": content,
        "ttl": rrset.get("ttl") or payload.ttl or 3600,
        "expires_at": result.get("expires_at"), "schedule_id": result.get("schedule_id"),
    }


@router.delete("/{int:domain_id}/records/{record_id}/", summary="Delete a record")
def delete_record(request, domain_id: int, record_id: str):
    zone = visible_zone(request.auth, domain_id)
    name, rtype, _content = record_service.parse_record_id(record_id)
    _check_immediate(zone, name, rtype)
    return record_service.delete_record(request.auth, zone, record_id)
