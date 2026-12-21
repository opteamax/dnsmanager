"""Request and response shapes for the v2 API."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from ninja import Field, Schema

from apps.tls.models import Certificate
from apps.zones.models import AccessLevel, Nameserver, NameserverSet

# Optional wherever it is accepted: without one, a record set that exists keeps
# its TTL, and only a new one gets the default. A default filled in here would
# reach the services as if the caller had asked for it.
Ttl = Annotated[int, Field(ge=0, le=2**31 - 1)]


class Message(Schema):
    detail: str


class TokenRequest(Schema):
    username: str
    password: str
    code: str | None = None


class TokenResponse(Schema):
    access_token: str
    token_type: str
    expires_in: int


class ZoneOut(Schema):
    id: int
    name: str
    display_name: str
    kind: str
    is_reverse: bool
    serial: int
    record_count: int
    dnssec_enabled: bool
    approval_required: bool
    acme_without_approval: bool = False
    description: str = ""
    nameserver_set: str | None = None
    access_level: str | None = None


class ZoneIn(Schema):
    name: str
    kind: str = Field(
        default="Master",
        pattern="^(?i:native|master|slave|primary|secondary|producer|consumer)$",
    )
    # Normally a zone follows a nameserver set; naming servers explicitly is
    # the exception, and one of the two has to be given.
    nameserver_set_id: int | None = None
    nameservers: list[str] | None = None
    description: str = ""
    approval_required: bool = False
    assign_groups: list[int] | None = None


class ZoneSettingsIn(Schema):
    nameserver_set_id: int | None = None
    # Rewriting the apex NS records is never implied by changing the set.
    update_ns_records: bool = False
    approval_required: bool | None = None
    acme_without_approval: bool | None = None
    ipam_sync_enabled: bool | None = None
    lua_records_enabled: bool | None = None
    description: str | None = None


class WindowIn(Schema):
    """The validity window of a time-limited record. All fields are optional.

    Points in time are ISO 8601 (without an offset: the server's time zone,
    Europe/Berlin by default) or Unix seconds. ``valid_for`` is a lifetime
    instead of ``expires_at``: a bare number is minutes, or with a unit ``90s``,
    ``10m``, ``2h``, ``7d``, counted from ``active_from`` or from now.
    """

    active_from: str | int | None = None
    expires_at: str | int | None = None
    valid_for: str | int | None = None

    def window(self) -> dict:
        return {"active_from": self.active_from, "expires_at": self.expires_at,
                "valid_for": self.valid_for}


class RecordOut(Schema):
    id: str
    name: str
    short_name: str
    type: str
    # The one asked for, to be sent back as it is. Ahead of an expiry PowerDNS
    # answers with a lower one, which is ttl_served.
    ttl: int
    ttl_served: int
    content: str
    disabled: bool = False
    comment: str = ""
    read_only: bool = False
    # Set when the record is time-limited.
    expires_at: str | None = None
    schedule_id: int | None = None


class RecordIn(WindowIn):
    name: str
    type: str
    ttl: Ttl | None = None
    # Either structured fields …
    values: dict | None = None
    # … or the raw wire format, for scripted clients and imports.
    content: str | None = None
    comment: str = ""


class RecordUpdateIn(WindowIn):
    name: str | None = None
    # Left out, the record keeps its type.
    type: str | None = None
    ttl: Ttl | None = None
    values: dict | None = None
    content: str | None = None
    # Left out, the record set keeps its comment; an empty one clears it.
    comment: str | None = None


class RRsetIn(WindowIn):
    # A window belongs to one record; it is refused here rather than ignored.
    name: str
    type: str
    ttl: Ttl | None = None
    contents: list[str]
    # Left out, the record set keeps its comment; an empty one clears it.
    comment: str | None = None


class PtrIn(Schema):
    address: str
    hostname: str
    ttl: Ttl | None = None
    replace: bool = True
    create_forward: bool = True
    force: bool = False


class ChangeRequestOut(Schema):
    id: int
    zone: str
    zone_id: int
    state: str
    summary: str
    requested_by: str
    requested_at: datetime
    request_comment: str = ""
    # The validity window the change asks for, in words; empty without one.
    schedule: str = ""
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    review_comment: str = ""


class ChangeRequestDetailOut(ChangeRequestOut):
    # The record sets as they were, and the ones that are written on approval.
    before: list[dict[str, Any]]
    operations: list[dict[str, Any]]
    applied_at: datetime | None = None
    error: str = ""


class ReviewIn(Schema):
    comment: str = ""


class DnssecEnableIn(Schema):
    algorithm: str = "ECDSAP256SHA256"
    key_style: str = "csk"
    nsec3: bool = False
    nsec3_iterations: int = 0
    nsec3_salt: str = ""
    nsec3_narrow: bool = False


class KeyIn(Schema):
    keytype: str = "zsk"
    algorithm: str = "ECDSAP256SHA256"
    bits: int | None = None
    active: bool = False
    published: bool = True


class KeyStateIn(Schema):
    active: bool | None = None
    published: bool | None = None
    # Let the key take over signing alone: resolvers must have seen it already.
    force: bool = False


class RolloverIn(Schema):
    kind: str = "ksk"
    algorithm: str | None = None


class RolloverStepIn(Schema):
    action: str
    force: bool = False


class DsConfirmIn(Schema):
    ds_records: list[str]
    registrar: str = Field(default="", max_length=200)
    notes: str = ""


class TransferSettingsIn(Schema):
    also_notify: list[str] | None = None
    allow_axfr_from: list[str] | None = None
    tsig_allow_axfr: list[str] | None = None


class LeftBehindOut(Schema):
    left_behind: list[str]


class ImportIn(Schema):
    zone: str
    content: str
    filename: str = Field(default="", max_length=255)
    replace_existing: bool = False


class NameserverIn(Schema):
    hostname: str
    address: str = ""
    include_in_ns: bool = True
    provisioning: Nameserver.Provisioning = Nameserver.Provisioning.MANUAL
    api_url: str = Field(default="", max_length=200)
    api_key: str | None = None
    api_server_id: str = "localhost"
    api_verify_tls: bool = True
    position: int = 0
    notes: str = ""


class NameserverSetIn(Schema):
    name: str
    description: str = ""
    # hidden | public — whether this installation's own nameserver is
    # published and queried, or only notifies the secondaries.
    primary_role: NameserverSet.PrimaryRole = NameserverSet.PrimaryRole.HIDDEN
    primary_hostname: str = ""
    servers: list[NameserverIn] = []
    allow_axfr: list[str] = []
    tsig_keys: list[str] = []
    master_addresses: list[str] = []
    soa_primary: str = ""
    soa_mail: str = ""
    is_default: bool = False
    apply_to_zones: bool = False
    # Only for PUT: delete our zones on the servers that leave the set or whose
    # entry becomes another machine. Without it such a change is refused.
    delete_placed_zones: bool = False


class GroupOut(Schema):
    id: int
    name: str
    description: str = ""
    member_count: int = 0


class AssignmentIn(Schema):
    group_id: int | None = None
    user_id: int | None = None
    level: AccessLevel = AccessLevel.EDIT


# ── Certificates ────────────────────────────────────────────────────────────

class CertificateIn(Schema):
    name: str
    domains: list[str] = Field(min_length=1)
    mode: Certificate.Mode = Certificate.Mode.ACME
    key_type: Certificate.KeyType = Certificate.KeyType.ECDSA_P256
    challenge: Certificate.Challenge = Certificate.Challenge.HTTP01
    acme_account_id: int | None = None
    acme_sh_ca: str = "letsencrypt"
    acme_sh_dns_plugin: str = ""
    acme_sh_email: str = ""
    auto_renew: bool = True
    renew_before_days: int = 30
    is_default: bool = False


class CertificateUploadIn(Schema):
    certificate: str
    # Only needed when the key was not generated here.
    private_key: str | None = None


class CsrIn(Schema):
    organisation: str = ""
    organisational_unit: str = ""
    locality: str = ""
    state: str = ""
    country: str = ""


# ── Split horizon ───────────────────────────────────────────────────────────

class SplitRuleIn(Schema):
    networks: list[str]
    answers: list[str]


class SplitRecordIn(WindowIn):
    name: str = ""
    # A | AAAA | CNAME | TXT
    query_type: str = "A"
    ttl: Ttl | None = None
    rules: list[SplitRuleIn] = []
    # Everybody who matches no rule. Required: without it, clients outside the
    # listed networks get no answer at all.
    default_answers: list[str]
    comment: str = ""
