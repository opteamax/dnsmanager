"""The record-type catalogue.

Every record type PowerDNS can store is described here: what it is for, which
fields it has, what each field means, and how those fields turn into the wire
format PowerDNS keeps in ``records.content`` (and back).

The descriptions are written for the person editing DNS at 17:40 on a Friday,
not for someone who already knows the RFC. Short help under the field, longer
background in the tooltip.

Adding a type means appending one ``RecordType`` — no form, no serialiser and
no template has to change.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

import dns.exception
import dns.rdatatype
from django.utils.translation import gettext_lazy as _

from apps.core.exceptions import ValidationFailed
from apps.records.fields import (
    KIND_BASE64,
    KIND_CHOICE,
    KIND_DURATION,
    KIND_EMAIL_NAME,
    KIND_HEX,
    KIND_HOSTNAME,
    KIND_INTEGER,
    KIND_IPV4,
    KIND_IPV6,
    KIND_TEXT,
    KIND_TEXTAREA,
    Field,
    quoted_string,
    quoted_strings,
    unquote_strings,
)

# Categories group the type picker so the common ones are not buried under
# forty rarities.
CATEGORY_COMMON = "common"
CATEGORY_MAIL = "mail"
CATEGORY_SERVICE = "service"
CATEGORY_SECURITY = "security"
CATEGORY_REVERSE = "reverse"
CATEGORY_DNSSEC = "dnssec"
CATEGORY_INFRA = "infrastructure"
CATEGORY_LEGACY = "legacy"
CATEGORY_SPECIAL = "special"

CATEGORY_LABELS = {
    CATEGORY_COMMON: _("Common"),
    CATEGORY_MAIL: _("Mail"),
    CATEGORY_SERVICE: _("Services and applications"),
    CATEGORY_SECURITY: _("Security and certificates"),
    CATEGORY_REVERSE: _("Reverse zones"),
    CATEGORY_DNSSEC: _("DNSSEC"),
    CATEGORY_INFRA: _("Infrastructure"),
    CATEGORY_LEGACY: _("Legacy and rarely used"),
    CATEGORY_SPECIAL: _("Special"),
}


@dataclass(frozen=True)
class RecordType:
    """Description of one DNS record type."""

    name: str
    label: Any
    category: str
    summary: Any                       # one line, shown in the type picker
    description: Any = ""              # paragraph, shown above the form
    fields: tuple[Field, ...] = ()
    example: str = ""
    rfc: str = ""

    # Only valid at the zone apex (SOA, and in practice ALIAS/CAA policy).
    apex_only: bool = False
    # Offered in reverse zones / forward zones only.
    forward_only: bool = False
    reverse_only: bool = False
    # Created and maintained by PowerDNS itself — shown read-only.
    managed_by_dnssec: bool = False
    # Requires a global administrator to enable per zone (LUA).
    requires_opt_in: bool = False
    # False for a type PowerDNS refuses to store (checked with 5.0.11).
    supported: bool = True
    # A name may hold only one record of this type.
    singleton: bool = True

    # Fields whose value is a DNS character-string and must be quoted.
    quoted_fields: tuple[str, ...] = ()

    compose_fn: Callable[[dict], str] | None = None
    parse_fn: Callable[[str], dict] | None = None

    # ── field access ────────────────────────────────────────────────────────

    def field(self, name: str) -> Field | None:
        for f in self.fields:
            if f.name == name:
                return f
        return None

    @property
    def is_single_value(self) -> bool:
        return len(self.fields) == 1

    # ── content <-> fields ──────────────────────────────────────────────────

    def compose(self, values: dict) -> str:
        """Render submitted field values into PowerDNS' content string."""
        cleaned = self.clean(values)
        if self.compose_fn:
            return self.compose_fn(cleaned)

        parts: list[str] = []
        for f in self.fields:
            value = cleaned.get(f.name, "")
            if value == "" or value is None:
                # A trailing optional field that was left empty simply ends
                # the record; an empty field in the middle would shift every
                # following value into the wrong position, so it is refused.
                if any(cleaned.get(later.name) not in ("", None)
                       for later in self.fields[self.fields.index(f) + 1:]):
                    raise ValidationFailed(
                        _("%(label)s must be filled in.") % {"label": f.label}
                    )
                continue
            if f.name not in self.quoted_fields:
                parts.append(str(value))
            elif self.is_single_value:
                parts.append(quoted_strings(str(value)))
            else:
                parts.append(quoted_string(str(value)))
        return " ".join(parts)

    def parse(self, content: str) -> dict:
        """Split a stored content string back into named fields.

        Used by the editor when opening an existing record and by the API when
        it reports records in structured form. Anything that does not fit the
        expected shape is returned in the last field verbatim rather than
        raising: the operator must be able to see and fix a record that was
        created outside dnsmanager.
        """
        if self.parse_fn:
            return self.parse_fn(content or "")

        content = (content or "").strip()
        if not self.fields:
            return {}
        if self.is_single_value:
            only = self.fields[0]
            value = unquote_strings(content) if only.name in self.quoted_fields else content
            return {only.name: value}

        parts = content.split(None, len(self.fields) - 1)
        values: dict[str, Any] = {}
        for f, part in zip(self.fields, parts, strict=False):
            values[f.name] = unquote_strings(part) if f.name in self.quoted_fields else part
        for f in self.fields[len(parts):]:
            values[f.name] = ""
        return values

    def clean(self, values: dict) -> dict:
        """Validate every field, returning normalised values."""
        cleaned: dict[str, Any] = {}
        for f in self.fields:
            cleaned[f.name] = f.clean(values.get(f.name))
        return cleaned

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "label": str(self.label),
            "category": self.category,
            "category_label": str(CATEGORY_LABELS.get(self.category, self.category)),
            "summary": str(self.summary),
            "description": str(self.description),
            "example": self.example,
            "rfc": self.rfc,
            "apex_only": self.apex_only,
            "forward_only": self.forward_only,
            "reverse_only": self.reverse_only,
            "managed_by_dnssec": self.managed_by_dnssec,
            "requires_opt_in": self.requires_opt_in,
            "singleton": self.singleton,
            "supported": self.supported,
            "fields": [f.as_dict() for f in self.fields],
        }


# ─────────────────────────────────────────────────────────────────────────────
# Composers and parsers for types whose wire format is not "fields joined by
# spaces".
# ─────────────────────────────────────────────────────────────────────────────

def _compose_txt(values: dict) -> str:
    return quoted_strings(values["text"])


def _parse_txt(content: str) -> dict:
    return {"text": unquote_strings(content)}


def _compose_soa(values: dict) -> str:
    return " ".join(str(values[k]) for k in
                    ("primary", "hostmaster", "serial", "refresh", "retry", "expire", "minimum"))


def _parse_soa(content: str) -> dict:
    parts = (content or "").split()
    keys = ("primary", "hostmaster", "serial", "refresh", "retry", "expire", "minimum")
    values = dict(zip(keys, parts, strict=False))
    for key in keys:
        values.setdefault(key, "")
    return values


def _decimal(value, places: int, label) -> str:
    try:
        number = Decimal(str(value).strip().removesuffix("m"))
        if not number.is_finite():
            raise ValueError
    except (InvalidOperation, ValueError):
        raise ValidationFailed(_("%(label)s must be a number.") % {"label": label}) from None
    return f"{number:.{places}f}"


# PowerDNS refuses a LOC that is not written out in full, down to the decimals.
_LOC_RE = re.compile(
    r"\s*(\d+)(?:\s+(\d+)(?:\s+([\d.]+))?)?\s+([NS])"
    r"\s+(\d+)(?:\s+(\d+)(?:\s+([\d.]+))?)?\s+([EW])"
    r"\s+(-?[\d.]+)m?(?:\s+([\d.]+)m?(?:\s+([\d.]+)m?(?:\s+([\d.]+)m?)?)?)?\s*", re.IGNORECASE)
_LOC_KEYS = ("lat_deg", "lat_min", "lat_sec", "lat_hemisphere",
             "lon_deg", "lon_min", "lon_sec", "lon_hemisphere",
             "altitude", "size", "horizontal_precision", "vertical_precision")


def _compose_loc(values: dict) -> str:
    parts = []
    for axis, label in (("lat", _("Latitude seconds")), ("lon", _("Longitude seconds"))):
        parts += [str(values[f"{axis}_deg"]), str(values[f"{axis}_min"] or 0),
                  _decimal(values[f"{axis}_sec"], 3, label), values[f"{axis}_hemisphere"]]
    for key, label in (("altitude", _("Altitude (m)")), ("size", _("Size (m)")),
                       ("horizontal_precision", _("Horizontal precision (m)")),
                       ("vertical_precision", _("Vertical precision (m)"))):
        parts.append(_decimal(values[key], 2, label) + "m")
    return " ".join(parts)


def _parse_loc(content: str) -> dict:
    match = _LOC_RE.fullmatch(content or "")
    if not match:
        return {**dict.fromkeys(_LOC_KEYS, ""), "lat_deg": content or ""}
    values = dict(zip(_LOC_KEYS, match.groups(default=""), strict=True))
    for key in ("lat_hemisphere", "lon_hemisphere"):
        values[key] = values[key].upper()
    return values


_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\S+')


def _unquote_optional(token: str) -> str:
    # unquote_strings keeps the quotes of an empty string, so that a required
    # field can hold one. An optional field is simply empty.
    return "" if token == '""' else unquote_strings(token)


def _compose_naptr(values: dict) -> str:
    return " ".join((str(values["order"]), str(values["preference"]),
                     *(quoted_string(values[k], max_bytes=255)
                       for k in ("flags", "service", "regexp")),
                     values["replacement"]))


def _parse_naptr(content: str) -> dict:
    tokens = _TOKEN_RE.findall(content or "")
    if len(tokens) != 6:
        return {"order": "", "preference": "", "flags": "", "service": "",
                "regexp": "", "replacement": content or ""}
    order, preference, flags, service, regexp, replacement = tokens
    return {"order": order, "preference": preference, "flags": _unquote_optional(flags),
            "service": _unquote_optional(service), "regexp": _unquote_optional(regexp),
            "replacement": replacement}


def _compose_hinfo(values: dict) -> str:
    return " ".join(quoted_string(values[k], max_bytes=255) for k in ("cpu", "os"))


def _parse_hinfo(content: str) -> dict:
    flat = [unquote_strings(token) for token in _TOKEN_RE.findall(content or "")]
    return {"cpu": flat[0] if flat else "", "os": flat[1] if len(flat) > 1 else ""}


# SvcParamKeys in the order of their numbers (RFC 9460). PowerDNS accepts the
# parameters in that order only, quotes around "ech" and unknown keys, and no
# quotes around the others.
_SVC_KEYS = ("mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint")
_SVC_PARAM = r'([a-zA-Z0-9-]+)(?:=("(?:[^"\\]|\\.)*"|[^\s"]*))?'
_SVC_PARAMS_RE = re.compile(rf"(?:{_SVC_PARAM}(?:\s+|$))*")


def _compose_svcb(values: dict) -> str:
    raw = values["params"]
    if not _SVC_PARAMS_RE.fullmatch(raw):
        raise ValidationFailed(
            _('Parameters must be key="value" pairs separated by spaces, for example '
              'alpn="h2,h3" port="8443".')
        )
    params = []
    for key, value in re.findall(_SVC_PARAM + r"(?:\s+|$)", raw):
        key = key.lower()
        bare = value[1:-1] if value.startswith('"') else value
        if key in _SVC_KEYS:
            rank = _SVC_KEYS.index(key)
        else:
            rank = int(key[3:]) if re.fullmatch(r"key\d{1,5}", key) else 65536
        if not value:
            text = key
        elif key == "ech" or key not in _SVC_KEYS:
            text = f'{key}="{bare}"'
        else:
            text = f"{key}={bare}"
        params.append((rank, text))
    params.sort(key=lambda p: p[0])
    return " ".join([str(values["priority"]), values["target"], *(text for _rank, text in params)])


def _compose_ipseckey(values: dict) -> str:
    """The gateway's form depends on its type, and without one it is left out."""
    kind, gateway = values["gateway_type"], values["gateway"]
    label = _("Gateway")
    parts = [str(values["precedence"]), kind, values["algorithm"]]
    if kind != "0":
        field_kind = {"1": KIND_IPV4, "2": KIND_IPV6, "3": KIND_HOSTNAME}[kind]
        parts.append(Field("gateway", label, field_kind).clean(gateway))
    elif gateway != ".":
        raise ValidationFailed(_("Gateway type 0 means there is no gateway: enter a dot."))
    if values["public_key"]:
        parts.append(values["public_key"])
    return " ".join(parts)


def _parse_ipseckey(content: str) -> dict:
    parts = (content or "").split()
    if len(parts) > 1 and parts[1] == "0":
        parts.insert(3, ".")
    keys = ("precedence", "gateway_type", "algorithm", "gateway")
    values = dict.fromkeys(keys, "") | dict(zip(keys, parts, strict=False))
    return {**values, "public_key": "".join(parts[4:])}


def _compose_csync(values: dict) -> str:
    # PowerDNS accepts the types in numeric order only.
    try:
        numbers = {dns.rdatatype.from_text(name) for name in values["types"].split()}
    except (dns.exception.DNSException, ValueError):
        raise ValidationFailed(_("Record types must be type names, for example NS A AAAA.")) from None
    types = " ".join(dns.rdatatype.to_text(number) for number in sorted(numbers))
    return f"{values['soa_serial']} {values['flags']} {types}"


# Hexadecimal text fields in the case PowerDNS reports them in, so that the id
# built from what we sent is the id of what is stored.
def _compose_eui(values: dict) -> str:
    return values["address"].lower()


def _compose_nid(values: dict) -> str:
    return f"{values['preference']} {values['node_id'].upper()}"


def _compose_l64(values: dict) -> str:
    return f"{values['preference']} {values['locator'].upper()}"


# A LUA record's code is passed to Lua as it stands between the quotes —
# PowerDNS resolves no escapes there — so it is quoted, but never escaped.
def _compose_lua(values: dict) -> str:
    code = values["expression"]
    if not _TOKEN_RE.match(code) or not code.startswith('"'):
        if '"' in code:
            raise ValidationFailed(
                _("A Lua expression cannot contain double quotes. Use single quotes instead.")
            )
        code = f'"{code}"'
    return f"{values['query_type'].upper()} {code}"


def _parse_lua(content: str) -> dict:
    query_type, _sep, code = (content or "").strip().partition(" ")
    code = code.strip()
    if re.fullmatch(r'"[^"]+"', code) and code[1:-1] == code[1:-1].strip():
        code = code[1:-1]
    return {"query_type": query_type, "expression": code}


# ─────────────────────────────────────────────────────────────────────────────
# Reusable fields
# ─────────────────────────────────────────────────────────────────────────────

def _target_field(label, help_text, tooltip="", name="target"):
    return Field(name, label, KIND_HOSTNAME, help_text=help_text, tooltip=tooltip,
                 placeholder="host.example.com.")


_ALGORITHM_CHOICES = (
    ("1", "1 — RSA/MD5 (do not use)"),
    ("3", "3 — DSA/SHA1 (do not use)"),
    ("5", "5 — RSA/SHA-1 (legacy)"),
    ("6", "6 — DSA-NSEC3-SHA1 (legacy)"),
    ("7", "7 — RSASHA1-NSEC3-SHA1 (legacy)"),
    ("8", "8 — RSA/SHA-256"),
    ("10", "10 — RSA/SHA-512"),
    ("13", "13 — ECDSA P-256/SHA-256 (recommended)"),
    ("14", "14 — ECDSA P-384/SHA-384"),
    ("15", "15 — Ed25519"),
    ("16", "16 — Ed448"),
)

_DIGEST_CHOICES = (
    ("1", "1 — SHA-1 (deprecated)"),
    ("2", "2 — SHA-256 (recommended)"),
    ("3", "3 — GOST R 34.11-94"),
    ("4", "4 — SHA-384"),
)


# ─────────────────────────────────────────────────────────────────────────────
# The catalogue
# ─────────────────────────────────────────────────────────────────────────────

_PRIMARY_TYPES: tuple[RecordType, ...] = (

    # ── Common ──────────────────────────────────────────────────────────────
    RecordType(
        name="A",
        label=_("A — IPv4 address"),
        category=CATEGORY_COMMON,
        summary=_("Points a name at an IPv4 address."),
        description=_(
            "The most common record there is: it tells resolvers which IPv4 "
            "address answers for this name. Add several A records on the same "
            "name to spread traffic over multiple addresses."
        ),
        singleton=False,
        forward_only=True,
        example="www  A  192.0.2.10",
        rfc="RFC 1035",
        fields=(
            Field("address", _("IPv4 address"), KIND_IPV4,
                  help_text=_("Dotted quad, for example 192.0.2.10."),
                  placeholder="192.0.2.10"),
        ),
    ),

    RecordType(
        name="AAAA",
        label=_("AAAA — IPv6 address"),
        category=CATEGORY_COMMON,
        summary=_("Points a name at an IPv6 address."),
        description=_(
            "The IPv6 counterpart of the A record. A name can carry both; "
            "clients then pick per Happy Eyeballs, usually preferring IPv6."
        ),
        singleton=False,
        forward_only=True,
        example="www  AAAA  2001:db8::10",
        rfc="RFC 3596",
        fields=(
            Field("address", _("IPv6 address"), KIND_IPV6,
                  help_text=_("For example 2001:db8::10."),
                  placeholder="2001:db8::10"),
        ),
    ),

    RecordType(
        name="CNAME",
        label=_("CNAME — alias to another name"),
        category=CATEGORY_COMMON,
        summary=_("Makes this name an alias of another name."),
        description=_(
            "Everything asked about this name is answered from the target "
            "instead. A name carrying a CNAME may hold no other records at "
            "all, which is why a CNAME cannot sit on the zone apex — use "
            "ALIAS there. In a reverse zone it hands single addresses to "
            "somebody else's zone (RFC 2317)."
        ),
        example="shop  CNAME  shops.provider.example.",
        rfc="RFC 1034",
        fields=(
            _target_field(
                _("Target name"),
                _("The name this alias resolves to."),
                _("Chains work but cost an extra lookup per hop, and a loop "
                  "makes the name unresolvable. Point at the real host where "
                  "you can."),
            ),
        ),
    ),

    RecordType(
        name="MX",
        label=_("MX — mail exchanger"),
        category=CATEGORY_MAIL,
        summary=_("Names the mail servers that accept mail for this domain."),
        description=_(
            "Sending servers try the lowest preference first and fall back to "
            "higher ones. Give each mail server its own MX record."
        ),
        singleton=False,
        forward_only=True,
        example="@  MX  10 mail.example.com.",
        rfc="RFC 1035",
        fields=(
            Field("preference", _("Preference"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535,
                  help_text=_("Lower is tried first. 10 for the primary, 20 for a backup."),
                  placeholder="10"),
            _target_field(
                _("Mail server"),
                _("Host name of the mail server — never an IP address."),
                _("The target must resolve to an A or AAAA record. A single "
                  "dot means 'this domain accepts no mail at all' (RFC 7505)."),
                name="exchange",
            ),
        ),
    ),

    RecordType(
        name="TXT",
        label=_("TXT — free text"),
        category=CATEGORY_COMMON,
        summary=_("Arbitrary text: SPF, DKIM, DMARC, domain ownership proofs."),
        description=_(
            "Paste the value as you received it, with or without quotes — "
            "quoting and the 255-byte split that DNS requires are handled "
            "for you."
        ),
        singleton=False,
        quoted_fields=("text",),
        compose_fn=_compose_txt,
        parse_fn=_parse_txt,
        example='@  TXT  "v=spf1 include:_spf.example.com -all"',
        rfc="RFC 1035",
        fields=(
            Field("text", _("Text"), KIND_TEXTAREA,
                  help_text=_("For example: v=spf1 include:_spf.example.com -all"),
                  tooltip=_("Long values such as DKIM public keys are split into "
                            "255-byte chunks automatically; resolvers join them "
                            "back together."),
                  placeholder="v=spf1 include:_spf.example.com -all"),
        ),
    ),

    RecordType(
        name="NS",
        label=_("NS — delegation to a nameserver"),
        category=CATEGORY_COMMON,
        summary=_("Delegates a name (or the zone itself) to a nameserver."),
        description=_(
            "At the zone apex these are the authoritative servers for the "
            "zone. On a subdomain they hand that subdomain to somebody else's "
            "servers — after which this zone no longer answers for it."
        ),
        singleton=False,
        example="@  NS  ns1.example.com.",
        rfc="RFC 1035",
        fields=(
            _target_field(
                _("Nameserver"),
                _("Host name of the nameserver."),
                _("Removing the last NS record at the apex makes the zone "
                  "unresolvable everywhere once caches expire."),
                name="nameserver",
            ),
        ),
    ),

    RecordType(
        name="PTR",
        label=_("PTR — reverse lookup"),
        category=CATEGORY_REVERSE,
        summary=_("Maps an address back to a host name."),
        description=_(
            "The reverse of A/AAAA. Mail servers in particular check that the "
            "PTR of a sending address matches its forward record."
        ),
        reverse_only=True,
        singleton=False,
        example="10.2.0.192.in-addr.arpa.  PTR  host.example.com.",
        rfc="RFC 1035",
        fields=(
            _target_field(
                _("Host name"),
                _("The name this address should resolve back to."),
                _("For mail servers this name must have a matching A or AAAA "
                  "record pointing back at the same address, or receiving "
                  "systems will treat the sender as suspicious."),
                name="hostname",
            ),
        ),
    ),

    RecordType(
        name="ALIAS",
        label=_("ALIAS — apex alias (PowerDNS)"),
        category=CATEGORY_SERVICE,
        summary=_("CNAME-like alias that also works on the zone apex."),
        description=_(
            "PowerDNS resolves the target itself and answers with its "
            "addresses, so the apex can point at a CDN host name without "
            "breaking the rules that forbid a CNAME there. The authoritative "
            "server needs outgoing resolution configured for this to work."
        ),
        forward_only=True,
        example="@  ALIAS  cdn.provider.example.",
        fields=(
            _target_field(
                _("Target name"),
                _("Host name whose addresses should be served for this name."),
                _("Each query costs the nameserver a lookup of the target. "
                  "Keep the target's TTL sane."),
            ),
        ),
    ),

    # ── Services ────────────────────────────────────────────────────────────
    RecordType(
        name="SRV",
        label=_("SRV — service location"),
        category=CATEGORY_SERVICE,
        summary=_("Says which host and port provide a specific service."),
        description=_(
            "The record name carries the service and protocol, for example "
            "_sip._tcp. Clients pick among equal-priority targets by weight."
        ),
        singleton=False,
        forward_only=True,
        example="_sip._tcp  SRV  10 60 5060 sipserver.example.com.",
        rfc="RFC 2782",
        fields=(
            Field("priority", _("Priority"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535,
                  help_text=_("Lower is tried first, like an MX preference.")),
            Field("weight", _("Weight"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535,
                  help_text=_("Relative share among targets of equal priority."),
                  tooltip=_("Two targets with weights 30 and 10 receive roughly "
                            "75% and 25% of the traffic.")),
            Field("port", _("Port"), KIND_INTEGER, min_value=0, max_value=65535,
                  help_text=_("TCP or UDP port the service listens on."),
                  placeholder="5060"),
            _target_field(_("Host"), _("Host providing the service."),
                          _("A single dot means the service is explicitly not "
                            "available in this domain."))
        ),
    ),

    RecordType(
        name="SVCB",
        label=_("SVCB — service binding"),
        category=CATEGORY_SERVICE,
        summary=_("Modern service discovery with connection parameters."),
        description=_(
            "Advertises how to reach a service — ALPN protocols, port, and "
            "addresses — in one record, so clients skip a round of lookups. "
            "Priority 0 makes it an alias to another name."
        ),
        singleton=False,
        forward_only=True,
        example='_dns.example.com.  SVCB  1 dns.example.com. alpn="dot" port="853"',
        rfc="RFC 9460",
        compose_fn=_compose_svcb,
        fields=(
            Field("priority", _("Priority"), KIND_INTEGER, default=1,
                  min_value=0, max_value=65535,
                  help_text=_("0 = alias mode (target only). 1 and up = service mode."),
                  tooltip=_("In alias mode the client looks the target up again; "
                            "in service mode the parameters below are used directly.")),
            _target_field(_("Target"), _("Host providing the service, or . for this name.")),
            Field("params", _("Parameters"), KIND_TEXT, required=False, greedy=True,
                  help_text=_('Space-separated key="value" pairs, e.g. alpn="h2,h3" port="8443".'),
                  tooltip=_("Common keys: alpn (protocols), port, ipv4hint, ipv6hint, "
                            "no-default-alpn, ech. Unknown keys use keyNNNNN=value."),
                  placeholder='alpn="h2,h3"'),
        ),
    ),

    RecordType(
        name="HTTPS",
        label=_("HTTPS — HTTPS service binding"),
        category=CATEGORY_SERVICE,
        summary=_("SVCB specialised for HTTP — enables HTTP/3 and ECH hints."),
        description=_(
            "Browsers query this before connecting. It lets you advertise "
            "HTTP/3 support, an alternative port, or address hints, and it is "
            "how Encrypted Client Hello is published."
        ),
        singleton=False,
        forward_only=True,
        example='@  HTTPS  1 . alpn="h2,h3"',
        rfc="RFC 9460",
        compose_fn=_compose_svcb,
        fields=(
            Field("priority", _("Priority"), KIND_INTEGER, default=1,
                  min_value=0, max_value=65535,
                  help_text=_("0 = alias mode. 1 and up = service mode.")),
            _target_field(_("Target"), _("Use . to mean this same name.")),
            Field("params", _("Parameters"), KIND_TEXT, required=False, greedy=True,
                  help_text=_('For example alpn="h2,h3" or ipv4hint="192.0.2.10".'),
                  placeholder='alpn="h2,h3"'),
        ),
    ),

    RecordType(
        name="NAPTR",
        label=_("NAPTR — naming authority pointer"),
        category=CATEGORY_SERVICE,
        summary=_("Rewrites a name into a URI or another lookup — ENUM, SIP."),
        description=_(
            "Mostly seen in telephony (ENUM) and SIP discovery. The regular "
            "expression transforms the queried name into the final target."
        ),
        singleton=False,
        compose_fn=_compose_naptr,
        parse_fn=_parse_naptr,
        example='@  NAPTR  100 10 "U" "E2U+sip" "!^.*$!sip:info@example.com!" .',
        rfc="RFC 3403",
        fields=(
            Field("order", _("Order"), KIND_INTEGER, default=100, min_value=0, max_value=65535,
                  help_text=_("Records are processed in ascending order.")),
            Field("preference", _("Preference"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535,
                  help_text=_("Tie-breaker among records with the same order.")),
            Field("flags", _("Flags"), KIND_TEXT, required=False,
                  help_text=_('Usually "U" (result is a URI), "S" (SRV lookup) or "A".')),
            Field("service", _("Service"), KIND_TEXT, required=False,
                  help_text=_('For example E2U+sip or SIP+D2U.')),
            Field("regexp", _("Replacement expression"), KIND_TEXT, required=False,
                  help_text=_('Substitution, e.g. !^.*$!sip:info@example.com!'),
                  tooltip=_("Either this or the replacement field is used — not both.")),
            Field("replacement", _("Replacement name"), KIND_HOSTNAME, required=False, default=".",
                  help_text=_("Next name to look up, or . when the expression above is used.")),
        ),
    ),

    RecordType(
        name="URI",
        label=_("URI — URI target"),
        category=CATEGORY_SERVICE,
        summary=_("Publishes a URI for a service name."),
        singleton=False,
        quoted_fields=("target",),
        example='_ftp._tcp  URI  10 1 "ftp://ftp.example.com/"',
        rfc="RFC 7553",
        fields=(
            Field("priority", _("Priority"), KIND_INTEGER, default=10, min_value=0, max_value=65535,
                  help_text=_("Lower is preferred.")),
            Field("weight", _("Weight"), KIND_INTEGER, default=1, min_value=0, max_value=65535,
                  help_text=_("Share among equal priorities.")),
            Field("target", _("URI"), KIND_TEXT,
                  help_text=_("Complete URI including the scheme."),
                  placeholder="https://www.example.com/"),
        ),
    ),

    RecordType(
        name="KX",
        label=_("KX — key exchanger"),
        category=CATEGORY_SERVICE,
        summary=_("Names a host that holds key material for this domain."),
        singleton=False,
        rfc="RFC 2230",
        fields=(
            Field("preference", _("Preference"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535, help_text=_("Lower is preferred.")),
            _target_field(_("Key exchanger"), _("Host name of the key exchanger."),
                          name="exchanger"),
        ),
    ),

    RecordType(
        name="DNAME",
        label=_("DNAME — subtree redirect"),
        category=CATEGORY_SERVICE,
        summary=_("Redirects an entire subtree of names to another subtree."),
        description=_(
            "Like a CNAME, but it applies to everything below the name as "
            "well: with a DNAME on old.example.com pointing at "
            "new.example.net, the name a.old.example.com resolves as "
            "a.new.example.net."
        ),
        rfc="RFC 6672",
        fields=(
            _target_field(_("Target subtree"), _("Name the subtree is redirected to.")),
        ),
    ),

    # ── Security ────────────────────────────────────────────────────────────
    RecordType(
        name="CAA",
        label=_("CAA — certificate authority authorisation"),
        category=CATEGORY_SECURITY,
        summary=_("Says which certificate authorities may issue for this domain."),
        description=_(
            "Public CAs are required to check this before issuing. With no CAA "
            "record any CA may issue; with one, only the CAs you list may."
        ),
        singleton=False,
        quoted_fields=("value",),
        example='@  CAA  0 issue "letsencrypt.org"',
        rfc="RFC 8659",
        fields=(
            Field("flags", _("Flags"), KIND_INTEGER, default=0, min_value=0, max_value=255,
                  help_text=_("0 normally. 128 marks the property as critical."),
                  tooltip=_("A CA that does not understand a critical property "
                            "must refuse to issue.")),
            Field("tag", _("Property"), KIND_CHOICE, default="issue",
                  choices=(("issue", "issue — may issue certificates"),
                           ("issuewild", "issuewild — may issue wildcards"),
                           ("iodef", "iodef — where to report violations"),
                           ("contactemail", "contactemail"),
                           ("contactphone", "contactphone")),
                  help_text=_("What this record authorises.")),
            Field("value", _("Value"), KIND_TEXT,
                  help_text=_('CA domain such as letsencrypt.org, or ";" to forbid all.'),
                  tooltip=_("For iodef use a mailto: or https: URL."),
                  placeholder="letsencrypt.org"),
        ),
    ),

    RecordType(
        name="TLSA",
        label=_("TLSA — DANE certificate binding"),
        category=CATEGORY_SECURITY,
        summary=_("Pins a TLS certificate or key for a port — DANE."),
        description=_(
            "The record name encodes port and protocol, e.g. _25._tcp.mail. "
            "Only meaningful in a DNSSEC-signed zone; without signatures a "
            "client cannot trust it."
        ),
        singleton=False,
        example="_25._tcp.mail  TLSA  3 1 1 <sha256 of the public key>",
        rfc="RFC 6698",
        fields=(
            Field("usage", _("Certificate usage"), KIND_CHOICE, default="3",
                  choices=(("0", "0 — CA constraint (PKIX-TA)"),
                           ("1", "1 — service certificate constraint (PKIX-EE)"),
                           ("2", "2 — trust anchor assertion (DANE-TA)"),
                           ("3", "3 — domain-issued certificate (DANE-EE)")),
                  help_text=_("3 is the usual choice for mail servers.")),
            Field("selector", _("Selector"), KIND_CHOICE, default="1",
                  choices=(("0", "0 — full certificate"), ("1", "1 — public key only")),
                  help_text=_("1 survives certificate renewal as long as the key stays.")),
            Field("matching_type", _("Matching type"), KIND_CHOICE, default="1",
                  choices=(("0", "0 — exact match"), ("1", "1 — SHA-256"), ("2", "2 — SHA-512")),
                  help_text=_("SHA-256 is standard.")),
            Field("certificate", _("Certificate association data"), KIND_HEX,
                  help_text=_("Hex digest, for example from: openssl x509 -pubkey | openssl dgst -sha256"),
                  placeholder="a1b2c3…"),
        ),
    ),

    RecordType(
        name="SSHFP",
        label=_("SSHFP — SSH host key fingerprint"),
        category=CATEGORY_SECURITY,
        summary=_("Publishes SSH host key fingerprints so clients can verify them."),
        description=_(
            "With VerifyHostKeyDNS enabled, ssh checks the host key against "
            "this record instead of asking the user. Generate the values with "
            "ssh-keygen -r <hostname>."
        ),
        singleton=False,
        example="host  SSHFP  4 2 <sha256 fingerprint>",
        rfc="RFC 4255",
        fields=(
            Field("algorithm", _("Key algorithm"), KIND_CHOICE, default="4",
                  choices=(("1", "1 — RSA"), ("2", "2 — DSA"), ("3", "3 — ECDSA"),
                           ("4", "4 — Ed25519"), ("6", "6 — Ed448")),
                  help_text=_("Which host key this fingerprint belongs to.")),
            Field("fp_type", _("Fingerprint type"), KIND_CHOICE, default="2",
                  choices=(("1", "1 — SHA-1 (deprecated)"), ("2", "2 — SHA-256")),
                  help_text=_("SHA-256 unless you must support very old clients.")),
            Field("fingerprint", _("Fingerprint"), KIND_HEX,
                  help_text=_("Hex fingerprint as printed by ssh-keygen -r.")),
        ),
    ),

    RecordType(
        name="SMIMEA",
        label=_("SMIMEA — S/MIME certificate binding"),
        category=CATEGORY_SECURITY,
        summary=_("DANE for S/MIME: binds a certificate to a mail address."),
        singleton=False,
        rfc="RFC 8162",
        fields=(
            Field("usage", _("Certificate usage"), KIND_CHOICE, default="3",
                  choices=(("0", "0 — PKIX-TA"), ("1", "1 — PKIX-EE"),
                           ("2", "2 — DANE-TA"), ("3", "3 — DANE-EE"))),
            Field("selector", _("Selector"), KIND_CHOICE, default="0",
                  choices=(("0", "0 — full certificate"), ("1", "1 — public key"))),
            Field("matching_type", _("Matching type"), KIND_CHOICE, default="1",
                  choices=(("0", "0 — exact"), ("1", "1 — SHA-256"), ("2", "2 — SHA-512"))),
            Field("certificate", _("Association data"), KIND_HEX,
                  help_text=_("Hex-encoded certificate or digest.")),
        ),
    ),

    RecordType(
        name="OPENPGPKEY",
        label=_("OPENPGPKEY — OpenPGP public key"),
        category=CATEGORY_SECURITY,
        summary=_("Publishes an OpenPGP public key for a mail address."),
        description=_(
            "The record name is the SHA-256 hash of the local part, followed "
            "by _openpgpkey."
        ),
        rfc="RFC 7929",
        fields=(
            Field("key", _("Public key"), KIND_BASE64,
                  help_text=_("Base64 of the transferable public key (no ASCII armour).")),
        ),
    ),

    RecordType(
        name="CERT",
        label=_("CERT — certificate"),
        category=CATEGORY_SECURITY,
        summary=_("Stores a certificate or certificate revocation list."),
        singleton=False,
        rfc="RFC 4398",
        fields=(
            Field("cert_type", _("Certificate type"), KIND_INTEGER, default=1,
                  min_value=0, max_value=65535,
                  help_text=_("1 = X.509 (PKIX), 3 = OpenPGP, 4 = URL of an X.509 cert.")),
            Field("key_tag", _("Key tag"), KIND_INTEGER, default=0, min_value=0, max_value=65535,
                  help_text=_("0 when unused.")),
            Field("algorithm", _("Algorithm"), KIND_INTEGER, default=0, min_value=0, max_value=255,
                  help_text=_("0 when the certificate type implies it.")),
            Field("certificate", _("Certificate"), KIND_BASE64,
                  help_text=_("Base64-encoded certificate data.")),
        ),
    ),

    RecordType(
        name="IPSECKEY",
        label=_("IPSECKEY — IPsec public key"),
        category=CATEGORY_SECURITY,
        summary=_("Publishes an IPsec gateway and its public key."),
        singleton=False,
        rfc="RFC 4025",
        compose_fn=_compose_ipseckey,
        parse_fn=_parse_ipseckey,
        fields=(
            Field("precedence", _("Precedence"), KIND_INTEGER, default=10,
                  min_value=0, max_value=255, help_text=_("Lower is preferred.")),
            Field("gateway_type", _("Gateway type"), KIND_CHOICE, default="1",
                  choices=(("0", "0 — no gateway"), ("1", "1 — IPv4 address"),
                           ("2", "2 — IPv6 address"), ("3", "3 — domain name"))),
            Field("algorithm", _("Algorithm"), KIND_CHOICE, default="2",
                  choices=(("0", "0 — no key"), ("1", "1 — DSA"), ("2", "2 — RSA"),
                           ("3", "3 — ECDSA"))),
            Field("gateway", _("Gateway"), KIND_TEXT, required=False, default=".",
                  help_text=_("Address or name of the gateway, or . when there is none.")),
            Field("public_key", _("Public key"), KIND_BASE64, required=False,
                  help_text=_("Base64-encoded key material.")),
        ),
    ),

    RecordType(
        name="DHCID",
        label=_("DHCID — DHCP client identity"),
        category=CATEGORY_SECURITY,
        summary=_("Ties a name to a DHCP client so updates cannot be hijacked."),
        rfc="RFC 4701",
        fields=(
            Field("data", _("Identifier"), KIND_BASE64,
                  help_text=_("Base64 blob generated by the DHCP server.")),
        ),
    ),
)


# ── Zone infrastructure ─────────────────────────────────────────────────────
_INFRA_TYPES: tuple[RecordType, ...] = (

    RecordType(
        name="SOA",
        label=_("SOA — start of authority"),
        category=CATEGORY_INFRA,
        summary=_("The zone's own parameters: primary server, contact, timers."),
        description=_(
            "Every zone has exactly one, at the apex. PowerDNS keeps the "
            "serial current on its own, so leave it alone unless you know why "
            "you are changing it."
        ),
        apex_only=True,
        compose_fn=_compose_soa,
        parse_fn=_parse_soa,
        example="@  SOA  ns1.example.com. hostmaster.example.com. 2026012001 10800 3600 604800 3600",
        rfc="RFC 1035",
        fields=(
            _target_field(_("Primary nameserver"),
                          _("The server named as the zone's primary."),
                          _("On a hidden master this is usually one of the public "
                            "nameservers, not the hidden one."),
                          name="primary"),
            Field("hostmaster", _("Contact address"), KIND_EMAIL_NAME,
                  help_text=_("Mail address with the @ written as a dot: "
                              "hostmaster.example.com."),
                  tooltip=_("An address containing a dot before the @ must have "
                            "that dot escaped as \\.")),
            Field("serial", _("Serial"), KIND_INTEGER, default=0, min_value=0,
                  help_text=_("Version counter. Managed automatically."),
                  tooltip=_("Secondaries transfer the zone only when the serial "
                            "increases. PowerDNS bumps it on every change."),
                  advanced=True),
            Field("refresh", _("Refresh"), KIND_DURATION, default=10800, min_value=60,
                  help_text=_("How often secondaries check for a new serial (seconds)."),
                  advanced=True),
            Field("retry", _("Retry"), KIND_DURATION, default=3600, min_value=60,
                  help_text=_("Wait before retrying a failed transfer (seconds)."),
                  advanced=True),
            Field("expire", _("Expire"), KIND_DURATION, default=604800, min_value=3600,
                  help_text=_("Secondaries stop answering after this long without "
                              "a successful transfer (seconds)."),
                  advanced=True),
            Field("minimum", _("Negative cache TTL"), KIND_DURATION, default=3600, min_value=60,
                  help_text=_("How long 'this name does not exist' may be cached (seconds)."),
                  advanced=True),
        ),
    ),

    RecordType(
        name="LOC",
        label=_("LOC — geographic location"),
        category=CATEGORY_INFRA,
        summary=_("Publishes latitude, longitude and altitude for a name."),
        compose_fn=_compose_loc,
        parse_fn=_parse_loc,
        example="@  LOC  42 21 54.000 N 71 6 18.000 W -24.00m",
        rfc="RFC 1876",
        fields=(
            Field("lat_deg", _("Latitude degrees"), KIND_INTEGER, min_value=0, max_value=90),
            Field("lat_min", _("Latitude minutes"), KIND_INTEGER, default=0, min_value=0, max_value=59),
            Field("lat_sec", _("Latitude seconds"), KIND_TEXT, default="0.000", required=False),
            Field("lat_hemisphere", _("North/South"), KIND_CHOICE, default="N",
                  choices=(("N", "N"), ("S", "S"))),
            Field("lon_deg", _("Longitude degrees"), KIND_INTEGER, min_value=0, max_value=180),
            Field("lon_min", _("Longitude minutes"), KIND_INTEGER, default=0, min_value=0, max_value=59),
            Field("lon_sec", _("Longitude seconds"), KIND_TEXT, default="0.000", required=False),
            Field("lon_hemisphere", _("East/West"), KIND_CHOICE, default="E",
                  choices=(("E", "E"), ("W", "W"))),
            Field("altitude", _("Altitude (m)"), KIND_TEXT, default="0",
                  help_text=_("Metres above sea level.")),
            Field("size", _("Size (m)"), KIND_TEXT, required=False, default="1",
                  help_text=_("Diameter of the described object."), advanced=True),
            Field("horizontal_precision", _("Horizontal precision (m)"), KIND_TEXT,
                  required=False, default="10000", advanced=True),
            Field("vertical_precision", _("Vertical precision (m)"), KIND_TEXT,
                  required=False, default="10", advanced=True),
        ),
    ),

    RecordType(
        name="HINFO",
        label=_("HINFO — host information"),
        category=CATEGORY_INFRA,
        summary=_("CPU and operating system of a host."),
        description=_(
            "Rarely published today — it tells attackers what you run. Kept "
            "for completeness and for internal zones where that is fine."
        ),
        compose_fn=_compose_hinfo,
        parse_fn=_parse_hinfo,
        rfc="RFC 1035",
        fields=(
            Field("cpu", _("CPU"), KIND_TEXT, placeholder="AMD64"),
            Field("os", _("Operating system"), KIND_TEXT, placeholder="LINUX"),
        ),
    ),

    RecordType(
        name="RP",
        label=_("RP — responsible person"),
        category=CATEGORY_INFRA,
        summary=_("Names a contact address and a TXT record with more detail."),
        rfc="RFC 1183",
        fields=(
            Field("mailbox", _("Mailbox"), KIND_EMAIL_NAME,
                  help_text=_("Address with @ written as a dot, or . when unknown.")),
            Field("txt_name", _("TXT record name"), KIND_HOSTNAME, required=False, default=".",
                  help_text=_("Name of a TXT record holding further information, or .")),
        ),
    ),

    RecordType(
        name="AFSDB",
        label=_("AFSDB — AFS database server"),
        category=CATEGORY_INFRA,
        summary=_("Locates AFS cell database or DCE name servers."),
        singleton=False,
        rfc="RFC 1183",
        fields=(
            Field("subtype", _("Subtype"), KIND_CHOICE, default="1",
                  choices=(("1", "1 — AFS cell database server"),
                           ("2", "2 — DCE authenticated name server"))),
            _target_field(_("Host name"), _("Server providing the service."), name="hostname"),
        ),
    ),

    RecordType(
        name="EUI48",
        label=_("EUI48 — 48-bit MAC address"),
        category=CATEGORY_INFRA,
        summary=_("Stores a 48-bit hardware address."),
        rfc="RFC 7043",
        compose_fn=_compose_eui,
        fields=(
            Field("address", _("MAC address"), KIND_TEXT,
                  help_text=_("Six hex octets separated by hyphens: 00-11-22-33-44-55."),
                  placeholder="00-11-22-33-44-55"),
        ),
    ),

    RecordType(
        name="EUI64",
        label=_("EUI64 — 64-bit hardware address"),
        category=CATEGORY_INFRA,
        summary=_("Stores a 64-bit hardware address."),
        rfc="RFC 7043",
        compose_fn=_compose_eui,
        fields=(
            Field("address", _("EUI-64 address"), KIND_TEXT,
                  help_text=_("Eight hex octets separated by hyphens."),
                  placeholder="00-11-22-33-44-55-66-77"),
        ),
    ),

    RecordType(
        name="NID",
        label=_("NID — node identifier (ILNP)"),
        category=CATEGORY_INFRA,
        summary=_("Identifier-Locator Network Protocol node identifier."),
        singleton=False,
        rfc="RFC 6742",
        compose_fn=_compose_nid,
        fields=(
            Field("preference", _("Preference"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535),
            Field("node_id", _("Node ID"), KIND_TEXT,
                  help_text=_("64-bit value in colon-separated hex groups."),
                  placeholder="0014:4fff:ff20:ee64"),
        ),
    ),

    RecordType(
        name="L32",
        label=_("L32 — 32-bit locator (ILNP)"),
        category=CATEGORY_INFRA,
        summary=_("ILNP 32-bit locator value."),
        singleton=False,
        rfc="RFC 6742",
        fields=(
            Field("preference", _("Preference"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535),
            Field("locator", _("Locator"), KIND_IPV4,
                  help_text=_("Written like an IPv4 address.")),
        ),
    ),

    RecordType(
        name="L64",
        label=_("L64 — 64-bit locator (ILNP)"),
        category=CATEGORY_INFRA,
        summary=_("ILNP 64-bit locator value."),
        singleton=False,
        rfc="RFC 6742",
        compose_fn=_compose_l64,
        fields=(
            Field("preference", _("Preference"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535),
            Field("locator", _("Locator"), KIND_TEXT,
                  help_text=_("Four colon-separated hex groups."),
                  placeholder="2001:0db8:1140:1000"),
        ),
    ),

    RecordType(
        name="LP",
        label=_("LP — locator pointer (ILNP)"),
        category=CATEGORY_INFRA,
        summary=_("Points at a name holding L32/L64 records."),
        singleton=False,
        rfc="RFC 6742",
        fields=(
            Field("preference", _("Preference"), KIND_INTEGER, default=10,
                  min_value=0, max_value=65535),
            _target_field(_("Locator name"), _("Name carrying the locator records.")),
        ),
    ),

    RecordType(
        name="APL",
        label=_("APL — address prefix list"),
        category=CATEGORY_INFRA,
        summary=_("A list of address prefixes attached to a name."),
        description=_(
            "Experimental and rarely deployed. Entries look like 1:192.0.2.0/24, "
            "and a leading ! negates one."
        ),
        rfc="RFC 3123",
        fields=(
            Field("prefixes", _("Prefix list"), KIND_TEXT, greedy=True,
                  help_text=_("Space-separated, e.g. 1:192.0.2.0/24 !1:192.0.2.128/25"),
                  placeholder="1:192.0.2.0/24"),
        ),
    ),

    RecordType(
        name="CSYNC",
        label=_("CSYNC — child-to-parent synchronisation"),
        category=CATEGORY_INFRA,
        summary=_("Tells the parent zone which of this zone's records to copy up."),
        description=_(
            "Lets a registry pick up changed NS and glue records from the "
            "child zone automatically, instead of waiting for a registrar "
            "form to be filled in."
        ),
        apex_only=True,
        rfc="RFC 7477",
        compose_fn=_compose_csync,
        fields=(
            Field("soa_serial", _("SOA serial"), KIND_INTEGER, min_value=0,
                  help_text=_("Serial the parent should have seen before acting.")),
            Field("flags", _("Flags"), KIND_INTEGER, default=3, min_value=0, max_value=65535,
                  help_text=_("1 = immediate, 2 = soaminimum. 3 sets both.")),
            Field("types", _("Record types"), KIND_TEXT, default="NS A AAAA", greedy=True,
                  help_text=_("Which types the parent should copy, e.g. NS A AAAA.")),
        ),
    ),
)


# ── DNSSEC ──────────────────────────────────────────────────────────────────
# These are produced and rotated by PowerDNS when a zone is signed. dnsmanager
# shows them, and allows manual entry only where an operator legitimately needs
# it (a DS for a signed child zone, an imported trust anchor).
_DNSSEC_TYPES: tuple[RecordType, ...] = (

    RecordType(
        name="DS",
        label=_("DS — delegation signer"),
        category=CATEGORY_DNSSEC,
        summary=_("Links a signed child zone into the chain of trust."),
        description=_(
            "Put in the parent zone, one per child key. For your own zones the "
            "DS belongs at the registrar — the DNSSEC page shows the exact "
            "values to submit. Add it here only when you are the parent of "
            "somebody else's signed zone."
        ),
        singleton=False,
        rfc="RFC 4034",
        fields=(
            Field("key_tag", _("Key tag"), KIND_INTEGER, min_value=0, max_value=65535,
                  help_text=_("Identifies the child's key.")),
            Field("algorithm", _("Algorithm"), KIND_CHOICE, default="13",
                  choices=_ALGORITHM_CHOICES,
                  help_text=_("Signing algorithm of the child's key.")),
            Field("digest_type", _("Digest type"), KIND_CHOICE, default="2",
                  choices=_DIGEST_CHOICES,
                  help_text=_("SHA-256 unless the registry demands otherwise.")),
            Field("digest", _("Digest"), KIND_HEX,
                  help_text=_("Hex digest of the child's DNSKEY.")),
        ),
    ),

    RecordType(
        name="DNSKEY",
        label=_("DNSKEY — zone key"),
        category=CATEGORY_DNSSEC,
        summary=_("A public key used to sign this zone."),
        description=_("Maintained by PowerDNS for signed zones. Manage keys on "
                      "the zone's DNSSEC page rather than here."),
        singleton=False,
        managed_by_dnssec=True,
        rfc="RFC 4034",
        fields=(
            Field("flags", _("Flags"), KIND_INTEGER, default=256, min_value=0, max_value=65535,
                  help_text=_("256 = zone signing key, 257 = key signing key.")),
            Field("protocol", _("Protocol"), KIND_INTEGER, default=3, min_value=0, max_value=255,
                  help_text=_("Always 3.")),
            Field("algorithm", _("Algorithm"), KIND_CHOICE, default="13",
                  choices=_ALGORITHM_CHOICES),
            Field("public_key", _("Public key"), KIND_BASE64,
                  help_text=_("Base64-encoded key material.")),
        ),
    ),

    RecordType(
        name="CDS",
        label=_("CDS — child DS"),
        category=CATEGORY_DNSSEC,
        summary=_("The DS record this zone wants its parent to publish."),
        description=_(
            "A parent that supports RFC 7344 polls this and updates the "
            "delegation itself, which turns a key rollover into something "
            "that no longer needs a registrar form."
        ),
        singleton=False,
        rfc="RFC 7344",
        fields=(
            Field("key_tag", _("Key tag"), KIND_INTEGER, min_value=0, max_value=65535),
            Field("algorithm", _("Algorithm"), KIND_CHOICE, default="13", choices=_ALGORITHM_CHOICES),
            Field("digest_type", _("Digest type"), KIND_CHOICE, default="2", choices=_DIGEST_CHOICES),
            Field("digest", _("Digest"), KIND_HEX),
        ),
    ),

    RecordType(
        name="CDNSKEY",
        label=_("CDNSKEY — child DNSKEY"),
        category=CATEGORY_DNSSEC,
        summary=_("The DNSKEY this zone wants its parent to know about."),
        singleton=False,
        rfc="RFC 7344",
        fields=(
            Field("flags", _("Flags"), KIND_INTEGER, default=257, min_value=0, max_value=65535),
            Field("protocol", _("Protocol"), KIND_INTEGER, default=3, min_value=0, max_value=255),
            Field("algorithm", _("Algorithm"), KIND_CHOICE, default="13", choices=_ALGORITHM_CHOICES),
            Field("public_key", _("Public key"), KIND_BASE64),
        ),
    ),

    RecordType(
        name="NSEC3PARAM",
        label=_("NSEC3PARAM — NSEC3 parameters"),
        category=CATEGORY_DNSSEC,
        summary=_("Controls how this zone proves that a name does not exist."),
        description=_("Set from the zone's DNSSEC page; editing it by hand "
                      "breaks the signed chain until the zone is rectified."),
        apex_only=True,
        managed_by_dnssec=True,
        rfc="RFC 5155",
        fields=(
            Field("algorithm", _("Hash algorithm"), KIND_INTEGER, default=1, min_value=0, max_value=255,
                  help_text=_("Always 1 (SHA-1).")),
            Field("flags", _("Flags"), KIND_INTEGER, default=0, min_value=0, max_value=255,
                  help_text=_("0 normally; 1 enables opt-out.")),
            Field("iterations", _("Iterations"), KIND_INTEGER, default=0, min_value=0, max_value=2500,
                  help_text=_("0 is current best practice — extra iterations only "
                              "cost your own servers CPU.")),
            Field("salt", _("Salt"), KIND_TEXT, default="-", required=False,
                  help_text=_("Hex salt, or - for none.")),
        ),
    ),

    RecordType(
        name="RRSIG",
        label=_("RRSIG — signature"),
        category=CATEGORY_DNSSEC,
        summary=_("A DNSSEC signature over one record set."),
        description=_("Generated by PowerDNS. Shown read-only."),
        singleton=False,
        managed_by_dnssec=True,
        rfc="RFC 4034",
        fields=(
            Field("signature", _("Signature"), KIND_TEXTAREA, greedy=True,
                  help_text=_("Complete RRSIG payload.")),
        ),
    ),

    RecordType(
        name="NSEC",
        label=_("NSEC — proof of non-existence"),
        category=CATEGORY_DNSSEC,
        summary=_("Chains names together to prove a name does not exist."),
        managed_by_dnssec=True,
        rfc="RFC 4034",
        fields=(
            Field("value", _("Value"), KIND_TEXT, greedy=True),
        ),
    ),

    RecordType(
        name="NSEC3",
        label=_("NSEC3 — hashed proof of non-existence"),
        category=CATEGORY_DNSSEC,
        summary=_("Like NSEC, but over hashed names so the zone cannot be walked."),
        managed_by_dnssec=True,
        rfc="RFC 5155",
        fields=(
            Field("value", _("Value"), KIND_TEXT, greedy=True),
        ),
    ),

    RecordType(
        name="ZONEMD",
        label=_("ZONEMD — zone digest"),
        category=CATEGORY_DNSSEC,
        summary=_("A checksum over the whole zone, for verifying transfers."),
        rfc="RFC 8976",
        fields=(
            Field("serial", _("Serial"), KIND_INTEGER, min_value=0,
                  help_text=_("SOA serial the digest was computed over.")),
            Field("scheme", _("Scheme"), KIND_INTEGER, default=1, min_value=0, max_value=255),
            Field("hash_algorithm", _("Hash algorithm"), KIND_INTEGER, default=1,
                  min_value=0, max_value=255, help_text=_("1 = SHA-384, 2 = SHA-512.")),
            Field("digest", _("Digest"), KIND_HEX),
        ),
    ),

    RecordType(
        name="DLV",
        label=_("DLV — lookaside validation (obsolete)"),
        category=CATEGORY_DNSSEC,
        summary=_("Historic alternative to a DS record. No longer used."),
        singleton=False,
        rfc="RFC 4431",
        fields=(
            Field("key_tag", _("Key tag"), KIND_INTEGER, min_value=0, max_value=65535),
            Field("algorithm", _("Algorithm"), KIND_CHOICE, default="13", choices=_ALGORITHM_CHOICES),
            Field("digest_type", _("Digest type"), KIND_CHOICE, default="2", choices=_DIGEST_CHOICES),
            Field("digest", _("Digest"), KIND_HEX),
        ),
    ),

    RecordType(
        name="KEY",
        label=_("KEY — generic key (obsolete)"),
        category=CATEGORY_DNSSEC,
        summary=_("Superseded by DNSKEY; still accepted for old deployments."),
        singleton=False,
        rfc="RFC 2535",
        fields=(
            Field("flags", _("Flags"), KIND_INTEGER, default=256, min_value=0, max_value=65535),
            Field("protocol", _("Protocol"), KIND_INTEGER, default=3, min_value=0, max_value=255),
            Field("algorithm", _("Algorithm"), KIND_CHOICE, default="13", choices=_ALGORITHM_CHOICES),
            Field("public_key", _("Public key"), KIND_BASE64),
        ),
    ),

    RecordType(
        name="SIG",
        supported=False,
        label=_("SIG — generic signature (obsolete)"),
        category=CATEGORY_DNSSEC,
        summary=_("Predecessor of RRSIG."),
        singleton=False,
        managed_by_dnssec=True,
        rfc="RFC 2535",
        fields=(
            Field("signature", _("Signature"), KIND_TEXTAREA, greedy=True),
        ),
    ),
)


# ── Legacy and special ──────────────────────────────────────────────────────
_LEGACY_TYPES: tuple[RecordType, ...] = (

    RecordType(
        name="SPF",
        label=_("SPF — sender policy (obsolete type)"),
        category=CATEGORY_LEGACY,
        summary=_("Historic dedicated type for SPF. Publish SPF as TXT instead."),
        description=_(
            "RFC 7208 retired this record type in 2014: receivers look for a "
            "TXT record. Kept so existing zones can still be edited."
        ),
        singleton=False,
        quoted_fields=("text",),
        rfc="RFC 4408",
        fields=(
            Field("text", _("Policy"), KIND_TEXTAREA,
                  placeholder="v=spf1 include:_spf.example.com -all"),
        ),
    ),

    RecordType(
        name="MB",
        label=_("MB — mailbox host (experimental)"),
        category=CATEGORY_LEGACY,
        summary=_("Host holding a mailbox. Never widely deployed."),
        singleton=False,
        rfc="RFC 1035",
        fields=(_target_field(_("Host"), _("Host holding the mailbox.")),),
    ),

    RecordType(
        name="MG",
        label=_("MG — mail group member (experimental)"),
        category=CATEGORY_LEGACY,
        summary=_("Member of a mail group."),
        singleton=False,
        rfc="RFC 1035",
        fields=(Field("mailbox", _("Mailbox"), KIND_EMAIL_NAME),),
    ),

    RecordType(
        name="MR",
        label=_("MR — mail rename (experimental)"),
        category=CATEGORY_LEGACY,
        summary=_("Renamed mailbox."),
        rfc="RFC 1035",
        fields=(Field("mailbox", _("New mailbox"), KIND_EMAIL_NAME),),
    ),

    RecordType(
        name="MINFO",
        label=_("MINFO — mailbox information (experimental)"),
        category=CATEGORY_LEGACY,
        summary=_("Responsible and error mailboxes for a mailing list."),
        rfc="RFC 1035",
        fields=(
            Field("responsible", _("Responsible mailbox"), KIND_EMAIL_NAME),
            Field("errors", _("Error mailbox"), KIND_EMAIL_NAME),
        ),
    ),

    RecordType(
        name="MD",
        supported=False,
        label=_("MD — mail destination (obsolete)"),
        category=CATEGORY_LEGACY,
        summary=_("Replaced by MX in 1987. Do not use for new records."),
        rfc="RFC 1035",
        fields=(_target_field(_("Host"), _("Mail destination host.")),),
    ),

    RecordType(
        name="MF",
        supported=False,
        label=_("MF — mail forwarder (obsolete)"),
        category=CATEGORY_LEGACY,
        summary=_("Replaced by MX in 1987. Do not use for new records."),
        rfc="RFC 1035",
        fields=(_target_field(_("Host"), _("Mail forwarding host.")),),
    ),

    RecordType(
        name="RKEY",
        label=_("RKEY — resource key (experimental)"),
        category=CATEGORY_LEGACY,
        summary=_("Experimental key record used with DNSSEC-signed encryption."),
        singleton=False,
        fields=(
            Field("flags", _("Flags"), KIND_INTEGER, default=0, min_value=0, max_value=65535),
            Field("protocol", _("Protocol"), KIND_INTEGER, default=0, min_value=0, max_value=255),
            Field("algorithm", _("Algorithm"), KIND_INTEGER, default=0, min_value=0, max_value=255),
            Field("public_key", _("Public key"), KIND_BASE64),
        ),
    ),

    RecordType(
        name="A6",
        supported=False,
        label=_("A6 — chained IPv6 address (obsolete)"),
        category=CATEGORY_LEGACY,
        summary=_("Historic IPv6 mechanism, replaced by AAAA."),
        singleton=False,
        rfc="RFC 3226",
        fields=(Field("value", _("Value"), KIND_TEXT, greedy=True),),
    ),

    RecordType(
        name="WKS",
        supported=False,
        label=_("WKS — well-known services (obsolete)"),
        category=CATEGORY_LEGACY,
        summary=_("Lists services on an address. Superseded by SRV."),
        singleton=False,
        rfc="RFC 1035",
        fields=(
            Field("address", _("Address"), KIND_IPV4),
            Field("protocol", _("Protocol"), KIND_TEXT, default="tcp"),
            Field("services", _("Services"), KIND_TEXT, greedy=True,
                  help_text=_("Space-separated service names, e.g. smtp http.")),
        ),
    ),

    RecordType(
        name="TKEY",
        label=_("TKEY — transaction key"),
        category=CATEGORY_LEGACY,
        summary=_("Negotiated at runtime; not something you create by hand."),
        managed_by_dnssec=True,
        rfc="RFC 2930",
        fields=(Field("value", _("Value"), KIND_TEXT, greedy=True),),
    ),

    RecordType(
        name="TSIG",
        label=_("TSIG — transaction signature"),
        category=CATEGORY_LEGACY,
        summary=_("Per-message signature. Manage TSIG keys on the zone's transfer page."),
        managed_by_dnssec=True,
        rfc="RFC 8945",
        fields=(Field("value", _("Value"), KIND_TEXT, greedy=True),),
    ),
)


_SPECIAL_TYPES: tuple[RecordType, ...] = (

    RecordType(
        name="LUA",
        label=_("LUA — scripted answer (PowerDNS)"),
        category=CATEGORY_SPECIAL,
        summary=_("Computes the answer with a Lua expression at query time."),
        description=_(
            "Powerful and dangerous in equal measure: the expression runs "
            "inside the nameserver on every query, so it can do health "
            "checking and geographic steering — and a mistake can take the "
            "name, or the server, down. Available only in zones where a "
            "global administrator has enabled it."
        ),
        requires_opt_in=True,
        singleton=False,
        example='www  LUA  A "ifportup(443, {\'192.0.2.10\', \'192.0.2.11\'})"',
        compose_fn=_compose_lua,
        parse_fn=_parse_lua,
        fields=(
            Field("query_type", _("Answer type"), KIND_TEXT, default="A",
                  help_text=_("The record type this expression produces, e.g. A or AAAA.")),
            Field("expression", _("Lua expression"), KIND_TEXTAREA, greedy=True,
                  help_text=_("For example: ifportup(443, {'192.0.2.10', '192.0.2.11'})"),
                  tooltip=_("Runs on every query. Keep it cheap and side-effect "
                            "free; PowerDNS must have enable-lua-records set.")),
        ),
    ),
)


RECORD_TYPES: tuple[RecordType, ...] = (
    _PRIMARY_TYPES + _INFRA_TYPES + _DNSSEC_TYPES + _LEGACY_TYPES + _SPECIAL_TYPES
)

RECORD_TYPES_BY_NAME: dict[str, RecordType] = {rt.name: rt for rt in RECORD_TYPES}


def get_type(name: str) -> RecordType:
    """Return the catalogue entry for ``name``.

    An unknown type is an error rather than a fallback: silently accepting one
    would store content nothing can validate, edit or explain later.
    """
    try:
        return RECORD_TYPES_BY_NAME[(name or "").strip().upper()]
    except KeyError:
        raise ValidationFailed(
            _("Unknown record type '%(name)s'.") % {"name": name}
        ) from None


def types_for_zone(*, is_reverse: bool, lua_enabled: bool = False,
                   include_managed: bool = False) -> list[RecordType]:
    """Return the types offered for a zone, in picker order."""
    result = []
    for rt in RECORD_TYPES:
        if not rt.supported:
            continue
        if rt.reverse_only and not is_reverse:
            continue
        if rt.forward_only and is_reverse:
            continue
        if rt.requires_opt_in and not lua_enabled:
            continue
        if rt.managed_by_dnssec and not include_managed:
            continue
        result.append(rt)
    return result


def category_groups(types: list[RecordType]) -> list[dict]:
    """Group types by category for the type picker."""
    order = [CATEGORY_COMMON, CATEGORY_MAIL, CATEGORY_SERVICE, CATEGORY_SECURITY,
             CATEGORY_REVERSE, CATEGORY_DNSSEC, CATEGORY_INFRA, CATEGORY_LEGACY,
             CATEGORY_SPECIAL]
    grouped: dict[str, list[RecordType]] = {}
    for rt in types:
        grouped.setdefault(rt.category, []).append(rt)
    return [
        {"key": key, "label": str(CATEGORY_LABELS[key]), "types": grouped[key]}
        for key in order
        if key in grouped
    ]
