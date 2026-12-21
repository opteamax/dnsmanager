"""Reading BIND master files.

dnspython does the parsing. What is different here: names outside the zone are
reported instead of dropped, the number of records is limited, and the record
types only PowerDNS has — ALIAS and LUA above all — are understood, so that a
zone can be restored from its own export.
"""

from __future__ import annotations

import re

import dns.exception
import dns.immutable
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.RP
import dns.rdtypes.dnskeybase
import dns.rdtypes.nsbase
import dns.tokenizer
import dns.zonefile
from django.utils.translation import gettext as _

from apps.core.exceptions import ValidationFailed
from apps.pdns.client import canonical

# Never imported: PowerDNS derives them from the zone's own keys, and copying
# them from a file produces signatures that do not verify.
SKIPPED_TYPES = {"RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDNSKEY", "CDS"}

# One line of $GENERATE can stand for a billion records, so the size of the
# file says nothing about the work in it. Three full /16 reverse zones. An
# archive has to get by with the same number for all its files.
MAX_RECORDS = 200_000
# Reading lines without records costs time as well.
MAX_LINES = 2_000_000


class TooMuchData(ValidationFailed):
    """The upload as a whole is refused, not just the file that went over the limit."""


class Budget:
    """What one request may still read, over all the files it brings."""

    def __init__(self):
        self.records = MAX_RECORDS
        self.lines = MAX_LINES

    def take_record(self) -> None:
        self.records -= 1
        if self.records < 0:
            raise TooMuchData(
                _("The upload has more than %(limit)d records. Split it, or shorten its "
                  "$GENERATE ranges.") % {"limit": MAX_RECORDS}
            )

    def take_lines(self, content: str) -> None:
        self.lines -= content.count("\n")
        if self.lines < 0:
            raise TooMuchData(
                _("The upload has more than %(limit)d lines. Split it.") % {"limit": MAX_LINES})


@dns.immutable.immutable
class ALIAS(dns.rdtypes.nsbase.UncompressedNS):
    """PowerDNS' ALIAS: a host name, like a CNAME that may sit at the apex."""


@dns.immutable.immutable
class LUA(dns.rdata.Rdata):
    """PowerDNS' LUA: the type to answer with, and quoted code.

    The code is kept exactly as written, escapes included. It is not ours to
    interpret, and a changed character is a changed program.
    """

    __slots__ = ["text"]

    def __init__(self, rdclass, rdtype, text):
        super().__init__(rdclass, rdtype)
        self.text = text

    def to_styled_text(self, style):
        return self.text

    @classmethod
    def from_text(cls, rdclass, rdtype, tok, origin=None, relativize=True, relativize_to=None):
        parts = [tok.get_identifier().upper()]
        while True:
            token = tok.get()
            if token.is_eol_or_eof():
                tok.unget(token)
                break
            if not (token.is_quoted_string() or token.is_identifier()):
                raise dns.exception.SyntaxError("expected the code of the LUA record")
            parts.append(f'"{token.value}"')
        if len(parts) == 1:
            raise dns.exception.SyntaxError("a LUA record needs a type and quoted code")
        return cls(rdclass, rdtype, " ".join(parts))

    def _to_wire(self, file, compress=None, origin=None, canonicalize=False):
        raise NotImplementedError("LUA records are only read from text")

    @classmethod
    def from_wire_parser(cls, rdclass, rdtype, parser, origin=None):
        raise dns.exception.SyntaxError("write the LUA record by its name and code")


# What PowerDNS stores and exports, and dnspython cannot read by itself: its own
# two types, and a few obsolete ones that share the format of a known type.
_EXTRA_TYPES = {
    "ALIAS": (65401, ALIAS),
    "LUA": (65402, LUA),
    "MB": (7, dns.rdtypes.nsbase.UncompressedNS),
    "MG": (8, dns.rdtypes.nsbase.UncompressedNS),
    "MR": (9, dns.rdtypes.nsbase.UncompressedNS),
    "MINFO": (14, dns.rdtypes.ANY.RP.RP),
    "RKEY": (57, dns.rdtypes.dnskeybase.DNSKEYBase),
}
_EXTRA_NAMES = {number: name for name, (number, _implementation) in _EXTRA_TYPES.items()}

for _name, (_number, _implementation) in _EXTRA_TYPES.items():
    dns.rdata.register_type(_implementation, _number, _name)


def _type_name(number: int) -> str:
    # dnspython reads the registered types by name but may still write them in
    # the generic form, and "TYPE65402" would walk past every rule about LUA.
    return _EXTRA_NAMES.get(number) or dns.rdatatype.to_text(number)


# Long keys and hashes in one piece; dnspython breaks them up for readability.
# TXT as it is written in the interface, not as a row of escapes.
_STYLE = dns.rdata.RdataStyle(base64_chunk_size=0, hex_chunk_size=0, txt_is_utf8=True)

# SvcParams PowerDNS writes without quotes. All others it wants quoted.
_BARE_SVC_PARAMS = re.compile(r'\b(mandatory|alpn|port|ipv4hint|ipv6hint)="([^"\\\s]*)"')


def _content(rtype: str, rdata) -> str:
    """The record as PowerDNS spells it.

    Its API refuses any other spelling of the same data ("Not in expected
    format"), so for these types dnspython's output cannot be sent as it is.
    """
    text = rdata.to_text(style=_STYLE)
    if rtype in ("SVCB", "HTTPS"):
        text = _BARE_SVC_PARAMS.sub(r"\1=\2", text)
        # Newer parameters, which PowerDNS knows by number only.
        text = re.sub(r" ohttp(?= |$)", ' key8=""', text)
        return text.replace(" dohpath=", " key7=")
    if rtype == "CERT":
        certificate = text.split()[-1]
        return (f"{int(rdata.certificate_type)} {rdata.key_tag} {int(rdata.algorithm)} "
                f"{certificate}")
    if rtype == "LOC" and len(text.split()) == 9:
        # The default precision, which dnspython leaves out.
        return f"{text} 1.00m 10000.00m 10.00m"
    return text


class _Collector:
    """Takes the records from dnspython's reader, in place of a zone object.

    A zone object copies an rrset for every record added to it, which makes a
    large rrset quadratic, and it would silently drop what is outside of it.
    """

    def __init__(self, origin: str, budget: Budget):
        self.manager = self
        self.origin = origin
        self.budget = budget
        self.rrsets: dict[tuple[str, str], dict] = {}
        self.outside: dict[str, None] = {}

    # ── what dns.zonefile.Reader asks of a transaction ──

    def origin_information(self):
        # The root as the zone: every name is inside it, so none is dropped.
        return dns.name.root, False, dns.name.root

    def check_put_rdataset(self, check):
        pass

    def _set_origin(self, origin):
        pass

    def add_unicode(self, value):
        pass

    def add(self, name, ttl, rdata):
        self.budget.take_record()
        rtype = _type_name(rdata.rdtype)
        if rtype in SKIPPED_TYPES:
            return
        fqdn = canonical(name.to_text())
        if fqdn != self.origin and not fqdn.endswith("." + self.origin):
            self.outside[fqdn] = None
            return
        rrset = self.rrsets.setdefault((fqdn, rtype), {
            "name": fqdn, "type": rtype, "ttl": int(ttl), "records": {},
        })
        rrset["ttl"] = min(rrset["ttl"], int(ttl))
        rrset["records"][_content(rtype, rdata)] = None


def parse_zonefile(content: str, zone_name: str, budget: Budget | None = None) -> list[dict]:
    """Parse a BIND master file into RRsets.

    ``$ORIGIN``/``$TTL``/``$INCLUDE``-free relative files are common in
    tickets, so the zone name is supplied as the origin rather than being
    required in the file.

    Several files of one request share a ``budget``.
    """
    origin = canonical(zone_name)
    budget = budget or Budget()
    budget.take_lines(content)
    collector = _Collector(origin, budget)
    reader = dns.zonefile.Reader(
        dns.tokenizer.Tokenizer(content, "line"), dns.rdataclass.IN, collector,
        allow_include=False,
    )
    try:
        reader.current_origin = reader.last_name = dns.name.from_text(origin)
        reader.read()
    except (dns.exception.DNSException, ValueError) as exc:
        # ValueError: a number with more digits than Python converts, for one.
        raise ValidationFailed(
            _("Could not parse the zone file: %(error)s") % {"error": exc}
        ) from exc

    if collector.outside:
        # Records for a different zone in the same file are a mistake worth
        # naming rather than silently dropping.
        names = [name.rstrip(".") for name in collector.outside]
        raise ValidationFailed(
            _("%(count)d name(s) in the file do not belong to zone %(zone)s: %(names)s.")
            % {"count": len(names), "zone": origin.rstrip("."),
               "names": ", ".join(names[:5]) + (", …" if len(names) > 5 else "")}
        )
    if not collector.rrsets:
        raise ValidationFailed(_("The file contains no records for this zone."))

    aliases = {name for name, rtype in collector.rrsets if rtype == "CNAME"}
    for name, rtype in collector.rrsets:
        if name in aliases and rtype != "CNAME":
            raise ValidationFailed(
                _("%(name)s has a CNAME and other records. A name with a CNAME may hold "
                  "nothing else.") % {"name": name.rstrip(".")}
            )
    return [{**rrset, "records": list(rrset["records"])} for rrset in collector.rrsets.values()]
