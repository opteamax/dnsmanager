"""Reverse-zone helpers: addresses to names and back.

Reverse DNS is where the fiddly details live — nibble-format IPv6, and the
RFC 2317 convention for delegating something smaller than a /24. The PTR
editor is supposed to hide all of it: an operator types an address and a host
name, and the right record lands in the right zone.
"""

from __future__ import annotations

import ipaddress
import re

from django.utils.translation import gettext as _

from apps.core.exceptions import ValidationFailed
from apps.pdns.client import canonical

# 0/25.2.0.192.in-addr.arpa. and similar — the classless delegation shape.
RFC2317_RE = re.compile(
    r"^(?P<first>\d{1,3})[-/](?P<length>\d{1,2})\.(?P<rest>.+\.in-addr\.arpa\.)$"
)


def reverse_name(address: str) -> str:
    """Return the ``in-addr.arpa``/``ip6.arpa`` name for an address."""
    try:
        if "%" in address:
            raise ValueError
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        raise ValidationFailed(
            _("'%(value)s' is not a valid IP address.") % {"value": address}
        ) from None
    return canonical(ip.reverse_pointer)


def address_from_reverse_name(name: str) -> str | None:
    """Return the address a reverse name refers to, or None if it is not one.

    Handles the RFC 2317 form as well: in ``5.0/25.2.0.192.in-addr.arpa`` the
    address is 192.0.2.5, with ``0/25`` naming the delegated block rather than
    an octet.
    """
    name = canonical(name).rstrip(".")

    if name.endswith(".ip6.arpa"):
        nibbles = name[: -len(".ip6.arpa")].split(".")
        if len(nibbles) != 32:
            return None
        packed = "".join(reversed(nibbles))
        groups = [packed[i:i + 4] for i in range(0, 32, 4)]
        try:
            return str(ipaddress.IPv6Address(":".join(groups)))
        except ValueError:
            return None

    if not name.endswith(".in-addr.arpa"):
        return None

    body = name[: -len(".in-addr.arpa")]
    labels = body.split(".")
    # Drop an RFC 2317 block label ("0/25", "0-25", "0-127") wherever it sits.
    labels = [label for label in labels if not re.match(r"^\d{1,3}[-/]\d{1,3}$", label)]
    if len(labels) != 4:
        return None
    try:
        return str(ipaddress.IPv4Address(".".join(reversed(labels))))
    except ValueError:
        return None


def candidate_zone_names(address: str) -> list[str]:
    """Reverse zone names above the pointer name of ``address``, longest first."""
    pointer = reverse_name(address)
    labels = pointer.rstrip(".").split(".")
    names = []
    for i in range(1, len(labels)):
        names.append(canonical(".".join(labels[i:])))
    return names


def find_reverse_zone(address: str):
    """Return the local zone the PTR for ``address`` belongs in, or None."""
    return locate_ptr(address)[0]


def locate_ptr(address: str) -> tuple:
    """Return ``(zone, record name)`` for the PTR of ``address``.

    The most specific zone hosted here holds it under the pointer name —
    unless that name is an RFC 2317 CNAME. Then resolvers look for the PTR
    where the CNAME leads, and next to a CNAME there can be none anyway.

    ``(None, "")`` means the PTR is somebody else's: no zone here covers the
    address, the part it is in is delegated, or the CNAME leads out of the
    zones hosted here.
    """
    from apps.records import service as record_service

    pointer = reverse_name(address)
    zone = _longest_match(candidate_zone_names(address))
    if pointer.endswith(".in-addr.arpa.") and (
            zone is None or zone.name != candidate_zone_names(address)[0]):
        # The usual customer side of RFC 2317: the block is hosted here, the
        # /24 with the CNAMEs at the provider.
        block = _classless_zone(address)
        if block:
            return block, canonical(f"{pointer.split('.', 1)[0]}.{block.name}")

    if zone is not None:
        if is_delegated(zone, pointer):
            return None, ""
        targets = [r["content"] for r in record_service.list_records(zone, rtype="CNAME")
                   if r["name"] == pointer and not r["disabled"]]
        if not targets:
            return zone, pointer
        target = canonical(targets[0])
        labels = target.rstrip(".").split(".")
        zone = _longest_match([canonical(".".join(labels[i:])) for i in range(1, len(labels))])
        if zone and not is_delegated(zone, target):
            return zone, target
    return None, ""


def is_delegated(zone, name: str) -> bool:
    """Is ``name`` below an NS delegation from ``zone`` to other servers?

    A record written here would exist and never be answered.
    """
    from apps.records import service as record_service

    labels = canonical(name)[: -len(zone.name)].rstrip(".").split(".")
    cuts = {f"{'.'.join(labels[i:])}.{zone.name}" for i in range(len(labels))}
    return any(record["name"] in cuts and not record["disabled"]
               for record in record_service.list_records(zone, rtype="NS"))


def _longest_match(names: list[str]):
    """The hosted zone with the longest of these names."""
    from apps.zones.models import Zone

    return max(Zone.objects.filter(name__in=names), key=lambda z: len(z.name), default=None)


def _classless_zone(address: str):
    """The hosted RFC 2317 zone whose block contains ``address``, if it is unambiguous."""
    from apps.zones.models import Zone

    octet, parent = reverse_name(address).split(".", 1)
    matches = [
        zone for zone in Zone.objects.filter(name__endswith="." + parent)
        if _block_contains(zone.name[: -len(parent) - 1], int(octet))
    ]
    return matches[0] if len(matches) == 1 else None


def _block_contains(label: str, octet: int) -> bool:
    """Does a block label cover the last octet? ``0/25``, ``0-25`` or ``0-127``."""
    match = re.fullmatch(r"(\d{1,3})([-/])(\d{1,3})", label)
    if not match:
        return False
    first, separator, second = int(match[1]), match[2], int(match[3])
    by_length = 24 < second <= 32 and first <= octet < first + 2 ** (32 - second)
    by_range = separator == "-" and first <= octet <= second
    return by_length or by_range


def forward_zone_for(hostname: str):
    """Return the local zone that would hold ``hostname``, or None."""
    from apps.zones.models import Zone

    name = canonical(hostname).rstrip(".")
    labels = name.split(".")
    for i in range(len(labels)):
        zone = Zone.objects.filter(name=canonical(".".join(labels[i:]))).first()
        if zone and not zone.is_reverse:
            return zone
    return None


def describe_block(zone_name: str) -> str:
    """Human description of what a reverse zone covers, for the UI."""
    name = canonical(zone_name).rstrip(".")
    if name.endswith(".ip6.arpa"):
        nibbles = name[: -len(".ip6.arpa")].split(".")
        prefix_len = len(nibbles) * 4
        packed = "".join(reversed(nibbles)).ljust(32, "0")
        groups = [packed[i:i + 4] for i in range(0, 32, 4)]
        try:
            network = ipaddress.IPv6Network(f"{':'.join(groups)}/{prefix_len}", strict=False)
            return str(network)
        except ValueError:
            return name
    if name.endswith(".in-addr.arpa"):
        match = RFC2317_RE.match(canonical(zone_name))
        if match:
            octets = match.group("rest").rstrip(".")[: -len(".in-addr.arpa")].split(".")
            base = ".".join(reversed(octets))
            return f"{base}.{match.group('first')}/{match.group('length')}"
        octets = name[: -len(".in-addr.arpa")].split(".")
        prefix_len = len(octets) * 8
        base = ".".join(reversed(octets)) + ".0" * (4 - len(octets))
        try:
            return str(ipaddress.IPv4Network(f"{base}/{prefix_len}", strict=False))
        except ValueError:
            return name
    return name
