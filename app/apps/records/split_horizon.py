"""Split horizon: different answers for different client networks.

PowerDNS 5 has native views, but only on the LMDB backend — with the
PostgreSQL backend the API accepts the calls and the backend refuses them
(verified on 5.0.7). What does work everywhere is a LUA record carrying a
``view()`` expression, which is what this module writes:

    split.example.com  LUA  A "view({{{'10.0.0.0/8'}, {'10.1.2.3'}},
                                    {{'0.0.0.0/0'}, {'203.0.113.10'}}})"

An operator should never have to type that. They give a list of rules —
networks and the answers those clients get — and the last rule is the default
everybody else falls into. This module turns that into the expression and
reads it back, so the interface can edit what it wrote.

The expression is generated in one canonical shape. Anything that does not
parse back is left alone and shown as a plain LUA record: an expression
somebody hand-wrote is not ours to rewrite.
"""

from __future__ import annotations

import ipaddress
import re

from django.utils.translation import gettext as _

from apps.core.exceptions import Conflict, ValidationFailed
from apps.records.types import get_type

# Types whose rdata is a single token that a view() branch can return. MX and
# SRV would need their priority inside the string and are left out until
# somebody actually wants them.
SUPPORTED_TYPES = ("A", "AAAA", "CNAME", "TXT")

#: Of a name without split answers so far. Short: see docs/split-horizon.md.
DEFAULT_TTL = 60

DEFAULT_NETWORKS = ("0.0.0.0/0", "::/0")

_VIEW_RE = re.compile(r'^\s*(?P<type>[A-Z]+)\s+"\s*view\((?P<body>.*)\)\s*"\s*$', re.DOTALL)
_RULE_RE = re.compile(r"\{\s*\{(?P<networks>[^}]*)\}\s*,\s*\{(?P<answers>[^}]*)\}\s*\}")
_QUOTED_RE = re.compile(r"'([^']*)'")


class Rule:
    """One branch: these networks get these answers."""

    def __init__(self, networks: list[str], answers: list[str]):
        self.networks = networks
        self.answers = answers

    def __eq__(self, other):
        return (isinstance(other, Rule) and self.networks == other.networks
                and self.answers == other.answers)

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"Rule({self.networks!r}, {self.answers!r})"

    @property
    def is_default(self) -> bool:
        return set(self.networks) <= set(DEFAULT_NETWORKS) and bool(self.networks)


def validate_network(value: str) -> str:
    """Return a normalised prefix, or say what is wrong with it."""
    value = (value or "").strip()
    if not value:
        raise ValidationFailed(_("Enter a network."))
    try:
        # What follows a "%" is an IPv6 zone index of any characters, which
        # would end up in the Lua code as it is.
        if "%" in value:
            raise ValueError
        # strict=False so 10.0.0.1/8 is read as the network it is inside,
        # which is what somebody writing an address with a prefix means.
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        raise ValidationFailed(
            _("'%(value)s' is not a network. Write it as 10.0.0.0/8 or 2001:db8::/32.")
            % {"value": value}
        ) from None


# Characters that would end the Lua string, the record's own quoting or the
# table syntax around an answer. Outside a string literal the rest of the
# value is Lua code that runs inside the nameserver.
_UNSAFE_IN_ANSWER = set("'\"\\{}\n\r")


def validate_answer(query_type: str, value: str) -> str:
    """Validate one answer against the record type it will be served as."""
    record_type = get_type(query_type)
    field = record_type.fields[0]
    cleaned = str(field.clean(value))
    if _UNSAFE_IN_ANSWER & set(cleaned):
        raise ValidationFailed(
            _("A split answer cannot contain quotes, backslashes, braces or line breaks.")
        )
    return cleaned


def compose(query_type: str, rules: list[Rule]) -> str:
    """Render rules into the LUA record content PowerDNS stores."""
    query_type = (query_type or "").upper()
    if query_type not in SUPPORTED_TYPES:
        raise ValidationFailed(
            _("Split answers are supported for %(types)s.")
            % {"types": ", ".join(SUPPORTED_TYPES)}
        )
    if not rules:
        raise ValidationFailed(_("Add at least one rule."))
    if not rules[-1].is_default:
        raise ValidationFailed(
            _("The last rule has to be the default one, covering every other client — "
              "otherwise anybody outside the listed networks gets no answer at all.")
        )

    branches = []
    for rule in rules:
        networks = [validate_network(n) for n in rule.networks if str(n).strip()]
        answers = [validate_answer(query_type, a) for a in rule.answers if str(a).strip()]
        if not networks:
            raise ValidationFailed(_("Every rule needs at least one network."))
        if not answers:
            raise ValidationFailed(_("Every rule needs at least one answer."))
        network_list = ", ".join(f"'{n}'" for n in networks)
        answer_list = ", ".join(f"'{a}'" for a in answers)
        branches.append(f"{{{{{network_list}}}, {{{answer_list}}}}}")

    return f'{query_type} "view({{{", ".join(branches)}}})"'


def _compact(content: str) -> str:
    """``content`` without the spaces that mean nothing: those outside quotes."""
    return "".join(part if part.startswith("'") else re.sub(r"\s+", "", part)
                   for part in re.split(r"('[^']*')", content))


def parse(content: str) -> tuple[str, list[Rule]] | None:
    """Read a LUA record back into rules, or None if it is not one of ours.

    Ours is only what the rules describe completely. A branch that calls a
    function would vanish with the next save, and without a default rule at
    the end the last internal answer would be taken for everybody's.
    """
    match = _VIEW_RE.match(content or "")
    if not match:
        return None

    rules = []
    for branch in _RULE_RE.finditer(match.group("body")):
        networks = _QUOTED_RE.findall(branch.group("networks"))
        answers = _QUOTED_RE.findall(branch.group("answers"))
        if not networks or not answers:
            return None
        rules.append(Rule(networks, answers))

    query_type = match.group("type")
    try:
        if _compact(compose(query_type, rules)) != _compact(content):
            return None
    except ValidationFailed:
        return None
    return query_type, rules


def list_split_records(zone) -> list[dict]:
    """Every split-horizon record in a zone, with the rules it holds.

    A LUA record that does not parse is still listed — as unparsed — because
    hiding it would be worse: it is live, it answers queries, and somebody
    looking at this page needs to know it exists.
    """
    from apps.records import service as record_service

    rows = []
    for record in record_service.list_records(zone, rtype="LUA"):
        parsed = parse(record["content"])
        if parsed:
            query_type, rules = parsed
            rows.append({
                "id": record["id"],
                "name": record["name"],
                "short_name": record["short_name"],
                "ttl": record["ttl"],
                "ttl_served": record["ttl_served"],
                "query_type": query_type,
                "rules": rules,
                "parsed": True,
                "disabled": record["disabled"],
                "content": record["content"],
            })
        else:
            rows.append({
                "id": record["id"],
                "name": record["name"],
                "short_name": record["short_name"],
                "ttl": record["ttl"],
                "ttl_served": record["ttl_served"],
                "query_type": (record["content"].split(" ", 1) or [""])[0],
                "rules": [],
                "parsed": False,
                "disabled": record["disabled"],
                "content": record["content"],
            })
    return rows


def get_split_record(zone, name: str, query_type: str = "") -> dict | None:
    """The split record of a name — of one type, as a name can have several."""
    from apps.records.service import absolute_name

    wanted = absolute_name(name, zone.name)
    for row in list_split_records(zone):
        if row["name"] == wanted and query_type.upper() in ("", row["query_type"].upper()):
            return row
    return None


def save(user, zone, *, name: str, query_type: str, rules: list[Rule], ttl: int | None = None,
         comment: str | None = None, replaces: str | None = None, replaces_type: str = "",
         window: dict | None = None) -> dict:
    """Write the split-horizon record of one name and type.

    Split records of other types at that name stay. ``replaces`` is the name
    the record had so far, and ``replaces_type`` the type: where that is not
    what is written now, the old record is removed in the same write.

    Without a ``ttl`` the name keeps the one it has, which all types share.

    ``window`` limits the record in time, see :mod:`apps.records.schedule`.

    Goes through the ordinary record path, so it is subject to the same
    permissions, four-eyes approval, audit log and NOTIFY as anything else.
    """
    from apps.records import service as record_service

    content = compose(query_type, rules)
    return record_service.write_split(
        user, zone, name=name, query_type=query_type.upper(), content=content,
        public=rules[-1].answers, ttl=ttl, comment=comment, replaces=replaces,
        replaces_type=replaces_type.upper(), window=window,
    )


def delete(user, zone, name: str, query_type: str = "") -> dict:
    """Remove the split record of a name; ``query_type`` says which of several."""
    from apps.records import service as record_service

    with record_service.zone_write_lock(zone):
        wanted = record_service.absolute_name(name, zone.name)
        rows = [row for row in list_split_records(zone) if row["name"] == wanted
                and query_type.upper() in ("", row["query_type"].upper())]
        if not rows:
            return {"applied": True, "deleted": False}
        if len(rows) > 1:
            raise Conflict(
                _("%(name)s has several split records (%(types)s). Say which one to remove.")
                % {"name": rows[0]["short_name"],
                   "types": ", ".join(row["query_type"] for row in rows)}
            )
        return record_service.delete_record(user, zone, rows[0]["id"])


def server_supports_lua(client=None) -> bool:
    """Is enable-lua-records actually on?

    A LUA record stored while the setting is off is accepted, kept, and never
    answered — the zone simply has a name that returns nothing. Worth telling
    an operator before they build a split-horizon setup on top of it.
    """
    from apps.pdns.client import get_client

    client = client or get_client()
    try:
        for setting in client.config():
            if setting.get("name") == "enable-lua-records":
                return str(setting.get("value", "")).lower() in ("yes", "true", "1")
    except Exception:
        return True
    return False
