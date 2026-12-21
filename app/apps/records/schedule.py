"""Time-limited records: planning, conflict checks and the scheduler.

A record (plain or split horizon) may carry a validity window
``[active_from, expires_at)`` — or a lifetime, ``valid_for``, which becomes
``expires_at``. The pure rules (time parsing, overlap, TTL ramp) are in
:mod:`apps.records.schedule_rules`; this module reads and writes
:class:`RecordSchedule` and PowerDNS.

How a window is carried out
---------------------------
* A record that starts later is **not** in PowerDNS. It waits as a ``pending``
  row and is written at ``active_from``.
* A record with an end is in PowerDNS and has an ``active`` row; it is removed
  at ``expires_at``.
* Ahead of ``expires_at`` the TTL of the record's RRset is lowered step by step,
  so that no resolver keeps it past the end. What survives in the RRset gets the
  TTL it had before back.

The scheduler runs every minute. What falls due within the next minute is also
queued for its exact second.

**One write per zone and run.** Everything due — expiries first, then
activations, then TTL steps — is applied to a copy of the zone
(:class:`ZoneEdit`) and sent as a single PATCH. A record that ends at ``T`` and
its replacement that starts at ``T`` therefore swap in one serial; there is no
instant in which the name answers NXDOMAIN, which resolvers would cache.

Replacements
------------
The end of a record that is to be replaced belongs to its replacements. Its row
``gives_way``: ``expires_at`` is the start of the earliest planned record that
takes its place, ``own_end`` the end it has otherwise. From this follows
everything else, see :func:`_give_way` and :meth:`_Run.make_way`:

* It is removed only in a write that brings a successor, or after one has come.
* If all successors for that time fail or miss their window, the end is worked
  out anew: the next planned change, else its own end, else none.
* Withdrawing a replacement leaves the end where it is, as the user asked for
  no more than that. A new replacement works it out anew.

The TTL of a set
----------------
An RRset is *meant* to have one TTL and, while it holds a record that ends, is
*served* with a lower one. ``base_ttl`` keeps the first; all windows of a set hold
the same.

* :func:`record_service._read_zone` returns sets with the TTL they are meant to
  have (:func:`with_meant_ttls`). So everything made from it, operations, plans,
  change requests, forms and listings, speaks of that one, and only a request for
  another one changes it.
* What is served is worked out when it is sent, by :func:`rules.served_ttl`, from
  the meant TTL and the earliest end in the set, and from nothing else:
  :func:`fit_ttls` for operations, :meth:`_Run.fit_ttls` for a run.
* ``ttl_applied`` is what was served last. It only tells the scheduler whether
  there is something to do. None means that nobody knows, so it looks.

Writes without an answer
------------------------
``write_started_at`` is stored before a record is sent. While it is set, only
PowerDNS knows whether the record is there. :func:`settle` asks, before anything
else is decided about the record: what is there is ours and gets its window. That
window is then the truth. Nothing that completes the write later touches it again.

Plans
-----
What a change means for windows travels with its operations as a *plan*, a
plain dict: :func:`record_service._submit` either carries it out or stores it
with the change request, and approval carries it out then. ``action`` is

* ``write`` — operations that go out now. ``end`` limits the record they write;
  ``moved`` names the one they replace, whose end moves along.
* ``later`` — no operations: a record that starts at ``start``. ``replaces``
  names a live record that ends then.
* ``end`` — no operations: a live record gets an end.
* ``cancel`` — no operations: a window is withdrawn.
* ``unchecked`` — operations of a restore, which pending windows do not stop.

Unlike in the write path of the API this was modelled on, there is no cache
flag that says whether a zone has schedules at all: every write here already
makes several queries, and one more on an index is not worth a second truth.
"""

from __future__ import annotations

import logging
from copy import copy
from datetime import datetime, timedelta
from functools import partial
from typing import NamedTuple

from django.core.cache import cache
from django.db import transaction
from django.db.models import F, Q
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.core import audit
from apps.core.exceptions import (
    BackendError,
    Conflict,
    DnsManagerError,
    NotFound,
    PermissionDenied,
    ValidationFailed,
    public_error,
)
from apps.core.middleware import acting_as, get_current_source
from apps.core.models import AuditEntry
from apps.notifications import service as notifications
from apps.pdns.client import canonical
from apps.records import schedule_rules as rules
from apps.records import service as svc
from apps.records import split_horizon
from apps.records.models import RecordSchedule
from apps.records.schedule_rules import Occupant, ScheduleError
from apps.records.types import get_type
from apps.zones.models import Zone

logger = logging.getLogger(__name__)

State = RecordSchedule.State

#: Request keys that describe a window. Accepted by every path that writes a record.
WINDOW_KEYS = ("active_from", "expires_at", "valid_for")

#: Runs that may fail (PowerDNS down, …) before what is overdue is reported.
MAX_ATTEMPTS = 5

#: How far ahead the minute tick queues exact-second runs.
LOOKAHEAD_SECONDS = 60

#: How long a write whose answer was lost may still turn up in the zone.
ARRIVES_WITHIN = timedelta(minutes=5)

#: How long the same request after such an error counts as another attempt.
RETRIED_WITHIN = timedelta(hours=1)

#: Rows of records that were sent to PowerDNS without an answer, and that nobody
#: has seen in the zone yet.
DOUBTFUL = Q(state=State.ACTIVE, activated_at__isnull=True, write_started_at__isnull=False)

#: Most rows the history shows.
HISTORY_LIMIT = 500

#: In the ``spec`` of a plain record that is being sent as part of new split
#: answers: the TTL these are meant to have. Gone once that is the ``base_ttl``.
TAKEN_OVER = "taken_over_ttl"

UNCHECKED = {"action": "unchecked"}


class Ident(NamedTuple):
    """What a window belongs to. The content is empty for split answers."""

    kind: str
    name: str
    rtype: str
    content: str = ""

    @property
    def is_split(self) -> bool:
        return self.kind == RecordSchedule.Kind.SPLIT


def identify(name: str, rtype: str, content: str) -> Ident:
    """The identity of a record. A LUA record written by our rules is split answers."""
    rtype = rtype.upper()
    if rtype == "LUA":
        parsed = split_horizon.parse(content)
        if parsed:
            return Ident("split", canonical(name), parsed[0])
    return Ident("record", canonical(name), rtype, svc._normal(rtype, content))


def _ident(row: RecordSchedule) -> Ident:
    return Ident(row.kind, row.name, row.rtype, row.content)


def _guard(user, zone: Zone, record: Ident) -> None:
    svc._guard(user, zone, "LUA" if record.is_split else record.rtype)


# ─────────────────────────────────────────────────────────────────────────────
# Windows
# ─────────────────────────────────────────────────────────────────────────────

def _given(window: dict | None) -> dict:
    return {key: value for key in WINDOW_KEYS
            if (value := (window or {}).get(key)) is not None and str(value).strip()}


def window_from(window: dict | None, now: datetime | None = None):
    """``(start, end)`` of a request; the start is None unless it is in the future."""
    given = _given(window)
    if not given:
        return None, None
    return rules.resolve_window(**given, now=now or timezone.now())


def _storable(window: dict | None) -> dict:
    """The window as it was asked for, without depending on how it was spelled."""
    given = _given(window)
    stored = {key: rules.iso(rules.parse_when(given[key]))
              for key in ("active_from", "expires_at") if key in given}
    if "valid_for" in given:
        stored["valid_for"] = f"{rules.parse_duration(given['valid_for'])}s"
    return stored


def _local(when: datetime) -> str:
    return f"{timezone.localtime(when):%Y-%m-%d %H:%M %Z}"


def _window_words(start: datetime | None, end: datetime | None) -> str:
    words = []
    if start:
        words.append(_("from %(time)s") % {"time": _local(start)})
    if end:
        words.append(_("until %(time)s") % {"time": _local(end)} if start
                     else _("valid until %(time)s") % {"time": _local(end)})
    return " ".join(words)


def describe_plan(plan: dict | None, *, queued: bool = True) -> str:
    """The window a plan asks for, in words; empty when it has none.

    ``queued`` is for a plan that still waits for approval: its lifetime only
    starts to count then.
    """
    plan = plan or {}
    if plan.get("action") == "cancel":
        return _("schedule #%(id)s") % {"id": plan["schedule_id"]}
    start, end = rules.parse_when(plan.get("start")), rules.parse_when(plan.get("end"))
    lifetime = (plan.get("window") or {}).get("valid_for")
    if queued and lifetime and not start:
        return _("for %(time)s from approval") % {"time": _duration(lifetime)}
    return _window_words(start, end)


def _duration(value: str) -> str:
    seconds = rules.parse_duration(value)
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds % size == 0:
            return f"{seconds // size} {unit}"
    return f"{seconds} s"


# ─────────────────────────────────────────────────────────────────────────────
# The zone being edited
# ─────────────────────────────────────────────────────────────────────────────

class CannotRemove(Conflict):
    """The record has to stay, or the zone would break."""


class ZoneEdit:
    """A copy of a zone that collects changes into one PATCH.

    Changes are made of the same operations the record editor sends, and by the
    same functions. A plain record at a split name is part of its public answer.
    """

    def __init__(self, rrsets: list[dict]):
        self._before = {svc._key(r): r for r in rrsets}
        self._served: dict[tuple[str, str], int] = {}
        self.rrsets = list(rrsets)

    def apply(self, operations: list[dict]) -> None:
        for op in operations:
            pending = svc._find(self.rrsets, op["name"], op["type"]) or {}
            if op.get("records") and "comments" not in op and pending.get("changetype") \
                    and "comments" in pending:
                op["comments"] = pending["comments"]  # not sent yet
        self.rrsets = svc._after(self.rrsets, operations)

    def operations(self) -> list[dict]:
        """What turns the zone as it was into what it is now.

        Deletions first: PowerDNS works through the list in order and refuses a
        record next to a CNAME that is only deleted further down.
        """
        now = {svc._key(r): r for r in self.rrsets}
        gone = [svc._delete_op(*key) for key in sorted(self._before.keys() - now.keys())]
        written = []
        for key, rrset in sorted(now.items(), key=lambda item: item[0]):
            ttl = self._served.get(key, rrset["ttl"])
            if rrset.get("changetype"):
                op = {**rrset, "ttl": ttl}
            elif key in self._served:
                op = svc._rrset_op(*key, ttl, [svc._plain(r) for r in rrset["records"]])
            else:
                continue
            before = self._before.get(key)
            if svc._fingerprint(op) != svc._fingerprint(
                    before and {**before, "ttl": svc.served(before)}):
                written.append(op)
        return gone + written

    # reading

    def _public(self, record: Ident):
        """The split answers of the record's name and type, for a plain record."""
        return None if record.is_split else svc._split_at(self.rrsets, record.name, record.rtype)

    def _in_public(self, record: Ident) -> bool:
        split = self._public(record)
        return split is not None and (
            svc._split_value(record.rtype, record.content) in split[2][-1].answers)

    def _entries(self, record: Ident) -> list[dict]:
        """The stored records that are exactly this one."""
        rrset = svc._find(self.rrsets, record.name, "LUA" if record.is_split else record.rtype)
        records = (rrset or {}).get("records", [])
        if record.is_split:
            return svc._split_entries(records, record.rtype)
        return [r for r in records if svc._normal(record.rtype, r["content"]) == record.content]

    def holds(self, record: Ident) -> bool:
        return self._in_public(record) or bool(self._entries(record))

    def spec(self, record: Ident) -> dict | None:
        entries = self._entries(record) if record.is_split else []
        return _spec(record, entries[0]["content"]) if entries else None

    def ttl_key(self, record: Ident) -> tuple[str, str]:
        split = record.is_split or self._public(record) is not None
        return record.name, "LUA" if split else record.rtype

    def ttl(self, key: tuple[str, str]) -> int | None:
        rrset = svc._find(self.rrsets, *key)
        return int(rrset["ttl"]) if rrset else None

    # writing

    def serve(self, key: tuple[str, str], ttl: int) -> None:
        """Send a set with this TTL, whatever it is meant to have."""
        self._served[key] = ttl

    def remove(self, record: Ident) -> bool:
        """Take a record out; False if it was not there."""
        if self._in_public(record):
            lua, content, branches = self._public(record)
            value = svc._split_value(record.rtype, record.content)
            answers = [a for a in branches[-1].answers if a != value]
            if not answers:
                raise CannotRemove(
                    _("%(name)s answers %(type)s through split horizon, and this is the only "
                      "answer for everybody else.")
                    % {"name": record.name.rstrip("."), "type": record.rtype}
                )
            changed = split_horizon.compose(record.rtype, [
                *branches[:-1], split_horizon.Rule(list(branches[-1].networks), answers)])
            self.apply([svc._rrset_op(record.name, "LUA", lua["ttl"], [
                {**svc._plain(r), "content": changed} if r["content"] == content else svc._plain(r)
                for r in lua["records"]])])
            return True
        entries = self._entries(record)
        if not entries:
            return False
        rtype = "LUA" if record.is_split else record.rtype
        rrset = svc._find(self.rrsets, record.name, rtype)
        left = [svc._plain(r) for r in rrset["records"] if r not in entries]
        self.apply([svc._rrset_op(record.name, rtype, rrset["ttl"], left) if left
                    else svc._delete_op(record.name, rtype)])
        return True

    def activate(self, zone: Zone, row: RecordSchedule) -> None:
        """Write a scheduled record, under every rule an immediate write obeys."""
        ttl = row.ttl
        if row.base_ttl is None and self.ttl(self.ttl_key(_ident(row))) is not None:
            ttl = None  # none was asked for: the RRset keeps its own
        spec = row.spec or {}
        comment = spec.get("comment")
        if row.is_split:
            _require_servable(zone)
            operations = svc._split_operations(
                zone, self.rrsets, fqdn=row.name, query_type=row.rtype, content=spec["content"],
                public=spec["rules"][-1]["answers"], ttl=ttl, comment=comment)
        elif (split := self._public(_ident(row))) is not None:
            # The planner needs the right to edit LUA records for this, also if
            # the name became a split one only after it was planned.
            operations, _answers = svc._public_operations(
                row.created_by, zone, row.name, row.rtype, split, add=[row.content], ttl=ttl)
        else:
            operations = svc._add_operations(zone, self.rrsets, row.name, row.rtype, row.content,
                                             ttl=ttl, comment=comment)
        svc._check_scripted(zone, self.rrsets, operations)
        self.apply(operations)


def holds(rrsets: list[dict], record: Ident) -> bool:
    return ZoneEdit(rrsets).holds(record)


def _spec(record: Ident, content: str, comment: str | None = None) -> dict | None:
    spec = {} if comment is None else {"comment": comment}
    if record.is_split:
        parsed = split_horizon.parse(content)
        spec |= {"content": content,
                 "rules": [{"networks": rule.networks, "answers": rule.answers}
                           for rule in parsed[1]]}
    return spec or None


def _require_servable(zone: Zone) -> None:
    if not zone.lua_records_enabled:
        raise ScheduleError(_("LUA records are not allowed for %(zone)s.")
                            % {"zone": zone.display_name})
    if not split_horizon.server_supports_lua(svc.get_client()):
        raise ScheduleError(_("The nameserver does not answer LUA records (enable-lua-records)."))


# ─────────────────────────────────────────────────────────────────────────────
# Conflicts
# ─────────────────────────────────────────────────────────────────────────────

def _rows(zone: Zone, *states: str, names=None) -> list[RecordSchedule]:
    """The windows of a zone; not the :data:`DOUBTFUL` ones, whose record may not exist."""
    rows = RecordSchedule.objects.filter(zone=zone, state__in=states or
                                         RecordSchedule.LIVE_STATES).exclude(DOUBTFUL)
    if names is not None:
        rows = rows.filter(name__in=[canonical(n) for n in names])
    return list(rows)


def _occupant(record: Ident, start=None, end=None, **fields) -> Occupant:
    return Occupant(record.name, record.rtype, record.content, start=start, end=end,
                    split=record.is_split, scheduled=bool(start or end), **fields)


def _outlasts(row: RecordSchedule, new: Occupant) -> bool:
    """Do these split answers only end for a successor, and not before ``new``?

    A record that joins them for a while is then gone before they are.
    """
    return row.is_split and row.gives_way and new.end is not None and new.end <= row.expires_at


def _zone_occupants(rrsets: list[dict], ends: dict[Ident, datetime],
                    name: str) -> list[Occupant]:
    """What a name answers now, each record until its end.

    Disabled records count. To PowerDNS and to the record editor they are in
    the way of a CNAME like any other.
    """
    out = []
    for rrset in rrsets:
        if canonical(rrset["name"]) != name:
            continue
        for entry in rrset.get("records", []):
            record = identify(name, rrset["type"], entry["content"])
            out.append(_occupant(record, end=ends.get(record)))
    return out


def _pending_occupant(row: RecordSchedule) -> Occupant:
    return _occupant(
        _ident(row), row.active_from, row.expires_at,
        label=_("scheduled %(record)s [#%(id)s]")
        % {"record": f"{row.rtype} {row.content or '(split)'}", "id": row.pk})


def _check_conflicts(new: Occupant, rows: list[RecordSchedule], *,
                     rrsets: list[dict] | None = None,
                     ends: dict[Ident, datetime] | None = None) -> None:
    """Refuse ``new`` if it shares an instant with something it cannot share it with.

    ``rrsets`` is given for a record that starts later. For one written now the
    checks of the record editor apply, and only pending windows are added here.
    ``ends`` are the ends a change is about to set.
    """
    active = [r for r in rows if r.state == State.ACTIVE and not _outlasts(r, new)]
    others = [_pending_occupant(r) for r in rows if r.state == State.PENDING]
    if rrsets is not None:
        others += _zone_occupants(
            rrsets, {_ident(r): r.expires_at for r in active} | (ends or {}), new.name)
    else:
        # Split answers and a plain record in them are one record to the editor,
        # but the one that ends first takes the other along.
        others += [_occupant(_ident(r), end=r.expires_at) for r in active
                   if r.is_split != new.split]
    hit = rules.find_conflict(new, others)
    if hit:
        raise ScheduleError(rules.conflict_message(new, hit))


def check_operations(zone: Zone, operations: list[dict], plan: dict | None = None) -> None:
    """Refuse a write that takes effect now and runs into a pending window."""
    plan = plan or {}
    if plan.get("action") == "unchecked":
        return
    rows = _rows(zone, names={op["name"] for op in operations})
    record = Ident(*plan["record"]) if plan.get("record") else None
    if record and plan.get("end"):
        # Also if it is written as one more answer of a split name.
        _check_conflicts(_occupant(record, end=rules.parse_when(plan["end"])), rows)
    if not any(r.state == State.PENDING for r in rows):
        return
    ends = {_ident(r): r.expires_at for r in rows if r.state == State.ACTIVE}
    if record and plan.get("end"):
        ends[record] = rules.parse_when(plan["end"])
    elif plan.get("moved") and (end := _end_of(zone, Ident(*plan["moved"]))):
        ends.setdefault(record, end)

    before = ZoneEdit(svc._read_zone(zone))
    for op in operations:
        for entry in op.get("records") or []:
            written = identify(op["name"], op["type"], entry["content"])
            if written != record and before.holds(written):
                continue  # it was there already
            if written == record and not plan.get("end") and before.holds(written):
                continue
            _check_conflicts(_occupant(written, end=ends.get(written)), rows)


def _end_of(zone: Zone, record: Ident) -> datetime | None:
    return next((r.expires_at for r in _rows(zone, State.ACTIVE, names=[record.name])
                 if _ident(r) == record), None)


def _check_stays_served(zone: Zone, record: Ident, at: datetime | None, rrsets: list[dict], *,
                        ends: dict[Ident, datetime] | None = None,
                        new: Occupant | None = None) -> None:
    """Refuse an end that takes the zone's SOA or its last NS record away."""
    if at is None or record.name != canonical(zone.name) or record.rtype not in ("SOA", "NS"):
        return
    if record.rtype == "NS":
        rows = _rows(zone, names=[record.name])
        all_ends = ({_ident(r): r.expires_at for r in rows if r.state == State.ACTIVE}
                    | (ends or {}))
        served = [{**r, "records": [e for e in r["records"] if not e.get("disabled")]}
                  for r in rrsets if r["type"] == "NS"]
        there = [*_zone_occupants(served, all_ends, record.name),
                 *(_pending_occupant(r) for r in rows if r.state == State.PENDING),
                 *([new] if new else [])]
        if any(o.rtype == "NS" and (o.start is None or o.start <= at)
               and (o.end is None or o.end > at) for o in there):
            return
    raise ScheduleError(
        _("%(zone)s needs its SOA record and at least one NS record at all times. Plan the "
          "replacement instead.") % {"zone": zone.display_name}
    )


def _check_later(user, zone: Zone, rrsets: list[dict], plan: dict) -> None:
    """Can the plan's record be written at its start, as far as is known now?"""
    record = Ident(*plan["record"])
    now = timezone.now()
    start = rules.parse_when(plan["start"]) or now
    end = rules.parse_when(plan["end"])
    if record.rtype == "SOA":
        raise ScheduleError(_("The SOA record cannot be limited in time."))
    ends = {}
    if plan.get("replaces"):
        old = Ident(*plan["replaces"])
        edit = ZoneEdit(rrsets)
        if not edit.holds(old):
            raise NotFound(_("That record no longer exists — it may have been changed meanwhile."))
        row = _pending_row(user, zone, plan)
        ends[old] = _ending_for(zone, old, row).expires_at

    rows = _rows(zone, names=[record.name])
    new = _occupant(record, start, end)
    _check_conflicts(new, rows, rrsets=rrsets, ends=ends)
    for old, at in ends.items():
        _check_stays_served(zone, old, at, rrsets, ends=ends, new=new)
    _check_stays_served(zone, record, end, rrsets, ends=ends, new=new)

    # Then the rules of the record editor, against the zone as it will be.
    edit = ZoneEdit(rrsets)
    for other, at in {**{_ident(r): r.expires_at for r in rows if r.state == State.ACTIVE},
                      **ends}.items():
        if at <= start:
            edit.remove(other)
    edit.activate(zone, _pending_row(user, zone, plan))


def _check_end(zone: Zone, rrsets: list[dict], record: Ident, end: datetime) -> None:
    if record.rtype == "SOA":
        raise ScheduleError(_("The SOA record cannot be limited in time."))
    edit = ZoneEdit(rrsets)
    if not edit.holds(record):
        raise NotFound(_("That record no longer exists — it may have been changed meanwhile."))
    _check_conflicts(_occupant(record, end=end), _rows(zone, names=[record.name]))
    _check_stays_served(zone, record, end, rrsets, ends={record: end})
    edit.remove(record)


# ─────────────────────────────────────────────────────────────────────────────
# Planning
# ─────────────────────────────────────────────────────────────────────────────

def plan_write(zone: Zone, rrsets: list[dict], record: Ident, *, window: dict | None,
               end: datetime | None, moved: Ident | None = None) -> dict | None:
    """The plan for writing ``record`` now."""
    if end is None:
        return ({"action": "write", "record": list(record), "moved": list(moved)}
                if moved else None)
    if record.rtype == "SOA":
        raise ScheduleError(_("The SOA record cannot be limited in time."))
    _check_stays_served(zone, record, end, rrsets,
                        ends={moved: timezone.now()} if moved else None)
    return {
        "action": "write", "window": _storable(window), "start": None, "end": rules.iso(end),
        "record": list(record), "moved": list(moved) if moved else None,
    }


def _ttl_like(edit: ZoneEdit, *records: Ident | None) -> int | None:
    """The TTL of the first of these records whose set exists."""
    ttls = (edit.ttl(edit.ttl_key(record)) for record in records if record)
    return next((ttl for ttl in ttls if ttl is not None), None)


def _default_ttl(record: Ident) -> int:
    return split_horizon.DEFAULT_TTL if record.is_split else svc.DEFAULT_TTL


def add_later(user, zone: Zone, rrsets: list[dict], record: Ident, *, content: str,
              ttl: int | None, window: dict, start: datetime, end: datetime | None,
              comment: str | None = None, replaces: Ident | None = None) -> dict:
    """Plan a record that goes live at ``start``, in place of ``replaces`` if given."""
    edit = ZoneEdit(rrsets)
    explicit = ttl is not None
    if ttl is None:
        # Only to show it: the start decides, see _Run.activate().
        ttl = _ttl_like(edit, record, replaces)
    plan = {
        "action": "later", "window": _storable(window), "start": rules.iso(start),
        "end": rules.iso(end), "record": list(record), "spec": _spec(record, content, comment),
        "ttl": _default_ttl(record) if ttl is None else int(ttl), "explicit_ttl": explicit,
        "replaces": list(replaces) if replaces else None,
    }
    _check_later(user, zone, rrsets, plan)
    row = _pending_row(user, zone, plan)
    if replaces is None:
        summary = _("Schedule %(new)s") % {"new": _label(zone, row)}
    else:
        summary = _("Replace %(old)s by %(new)s") % {
            "old": _label(zone, _row_for(zone, replaces, edit.spec(replaces))),
            "new": _label(zone, row)}
    return _submit(user, zone, plan, summary)


def set_end(user, zone: Zone, rrsets: list[dict], record: Ident, *, window: dict,
            end: datetime) -> dict:
    """Let a live record end at ``end``. Call with the zone's write lock held."""
    _guard(user, zone, record)
    settle(zone, rrsets)
    _check_end(zone, rrsets, record, end)
    edit = ZoneEdit(rrsets)
    spec = edit.spec(record)
    plan = {
        "action": "end", "window": _storable(window), "start": None, "end": rules.iso(end),
        "record": list(record), "spec": spec,
    }
    return _submit(user, zone, plan, _("Let %(record)s expire")
                   % {"record": _label(zone, _row_for(zone, record, spec))})


def set_expiry(user, zone: Zone, record_ref: str, window: dict) -> dict:
    """Give an existing record an end: ``expires_at`` or ``valid_for``."""
    name, rtype, content = svc.parse_record_id(record_ref)
    svc._guard(user, zone, rtype.upper())
    if "active_from" in _given(window):
        raise ScheduleError(
            _("A live record cannot get a start — schedule a replacement instead"))
    _start, end = window_from(window)
    if end is None:
        raise ScheduleError(_("Give expires_at or valid_for"))
    with svc.zone_write_lock(zone):
        return set_end(user, zone, svc._read_zone(zone), identify(name, rtype, content),
                       window=window, end=end)


def get_schedule(zone: Zone, schedule_id: int) -> RecordSchedule:
    """One schedule of this zone. An id from another zone does not exist here."""
    try:
        return RecordSchedule.objects.get(pk=schedule_id, zone=zone)
    except (RecordSchedule.DoesNotExist, ValueError, OverflowError):
        raise NotFound(_("Schedule not found")) from None


def cancel(user, zone: Zone, schedule_id: int, *, seen: str = "") -> dict:
    """Withdraw a window.

    A pending record is never written. An active one stays, without an end, and
    its RRset gets back the TTL it had before it was lowered.

    ``seen`` is the state the caller was shown. Withdrawing a planned record that
    has started since would keep it for good, the opposite of what was asked for.
    """
    asked = seen or get_schedule(zone, schedule_id).state
    with svc.zone_write_lock(zone):
        row = get_schedule(zone, schedule_id)
        _guard(user, zone, _ident(row))
        _check_live(row)
        if asked == State.PENDING != row.state:
            raise _started()  # while this waited for the lock
        return _submit(user, zone, {"action": "cancel", "schedule_id": row.pk,
                                    "state": row.state},
                       _("Withdraw the schedule of %(record)s") % {"record": _label(zone, row)})


def _check_live(row: RecordSchedule) -> None:
    if not row.is_live:
        raise ScheduleError(_("This schedule is over already: %(state)s")
                            % {"state": row.get_state_display()})


# ─────────────────────────────────────────────────────────────────────────────
# Carrying out a plan
# ─────────────────────────────────────────────────────────────────────────────

def _submit(user, zone: Zone, plan: dict, summary: str) -> dict:
    """Carry out a plan without operations, or queue it when the zone needs approval."""
    if zone.approval_required:
        if svc.needs_approval(zone, _touched(zone, plan)):
            return svc._queue(user, zone, [], summary=summary, plan=plan)
        plan = {**plan, "acme_exempt": True}
    return carry_out(user, zone, plan)


def _touched(zone: Zone, plan: dict) -> list[tuple[str, str]]:
    """The RRsets a plan without operations will change. For a plain record at a
    split name that is the LUA record."""
    if plan["action"] == "cancel":
        idents = [_ident(get_schedule(zone, plan["schedule_id"]))]
    else:
        idents = [Ident(*plan[key]) for key in ("record", "replaces") if plan.get(key)]
    edit = ZoneEdit(svc._read_zone(zone))
    return [edit.ttl_key(ident) for ident in idents]


def with_meant_ttls(zone: Zone, rrsets: list[dict]) -> list[dict]:
    """The sets of a zone with the TTL they are meant to have.

    One that is served with another at the moment has that in ``served_ttl``.
    """
    rows = list(RecordSchedule.objects.filter(
        Q(state=State.ACTIVE) | Q(state=State.PENDING, write_started_at__isnull=False),
        zone=zone).order_by("pk"))
    if not rows:
        return rrsets
    # Every listing of a zone comes through here, so look only at the names with a window.
    by_name: dict[str, list[RecordSchedule]] = {}
    for row in rows:
        by_name.setdefault(row.name, []).append(row)
    sets: dict[str, list[dict]] = {name: [] for name in by_name}
    for rrset in rrsets:
        if (name := canonical(rrset["name"])) in sets:
            sets[name].append(rrset)
    meant = {}
    for name, here in by_name.items():
        edit = ZoneEdit(sets[name])
        active = [r for r in here if r.state == State.ACTIVE and not _is_doubtful(r)]
        for row in active:
            key = edit.ttl_key(_ident(row))
            ttl = (row.spec or {}).get(TAKEN_OVER) if key[1] == "LUA" else None
            if ttl is not None or row.base_ttl is not None:
                meant[key] = row.base_ttl if ttl is None else ttl
        # What arrived without an answer has set the TTL last.
        for row in here:
            if _is_doubtful(row):
                arrived = _is_there(edit, row)
            else:
                arrived = row.state == State.PENDING and _has_started(edit, row, active)
            if arrived:
                meant[edit.ttl_key(_ident(row))] = row.ttl
    return [{**r, "ttl": meant[key], "served_ttl": r["ttl"]}
            if (key := svc._key(r)) in meant and meant[key] != r["ttl"] else r for r in rrsets]


def renew(plan: dict | None, now: datetime | None = None) -> dict | None:
    """The plan as it stands at approval.

    A start that has passed means "now" and a lifetime counts from now. Raises
    :class:`ScheduleError` when the window is over.
    """
    if not (plan or {}).get("window"):
        return plan
    start, end = window_from(plan["window"], now)
    return {**plan, "start": rules.iso(start), "end": rules.iso(end)}


def recheck(user, zone: Zone, operations: list[dict], plan: dict | None) -> None:
    """Check once more what was checked when the change was requested."""
    action = (plan or {}).get("action")
    if action == "later":
        _check_later(user, zone, svc._read_zone(zone), plan)
    elif action == "end":
        _check_end(zone, svc._read_zone(zone), Ident(*plan["record"]),
                   rules.parse_when(plan["end"]))
    elif action == "cancel":
        row = get_schedule(zone, plan["schedule_id"])
        _check_live(row)
        if plan.get("state") == State.PENDING != row.state:
            raise _started()  # and would stay for good without its window
        _check_arrived(row)
    else:
        check_operations(zone, operations, plan)


def _started() -> ScheduleError:
    return ScheduleError(_("The record has become active in the meantime. Delete it in the "
                           "zone if it is not wanted."))


def carry_out(user, zone: Zone, plan: dict) -> dict:
    """Do what a plan without operations says. Call with the zone's write lock held."""
    if plan["action"] == "cancel":
        return _cancel(user, zone, get_schedule(zone, plan["schedule_id"]))

    record = Ident(*plan["record"])
    with transaction.atomic():
        if plan["action"] == "end":
            row = _set_end(user, zone, record, rules.parse_when(plan["end"]),
                           ttl=_ttl_like(ZoneEdit(svc._read_zone(zone)), record),
                           spec=plan.get("spec"))
        else:
            row = _pending_row(user, zone, plan)
            if row.replaces:
                _end_with(user, zone, Ident(*row.replaces), row)
            row.save()
    _report_event("record_schedule", zone, row)
    # The TTL has to start coming down now, not at the next tick: the end may
    # be only minutes away. And a start may have passed while this waited for
    # approval.
    apply_now(zone)
    row.refresh_from_db()
    if row.state == State.FAILED:
        raise ScheduleError(row.last_error)
    later = row.state == State.PENDING
    return {"applied": not later, "scheduled": later, **describe(row)}


def _end_with(user, zone: Zone, old: Ident, row: RecordSchedule) -> None:
    """Let ``old`` end when its replacement ``row`` starts, unless it ends before."""
    edit = ZoneEdit(svc._read_zone(zone))
    ending = _ending_for(zone, old, row)
    ending.ttl_applied = None  # may have to go up or down with the new end
    if ending.pk is None:
        ending.spec = edit.spec(old)
        ending.ttl = ending.base_ttl = _ttl_like(edit, old)
        ending.activated_at = timezone.now()
        for field, value in _by_whom(user).items():
            setattr(ending, field, value)
    ending.save()


def _ending_for(zone: Zone, old: Ident, row: RecordSchedule) -> RecordSchedule:
    """The window ``old`` has once ``row`` is planned to replace it. Not saved."""
    ending = next((r for r in _rows(zone, State.ACTIVE, names=[old.name]) if _ident(r) == old),
                  None) or _row_for(zone, old, state=State.ACTIVE)
    if not ending.gives_way:
        ending.own_end = ending.expires_at
    _give_way(ending, [*_rows(zone, State.PENDING), row])
    return ending


def _takes_place(new: RecordSchedule, old: RecordSchedule) -> bool:
    """Is ``new`` meant to replace ``old``, or can it not be written next to it?"""
    was, record = _ident(old), _ident(new)
    if new.replaces and Ident(*new.replaces) == was:
        return True
    if record.name != was.name:
        return False
    if rules.find_conflict(_occupant(record), [_occupant(was)]):
        return True
    # What the checks of the record editor refuse next to each other.
    return record.rtype == was.rtype and not was.is_split and (
        record.is_split or get_type(was.rtype).singleton)


def _give_way(old: RecordSchedule, rows: list[RecordSchedule]) -> None:
    """Work out when ``old`` ends: with the next of ``rows`` that takes its place,
    or at its own end."""
    starts = [r.active_from for r in rows if r.state == State.PENDING
              # Not what was due before ``old`` itself and has not been given up yet.
              and (old.active_from is None or r.active_from > old.active_from)
              and (old.own_end is None or r.active_from < old.own_end) and _takes_place(r, old)]
    old.gives_way = bool(starts)
    old.expires_at = min(starts, default=old.own_end)
    if not starts:
        old.own_end = None


def _by_whom(user) -> dict:
    return {
        "created_by": user if getattr(user, "pk", None) else None,
        "created_by_label": str(user or "system")[:255],
        "created_via": get_current_source(),
    }


def _row_for(zone: Zone, record: Ident, spec: dict | None = None, **fields) -> RecordSchedule:
    return RecordSchedule(zone=zone, kind=record.kind, name=record.name, rtype=record.rtype,
                          content=record.content, spec=spec, **fields)


def _pending_row(user, zone: Zone, plan: dict) -> RecordSchedule:
    return _row_for(
        zone, Ident(*plan["record"]), plan.get("spec"), ttl=plan["ttl"],
        # Says, until the record is written, whether a TTL was asked for.
        base_ttl=plan["ttl"] if plan["explicit_ttl"] else None,
        active_from=rules.parse_when(plan["start"]) or timezone.now(),
        expires_at=rules.parse_when(plan["end"]), state=State.PENDING,
        replaces=plan.get("replaces"), acme_exempt=plan.get("acme_exempt", False),
        **_by_whom(user))


def _set_end(user, zone: Zone, record: Ident, end: datetime, *, ttl: int,
             spec: dict | None = None, applied: int | None = None) -> RecordSchedule:
    """Create or move the row that ends a live record."""
    for doubt in RecordSchedule.objects.filter(DOUBTFUL, zone=zone, name=record.name):
        if _ident(doubt) == record:
            doubt.delete()
    row = next((r for r in _rows(zone, State.ACTIVE, names=[record.name])
                if _ident(r) == record), None)
    if row is None:
        row = _row_for(zone, record, spec, state=State.ACTIVE, ttl=ttl,
                       activated_at=timezone.now(), **_by_whom(user))
    row.expires_at, row.own_end, row.gives_way = end, None, False
    row.write_started_at = None
    row.base_ttl, row.ttl_applied = ttl, applied
    row.save()
    return row


def _cancel(user, zone: Zone, row: RecordSchedule) -> dict:
    if row.state == State.PENDING and row.write_started_at:
        # It was sent to PowerDNS and may be there: find out first, or a record
        # reported as withdrawn would stay in the zone.
        try:
            settle(zone, svc._read_zone(zone))
        except BackendError as exc:
            raise _unknown() from exc
        row.refresh_from_db()
        if row.state != State.PENDING:
            raise _started()
        _check_arrived(row)
    # Stored before the TTL is written: if this is interrupted, somebody has to look.
    forget_ttls(zone, {row.name})
    row = _withdraw(user, zone, row.pk)
    _report_event("record_unschedule", zone, row)
    return {"applied": True, **describe(row)}


def _check_arrived(row: RecordSchedule) -> None:
    """Refuse while a write of this planned record may still take effect."""
    if (row.state == State.PENDING and row.write_started_at
            and row.write_started_at > timezone.now() - ARRIVES_WITHIN):
        raise _unknown()


def _unknown() -> ScheduleError:
    return ScheduleError(
        _("PowerDNS did not answer when this record was written. It is unknown whether the "
          "record is in the zone, so it cannot be withdrawn yet. Try again in a few minutes."))


def _withdraw(user, zone: Zone, pk: int) -> RecordSchedule:
    with transaction.atomic():
        row = RecordSchedule.objects.select_for_update().get(pk=pk)
        _check_live(row)
        # Read while the window is there to tell which TTL the set is meant to have.
        rrsets = svc._read_zone(zone) if row.state == State.ACTIVE else None
        row.state = State.CANCELLED
        row.ended_at = timezone.now()
        row.save(update_fields=["state", "ended_at", "updated_at"])
        if rrsets is not None:
            # Together: nobody would remember the TTL if this were put off.
            try:
                _restore_ttl(user, zone, rrsets, row)
            except (ValidationFailed, Conflict):
                logger.exception("could not restore the TTL of %s %s", row.rtype, row.name)
    return row


def forget_ttls(zone: Zone, names: set[str]) -> None:
    """The scheduler has to look which TTLs are served, as a write may get no answer."""
    RecordSchedule.objects.filter(zone=zone, state=State.ACTIVE, name__in=names).update(
        ttl_applied=None)


def before_sending(zone: Zone, operations: list[dict]) -> None:
    """Note what has to be known if the write is interrupted or gets no answer.

    To be stored on its own, not in the transaction of the write.
    """
    names = {canonical(op["name"]) for op in operations}
    forget_ttls(zone, names)
    if not any(op["type"] == "LUA" and op.get("records") for op in operations):
        return
    rows = [r for r in _rows(zone, State.ACTIVE, names=names) if not r.is_split]
    if not rows:
        return
    # Split answers can take over plain records, whose windows know another set's TTL.
    rrsets = svc._read_zone(zone)
    before, after = ZoneEdit(rrsets), ZoneEdit(svc._after(rrsets, operations))
    for row in rows:
        key = after.ttl_key(_ident(row))
        if key != before.ttl_key(_ident(row)) and key[1] == "LUA":
            row.spec = {**(row.spec or {}), TAKEN_OVER: after.ttl(key)}
            row.save(update_fields=["spec", "updated_at"])


def _is_taken_over(row: RecordSchedule) -> bool:
    return TAKEN_OVER in (row.spec or {})


def _know_ttl(row: RecordSchedule, meant: int, served: int | None) -> None:
    """Keep the TTLs of the set a record is in now."""
    row.base_ttl, row.ttl_applied = meant, served
    if _is_taken_over(row):
        row.spec = {k: v for k, v in row.spec.items() if k != TAKEN_OVER} or None


def _restore_ttl(user, zone: Zone, rrsets: list[dict], row: RecordSchedule) -> None:
    """Undo the lowering for a record that no longer ends, as far as others allow."""
    key = ZoneEdit(rrsets).ttl_key(_ident(row))
    rrset = svc._find(rrsets, *key)
    if rrset is None:
        return
    operations = [svc._rrset_op(*key, rrset["ttl"], [svc._plain(r) for r in rrset["records"]])]
    if fit_ttls(zone, operations, None)[0]["ttl"] == svc.served(rrset):
        return
    svc.apply_operations(
        user, zone, operations, before=[rrset],
        summary=_("Restore the TTL of %(type)s %(name)s")
        % {"type": key[1], "name": svc.relative_name(key[0], zone.name)})


# ─────────────────────────────────────────────────────────────────────────────
# Writes without an answer
# ─────────────────────────────────────────────────────────────────────────────

def permanent(*records: Ident) -> dict:
    """The plan of a write that leaves these records without an end."""
    return {"action": "write", "permanent": [list(record) for record in records]}


def without(rrsets: list[dict], record: Ident) -> list[dict]:
    edit = ZoneEdit(rrsets)
    edit.remove(record)
    return edit.rrsets


def _is_there(edit: ZoneEdit, row: RecordSchedule) -> bool:
    """Does the zone hold the record of ``row``, for split answers with this content?"""
    record = _ident(row)
    if record.is_split:
        return (edit.spec(record) or {}).get("content") == (row.spec or {}).get("content")
    return edit.holds(record)


def _has_started(edit: ZoneEdit, row: RecordSchedule, active: list[RecordSchedule]) -> bool:
    """Has a planned record arrived? Not if it may be the one it replaces."""
    return _is_there(edit, row) and not any(
        _ident(r) == _ident(row) and _is_there(edit, r) for r in active)


def _unanswered(zone: Zone, name: str):
    return RecordSchedule.objects.filter(
        zone=zone, state=State.ACTIVE, name=canonical(name),
        write_started_at__gte=timezone.now() - RETRIED_WITHIN)


def answers_lost(zone: Zone, name: str) -> set[Ident]:
    """The records of a name whose write got no answer a short while ago."""
    return {_ident(row) for row in _unanswered(zone, name)}


def answer_lost(zone: Zone, record: Ident, content: str) -> RecordSchedule | None:
    """The window of ``record``, if its write got no answer a short while ago."""
    row = next((r for r in _unanswered(zone, record.name) if _ident(r) == record), None)
    if row and record.is_split and (row.spec or {}).get("content") != content:
        return None
    return row


def _marked(zone: Zone, plan: dict | None) -> list[RecordSchedule]:
    """Rows of earlier attempts at what the plan writes now."""
    plan = plan or {}
    if plan.get("action") != "write":
        return []
    records = {Ident(*r) for r in plan.get("permanent") or []}
    if plan.get("record") and plan["record"] != plan.get("moved"):
        records.add(Ident(*plan["record"]))
    return [r for r in RecordSchedule.objects.filter(
        zone=zone, state=State.ACTIVE, write_started_at__isnull=False,
        name__in={record.name for record in records}) if _ident(r) in records]


class _Expected(NamedTuple):
    created: RecordSchedule | None
    dropped: list[RecordSchedule]

    def undo(self) -> None:
        if self.created:
            RecordSchedule.objects.filter(pk=self.created.pk).delete()
        for row in self.dropped:
            row.save(force_insert=True)


def fit_ttls(zone: Zone, operations: list[dict], plan: dict | None) -> list[dict]:
    """The operations as they are sent: with the TTLs their sets are to be served with."""
    plan = plan or {}
    record = Ident(*plan["record"]) if plan.get("record") else None
    moved = Ident(*plan["moved"]) if plan.get("moved") else None
    end = rules.parse_when(plan.get("end")) if plan.get("action") == "write" else None
    rows = _rows(zone, State.ACTIVE, names={op["name"] for op in operations})
    if not rows and end is None:
        return operations
    rrsets = svc._read_zone(zone)
    before, after = ZoneEdit(rrsets), ZoneEdit(svc._after(rrsets, operations))

    anew = {_ident(r) for r in _marked(zone, plan)}  # this write decides about their end
    ends = {}
    for row in rows:
        was = _ident(row)
        here = record if was == moved and after.holds(record) else was
        if was not in anew and before.holds(was) and after.holds(here):
            ends[here] = row.expires_at
    if end is not None and (record in ends or record in anew or not before.holds(record)):
        # A record that is there and had no end gets a lower TTL once its end is
        # stored. If this write is lost, nobody would know that it was lowered.
        ends[record] = end

    earliest: dict[tuple[str, str], datetime] = {}
    for ident, at in ends.items():
        key = after.ttl_key(ident)
        earliest[key] = min(at, earliest.get(key, at))
    now = timezone.now()
    return [{**op, "ttl": rules.served_ttl(op["ttl"], earliest.get(svc._key(op)), now)}
            if op.get("records") else op for op in operations]


def expect(user, zone: Zone, operations: list[dict], plan: dict | None) -> _Expected | None:
    """Note the end of a record that is about to be sent to PowerDNS.

    Not if the zone holds the record already: if it had no end, it must not get
    one from a write that failed. :func:`follow` puts the real window in place of
    the note; if the write gets no answer, :func:`settle` finds out.
    """
    if (plan or {}).get("action") != "write":
        return None
    dropped = [copy(row) for row in _marked(zone, plan)]
    row = None
    if plan.get("record"):
        record = Ident(*plan["record"])
        moved = Ident(*plan["moved"]) if plan.get("moved") else None
        end = rules.parse_when(plan.get("end"))
        rrsets = svc._read_zone(zone)
        after = ZoneEdit(svc._after(rrsets, operations))
        ending = next((r for r in _rows(zone, State.ACTIVE, names=[moved.name])
                       if _ident(r) == moved), None) if moved and moved != record else None
        kept = {}
        if end is None and ending:
            end = ending.expires_at
            kept = {"own_end": ending.own_end, "gives_way": ending.gives_way}
        ttl = _ttl_like(after, record) or 0
        row = _row_for(zone, record, after.spec(record), state=State.ACTIVE, ttl=ttl,
                       base_ttl=ttl, expires_at=end, write_started_at=timezone.now(),
                       replaces=plan.get("moved") if moved != record else None,
                       **kept, **_by_whom(user))
        if end is None or (_is_there(ZoneEdit(rrsets), row)
                           and record not in {_ident(r) for r in dropped}):
            row = None
    with transaction.atomic():
        for old in dropped:
            RecordSchedule.objects.filter(pk=old.pk).delete()
        if row:
            row.save()
    return _Expected(row, dropped)


def _follow_replacements(zone: Zone, was: Ident, record: Ident) -> None:
    """A record was edited: what is to replace it replaces the new version."""
    RecordSchedule.objects.filter(zone=zone, replaces=list(was)).update(replaces=list(record))


def has_unsettled(zone: Zone) -> bool:
    return RecordSchedule.objects.filter(
        DOUBTFUL | Q(state=State.PENDING, write_started_at__isnull=False), zone=zone).exists()


def settle(zone: Zone, rrsets: list[dict], now: datetime | None = None) -> None:
    """Find out what became of writes without an answer. Call with the zone's lock held.

    A record that is there is ours and gets its window. An immediate write that
    never arrived leaves nothing behind: its author was told of the error at the
    time. A planned one stays planned.
    """
    now = now or timezone.now()
    edit = ZoneEdit(rrsets)
    for row in RecordSchedule.objects.filter(DOUBTFUL, zone=zone):
        if _is_there(edit, row):
            _confirm(zone, edit, row, now)
        elif row.write_started_at <= now - ARRIVES_WITHIN:
            row.delete()
    events = []
    for row in RecordSchedule.objects.filter(zone=zone, state=State.PENDING,
                                             write_started_at__isnull=False):
        if _has_started(edit, row, _rows(zone, State.ACTIVE, names=[row.name])):
            _confirm_start(zone, edit, row, now)
            events.append(("record_activate", row, ""))
    if events:
        with acting_as(None, source="task"):
            for action, row, reason in events:
                _report_event(action, zone, row, reason)
            _notify_events(zone, events)


def _confirm(zone: Zone, edit: ZoneEdit, row: RecordSchedule, now: datetime) -> None:
    """An immediate write has arrived: do what :func:`follow` would have done."""
    was = Ident(*row.replaces) if row.replaces else None
    record = _ident(row)
    with transaction.atomic():
        for other in _rows(zone, State.ACTIVE, names={record.name, was.name if was else ""}):
            # The window of the record that was edited, or the earlier one of
            # split answers.
            if _ident(other) == record or (_ident(other) == was and not edit.holds(was)):
                other.delete()
        if was:
            _follow_replacements(zone, was, record)
        # The mark stays: a second attempt may follow, see answer_lost().
        row.replaces, row.activated_at = None, now
        row.base_ttl = edit.ttl(edit.ttl_key(record))
        row.save()
        _share_ttl(zone, edit, row)
    with acting_as(None, source="task"):
        _report_event("record_schedule", zone, row)


def _confirm_start(zone: Zone, edit: ZoneEdit, row: RecordSchedule, now: datetime) -> None:
    """A planned record has arrived."""
    key = edit.ttl_key(_ident(row))
    sent = row.write_started_at
    others = [r for r in _rows(zone, State.ACTIVE, names=[row.name])
              if edit.ttl_key(_ident(r)) == key]
    row.base_ttl = edit.ttl(key)
    _started_at(row, now)
    with transaction.atomic():
        for other in others:
            # Split answers take the place of earlier ones, and of the plain
            # records that ended with the same write. The new answers may name
            # the same addresses, which are not to be removed.
            if _ident(other) == _ident(row) or (
                    row.is_split and other.rtype == row.rtype and other.expires_at <= sent):
                other.state, other.ended_at = State.EXPIRED, now
                other.save()
        row.save()
        _share_ttl(zone, edit, row)


def _share_ttl(zone: Zone, edit: ZoneEdit, row: RecordSchedule) -> None:
    """The windows of a set learn what a write without an answer did to its TTL."""
    key = edit.ttl_key(_ident(row))
    same = [r.pk for r in _rows(zone, State.ACTIVE, names=[row.name])
            if edit.ttl_key(_ident(r)) == key]
    RecordSchedule.objects.filter(pk__in=same).update(base_ttl=row.base_ttl, ttl_applied=None)


def windows_since(zone: Zone, plan: dict | None, since: datetime) -> list[RecordSchedule]:
    """The windows the record of a plan got since then, also if they are over.

    There is one if :func:`settle` has done what :func:`follow` had no time for.
    """
    if not (plan or {}).get("record"):
        return []
    record = Ident(*plan["record"])
    return [r for r in RecordSchedule.objects.filter(
        zone=zone, name=record.name, created_at__gte=since, activated_at__isnull=False)
        if _ident(r) == record]


def _started_at(row: RecordSchedule, now: datetime) -> None:
    row.activated_at = now
    row.write_started_at = None
    row.last_error = ""
    row.state = State.ACTIVE if row.expires_at else State.DONE
    row.ended_at = None if row.expires_at else now


def follow(user, zone: Zone, operations: list[dict], plan: dict | None,
           sent: list[dict] | None = None) -> RecordSchedule | None:
    """Keep the windows in step with operations that are about to be written.

    The one place that does, whichever way a change came in: an end is
    withdrawn when its record goes, and moves along when the record is edited.
    ``sent`` is what :func:`fit_ttls` made of the operations, if it is known.
    Returns the window of the record the plan is about, if it has one.
    """
    plan = plan or {}
    record = Ident(*plan["record"]) if plan.get("record") else None
    moved = Ident(*plan["moved"]) if plan.get("moved") else None
    end = rules.parse_when(plan.get("end")) if plan.get("action") == "write" else None
    for row in _marked(zone, plan):
        row.delete()  # this write decides about the end anew
    if plan.get("action") == "unchecked":  # an import writes permanent records
        named = RecordSchedule.objects.filter(
            zone=zone, name__in={canonical(op["name"]) for op in operations})
        named.filter(DOUBTFUL).delete()
        named.filter(state=State.PENDING).update(write_started_at=None)
    rows = _rows(zone, State.ACTIVE, names={op["name"] for op in operations})
    if not rows and end is None:
        return None

    rrsets = svc._read_zone(zone)
    before, after = ZoneEdit(rrsets), ZoneEdit(svc._after(rrsets, operations))
    served = {svc._key(op): op.get("ttl") for op in sent or []}
    result = None
    for row in rows:
        was = _ident(row)
        if was == moved and moved != record and after.holds(record):
            row.kind, row.name, row.rtype, row.content = record
            _follow_replacements(zone, was, record)
        elif not (after.holds(was) and before.holds(was)):
            # Gone, or gone unnoticed before and now written anew.
            row.state = State.CANCELLED
            row.ended_at = timezone.now()
            row.last_error = ("split record removed" if row.is_split else "record deleted")
            row.save()
            continue
        here = _ident(row)
        if row.is_split:
            row.spec = after.spec(here)
        key = after.ttl_key(here)
        _know_ttl(row, after.ttl(key), served.get(key))
        row.save()
        if here == record:
            result = row
    if end is not None:
        key = after.ttl_key(record)
        result = _set_end(user, zone, record, end, ttl=after.ttl(key), spec=after.spec(record),
                          applied=served.get(key))
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Showing
# ─────────────────────────────────────────────────────────────────────────────

def end_of(row: RecordSchedule | None) -> dict:
    return {"expires_at": rules.iso(row.expires_at) if row else None,
            "schedule_id": row.pk if row else None}


def describe(row: RecordSchedule) -> dict:
    """API representation of one schedule."""
    return {
        "schedule_id": row.pk,
        "zone_id": row.zone_id,
        "kind": row.kind,
        "name": row.name,
        "type": row.rtype,
        "content": row.content,
        "spec": row.spec,
        "ttl": row.ttl if row.base_ttl is None else row.base_ttl,
        "active_from": rules.iso(row.active_from),
        "expires_at": rules.iso(row.expires_at),
        "state": row.state,
        "ttl_applied": row.ttl_applied,
        "created_by": row.created_by_label,
        "created_at": rules.iso(row.created_at),
        "activated_at": rules.iso(row.activated_at),
        "ended_at": rules.iso(row.ended_at),
        "last_error": row.last_error,
        "record_id": (None if row.is_split
                      else svc.record_id(row.name, row.rtype, row.content)),
    }


def list_schedules(zone: Zone, *, history: bool = False):
    """The live schedules of a zone, or with ``history`` the latest of all."""
    rows = RecordSchedule.objects.filter(zone=zone).exclude(DOUBTFUL)
    if history:
        return rows.order_by("-created_at", "-pk")[:HISTORY_LIMIT]
    return rows.filter(state__in=RecordSchedule.LIVE_STATES)


def annotate(zone: Zone, records: list[dict]) -> list[dict]:
    """Add ``expires_at`` and ``schedule_id`` to listed records; None without an end."""
    rows = {_ident(r): r for r in _rows(zone, State.ACTIVE)}
    names = {record.name for record in rows}
    for entry in records:
        row = None
        if canonical(entry["name"]) in names:
            row = rows.get(identify(entry["name"], entry.get("type", "LUA"), entry["content"]))
        entry.update(end_of(row))
        entry["expires"] = row.expires_at if row else None
    return records


def _label(zone: Zone, row: RecordSchedule) -> str:
    return (f"{row.rtype} {svc.relative_name(row.name, zone.name)} → "
            f"{row.shown_content}")


def _report_event(action: str, zone: Zone, row: RecordSchedule, reason: str = "") -> None:
    sentences = {
        "record_schedule": _("%(record)s scheduled (%(window)s)"),
        "record_unschedule": _("Schedule of %(record)s withdrawn (%(window)s)"),
        "record_activate": _("%(record)s, scheduled by %(planner)s, is now active (%(window)s)"),
        "record_expire": _("%(record)s has expired and was removed (scheduled by %(planner)s)"),
        "record_schedule_failed": _("%(record)s, scheduled by %(planner)s, could not be "
                                    "carried out: %(reason)s"),
    }
    audit.record(
        action, "record_schedule", object_id=row.pk, zone=zone.name,
        summary=sentences[action] % {
            "record": _label(zone, row)[:200], "planner": row.created_by_label, "reason": reason,
            "window": _window_words(row.active_from, row.expires_at)},
        after={
            "schedule_id": row.pk, "name": row.name, "type": row.rtype,
            "content": row.shown_content, "split": row.is_split, "ttl": row.shown_ttl,
            "active_from": rules.iso(row.active_from), "expires_at": rules.iso(row.expires_at),
            "scheduled_by": row.created_by_label,
        },
        success=not reason, detail=reason,
    )


#: Audit actions that are also notifications.
_NOTIFIED = {"record_activate": "record_activated", "record_expire": "record_expired",
             "record_schedule_failed": "schedule_failed"}


def _notify_events(zone: Zone, events: list[tuple[str, RecordSchedule, str]]) -> None:
    """One message for each kind of event of a run, however many records it was."""
    def line(row, reason):
        return (f"{_label(zone, row)[:200]} "
                f"({reason or _window_words(row.active_from, row.expires_at)})")

    for action, event in _NOTIFIED.items():
        of = [(row, reason) for done, row, reason in events if done == action]
        if of:
            notifications.notify(
                event, zone=zone, path=reverse("ui:zone_detail", args=[zone.pk]),
                lines=lambda of=of: [line(*entry) for entry in of],
                people=lambda of=of: {row.created_by for row, _reason in of})


# ─────────────────────────────────────────────────────────────────────────────
# The scheduler
# ─────────────────────────────────────────────────────────────────────────────

def _is_doubtful(row: RecordSchedule) -> bool:
    return (row.state == State.ACTIVE and row.activated_at is None
            and row.write_started_at is not None)


def _is_due(row: RecordSchedule, now: datetime) -> bool:
    if _is_doubtful(row):
        return True
    if row.expires_at is not None and row.expires_at <= now:
        return True
    if row.state == State.PENDING:
        return row.active_from is not None and row.active_from <= now
    return row.expires_at is not None and (
        # What allows a higher one, an end that moved or went, clears it.
        row.ttl_applied is None or row.ttl_applied > rules.served_ttl(
            row.ttl if row.base_ttl is None else row.base_ttl, row.expires_at, now))


def run_due(now: datetime | None = None, *, zone_ids=None) -> dict:
    """Carry out everything due; queue what falls due within the next minute."""
    now = now or timezone.now()
    # A zone PowerDNS has lost is left alone until it is back.
    live = RecordSchedule.objects.filter(state__in=RecordSchedule.LIVE_STATES,
                                         zone__missing_since__isnull=True)
    if zone_ids is not None:
        live = live.filter(zone_id__in=list(zone_ids))
    rows = list(live)

    result = {"zones": 0, "activated": 0, "expired": 0, "failed": 0, "queued": 0}
    for zone in Zone.objects.filter(pk__in={r.zone_id for r in rows if _is_due(r, now)}):
        try:
            counts = _process_zone(zone, now)
        except svc.ZoneBusy:
            logger.info("record schedules: %s is being written to, next time", zone.name)
            continue
        except Exception as exc:
            _count_failure(zone, now, public_error(exc, f"record schedules of {zone.name}"))
            continue
        result["zones"] += 1
        for key, count in counts.items():
            result[key] += count

    if zone_ids is None:
        result["queued"] = _queue_upcoming(rows, now)
    return result


def apply_now(zone: Zone) -> None:
    """Do one zone's due work right away."""
    try:
        run_due(zone_ids=[zone.pk])
    except Exception:
        logger.exception("record schedules: immediate run for %s failed", zone.name)


def _queue_upcoming(rows: list[RecordSchedule], now: datetime) -> int:
    """Queue a run for the exact second of each boundary within the lookahead."""
    from apps.records.tasks import apply_schedules_zone

    horizon = now + timedelta(seconds=LOOKAHEAD_SECONDS)
    moments = {
        (row.zone_id, when.replace(microsecond=0))
        for row in rows
        for when in (row.active_from if row.state == State.PENDING else None, row.expires_at)
        if when is not None and now < when <= horizon
    }
    queued = 0
    for zone_id, when in sorted(moments):
        try:
            if not cache.add(f"record-schedule:eta:{zone_id}:{int(when.timestamp())}", 1,
                             timeout=LOOKAHEAD_SECONDS * 5):
                continue
        except Exception:
            logger.warning("record schedules: no cache, may queue twice", exc_info=True)
        try:
            # One second late on purpose: a run that fires a few milliseconds
            # early would find nothing due.
            apply_schedules_zone.apply_async((zone_id,), eta=when + timedelta(seconds=1))
            queued += 1
        except Exception:
            logger.warning("record schedules: could not queue zone %s", zone_id, exc_info=True)
    return queued


def _count_failure(zone: Zone, now: datetime, error: str, *, only: set[int] | None = None) -> None:
    """Count a run that did not get through against the rows that were due.

    None of them is given up: PowerDNS will be back, and until then the old
    records are still served. After a few runs it is reported, once.
    """
    due = [r.pk for r in _rows(zone) if _is_due(r, now) and (only is None or r.pk in only)]
    RecordSchedule.objects.filter(pk__in=due).update(
        attempts=F("attempts") + 1, last_error=error, updated_at=now)
    overdue = [
        row for row in RecordSchedule.objects.filter(pk__in=due, attempts__gte=MAX_ATTEMPTS)
        if (row.active_from if row.state == State.PENDING else row.expires_at) <= now
        and not AuditEntry.objects.filter(object_type="record_schedule", object_id=str(row.pk),
                                          action="record_schedule_failed").exists()]
    error = f"{error} {_('It is still being tried.')}"
    with acting_as(None, source="task"):
        for row in overdue:
            _report_event("record_schedule_failed", zone, row, error)
    _notify_events(zone, [("record_schedule_failed", row, error) for row in overdue])


class _Refused(Exception):
    """PowerDNS did not accept what a run would have written."""


def _process_zone(zone: Zone, now: datetime) -> dict:
    """Carry out what is due in one zone, as a single write.

    PowerDNS refuses a write as a whole, so one record it does not accept would
    hold up all the others. Then, and only then, the names are written one by one.
    """
    with svc.zone_write_lock(zone):
        if has_unsettled(zone):
            settle(zone, svc._read_zone(zone), now)
        try:
            return _run(zone, now)
        except _Refused:
            return _run_apart(zone, now)


def _run_apart(zone: Zone, now: datetime) -> dict:
    """Write what is due name by name, and give up what PowerDNS refuses."""
    total: dict[str, int] = {}

    def run(only, refused=None):
        for key, count in _run(zone, now, only=only, refused=refused).items():
            total[key] = total.get(key, 0) + count

    for names in _connected_names(zone, now):
        rows = _rows(zone, names=names)
        others = {r.pk for r in rows if r.state == State.ACTIVE}
        # Expiries go along with each start until one of them gets through, so
        # that a swap stays a single write. Replacements come before what else
        # starts at the name: that only finds room once the old record is gone.
        ending = [r for r in rows if r.state == State.ACTIVE and r.gives_way]
        starting = [r for r in rows if r.state == State.PENDING and _is_due(r, now)]
        starting.sort(key=lambda r: (not any(_takes_place(r, old) for old in ending),
                                     r.active_from, r.pk))
        for row in starting:
            try:
                run(others | {row.pk})
            except _Refused as exc:
                run({row.pk}, {row.pk: str(exc)})
        try:
            run(others)
        except _Refused as exc:
            _count_failure(zone, now, str(exc), only=others)
    return total


def _connected_names(zone: Zone, now: datetime) -> list[set[str]]:
    """The names with something due; a record and its replacement stay together."""
    rows = _rows(zone)
    groups: list[set[str]] = []
    for row in rows:
        if not _is_due(row, now):
            continue
        names = {row.name, Ident(*row.replaces).name if row.replaces else row.name}
        for group in [g for g in groups if g & names]:
            names |= group
            groups.remove(group)
        groups.append(names)
    return groups


def _run(zone: Zone, now: datetime, *, only: set[int] | None = None,
         refused: dict[int, str] | None = None) -> dict:
    """One write. ``only`` limits it to some rows; ``refused`` are given up, with a reason."""
    rows = list(RecordSchedule.objects.filter(zone=zone, state__in=RecordSchedule.LIVE_STATES)
                .exclude(DOUBTFUL).select_related("created_by").order_by("pk"))
    # What a record gave way to may have been carried out, or failed, before.
    over = list(RecordSchedule.objects.filter(
        zone=zone, active_from__in={r.expires_at for r in rows if r.gives_way})
        .exclude(state__in=RecordSchedule.LIVE_STATES))
    refused = dict(refused or {})
    run = _Run(zone, rows, over, now, only, refused)
    if not refused and not any(_is_due(r, now) for r in run.rows):
        return run.counts
    rrsets = svc._read_zone(zone)
    while True:
        edit = ZoneEdit(rrsets)
        run.give_up()
        run.make_way(edit)
        # Expiries first, so that a replacement starting at the same instant
        # finds the name free.
        run.expire(edit)
        if run.activate(edit, ZoneEdit(rrsets)):
            run.expire_last(edit)
            break
        # A record cannot be written, and what it was to replace is out already:
        # once more from the beginning, without it.
        run = _Run(zone, rows, over, now, only, refused)
    run.keep_nameservers(edit, rrsets)
    run.fit_ttls(edit)
    operations = edit.operations()

    starting = {row.pk: row for action, row, _reason in run.events if action == "record_activate"}
    marks = dict(RecordSchedule.objects.filter(pk__in=starting)
                 .values_list("pk", "write_started_at"))
    if operations:
        # Outside the transaction: this has to outlast a write whose answer is lost.
        for pk, row in starting.items():
            RecordSchedule.objects.filter(pk=pk).update(write_started_at=now, ttl=row.ttl)
    try:
        with transaction.atomic():
            for row in run.touched.values():
                if row.state != State.FAILED:
                    row.attempts = 0
                row.save()
            if operations:
                try:
                    svc.get_client().patch_rrsets(zone.name, operations)
                except (ValidationFailed, Conflict) as exc:
                    raise _Refused(str(exc)) from exc
            transaction.on_commit(partial(_report, zone, rrsets, operations, run.events))
    except _Refused:
        # This attempt has not arrived. An earlier one still may.
        for pk, mark in marks.items():
            RecordSchedule.objects.filter(pk=pk).update(write_started_at=mark)
        raise
    return run.counts


def _has_failed(row: RecordSchedule) -> bool:
    return row.state == State.FAILED or (row.state == State.EXPIRED and not row.activated_at)


class _Run:
    """One pass over the live rows of a zone, or over some of them.

    Works on copies, so that a pass can be thrown away.
    """

    def __init__(self, zone: Zone, rows: list[RecordSchedule], over: list[RecordSchedule],
                 now: datetime, only: set[int] | None, refused: dict[int, str]):
        self.zone, self.now, self.refused, self.over = zone, now, refused, over
        self.all = [copy(r) for r in rows]
        self.rows = [r for r in self.all if only is None or r.pk in only]
        self.touched: dict[int, RecordSchedule] = {}
        self.events: list[tuple[str, RecordSchedule, str]] = []
        self.counts = {"activated": 0, "expired": 0, "failed": 0}
        # Expired in this run, and the RRset it was in.
        self._gone: list[tuple[RecordSchedule, tuple[str, str]]] = []
        # Expiries that have to wait for what starts in this run.
        self._stuck: list[RecordSchedule] = []

    def _active(self) -> list[RecordSchedule]:
        return [r for r in self.all if r.state == State.ACTIVE]

    def _fail(self, row: RecordSchedule, reason: str) -> None:
        row.last_error = reason
        self.touched[row.pk] = row
        self.events.append(("record_schedule_failed", row, reason))
        self.counts["failed"] += 1

    def _postpone(self, row: RecordSchedule, reason: str) -> None:
        """An expiry that would break the zone: tried again, reported once."""
        row.state, row.ended_at = State.ACTIVE, None
        if row.last_error != reason:
            self._fail(row, reason)

    def give_up(self) -> None:
        """End the starts that cannot be, first of all: what they were to replace stays."""
        for row in self.rows:
            if row.state != State.PENDING:
                continue
            if row.pk in self.refused:
                row.state, reason = State.FAILED, self.refused[row.pk]
            elif row.expires_at is not None and row.expires_at <= self.now:
                # The scheduler or PowerDNS was down. Writing it now would be wrong.
                row.state = State.EXPIRED
                reason = _("The window had passed before it could be activated.")
            else:
                continue
            row.ended_at = self.now
            self._fail(row, reason)

    def _successors(self, old: RecordSchedule) -> list[RecordSchedule]:
        """What ``old`` ends for, whatever became of it."""
        return [r for r in [*self.all, *self.over]
                if old.gives_way and r.active_from == old.expires_at and _takes_place(r, old)]

    def make_way(self, edit: ZoneEdit) -> None:
        """Keep the records whose replacements have all failed, until the next one."""
        for old in self._active():
            successors = self._successors(old)
            failed = [r for r in successors if _has_failed(r)]
            if not failed or any(r.state == State.PENDING or r.activated_at for r in successors):
                continue
            self.touched[old.pk] = old
            if not edit.holds(_ident(old)):
                old.state, old.ended_at = State.EXPIRED, self.now
                old.last_error = _("The record was no longer in the zone.")
                continue
            _give_way(old, self.all)
            old.last_error = ""
            if old.expires_at is None:
                old.state, old.ended_at = State.CANCELLED, self.now
                # The row needs a bound, and this one is over.
                old.expires_at = failed[0].active_from
                stays = _("%(record)s stays.")
            else:
                stays = _("%(record)s stays until %(time)s.")
            if old.is_live and old.expires_at <= self.now:
                continue  # until this very write
            stays = stays % {"record": _label(self.zone, old)[:200],
                             "time": _local(old.expires_at)}
            for row in failed:
                if row.pk in self.touched:
                    row.last_error = f"{row.last_error} {stays}"
        self.events = [(action, row, row.last_error) for action, row, _reason in self.events]

    def _must_wait(self, old: RecordSchedule) -> bool:
        """Is what takes the place of ``old`` still to come, in another write?"""
        successors = self._successors(old)
        coming = [r for r in successors if r.state == State.PENDING]
        return bool(coming) and not any(r in self.rows for r in coming) and not any(
            r.activated_at for r in successors)

    def expire(self, edit: ZoneEdit) -> None:
        for row in self.rows:
            if (row.state != State.ACTIVE or row.expires_at is None
                    or row.expires_at > self.now or self._must_wait(row)):
                continue
            try:
                self._expire(edit, row)
            except CannotRemove:
                self._stuck.append(row)

    def expire_last(self, edit: ZoneEdit) -> None:
        """Remove what was the last answer of its name before the starts."""
        for row in self._stuck:
            try:
                self._expire(edit, row)
            except CannotRemove as exc:
                self._postpone(row, str(exc))

    def _expire(self, edit: ZoneEdit, row: RecordSchedule) -> None:
        record = _ident(row)
        key = edit.ttl_key(record)
        removed = edit.remove(record)
        row.state, row.ended_at = State.EXPIRED, self.now
        self.touched[row.pk] = row
        if removed:
            self._gone.append((row, key))
        else:
            row.last_error = _("The record was no longer in the zone.")

    def activate(self, edit: ZoneEdit, before: ZoneEdit) -> bool:
        """Write what starts. False if something cannot be written, see ``refused``.

        ``before`` is the zone without what this run has done to it so far.
        """
        for row in self.rows:
            if row.state != State.PENDING or row.active_from > self.now:
                continue
            record = _ident(row)
            if row.base_ttl is None:
                # None was asked for. What it replaces may be out already, but not its TTL.
                like = [_ttl_like(edit, record), _ttl_like(before, record, row.replaces
                                                           and Ident(*row.replaces))]
                row.ttl = next((ttl for ttl in like if ttl is not None), row.ttl)
            try:
                self._write(edit, row, record)
            except (DnsManagerError, PermissionDenied) as exc:
                self.refused[row.pk] = public_error(exc, "scheduled activation")
                return False

            row.base_ttl = row.ttl_applied = row.ttl
            _started_at(row, self.now)
            self.touched[row.pk] = row
            self.events.append(("record_activate", row, ""))
            self.counts["activated"] += 1
        return True

    def _write(self, edit: ZoneEdit, row: RecordSchedule, record: Ident) -> None:
        if row.acme_exempt and svc.needs_approval(self.zone, [edit.ttl_key(record)]):
            raise ScheduleError(_("This was planned as an ACME challenge, which needs no approval. "
                                  "Now it does."))
        # Against the zone as it is now: what somebody added by hand in the
        # meantime is not overwritten.
        new = _occupant(record, self.now, row.expires_at)
        ends = {_ident(r): r.expires_at for r in self._active() if not _outlasts(r, new)}
        hit = rules.find_conflict(new, _zone_occupants(edit.rrsets, ends, record.name))
        if hit:
            raise ScheduleError(rules.conflict_message(new, hit))
        edit.activate(self.zone, row)

    def keep_nameservers(self, edit: ZoneEdit, rrsets: list[dict]) -> None:
        """Put the last NS records back; a zone without any is not served."""
        apex = canonical(self.zone.name)
        gone = [(r, key) for r, key in self._gone if key == (apex, "NS")]
        left = (svc._find(edit.rrsets, apex, "NS") or {}).get("records", [])
        if gone and not any(not r.get("disabled") for r in left):
            edit.apply([svc._rrset_op(apex, "NS", svc._find(rrsets, apex, "NS")["ttl"], [
                *(svc._plain(r) for r in left),
                *({"content": row.content, "disabled": False} for row, _key in gone)])])
            for row, _key in gone:
                self._postpone(row, _("It is the last NS record of the zone. Add another one, "
                                      "and it will be removed."))
            self._gone = [entry for entry in self._gone if entry not in gone]
        for row, _key in self._gone:
            self.events.append(("record_expire", row, ""))
            self.counts["expired"] += 1

    def fit_ttls(self, edit: ZoneEdit) -> None:
        """Serve each set with the TTL that its earliest end allows."""
        # What PowerDNS refuses to write again must not hold up the other names.
        names = {row.name for row in [*self.rows, *self.touched.values()]}
        windows = {svc._key(r): [] for r in edit.rrsets if canonical(r["name"]) in names}
        for row in self._active():
            if row.name in names and edit.holds(_ident(row)):
                windows[edit.ttl_key(_ident(row))].append(row)
        for key, rows in windows.items():
            meant = edit.ttl(key)
            ttl = rules.served_ttl(meant, min((r.expires_at for r in rows), default=None),
                                   self.now)
            edit.serve(key, ttl)
            for row in rows:
                if (meant, ttl) != (row.base_ttl, row.ttl_applied) or _is_taken_over(row):
                    _know_ttl(row, meant, ttl)
                    self.touched[row.pk] = row


def _report(zone: Zone, before: list[dict], operations: list[dict],
            events: list[tuple[str, RecordSchedule, str]]) -> None:
    """Record what was done and tell whoever follows the zone. The scheduler's doing,
    also when somebody's request happened to set it off."""
    with acting_as(None, source="task"):
        if operations:
            touched = {svc._key(op) for op in operations}
            audit.record(
                "update", "record", zone=zone.name,
                summary=(_("Carry out scheduled changes (%(count)d record set(s))")
                         if events else _("Lower the TTL ahead of an expiry (%(count)d record "
                                          "set(s))")) % {"count": len(operations)},
                before=[r for r in before if svc._key(r) in touched],
                after={"operations": operations})
        for action, row, reason in events:
            _report_event(action, zone, row, reason)
        _notify_events(zone, events)
        if operations:
            svc._announce(zone, operations, None)
