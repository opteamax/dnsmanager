"""Time-limited DNS records: the rules, without database or PowerDNS.

A record can carry a validity window ``[active_from, expires_at)``. This
module answers the three questions every part of that feature asks, as
plain functions over plain values, so they can be tested and reasoned
about on their own:

* **When** — :func:`parse_when` turns what a client sends (ISO 8601, Unix
  seconds) into an aware ``datetime``, :func:`parse_duration` a lifetime
  (``valid_for=10`` → ten minutes); :func:`resolve_window` combines the
  three inputs and decides what they mean relative to *now*.
* **Does it collide** — :func:`find_conflict`. Windows are *half-open*: a
  record that expires at ``T`` and its replacement that starts at ``T`` do
  not overlap. That is the whole point: the old CNAME can be told to go
  and the new one told to come at the same instant, and both are accepted.
* **Which TTL** — :func:`served_ttl`. A record that is to disappear at
  ``expires_at`` must not sit in a resolver cache beyond it, so its rrset
  TTL is brought down ahead of time. It is halved step by step rather than
  rewritten every minute: every write bumps the serial and makes each
  secondary transfer the zone, and halving reaches the floor in about ten writes even from a day.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext as _

from apps.core.exceptions import ValidationFailed

#: A resolver may keep an answer for its TTL from the moment it fetched it.
#: The TTL in force must therefore never exceed the time left minus how long
#: a lowered TTL takes to be served: one scheduler tick (it runs every
#: minute) plus NOTIFY/AXFR to the secondaries.
TTL_LEAD_SECONDS = 90
#: Lowest TTL the ramp goes to. Below this, resolvers that enforce a minimum
#: cache time (several clamp at 30 s) ignore it anyway.
MIN_TTL = 30

#: A window shorter than this is refused: by the time the scheduler and the
#: secondaries have acted on it, it would be over.
MIN_WINDOW_SECONDS = 60
#: Beyond this, adding a lifetime to a date runs off the calendar, and so does
#: showing a date in a time zone east of UTC. Holds for points in time as well.
MAX_LIFETIME_SECONDS = 100 * 366 * 86400
#: Unix seconds before this are a mistake, such as "20261224" for a date. Taken
#: as a start in the past, the record would go live at once.
EARLIEST_UNIX_SECONDS = 946_684_800  # 2000-01-01


class ScheduleError(ValidationFailed, ValueError):
    """A window or a scheduled record that cannot be accepted.

    A ``ValidationFailed`` as well, so that every surface answers it like any
    other invalid input: 400, with this text.
    """


# ── Time values ───────────────────────────────────────────────────────────────


def parse_when(value) -> datetime | None:
    """Turn a client-supplied point in time into an aware UTC ``datetime``.

    Accepts ``None``/empty (no bound), an aware or naive ``datetime``, Unix
    seconds (int, float, or a string of digits — many
    clients are shell scripts) and ISO 8601. Naive values are read in the project's
    time zone (``TIME_ZONE``, Europe/Berlin unless changed), which is what a
    person typing "2026-12-24 18:00" into the interface means.
    """
    try:
        return _parse_when(value)
    except ScheduleError:
        raise
    except (ValueError, OverflowError, OSError):
        # "--5", NaN, or a year no calendar has: numbers to the eye, but not
        # a point in time.
        raise _invalid_when(value) from None


def _invalid_when(value) -> ScheduleError:
    return ScheduleError(
        _("Invalid point in time '%(value)s' — use ISO 8601 (2026-12-24T18:00:00+01:00) "
          "or Unix seconds") % {"value": str(value)[:80]}
    )


def _from_unix(value) -> datetime:
    seconds = float(value)
    if seconds < EARLIEST_UNIX_SECONDS:
        raise ScheduleError(
            _("'%(value)s' is read as Unix seconds and lies before the year 2000. Write a date "
              "as 2026-12-24T18:00.") % {"value": str(value)[:80]}
        )
    return datetime.fromtimestamp(seconds, tz=UTC)


def _parse_when(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        return _from_unix(value)
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.lstrip("-").replace(".", "", 1).isdigit():
            return _from_unix(text)
        try:
            dt = parse_datetime(text.replace(" ", "T", 1))
        except ValueError:
            dt = None
        if dt is None:
            raise _invalid_when(value)
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt, timezone.get_default_timezone())
    return dt.astimezone(UTC)


def normalise_window(
    active_from: datetime | None,
    expires_at: datetime | None,
    now: datetime,
) -> tuple[datetime | None, datetime | None]:
    """Validate a window and fold a start in the past into "now".

    Returns ``(active_from, expires_at)`` where ``active_from`` is ``None``
    unless it lies in the future. Raises :class:`ScheduleError` for an end
    that is not after the start, or one that is already (nearly) over.
    """
    latest = now + timedelta(seconds=MAX_LIFETIME_SECONDS)
    if any(when is not None and when > latest for when in (active_from, expires_at)):
        raise ScheduleError(_("A point in time must not lie more than 100 years ahead. For a "
                              "record that stays, leave the end empty."))
    if active_from is not None and active_from <= now:
        active_from = None
    if expires_at is not None:
        start = active_from or now
        if expires_at <= start:
            raise ScheduleError(
                _("expires_at must lie after active_from (and in the future)")
            )
        if (expires_at - start).total_seconds() < MIN_WINDOW_SECONDS:
            raise ScheduleError(
                _("The validity window must last at least %(seconds)d seconds")
                % {"seconds": MIN_WINDOW_SECONDS}
            )
    return active_from, expires_at


_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value) -> int | None:
    """Turn a lifetime (``valid_for``) into seconds.

    A bare number is **minutes** — ``valid_for=10`` deletes the record ten
    minutes after it went live. A unit suffix is accepted for the other
    scales: ``90s``, ``10m``, ``2h``, ``7d``.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            seconds = float(value) * 60
        except OverflowError:
            seconds = float("inf")
    else:
        text = str(value).strip().lower()
        if not text:
            return None
        unit = 60
        if text[-1] in _DURATION_UNITS:
            unit = _DURATION_UNITS[text[-1]]
            text = text[:-1].strip()
        try:
            seconds = float(text) * unit
        except ValueError:
            raise ScheduleError(
                _("Invalid lifetime '%(value)s' — minutes (10), or with a unit: 90s, 10m, 2h, 7d")
                % {"value": str(value)[:80]}
            ) from None
    if seconds <= 0:
        raise ScheduleError(_("valid_for must be positive"))
    if not seconds <= MAX_LIFETIME_SECONDS:  # also catches NaN
        raise ScheduleError(_("valid_for must not exceed 100 years"))
    return int(seconds)


def resolve_window(
    active_from=None,
    expires_at=None,
    valid_for=None,
    *,
    now: datetime,
) -> tuple[datetime | None, datetime | None]:
    """Turn the three client inputs into a normalised ``(active_from, expires_at)``.

    ``valid_for`` is a lifetime counted from ``active_from`` — or from now
    for a record that goes live immediately. It is an alternative to
    ``expires_at``; giving both is refused rather than guessing which wins.
    """
    start = parse_when(active_from)
    end = parse_when(expires_at)
    lifetime = parse_duration(valid_for)
    if lifetime is not None:
        if end is not None:
            raise ScheduleError(_("Give either expires_at or valid_for, not both"))
        base = start if start is not None and start > now else now
        end = base + timedelta(seconds=lifetime)
    return normalise_window(start, end, now)


def iso(value: datetime | None) -> str | None:
    """API representation of a bound: ISO 8601 in UTC, or ``None``."""
    return value.astimezone(UTC).isoformat() if value is not None else None


# ── TTL ───────────────────────────────────────────────────────────────────────


def ttl_budget(
    expires_at: datetime, now: datetime, lead: int = TTL_LEAD_SECONDS
) -> int:
    """Longest TTL that still lets every cache forget the record by ``expires_at``."""
    return int((expires_at - now).total_seconds()) - lead


def served_ttl(meant: int, expires_at: datetime | None, now: datetime) -> int:
    """The TTL to serve an RRset with that is meant to have ``meant``.

    ``expires_at`` is the earliest end of a record in it, or ``None``. The result
    depends on nothing else, least of all on the TTL served so far, so it is the
    same whoever asks, and goes up again when the end moves away. ``meant`` is
    halved until it fits. As time passes it can therefore only fall, and the next
    write is due when half of it no longer fits, not every minute.
    """
    if expires_at is None:
        return meant
    budget = max(ttl_budget(expires_at, now), MIN_TTL)
    ttl = meant
    while ttl > budget:
        ttl //= 2
    return max(ttl, min(meant, MIN_TTL))


# ── Conflicts ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Occupant:
    """Something that answers (or will answer) for a name during a window.

    ``start``/``end`` of ``None`` mean "since forever" / "until deleted".
    ``split`` marks a split-horizon rrset (one per name and type, content
    irrelevant). ``scheduled`` is True for anything that has a window bound
    of its own; it decides whether a split and a plain record of one type
    collide (only if both are scheduled, see ``_clash``).
    """

    name: str
    rtype: str
    content: str = ""
    start: datetime | None = None
    end: datetime | None = None
    split: bool = False
    scheduled: bool = False
    label: str = ""

    def describe(self) -> str:
        what = self.label or (
            _("split %(type)s") % {"type": self.rtype} if self.split
            else f"{self.rtype} {self.content}"
        )
        bounds = []
        if self.start is not None:
            bounds.append(_("from %(time)s") % {"time": iso(self.start)})
        if self.end is not None:
            bounds.append(_("until %(time)s") % {"time": iso(self.end)})
        return f"{what} ({', '.join(bounds)})" if bounds else what


def _norm_name(name: str) -> str:
    return name.strip().rstrip(".").lower()


#: Types whose whole content is a name, or numbers and a name.
_HOST_TYPES = {"CNAME", "NS", "PTR", "MX", "SRV", "ALIAS", "DNAME", "KX", "AFSDB", "RP"}


def _norm_content(content: str) -> str:
    return content.strip().rstrip(".").lower()


def _same_content(a: Occupant, b: Occupant) -> bool:
    # Host names are the same in any case. Text, keys and tokens are not.
    if a.rtype in _HOST_TYPES:
        return _norm_content(a.content) == _norm_content(b.content)
    return a.content.strip() == b.content.strip()


def overlaps(a: Occupant, b: Occupant) -> bool:
    """True if the half-open windows of ``a`` and ``b`` share any instant."""
    a_before_b_ends = b.end is None or a.start is None or a.start < b.end
    b_before_a_ends = a.end is None or b.start is None or b.start < a.end
    return a_before_b_ends and b_before_a_ends


def _clash(new: Occupant, other: Occupant) -> str | None:
    if "CNAME" in (new.rtype, other.rtype):
        if new.rtype != other.rtype:
            kept = other.rtype if new.rtype == "CNAME" else "CNAME"
            return (_("a CNAME cannot share a name with anything else (%(type)s present)")
                    % {"type": kept})
        if (
            not new.split
            and not other.split
            and _same_content(new, other)
        ):
            return _("the same record already exists for this time")
        return _("a name can hold only one CNAME at a time")
    if new.rtype != other.rtype:
        return None
    if new.split and other.split:
        return (_("%(type)s at this name is already split-horizon for this time")
                % {"type": new.rtype})
    if new.split or other.split:
        # One side without a window is fine: a split record replaces an
        # unscheduled plain rrset of its type on purpose, and a plain record
        # written onto a permanent split name becomes part of its public
        # answer. Two windows are not: whichever acts second would swallow
        # (or be removed with) the other.
        if new.scheduled and other.scheduled:
            return (
                _("a scheduled %(type)s record cannot overlap a scheduled split-horizon "
                  "%(type)s record at the same name") % {"type": new.rtype}
            )
        return None
    if _same_content(new, other):
        return _("the same record already exists for this time")
    return None


def find_conflict(
    new: Occupant, others: Iterable[Occupant]
) -> tuple[Occupant, str] | None:
    """Return the first ``(occupant, reason)`` ``new`` collides with, or None.

    Two occupants collide only if they sit at the same name *and* their
    windows overlap. What collides at all:

    * a CNAME with anything else at the name, and two CNAMEs with each other
      (a name has at most one, RFC 1034 §3.6.2);
    * two split-horizon definitions of one type;
    * a scheduled split-horizon record with a scheduled plain record of its
      type;
    * the very same record twice.
    """
    name = _norm_name(new.name)
    for other in others:
        if _norm_name(other.name) != name or not overlaps(new, other):
            continue
        reason = _clash(new, other)
        if reason:
            return other, reason
    return None


def conflict_message(new: Occupant, hit: tuple[Occupant, str]) -> str:
    other, reason = hit
    return (
        _("%(name)s %(type)s: conflicts with %(other)s — %(reason)s. Let the existing record "
          "expire when the new one starts.")
        % {"name": new.name.rstrip("."), "type": new.rtype, "other": other.describe(),
           "reason": reason}
    )
