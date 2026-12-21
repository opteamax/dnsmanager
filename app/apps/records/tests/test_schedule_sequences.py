"""Random sequences of what users and the nameserver do to one name.

What has to hold after every step, whatever came before:

* A record leaves the zone only at an end that somebody gave it, for a
  successor that is there, or because its replacement was withdrawn.
* A record that came with an end is not served after it.
* What was withdrawn, or refused, is not served later.
* A planned record fails only if PowerDNS refuses it, or if its whole window
  passed while nothing could be written.
"""

import random
from datetime import timedelta
from unittest import mock

from django.db import IntegrityError

from apps.core.exceptions import BackendError, DnsManagerError, ValidationFailed
from apps.core.models import AuditEntry
from apps.records import schedule, service
from apps.records.models import RecordSchedule

from .test_schedule import WWW, ScheduleCase
from .test_service import rrset

count_failure = schedule._count_failure
MINUTE, HOUR = timedelta(minutes=1), timedelta(hours=1)


class Sequence:
    """One name, and what is known about its records without asking the scheduler."""

    def __init__(self, case, seed, *, only_plans):
        self.case, self.only_plans = case, only_plans
        self.random = random.Random(seed)
        self.now = case.now
        self.count = 0
        self.mode = "up"
        self.bad = set()  # what PowerDNS refuses
        self.ends = {}  # content: the end a user gave it
        self.called_off = {}  # content: start of a replacement that was withdrawn
        self.dead = set()  # withdrawn before it started
        self.starts = {}
        self.log = [f"seed {seed}"]
        self.patch = case.pdns.patch_rrsets
        case.pdns.rrsets = [rrset(WWW, "CNAME", "c0.example.net.")]
        RecordSchedule.objects.all().delete()
        AuditEntry.objects.all().delete()
        self.before = self.served()

    # the nameserver

    def served(self):
        return {(r["type"], e["content"]) for r in self.case.pdns.rrsets for e in r["records"]
                if r["name"] == WWW}

    def get_zone(self, zone, with_records=True):
        if self.mode == "down":
            raise BackendError("down")
        return {"name": zone, "rrsets": [dict(r) for r in self.case.pdns.rrsets]}

    def patch_rrsets(self, zone, operations):
        if self.mode in ("down", "deaf"):
            raise BackendError("down")
        if self.bad & {e["content"] for op in operations for e in op.get("records", [])}:
            raise ValidationFailed("refused")
        kept = list(self.case.pdns.rrsets)
        try:
            self.patch(zone, operations)
        except ValidationFailed:
            self.case.pdns.rrsets = kept
            raise
        if self.mode == "mute":  # it arrives, and the answer does not
            self.mode = self.random.choice(("up", "down"))
            raise BackendError("Read timed out")

    # the users

    def content(self):
        self.count += 1
        if self.random.random() < 0.5:
            new = "CNAME", f"c{self.count}.example.net."
        else:
            new = "A", f"192.0.2.{self.count}"
        if self.random.random() < 0.25:
            self.bad.add(new[1])
        return new

    def plan(self):
        """Replace a record later."""
        old, (rtype, content) = self.pick(self.served()), self.content()
        start = self.now + self.random.randint(1, 4) * HOUR
        end = self.random.choice((None, start + HOUR, start + 2 * HOUR))
        self.log.append(f"  replace {old[1]} by {content} from {start:%d %H:%M} to {end}")
        self.case.replace(WWW, *old, rtype, content, active_from=start,
                          **({"expires_at": end} if end else {}))
        self.ends[content], self.starts[content] = end, (old[1], start)
        self.called_off.pop(old[1], None)  # this one replaces it now

    def withdraw(self):
        row = self.pick(schedule.list_schedules(self.case.zone))
        self.log.append(f"  withdraw {row.state} {row.content}")
        schedule.cancel(self.case.editor, self.case.zone, row.pk)
        if row.state == "pending":
            self.dead.add(row.content)
            for old in self.served() | {("", self.starts[row.content][0])}:
                self.called_off.setdefault(old[1], []).append(self.starts[row.content][1])
        else:
            self.ends[row.content] = None

    def edit(self):
        """Change a record now, with or without another end."""
        old, content = self.pick(self.served()), self.content()[1]
        rtype = "A" if content[0].isdigit() else "CNAME"
        end = self.random.choice((None, self.now + HOUR))
        self.log.append(f"  edit {old[1]} to {content} until {end}")
        was = self.ends.get(old[1])

        def write():
            self.case.replace(WWW, *old, rtype, content, **({"expires_at": end} if end else {}))
        try:
            write()
        except BackendError:
            if self.random.random() < 0.5:
                raise
            self.mode = "up"
            self.log.append("    no answer, once more")
            write()
        finally:
            if (rtype, content) in self.served():
                self.ends[content] = end or was
                self.called_off[content] = self.called_off.get(old[1], [])
                self.starts.update({new: (content, start) for new, (gone, start)
                                    in self.starts.items() if gone == old[1]})
                self.before = self.served()

    def add(self):
        """Another address next to the ones there are, for a while."""
        content, end = f"192.0.2.{self.count + 1}", self.now + 2 * HOUR
        self.count += 1
        self.log.append(f"  add {content} until {end:%d %H:%M}")
        self.ends[content] = end
        self.case.add("www", "A", content, expires_at=end)

    def expire(self):
        record, end = self.pick(self.served()), self.now + self.random.randint(1, 3) * HOUR
        self.log.append(f"  expire {record[1]} at {end:%d %H:%M}")
        self.case.expire(WWW, *record, expires_at=end)
        self.ends[record[1]] = end

    def pick(self, items):
        return self.random.choice(sorted(items, key=str))

    # the steps

    def step(self):
        self.mode = self.random.choices(("up", "down", "mute", "deaf"), (6, 2, 2, 1))[0]
        act = self.plan if self.only_plans else self.random.choice(
            (self.plan, self.plan, self.plan, self.withdraw, self.withdraw, self.edit,
             self.expire, self.add))
        possible = schedule.list_schedules(self.case.zone) if act == self.withdraw \
            else self.served()
        if possible and self.random.random() < 0.8:
            self.log.append(self.mode)
            try:
                act()
            except DnsManagerError as exc:
                self.log.append(f"    {exc}")
            except IntegrityError as exc:
                raise AssertionError(self.story(exc)) from exc
            self.check()
        self.now += self.random.choice((MINUTE, HOUR, HOUR, 3 * HOUR))
        for _again in range(self.random.randint(1, 2)):
            self.run()

    def run(self):
        self.healthy = self.mode == "up"
        self.log.append(f"{self.now:%d %H:%M} run, {self.mode}")
        with mock.patch.object(schedule, "_count_failure", side_effect=self.failure):
            schedule.run_due()
        self.check(settled=self.healthy)
        self.now += MINUTE

    def failure(self, zone, now, error, **kwargs):
        self.case.assertFalse(self.healthy, self.story(error))
        count_failure(zone, now, error, **kwargs)

    def check(self, *, settled=False):
        served, case = self.served(), self.case
        self.log.append(f"    serves {sorted(c for _type, c in served)}")
        came = served - self.before
        for _type, content in self.before - served:
            end = self.ends.get(content)
            case.assertTrue(
                came or (end and end <= self.now)
                or any(start <= self.now for start in self.called_off.get(content, [])),
                self.story(f"{content} is gone"))
        self.before = served
        for _type, content in served:
            case.assertNotIn(content, self.dead, self.story("withdrawn, and served"))
            end = self.ends.get(content)
            case.assertFalse(settled and end and end <= self.now,
                             self.story(f"{content} is served past its end"))
        if settled:
            rows = RecordSchedule.objects.all()
            case.assertFalse(rows.filter(state="pending", active_from__lte=self.now),
                             self.story("not started"))
            for row in rows.filter(state="active", activated_at__isnull=False):
                case.assertIn((row.rtype, row.content), served, self.story("row without record"))
            if self.only_plans:
                for row in rows.filter(state="failed"):
                    case.assertIn(row.content, self.bad, self.story(row.last_error))

    def story(self, what):
        return "\n".join([str(what), *self.log])


class SequenceTests(ScheduleCase):
    def play(self, seeds, **kwargs):
        for seed in seeds:
            sequence = Sequence(self, seed, **kwargs)
            with mock.patch("django.utils.timezone.now", side_effect=lambda s=sequence: s.now), \
                    mock.patch.object(self.pdns, "get_zone", sequence.get_zone), \
                    mock.patch.object(self.pdns, "patch_rrsets", sequence.patch_rrsets), \
                    mock.patch.object(service.logger, "warning"):
                for _step in range(8):
                    sequence.step()
                sequence.mode = "up"
                for hours in (2, 5):
                    sequence.now += hours * HOUR
                    sequence.run()

    def test_plans_only(self):
        self.play(range(30), only_plans=True)

    def test_everything(self):
        self.play(range(40, 70), only_plans=False)
