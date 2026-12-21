"""Pure rules of time-limited records: time parsing, overlap, conflicts, TTL."""

from datetime import UTC, datetime, timedelta

from django.test import SimpleTestCase

from apps.records import schedule_rules as rules
from apps.records.schedule_rules import Occupant, ScheduleError

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
T = NOW + timedelta(hours=2)


class ParseWhenTests(SimpleTestCase):
    def test_empty_is_no_bound(self):
        self.assertIsNone(rules.parse_when(None))
        self.assertIsNone(rules.parse_when(""))
        self.assertIsNone(rules.parse_when("  "))

    def test_unix_seconds(self):
        for early in (0, -5, "20261224"):  # a date without its hyphens
            with self.subTest(early), self.assertRaisesMessage(rules.ScheduleError, "2000"):
                rules.parse_when(early)
        self.assertEqual(
            rules.parse_when("1797508800"), datetime.fromtimestamp(1797508800, UTC)
        )

    def test_iso_with_offset(self):
        self.assertEqual(
            rules.parse_when("2026-12-24T18:00:00+01:00"),
            datetime(2026, 12, 24, 17, 0, tzinfo=UTC),
        )

    def test_naive_is_berlin_time(self):
        # What <input type="datetime-local"> sends; winter time = UTC+1.
        self.assertEqual(
            rules.parse_when("2026-12-24T18:00"),
            datetime(2026, 12, 24, 17, 0, tzinfo=UTC),
        )

    def test_garbage_refused(self):
        with self.assertRaises(ScheduleError):
            rules.parse_when("tomorrow-ish")

    def test_numbers_that_are_no_point_in_time_are_refused(self):
        for bad in ("--5", "\u00b2", "9" * 40, float("nan"), float("inf"), 10**30,
                    "0001-01-01T00:00+14:00"):
            with self.subTest(bad=bad), self.assertRaises(ScheduleError):
                rules.parse_when(bad)


class DurationTests(SimpleTestCase):
    def test_bare_number_is_minutes(self):
        self.assertEqual(rules.parse_duration(10), 600)
        self.assertEqual(rules.parse_duration("10"), 600)

    def test_units(self):
        self.assertEqual(rules.parse_duration("90s"), 90)
        self.assertEqual(rules.parse_duration("10m"), 600)
        self.assertEqual(rules.parse_duration("2h"), 7200)
        self.assertEqual(rules.parse_duration("7d"), 7 * 86400)

    def test_invalid(self):
        for bad in ("0", "-5", "ten", "5w", "nan", "inf", "1e300", float("nan"), 10**15):
            with self.subTest(bad=bad), self.assertRaises(ScheduleError):
                rules.parse_duration(bad)

    def test_a_number_beyond_every_calendar_is_refused(self):
        for huge in (10**400, "9" * 400, 1e300):
            with self.subTest(str(huge)[:9]), self.assertRaises(ScheduleError):
                rules.parse_duration(huge)


class ResolveWindowTests(SimpleTestCase):
    def test_valid_for_counts_from_now(self):
        self.assertEqual(
            rules.resolve_window(valid_for=10, now=NOW),
            (None, NOW + timedelta(minutes=10)),
        )

    def test_valid_for_counts_from_future_start(self):
        start = NOW + timedelta(days=1)
        self.assertEqual(
            rules.resolve_window(active_from=start, valid_for="2h", now=NOW),
            (start, start + timedelta(hours=2)),
        )

    def test_valid_for_and_expires_at_exclusive(self):
        with self.assertRaises(ScheduleError):
            rules.resolve_window(expires_at=T, valid_for=10, now=NOW)

    def test_past_start_means_now(self):
        self.assertEqual(
            rules.resolve_window(active_from=NOW - timedelta(hours=1), now=NOW),
            (None, None),
        )

    def test_end_before_start_refused(self):
        with self.assertRaises(ScheduleError):
            rules.resolve_window(active_from=T, expires_at=T, now=NOW)
        with self.assertRaises(ScheduleError):
            rules.resolve_window(expires_at=NOW - timedelta(seconds=1), now=NOW)

    def test_too_short_refused(self):
        with self.assertRaises(ScheduleError):
            rules.resolve_window(valid_for="30s", now=NOW)


class ConflictTests(SimpleTestCase):
    def test_case_matters_in_text_but_not_in_names(self):
        for rtype, one, two, same in (("TXT", '"aBc"', '"abc"', False),
                                      ("OPENPGPKEY", "AQID", "aqid", False),
                                      ("PTR", "Host.example.com.", "host.example.com.", True)):
            with self.subTest(rtype):
                hit = rules.find_conflict(Occupant("x.example.org.", rtype, one),
                                          [Occupant("x.example.org.", rtype, two, start=T)])
                self.assertEqual(hit is not None, same)

    def test_cname_replaced_at_same_instant_is_fine(self):
        old = Occupant("www.example.org.", "CNAME", "a.example.net.", end=T)
        new = Occupant("www.example.org.", "CNAME", "b.example.net.", start=T)
        self.assertIsNone(rules.find_conflict(new, [old]))

    def test_cname_to_a_at_same_instant_is_fine(self):
        old = Occupant("www.example.org.", "CNAME", "a.example.net.", end=T)
        new = Occupant("www.example.org.", "A", "192.0.2.1", start=T)
        self.assertIsNone(rules.find_conflict(new, [old]))

    def test_overlap_by_one_second_collides(self):
        old = Occupant("www.example.org.", "CNAME", "a.", end=T + timedelta(seconds=1))
        new = Occupant("www.example.org.", "A", "192.0.2.1", start=T)
        hit = rules.find_conflict(new, [old])
        self.assertIsNotNone(hit)
        self.assertIn("CNAME", hit[1])

    def test_permanent_cname_blocks_future_a(self):
        old = Occupant("www.example.org.", "CNAME", "a.")
        new = Occupant("www.example.org.", "A", "192.0.2.1", start=T)
        self.assertIsNotNone(rules.find_conflict(new, [old]))

    def test_two_cnames_overlapping_collide(self):
        a = Occupant("www.example.org.", "CNAME", "a.", start=T)
        b = Occupant("www.example.org.", "CNAME", "b.", start=T + timedelta(hours=1))
        self.assertIsNotNone(rules.find_conflict(b, [a]))

    def test_second_a_record_is_fine(self):
        a = Occupant("www.example.org.", "A", "192.0.2.1")
        b = Occupant("www.example.org.", "A", "192.0.2.2", start=T)
        self.assertIsNone(rules.find_conflict(b, [a]))

    def test_same_record_twice_collides(self):
        a = Occupant("www.example.org.", "A", "192.0.2.1")
        b = Occupant("WWW.example.org", "A", "192.0.2.1", start=T)
        self.assertIsNotNone(rules.find_conflict(b, [a]))

    def test_other_name_never_collides(self):
        a = Occupant("www.example.org.", "CNAME", "x.")
        b = Occupant("mail.example.org.", "A", "192.0.2.1", start=T)
        self.assertIsNone(rules.find_conflict(b, [a]))

    def test_split_replaces_unscheduled_plain(self):
        plain = Occupant("vpn.example.org.", "A", "192.0.2.1")
        split = Occupant("vpn.example.org.", "A", start=T, split=True, scheduled=True)
        self.assertIsNone(rules.find_conflict(split, [plain]))

    def test_split_and_scheduled_plain_collide(self):
        plain = Occupant("vpn.example.org.", "A", "192.0.2.1", end=T, scheduled=True)
        split = Occupant(
            "vpn.example.org.",
            "A",
            start=NOW,
            end=T + timedelta(hours=1),
            split=True,
            scheduled=True,
        )
        self.assertIsNotNone(rules.find_conflict(split, [plain]))

    def test_two_splits_overlapping_collide(self):
        a = Occupant("vpn.example.org.", "A", split=True)
        b = Occupant("vpn.example.org.", "A", start=T, split=True, scheduled=True)
        self.assertIsNotNone(rules.find_conflict(b, [a]))


class TtlTests(SimpleTestCase):
    def test_far_expiry_leaves_ttl_alone(self):
        self.assertEqual(rules.served_ttl(86400, NOW + timedelta(days=3), NOW), 86400)
        self.assertEqual(rules.served_ttl(86400, None, NOW), 86400)

    def test_a_ttl_that_does_not_fit_is_halved_until_it_does(self):
        self.assertEqual(rules.served_ttl(86400, NOW + timedelta(hours=10), NOW), 21600)
        self.assertEqual(rules.served_ttl(300, NOW + timedelta(minutes=10), NOW), 300)

    def test_ramp_reaches_floor(self):
        self.assertEqual(
            rules.served_ttl(300, NOW + timedelta(seconds=100), NOW), rules.MIN_TTL
        )

    def test_a_ttl_below_the_floor_is_not_raised(self):
        for seconds in (-60, 60, 86400):
            self.assertEqual(rules.served_ttl(5, NOW + timedelta(seconds=seconds), NOW), 5)

    def test_ramp_only_falls_and_never_writes_every_minute(self):
        """Stepping a day-long TTL down to the floor takes about ten writes."""
        for meant in (86400, 7201, 300):
            expires = NOW + timedelta(days=2)
            ttl, writes, now = meant, 0, NOW
            while now < expires:
                new = rules.served_ttl(meant, expires, now)
                self.assertLessEqual(new, ttl)
                writes += new != ttl
                ttl = new
                # Invariant: whatever a resolver fetched now is gone by the end
                # (give or take the floor in the very last minute).
                self.assertLessEqual(
                    now + timedelta(seconds=ttl),
                    max(expires, now + timedelta(seconds=rules.MIN_TTL)),
                )
                now += timedelta(minutes=1)
            self.assertLess(writes, 15)
