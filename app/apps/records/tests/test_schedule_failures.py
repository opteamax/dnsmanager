"""What becomes of planned changes when PowerDNS is away, slow, or refuses something."""

from datetime import timedelta
from unittest import mock

from django.urls import reverse
from django.utils import timezone

from apps.core.exceptions import (
    BackendError,
    Conflict,
    NotFound,
    PermissionDenied,
    ValidationFailed,
)
from apps.core.models import AuditEntry
from apps.records import ptr, schedule, service, split_horizon
from apps.records.models import RecordSchedule
from apps.records.schedule_rules import ScheduleError
from apps.records.split_horizon import Rule
from apps.zones.models import AccessLevel, ChangeRequest, Zone, ZoneAssignment

from .test_schedule import EVERYBODY, NEW, OLD, WWW, ScheduleCase
from .test_service import rrset

HOST = "host.example.com."


class FailureCase(ScheduleCase):
    def setUp(self):
        super().setUp()
        self.at = self.now + timedelta(hours=1)

    def refuse(self, *contents):
        """Let PowerDNS refuse a write with one of these contents, as a whole."""
        real = self.pdns.patch_rrsets

        def patch(zone, operations):
            for op in operations:
                for record in op.get("records", []):
                    if record["content"] in contents:
                        raise ValidationFailed(f"Record {op['name']}: refused")
            real(zone, operations)
        patcher = mock.patch.object(self.pdns, "patch_rrsets", side_effect=patch)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_minutes(self, count, start=0):
        for minute in range(start, start + count):
            self.run_at(self.at + timedelta(minutes=minute))

    def answers(self, name=WWW):
        return {r["type"]: self.pdns.contents(name, r["type"])
                for r in self.pdns.rrsets if r["name"] == name}

    def failures(self):
        return AuditEntry.objects.filter(action="record_schedule_failed")


class OutageTests(FailureCase):
    rrsets = (rrset(WWW, "CNAME", OLD),)

    def test_a_swap_is_made_up_for_after_an_outage(self):
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at)
        self.pdns.patches.clear()  # the TTL has come down
        with mock.patch.object(self.pdns, "get_zone",
                               side_effect=BackendError("http://pdns.internal: refused")):
            self.run_minutes(schedule.MAX_ATTEMPTS + 4)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})
        # Reported once for each of the two, although it goes on.
        self.assertEqual(self.failures().count(), 2)
        self.assertIn("still being tried", self.failures().first().detail)
        self.assertNotIn("internal", self.failures().first().detail)

        self.run_minutes(1, start=30)
        self.assertEqual(self.answers(), {"A": ["192.0.2.5"]})
        self.assertEqual(len(self.pdns.patches), 1)

    def test_a_replacement_whose_window_passed_in_an_outage_leaves_the_old_record(self):
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at, valid_for="1h")
        self.run_minutes(1, start=120)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})
        self.assertIn("stays", self.failures().get().detail)
        self.assertFalse(RecordSchedule.objects.filter(state="active").exists())

    def test_two_replacements_whose_windows_passed_leave_the_old_record(self):
        for address in ("192.0.2.5", "192.0.2.6"):
            self.replace(WWW, "CNAME", OLD, "A", address, active_from=self.at, valid_for="1h")
        self.run_minutes(2, start=120)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})

    def test_one_window_passed_and_the_other_replacement_is_refused(self):
        self.refuse("192.0.2.6")
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at, valid_for="1h")
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.6", active_from=self.at)
        self.run_minutes(2, start=120)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})

    def test_a_record_that_stays_makes_room_for_the_next_planned_change(self):
        later = self.at + timedelta(hours=1)
        for refused, start in (("maint.example.net.", 0), ("", 61)):
            with self.subTest(start=start):
                self.pdns.rrsets = [rrset(WWW, "CNAME", OLD)]
                RecordSchedule.objects.all().delete()
                self.replace(WWW, "CNAME", OLD, "CNAME", "maint.example.net.",
                             active_from=self.at, expires_at=later)
                self.replace(WWW, "CNAME", OLD, "CNAME", NEW, active_from=later)
                if refused:
                    self.refuse(refused)
                    self.run_minutes(1)
                    self.assertEqual(self.answers(), {"CNAME": [OLD]})
                    self.assertIn("stays until", self.failures().first().detail)
                self.run_minutes(1, start=61)
                self.assertEqual(self.answers(), {"CNAME": [NEW]})

    def test_a_write_whose_answer_is_lost_still_ends(self):
        result = self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="2h")
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(real)):
            self.run_minutes(1)
        self.assertEqual(self.row(result).state, "pending")
        self.run_minutes(1, start=1)
        self.assertEqual(self.row(result).state, "active")
        self.run_minutes(1, start=120)
        self.assertEqual(self.answers(HOST), {})

    def test_a_write_whose_answer_is_lost_is_removed_even_if_its_end_passed(self):
        self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="2h")
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(real)):
            self.run_minutes(1)
        self.run_minutes(1, start=300)
        self.assertEqual(self.answers(HOST), {})

    @staticmethod
    def _lost(real):
        def patch(zone, operations):
            real(zone, operations)
            raise BackendError("Read timed out")
        return patch

    def test_what_may_have_been_written_is_not_withdrawn_unseen(self):
        result = self.add("host", "A", "192.0.2.5", active_from=self.now + timedelta(seconds=61))
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(real)):
            self.run_at(self.now + timedelta(seconds=62))
        with mock.patch("apps.records.schedule.timezone.now",
                        return_value=self.now + timedelta(seconds=63)), \
                self.assertRaises(ScheduleError):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.assertEqual(self.row(result).state, "done")

    def test_a_refusal_elsewhere_does_not_disown_what_has_arrived(self):
        self.refuse('"bad"')
        host = self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="2h")
        bad = self.add("bad", "TXT", "bad", active_from=self.at + timedelta(minutes=1))
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(real)):
            self.run_minutes(1)
        self.run_minutes(1, start=1)
        self.assertEqual([self.row(r).state for r in (host, bad)], ["active", "failed"])
        self.assertIn("record_activate", self.events())
        self.run_minutes(1, start=130)
        self.assertEqual(self.answers(HOST), {})

    def test_what_may_have_been_written_is_not_withdrawn_during_an_outage(self):
        start = self.now + timedelta(seconds=61)
        result = self.add("host", "A", "192.0.2.5", active_from=start, valid_for="2h")
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(real)):
            self.run_at(start)
        with mock.patch.object(self.pdns, "get_zone", side_effect=BackendError("down")), \
                self.assertRaisesMessage(ScheduleError, "unknown whether the record is in"):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.run_at(start + timedelta(hours=2))
        self.assertEqual(self.answers(HOST), {})

    def test_what_has_not_arrived_can_be_withdrawn_once_it_cannot_arrive_any_more(self):
        start = self.now + timedelta(seconds=61)
        result = self.add("host", "A", "192.0.2.5", active_from=start)
        with mock.patch.object(self.pdns, "patch_rrsets",
                               side_effect=BackendError("Read timed out")) as patch:
            self.run_at(start)
        for minutes in (1, 7):
            with self.subTest(minutes=minutes), mock.patch(
                    "django.utils.timezone.now", return_value=start + timedelta(minutes=minutes)):
                if minutes == 1:
                    with self.assertRaisesMessage(ScheduleError, "cannot be withdrawn yet"):
                        schedule.cancel(self.editor, self.zone, result["schedule_id"])
                else:
                    schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.run_at(start + timedelta(minutes=8))
        self.assertEqual(self.answers(HOST), {})
        self.assertEqual(patch.call_count, 1)

    def test_a_withdrawal_does_not_overtake_the_write(self):
        start = self.now + timedelta(seconds=61)
        result = self.add("host", "A", "192.0.2.5", active_from=start, valid_for="1h")
        with mock.patch.object(self.pdns, "patch_rrsets",
                               side_effect=BackendError("Read timed out")) as patch:
            self.run_at(start)
        with mock.patch("django.utils.timezone.now", return_value=start + timedelta(minutes=1)), \
                self.assertRaises(ScheduleError):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.pdns.patch_rrsets(*patch.call_args.args)  # now it takes effect
        self.run_at(start + timedelta(minutes=2))
        self.assertEqual(self.row(result).state, "active")
        self.run_at(start + timedelta(hours=1))
        self.assertEqual(self.answers(HOST), {})

    def test_a_record_that_starts_while_its_withdrawal_waits_keeps_its_end(self):
        result = self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="1h")
        lock = service.zone_write_lock

        def busy(zone):  # with the run that is due
            with mock.patch("apps.records.service.zone_write_lock", lock):
                self.run_at(self.at)
            return lock(zone)
        with mock.patch("apps.records.service.zone_write_lock", busy), \
                self.assertRaisesMessage(ScheduleError, "has become active"):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.assertEqual(self.row(result).state, "active")
        self.run_at(self.at + timedelta(hours=1))
        self.assertEqual(self.answers(HOST), {})

    def test_an_edit_of_what_arrived_unnoticed_keeps_its_end(self):
        self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="2h")
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(real)):
            self.run_minutes(1)
        self.replace(HOST, "A", "192.0.2.5", "A", "192.0.2.6")
        self.assertEqual(self.answers(HOST), {"A": ["192.0.2.6"]})
        self.run_minutes(1, start=120)
        self.assertEqual(self.answers(HOST), {})

    def test_what_arrived_unnoticed_and_was_deleted_does_not_come_back(self):
        self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="2h")
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(real)):
            self.run_minutes(1)
        service.delete_record(self.editor, self.zone, self.ref(HOST, "A", "192.0.2.5"))
        self.run_minutes(1, start=1)
        self.assertEqual(self.answers(HOST), {})

    def test_split_answers_replaced_without_an_answer(self):
        Zone.objects.filter(pk=self.zone.pk).update(lua_records_enabled=True)
        self.zone.refresh_from_db()
        self.split(name="host")
        self.split(name="host", internal="10.1.1.2", replaces="host", replaces_type="A",
                   window={"active_from": self.at, "expires_at": self.at + timedelta(hours=2)})
        for lost in (lambda zone, operations: None, self.pdns.patch_rrsets):
            with mock.patch.object(self.pdns, "patch_rrsets", side_effect=self._lost(lost)):
                self.run_minutes(1)
        self.run_minutes(3, start=1)
        self.assertIn("10.1.1.2", self.answers(HOST)["LUA"][0])
        self.run_minutes(1, start=120)
        self.assertEqual(self.answers(HOST), {})
        self.assertFalse(self.failures().exists())

    def test_a_replacement_that_differs_only_in_its_ttl(self):
        self.replace(WWW, "CNAME", OLD, "CNAME", OLD, ttl=300, active_from=self.at)
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=BackendError("down")):
            self.run_minutes(1)
        self.run_minutes(2, start=1)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})
        self.assertEqual(self.pdns.find(WWW, "CNAME")["ttl"], 300)

    def test_the_same_record_added_by_somebody_else_is_a_conflict(self):
        result = self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="2h")
        self.pdns.rrsets.append(rrset(HOST, "A", "192.0.2.5"))
        self.run_minutes(1)
        self.assertEqual(self.row(result).state, "failed")
        self.run_minutes(1, start=180)
        self.assertEqual(self.answers(HOST), {"A": ["192.0.2.5"]})


class LostAnswerTests(FailureCase):
    """An immediate write with an end, and PowerDNS does not say what became of it."""

    rrsets = (rrset(WWW, "CNAME", OLD),)

    def lost(self, way, *, arrives):
        real = self.pdns.patch_rrsets

        def patch(zone, operations):
            if arrives:
                real(zone, operations)
            raise BackendError("Read timed out")
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=patch), \
                self.assertRaises(BackendError):
            way()

    def add_host(self, **window):
        return self.add("host", "A", "192.0.2.5", **window)

    def ends(self):
        return list(RecordSchedule.objects.filter(state="active")
                    .values_list("name", "expires_at"))

    def test_what_arrived_ends_as_asked(self):
        for settled in (True, False):
            with self.subTest(settled=settled):
                self.lost(lambda: self.add_host(expires_at=self.at), arrives=True)
                if settled:
                    self.run_at(self.now + timedelta(minutes=1))
                    self.assertEqual(len(schedule.list_schedules(self.zone)), 1)
                self.run_at(self.at)
                self.assertEqual(self.answers(HOST), {})
        self.assertFalse(self.failures().exists())

    def test_what_never_arrived_leaves_no_trace(self):
        self.lost(lambda: self.add_host(expires_at=self.at), arrives=False)
        self.assertFalse(schedule.list_schedules(self.zone).exists())
        for minute in range(1, 8):
            self.run_at(self.now + timedelta(minutes=minute))
        self.assertFalse(RecordSchedule.objects.exists())
        self.assertFalse(self.failures().exists())
        self.assertFalse(AuditEntry.objects.filter(object_type="record_schedule").exists())

    def test_an_outage_after_it_reports_nothing(self):
        self.lost(lambda: self.add_host(valid_for="2m"), arrives=False)
        with mock.patch.object(self.pdns, "get_zone", side_effect=BackendError("down")):
            self.run_minutes(schedule.MAX_ATTEMPTS + 2)
        self.assertFalse(self.failures().exists())

    def test_the_next_attempt_wins(self):
        for arrives in (True, False):
            for settled in (True, False):
                for window in ({}, {"expires_at": self.tomorrow}, {"expires_at": self.at}):
                    with self.subTest(arrives=arrives, settled=settled, window=window):
                        self.pdns.rrsets = [rrset(HOST, "A", "192.0.2.6", ttl=3600)]
                        RecordSchedule.objects.all().delete()
                        self.lost(lambda: self.add_host(expires_at=self.at), arrives=arrives)
                        if settled:
                            self.run_at(self.now)
                        self.assertTrue(self.add_host(**window)["applied"])
                        self.assertEqual(self.pdns.contents(HOST, "A"),
                                         ["192.0.2.6", "192.0.2.5"])
                        end = window.get("expires_at")
                        self.assertEqual(self.ends(), [(HOST, end)] if end else [])
                        if not end:
                            self.assertEqual(self.pdns.find(HOST, "A")["ttl"], 3600)
                            self.run_at(self.at + timedelta(minutes=9))
                            self.assertEqual(len(self.pdns.contents(HOST, "A")), 2)

    def test_replacing_the_set_is_a_next_attempt_too(self):
        self.lost(lambda: self.add_host(expires_at=self.at), arrives=True)
        service.set_rrset(self.editor, self.zone, name="host", rtype="A", contents=["192.0.2.5"])
        self.run_at(self.at)
        self.assertEqual(self.answers(HOST), {"A": ["192.0.2.5"]})

    def test_giving_it_another_end_counts(self):
        self.lost(lambda: self.add_host(expires_at=self.at), arrives=True)
        self.expire(HOST, "A", "192.0.2.5", expires_at=self.tomorrow)
        self.run_at(self.at)
        self.assertEqual(self.ends(), [(HOST, self.tomorrow)])

    def test_a_refused_attempt_changes_nothing_about_the_first(self):
        self.lost(lambda: self.add_host(expires_at=self.at), arrives=True)
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=ValidationFailed("no")), \
                self.assertRaises(ValidationFailed):
            self.add_host()
        self.run_at(self.at)
        self.assertEqual(self.answers(HOST), {})

    def test_a_refused_write_is_not_expected(self):
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=ValidationFailed("no")), \
                self.assertRaises(ValidationFailed):
            self.add_host(expires_at=self.at)
        self.assertFalse(RecordSchedule.objects.exists())

    def test_a_record_that_was_there_does_not_get_an_end(self):
        self.lost(lambda: service.update_record(
            self.editor, self.zone, self.ref(WWW, "CNAME", OLD), content=OLD, ttl=60,
            window={"expires_at": self.at}), arrives=True)
        self.assertFalse(RecordSchedule.objects.exists())

    def test_an_edit_can_be_tried_again(self):
        self.expire(WWW, "CNAME", OLD, expires_at=self.tomorrow)
        for window, end in (({}, self.tomorrow), ({"expires_at": self.at}, self.at)):
            for arrives in (True, False):
                with self.subTest(window=window, arrives=arrives):
                    self.pdns.rrsets = [rrset(WWW, "CNAME", OLD)]
                    RecordSchedule.objects.all().delete()
                    self.expire(WWW, "CNAME", OLD, expires_at=self.tomorrow)

                    def edit(window=window):
                        return self.replace(WWW, "CNAME", OLD, "CNAME", NEW, **window)
                    self.lost(edit, arrives=arrives)
                    self.assertTrue(edit()["applied"])
                    self.assertEqual(self.answers(), {"CNAME": [NEW]})
                    self.assertIn((WWW, end), self.ends())
                    self.run_at(end)
                    self.assertEqual(self.answers(), {})

    def test_an_edit_that_arrived_takes_the_end_along(self):
        self.expire(WWW, "CNAME", OLD, expires_at=self.at)
        self.lost(lambda: self.replace(WWW, "CNAME", OLD, "CNAME", NEW), arrives=True)
        self.run_at(self.at)
        self.assertEqual(self.answers(), {})

    def test_an_edit_that_arrived_is_still_replaced_or_stays(self):
        for refused in (False, True):
            with self.subTest(refused=refused):
                self.pdns.rrsets = [rrset(WWW, "CNAME", OLD)]
                RecordSchedule.objects.all().delete()
                self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at)
                self.lost(lambda: self.replace(WWW, "CNAME", OLD, "CNAME", NEW), arrives=True)
                if refused:
                    self.refuse("192.0.2.5")
                self.run_minutes(2)
                self.assertEqual(self.answers(),
                                 {"CNAME": [NEW]} if refused else {"A": ["192.0.2.5"]})

    def test_split_answers_end_too(self):
        Zone.objects.filter(pk=self.zone.pk).update(lua_records_enabled=True)
        self.zone.refresh_from_db()
        self.split(name="host")
        self.lost(lambda: self.split(name="host", internal="10.1.1.2",
                                     window={"expires_at": self.at}), arrives=False)
        self.run_at(self.at)
        self.assertEqual(set(self.answers(HOST)), {"LUA"})
        self.lost(lambda: self.split(name="host", internal="10.1.1.2",
                                     window={"expires_at": self.at + timedelta(hours=1)}),
                  arrives=True)
        self.run_at(self.at + timedelta(hours=1))
        self.assertEqual(self.answers(HOST), {})

    def test_an_approved_change_ends_too(self):
        Zone.objects.filter(pk=self.zone.pk).update(approval_required=True)
        self.zone.refresh_from_db()
        result = self.add_host(expires_at=self.at)
        request = ChangeRequest.objects.get(pk=result["change_request_id"])
        self.lost(lambda: service.approve_change(self.approver, request), arrives=True)
        self.run_at(self.at)
        self.assertEqual(self.answers(HOST), {})

    def test_a_record_written_anew_does_not_inherit_a_forgotten_end(self):
        self.expire(WWW, "CNAME", OLD, expires_at=self.at)
        self.pdns.rrsets = []  # removed behind our back
        self.add("www", "CNAME", OLD)
        self.run_at(self.at)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})


class ChildZoneTests(FailureCase):
    def test_a_child_zone_is_named_only_to_who_may_see_it(self):
        child = Zone.objects.create(name="secret.example.com.")
        ways = (
            lambda: self.add("a.secret", "A", "192.0.2.1"),
            lambda: self.add("a.secret", "A", "192.0.2.1", active_from=self.at),
            lambda: service.set_rrset(self.editor, self.zone, name="a.secret", rtype="A",
                                      contents=["192.0.2.1"]),
        )
        for way in ways:
            with self.assertRaises(ValidationFailed) as caught:
                way()
            self.assertNotIn("secret.example.com,", str(caught.exception))
            self.assertNotIn("hosted here", str(caught.exception))
        ZoneAssignment.objects.create(zone=child, user=self.editor, level=AccessLevel.READ)
        with self.assertRaisesMessage(ValidationFailed, "belongs to the zone secret.example.com"):
            ways[0]()


class ChildZoneAtApprovalTests(FailureCase):
    zone_fields = {"approval_required": True}
    rrsets = (rrset("a.sub.example.com.", "A", "192.0.2.1", "192.0.2.2"),)

    def bring_in(self, operations):
        """What an import does with its operations."""
        return service._submit(self.admin, self.zone, operations, summary="Import", before=[],
                               zone_name=self.zone.name, plan=schedule.UNCHECKED)

    def test_what_was_requested_before_the_child_zone_existed(self):
        added = self.add("b.sub", "A", "192.0.2.5")
        imported = self.bring_in(
            [service._rrset_op("c.sub.example.com.", "TXT", 60, [{"content": '"x"'}])])
        removed = service.delete_record(
            self.editor, self.zone, self.ref("a.sub.example.com.", "A", "192.0.2.2"))
        Zone.objects.create(name="sub.example.com.")
        for result in (added, imported):
            request = ChangeRequest.objects.get(pk=result["change_request_id"])
            with self.assertRaises(ValidationFailed):
                service.approve_change(self.approver, request)
            request.refresh_from_db()
            self.assertEqual(request.state, "pending")
        self.assertEqual(self.pdns.patches, [])
        # Cleaning up below the child is not adding to it.
        service.approve_change(
            self.approver, ChangeRequest.objects.get(pk=removed["change_request_id"]))
        self.assertEqual(self.pdns.contents("a.sub.example.com.", "A"), ["192.0.2.1"])

    def test_a_delegation_may_bring_its_glue(self):
        operations = [
            service._rrset_op("sub.example.com.", "NS", 60, [{"content": "ns.sub.example.com."}]),
            service._rrset_op("ns.sub.example.com.", "A", 60, [{"content": "192.0.2.3"}])]
        result = self.bring_in(operations)
        Zone.objects.create(name="sub.example.com.")
        service.approve_change(
            self.approver, ChangeRequest.objects.get(pk=result["change_request_id"]))
        self.assertEqual(self.pdns.contents("ns.sub.example.com.", "A"), ["192.0.2.3"])


class ApprovedWithdrawalTests(FailureCase):
    def test_a_plan_that_has_started_is_not_made_permanent(self):
        result = self.add("host", "A", "192.0.2.5", active_from=self.at, valid_for="2h")
        Zone.objects.filter(pk=self.zone.pk).update(approval_required=True)
        self.zone.refresh_from_db()
        asked = schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.run_minutes(1)
        request = ChangeRequest.objects.get(pk=asked["change_request_id"])
        with self.assertRaises(ScheduleError):
            service.approve_change(self.approver, request)
        self.run_minutes(1, start=120)
        self.assertEqual(self.answers(HOST), {})


class RefusalTests(FailureCase):
    rrsets = (rrset(WWW, "CNAME", OLD), rrset("old.example.com.", "A", "192.0.2.7"))

    def test_a_refused_record_fails_alone_and_at_once(self):
        self.refuse('"bad"')
        bad = self.add("bad", "TXT", "bad", active_from=self.at)
        sibling = self.add("bad", "A", "192.0.2.8", active_from=self.at)
        good = self.add("host", "A", "192.0.2.5", active_from=self.at)
        ends = self.expire("old.example.com.", "A", "192.0.2.7", expires_at=self.at)
        self.replace(WWW, "CNAME", OLD, "CNAME", NEW, active_from=self.at)
        self.pdns.patches.clear()
        self.run_minutes(1)
        self.assertEqual([self.row(r).state for r in (bad, sibling, good, ends)],
                         ["failed", "done", "done", "expired"])
        self.assertIn("refused", self.row(bad).last_error)
        self.assertEqual(self.answers(), {"CNAME": [NEW]})
        # The swap stayed one write, although the names were written apart.
        self.assertEqual([len(ops) for ops in self.pdns.patches if ops[0]["name"] == WWW], [1])
        self.assertEqual(self.failures().count(), 1)

    def test_a_refused_replacement_leaves_the_old_record_and_its_ttl(self):
        self.refuse("192.0.2.5")
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at)
        self.run_at(self.at - timedelta(minutes=5))
        self.assertLess(self.pdns.find(WWW, "CNAME")["ttl"], 3600)
        self.run_minutes(3)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})
        self.assertEqual(self.pdns.find(WWW, "CNAME")["ttl"], 3600)
        self.assertEqual(set(RecordSchedule.objects.values_list("rtype", "state")),
                         {("A", "failed"), ("CNAME", "cancelled")})
        self.assertIn("stays", self.failures().get().detail)

    def test_the_old_record_gets_its_earlier_end_back(self):
        end = self.at + timedelta(hours=3)
        old = self.expire(WWW, "CNAME", OLD, expires_at=end)
        self.refuse("192.0.2.5")
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at)
        self.assertEqual(self.row(old).expires_at, self.at)
        self.run_minutes(1)
        self.assertEqual((self.row(old).state, self.row(old).expires_at), ("active", end))
        self.assertEqual(self.answers(), {"CNAME": [OLD]})
        self.run_at(end)
        self.assertEqual(self.answers(), {})

    def test_a_replacement_in_conflict_does_not_empty_its_predecessors_name(self):
        result = self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at)
        RecordSchedule.objects.filter(rtype="A").update(name=HOST)
        self.pdns.rrsets.append(rrset(HOST, "CNAME", NEW))
        self.run_minutes(2)
        self.assertEqual(self.row(result).state, "failed")
        self.assertEqual(self.answers(), {"CNAME": [OLD]})
        self.assertFalse([op for ops in self.pdns.patches for op in ops
                          if op["changetype"] == "DELETE"])

    def test_one_of_two_replacements_is_enough(self):
        self.refuse("192.0.2.5")
        for address in ("192.0.2.5", "192.0.2.6"):
            self.replace(WWW, "CNAME", OLD, "A", address, active_from=self.at)
        self.run_minutes(1)
        self.assertEqual(self.answers(), {"A": ["192.0.2.6"]})

    def test_if_both_replacements_fail_the_old_record_stays(self):
        self.refuse("192.0.2.5", "192.0.2.6")
        for address in ("192.0.2.5", "192.0.2.6"):
            self.replace(WWW, "CNAME", OLD, "A", address, active_from=self.at)
        self.run_minutes(3)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})

    def test_a_replacement_withdrawn_on_purpose_leaves_the_end(self):
        result = self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at)
        schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.run_minutes(1)
        self.assertEqual(self.answers(), {})

    def test_a_replacement_planned_again_leaves_the_old_record_if_it_fails(self):
        self.refuse("192.0.2.5")
        first = self.replace(WWW, "CNAME", OLD, "A", "192.0.2.4", active_from=self.at)
        schedule.cancel(self.editor, self.zone, first["schedule_id"])
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.5", active_from=self.at)
        self.run_minutes(2)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})

    def test_a_replacement_planned_again_for_later_leaves_no_gap(self):
        first = self.replace(WWW, "CNAME", OLD, "A", "192.0.2.4", active_from=self.at)
        schedule.cancel(self.editor, self.zone, first["schedule_id"])
        later = self.at + timedelta(hours=2)
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.6", active_from=later)
        self.run_minutes(1)
        self.assertEqual(self.answers(), {"CNAME": [OLD]})
        self.run_at(later)
        self.assertEqual(self.answers(), {"A": ["192.0.2.6"]})

    def test_what_powerdns_would_refuse_is_refused_when_planning(self):
        for name in ("a b", "a..b", "x" * 64, "a*", "a.*.b", "y." * 130 + "z", "a\0b"):
            for window in ({}, {"active_from": self.tomorrow}):
                with self.subTest(name=name[:9], window=window), \
                        self.assertRaises(ValidationFailed):
                    self.add(name, "A", "192.0.2.1", **window)
        for rtype, content in (("AAAA", "2001:db8::1%eth0"), ("A6", "x"),
                               ("WKS", "192.0.2.1 tcp smtp")):
            with self.subTest(rtype), self.assertRaises(ValidationFailed):
                self.add("n", rtype, content, active_from=self.tomorrow)
        self.assertFalse(RecordSchedule.objects.exists())
        self.assertEqual(self.pdns.patches, [])

    def test_unicode_names_are_written_as_the_dns_carries_them(self):
        self.add("bücher", "A", "192.0.2.1")
        self.add("*.bücher", "A", "192.0.2.1", active_from=self.at)
        self.run_minutes(1)
        for name in ("xn--bcher-kva.example.com.", "*.xn--bcher-kva.example.com."):
            self.assertEqual(self.pdns.contents(name, "A"), ["192.0.2.1"])


class CalendarTests(FailureCase):
    rrsets = (rrset(WWW, "A", "192.0.2.1"),)

    def test_a_date_beyond_the_calendar_does_not_break_the_zone_page(self):
        never = "9999-12-31T23:59:59Z"
        for window in ({"expires_at": never}, {"active_from": never},
                       {"active_from": self.tomorrow, "expires_at": never}):
            with self.subTest(window), self.assertRaises(ScheduleError):
                self.add("n", "A", "192.0.2.1", **window)
        with self.assertRaises(ScheduleError):
            self.expire(WWW, "A", "192.0.2.1", expires_at=never)
        self.assertFalse(RecordSchedule.objects.exists())
        self.client.force_login(self.editor)
        page = self.client.get(reverse("ui:zone_detail", args=[self.zone.pk]))
        self.assertEqual(page.status_code, 200)


class ApprovalDriftTests(FailureCase):
    zone_fields = {"approval_required": True}
    rrsets = (rrset(WWW, "A", "192.0.2.1"),)
    soa = "ns1.example.net. h.example.com. {} {} 3600 604800 3600"

    def approve(self, result):
        return service.approve_change(
            self.approver, ChangeRequest.objects.get(pk=result["change_request_id"]))

    def test_a_new_serial_is_no_drift_and_is_not_undone(self):
        apex = "example.com."
        for asked, now, written in ((5, 8, 8), (20, 8, 20), (6, 8, 8), (3, 5, 3)):
            with self.subTest(asked=asked, now=now):
                self.pdns.rrsets = [rrset(apex, "SOA", self.soa.format(5, 10800))]
                result = service.update_record(
                    self.admin, self.zone, self.ref(apex, "SOA", self.soa.format(5, 10800)),
                    content=self.soa.format(asked, 7200))
                self.pdns.rrsets = [rrset(apex, "SOA", self.soa.format(now, 10800))]
                self.approve(result)
                self.assertEqual(self.pdns.contents(apex, "SOA"),
                                 [self.soa.format(written, 7200)])

    def test_another_change_of_the_soa_is_drift(self):
        apex = "example.com."
        self.pdns.rrsets = [rrset(apex, "SOA", self.soa.format(5, 10800))]
        result = service.update_record(
            self.admin, self.zone, self.ref(apex, "SOA", self.soa.format(5, 10800)),
            content=self.soa.format(5, 7200))
        self.pdns.rrsets = [rrset(apex, "SOA", self.soa.format(6, 900))]
        with self.assertRaises(Conflict):
            self.approve(result)

    def test_a_ttl_on_its_way_down_is_no_drift(self):
        self.approve(self.expire(WWW, "A", "192.0.2.1", expires_at=self.at))
        result = self.add("www", "A", "192.0.2.2")
        self.run_at(self.at - timedelta(minutes=10))
        lowered = self.pdns.find(WWW, "A")["ttl"]
        self.assertLess(lowered, 600)
        with mock.patch("django.utils.timezone.now",
                        return_value=self.at - timedelta(minutes=10)):
            self.approve(result)
        self.assertEqual(self.pdns.find(WWW, "A")["ttl"], lowered)
        self.run_at(self.at)
        self.assertEqual(self.answers(), {"A": ["192.0.2.2"]})
        self.assertEqual(self.pdns.find(WWW, "A")["ttl"], 3600)

    def test_a_ttl_somebody_chose_is_drift(self):
        self.approve(self.expire(WWW, "A", "192.0.2.1", expires_at=self.tomorrow))
        result = self.add("www", "A", "192.0.2.2")
        self.pdns.find(WWW, "A")["ttl"] = 300
        RecordSchedule.objects.update(base_ttl=300)
        with self.assertRaises(Conflict):
            self.approve(result)

    def test_why_a_write_failed_is_not_told_with_internal_names(self):
        result = self.add("n", "A", "192.0.2.1")
        with mock.patch.object(self.pdns, "patch_rrsets",
                               side_effect=BackendError("http://pdns.internal:8081 refused")), \
                self.assertRaises(BackendError):
            self.approve(result)
        self.assertIn("reference", ChangeRequest.objects.get().error)
        for text in (ChangeRequest.objects.get().error,
                     *AuditEntry.objects.values_list("detail", flat=True)):
            self.assertNotIn("internal:", text)


class AcmeSplitTests(FailureCase):
    zone_fields = {"approval_required": True, "acme_without_approval": True,
                   "lua_records_enabled": True}
    name = "_acme-challenge.example.com."
    split_txt = split_horizon.compose("TXT", [Rule(["10.0.0.0/8"], ["int"]),
                                              Rule(EVERYBODY, ["pub", "two"])])

    def test_the_exception_ends_where_the_name_is_a_split_one(self):
        self.pdns.rrsets.append(rrset(self.name, "LUA", self.split_txt))
        for result in (
            self.add("_acme-challenge", "TXT", "x", user=self.admin, active_from=self.at),
            schedule.set_expiry(self.admin, self.zone, self.ref(self.name, "TXT", '"pub"'),
                                {"expires_at": self.at}),
        ):
            self.assertFalse(result["applied"])
            self.assertIn("change_request_id", result)
        self.assertFalse(RecordSchedule.objects.exists())

    def test_it_is_checked_again_when_the_record_starts(self):
        result = self.add("_acme-challenge", "TXT", "x", user=self.admin, active_from=self.at)
        self.assertTrue(result["scheduled"])
        self.pdns.rrsets.append(rrset(self.name, "LUA", self.split_txt))
        self.run_minutes(1)
        self.assertEqual(self.row(result).state, "failed")
        self.assertEqual(self.pdns.contents(self.name, "LUA"), [self.split_txt])


class CommentTests(FailureCase):
    rrsets = (rrset(WWW, "A", "192.0.2.1", comment="note"),)

    def comment(self, name=WWW, rtype="A"):
        return [c["content"] for c in self.pdns.find(name, rtype)["comments"]]

    def test_none_keeps_and_empty_clears(self):
        ref = self.ref(WWW, "A", "192.0.2.1")
        service.update_record(self.editor, self.zone, ref, content="192.0.2.1", ttl=60)
        self.assertEqual(self.comment(), ["note"])
        service.add_record(self.editor, self.zone, name="www", rtype="A", content="192.0.2.2",
                           comment="")
        self.assertEqual(self.comment(), ["note"])
        service.update_record(self.editor, self.zone, ref, content="192.0.2.1", comment="")
        self.assertEqual(self.comment(), [])

    def test_a_replaced_set_can_lose_its_comment(self):
        service.set_rrset(self.editor, self.zone, name="www", rtype="A", contents=["192.0.2.3"])
        self.assertEqual(self.comment(), ["note"])
        service.set_rrset(self.editor, self.zone, name="www", rtype="A", contents=["192.0.2.3"],
                          comment="")
        self.assertEqual(self.comment(), [])

    def test_two_records_of_a_new_set_that_start_together(self):
        for address, comment in (("192.0.2.1", "first"), ("192.0.2.2", None)):
            service.add_record(self.editor, self.zone, name="host", rtype="A", content=address,
                               comment=comment, window={"active_from": self.at})
        self.run_minutes(1)
        self.assertEqual(self.comment(HOST), ["first"])

    def test_text_the_database_cannot_store_is_refused_before_the_write(self):
        for text in ("a\0b", "a\ud800b"):
            for change in ({"comment": text}, {"content": text}, {"name": text}):
                for window in ({}, {"active_from": self.at}):
                    given = {"name": "n", "content": "x", "window": window} | change
                    with self.subTest(change=change, window=window), \
                            self.assertRaises(ValidationFailed):
                        service.add_record(self.editor, self.zone, rtype="TXT", **given)
            with self.subTest("ptr"), self.assertRaises(ValidationFailed):
                ptr.set_ptr(self.admin, text, "a.example.com")
        self.assertEqual(self.pdns.patches, [])


class NeighbourOfScriptTests(FailureCase):
    script = "A \"ifportup(443, {'192.0.2.10'})\""
    rrsets = (rrset(WWW, "LUA", script), rrset(HOST, "A", "192.0.2.1"))

    def test_no_plain_record_joins_a_handwritten_one_of_its_type(self):
        for way in (
            lambda: self.add("www", "A", "192.0.2.1"),
            lambda: self.add("www", "A", "192.0.2.1", active_from=self.at),
            lambda: service.set_rrset(self.editor, self.zone, name="www", rtype="A",
                                      contents=["192.0.2.1"]),
            lambda: service.update_record(self.editor, self.zone,
                                          self.ref(HOST, "A", "192.0.2.1"), name="www",
                                          content="192.0.2.1"),
        ):
            with self.assertRaises(Conflict):
                way()
        self.assertEqual(self.pdns.patches, [])
        self.add("www", "TXT", "other types are fine")


class PtrOrderTests(FailureCase):
    def test_a_refused_ptr_leaves_no_forward_record(self):
        reverse_zone = Zone.objects.create(name="2.0.192.in-addr.arpa.", is_reverse=True)
        service.add_record(self.admin, reverse_zone, name="5", rtype="PTR", content=HOST,
                           window={"active_from": timezone.now() + timedelta(days=1)})
        with self.assertRaises(ScheduleError):
            ptr.set_ptr(self.admin, "192.0.2.5", HOST)
        self.assertEqual(self.answers(HOST), {})

    def told(self, way):
        try:
            return way()
        except (NotFound, PermissionDenied, ValidationFailed) as exc:
            return type(exc), str(exc)

    def test_a_hidden_zone_looks_like_one_that_is_not_here(self):
        ways = {
            "set": lambda: ptr.set_ptr(self.editor, "192.0.2.5", HOST),
            "delete": lambda: ptr.delete_ptr(self.editor, "192.0.2.5"),
        }
        without = {way: self.told(call) for way, call in ways.items()}
        hidden = Zone.objects.create(name="2.0.192.in-addr.arpa.", is_reverse=True)
        self.assertEqual({way: self.told(call) for way, call in ways.items()}, without)
        ZoneAssignment.objects.create(zone=hidden, user=self.editor, level=AccessLevel.READ)
        for way in ways.values():
            self.assertEqual(self.told(way)[0], PermissionDenied)

    def test_a_hidden_forward_zone_looks_like_one_hosted_elsewhere(self):
        reverse_zone = Zone.objects.create(name="2.0.192.in-addr.arpa.", is_reverse=True)
        ZoneAssignment.objects.create(zone=reverse_zone, user=self.editor, level=AccessLevel.EDIT)
        with mock.patch("apps.records.ptr.resolve_forward", return_value=False):
            for force in (False, True):
                def way(force=force):
                    self.pdns.rrsets = []
                    return self.told(lambda: ptr.set_ptr(
                        self.editor, "192.0.2.5", "a.example.org", force=force))
                without = way()
                hidden = Zone.objects.create(name="example.org.")
                with self.subTest(force=force):
                    self.assertEqual(way(), without)
                hidden.delete()

    def test_an_address_with_a_zone_index_is_refused(self):
        with self.assertRaises(ValidationFailed):
            ptr.set_ptr(self.admin, "2001:db8::1%eth0", HOST)


class NetworkTests(FailureCase):
    def test_a_network_carries_no_code_into_the_expression(self):
        with self.assertRaises(ValidationFailed):
            split_horizon.compose("A", [Rule(["fe80::%'..os.date()..'/64"], ["10.0.0.1"]),
                                        Rule(EVERYBODY, ["192.0.2.1"])])


class TtlTests(FailureCase):
    """A set gets back the TTL it is meant to have, however its last window leaves it."""

    rrsets = (rrset(WWW, "A", "192.0.2.1", "192.0.2.2"),)

    def setUp(self):
        super().setUp()
        self.clock = self.now
        patcher = mock.patch("django.utils.timezone.now", side_effect=lambda: self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)

    def go(self, when):
        """Let the scheduler run every minute until then."""
        while self.clock < when:
            self.clock = min(self.clock + timedelta(minutes=1), when)
            self.run_at(self.clock)

    def ttl(self, name=WWW, rtype="A"):
        return self.pdns.find(name, rtype)["ttl"]

    def lower(self):
        result = self.expire(WWW, "A", "192.0.2.1", expires_at=self.at)
        self.go(self.at - timedelta(minutes=3))
        self.assertLess(self.ttl(), 200)
        return result

    def lost(self):
        return mock.patch.object(self.pdns, "patch_rrsets",
                                 side_effect=OutageTests._lost(self.pdns.patch_rrsets))

    def test_the_expiring_record_is_deleted_or_moved_by_hand(self):
        ref = self.ref(WWW, "A", "192.0.2.1")
        for way in (
            lambda: service.delete_record(self.editor, self.zone, ref),
            lambda: service.update_record(self.editor, self.zone, ref, name="host",
                                          content="192.0.2.1"),
            lambda: service.set_rrset(self.editor, self.zone, name="www", rtype="A",
                                      contents=["192.0.2.2"]),
        ):
            with self.subTest():
                self.clock = self.now
                self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1", "192.0.2.2")]
                RecordSchedule.objects.all().delete()
                self.lower()
                way()
                self.assertEqual(self.ttl(), 3600)

    def test_a_neighbour_that_moves_takes_the_meant_ttl_along(self):
        for ttl in (None, 3600):
            with self.subTest(ttl=ttl):
                self.clock = self.now
                self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1", "192.0.2.2")]
                RecordSchedule.objects.all().delete()
                self.lower()
                service.update_record(self.editor, self.zone, self.ref(WWW, "A", "192.0.2.2"),
                                      name="host", content="192.0.2.2", ttl=ttl)
                self.assertEqual(self.ttl(HOST), 3600)
                self.assertLess(self.ttl(), 200)

    def test_an_expiring_record_that_vanished_still_leaves_the_ttl(self):
        self.lower()
        self.pdns.find(WWW, "A")["records"].pop(0)
        self.go(self.at)
        self.assertEqual(self.ttl(), 3600)

    def test_a_record_stays_and_another_starts_in_its_set(self):
        self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.5", active_from=self.at,
                     valid_for="10m")
        later = self.at + timedelta(minutes=10)
        self.add("www", "A", "192.0.2.6", active_from=later, valid_for="1h")
        self.go(self.at - timedelta(minutes=1))
        self.clock = later + timedelta(minutes=2)  # nothing ran in between
        self.go(later + timedelta(hours=2))
        self.assertEqual(self.answers(), {"A": ["192.0.2.1", "192.0.2.2"]})
        self.assertEqual(self.ttl(), 3600)

    def test_an_expiring_record_moves_into_another_set(self):
        for ttl in (300, 7200):
            with self.subTest(ttl=ttl):
                self.clock = self.now
                self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1", "192.0.2.2"),
                                    rrset(HOST, "A", "192.0.2.9", ttl=ttl)]
                RecordSchedule.objects.all().delete()
                self.lower()
                service.update_record(self.editor, self.zone, self.ref(WWW, "A", "192.0.2.1"),
                                      name="host", content="192.0.2.1")
                self.assertLess(self.ttl(HOST), 200)
                self.go(self.at)
                self.assertEqual(self.answers(HOST), {"A": ["192.0.2.9"]})
                self.assertEqual((self.ttl(HOST), self.ttl()), (ttl, 3600))

    def test_an_expiry_is_not_withdrawn_during_an_outage(self):
        result = self.lower()
        with mock.patch.object(self.pdns, "get_zone", side_effect=BackendError("down")), \
                self.assertRaises(BackendError):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])
        with self.lost(), self.assertRaises(BackendError):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.assertEqual(self.row(result).state, "active")
        # The TTL was raised, but the record still ends.
        self.assertEqual(self.ttl(), 3600)
        self.run_at(self.clock)
        self.assertLess(self.ttl(), 200)
        schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.go(self.at)
        self.assertEqual(self.answers(), {"A": ["192.0.2.1", "192.0.2.2"]})
        self.assertEqual(self.ttl(), 3600)

    def test_an_edit_without_an_answer_keeps_the_meant_ttl(self):
        self.refuse("new.example.net.")
        self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1")]
        self.replace(WWW, "A", "192.0.2.1", "CNAME", NEW, active_from=self.at)
        self.go(self.at - timedelta(minutes=3))
        with self.lost(), self.assertRaises(BackendError):
            self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.9")
        self.go(self.at)
        self.assertEqual((self.answers(), self.ttl()), ({"A": ["192.0.2.9"]}, 3600))

    def test_an_end_that_was_not_stored_does_not_lower_the_ttl(self):
        def edit():
            return self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.1", valid_for="10m")
        with self.lost(), self.assertRaises(BackendError):
            edit()
        self.assertEqual(self.ttl(), 3600)
        edit()
        self.assertLess(self.ttl(), 600)
        self.go(self.now + timedelta(minutes=10))
        self.assertEqual((self.answers(), self.ttl()), ({"A": ["192.0.2.2"]}, 3600))

    def test_a_write_that_arrived_unnoticed_does_not_set_the_ttl_of_the_next(self):
        end = self.at - timedelta(minutes=30)
        with self.lost(), self.assertRaises(BackendError):
            self.add("www", "A", "192.0.2.5", expires_at=end)
        self.assertLess(self.ttl(), 3600)
        self.add("www", "A", "192.0.2.6", expires_at=end)
        self.go(end)
        self.assertEqual((self.answers(), self.ttl()),
                         ({"A": ["192.0.2.1", "192.0.2.2"]}, 3600))

    def test_a_start_that_arrived_unnoticed_does_not_set_the_ttl_of_an_approved_plan(self):
        start = self.now + timedelta(minutes=5)
        self.add("www", "A", "192.0.2.5", active_from=start, valid_for="30m")
        Zone.objects.filter(pk=self.zone.pk).update(approval_required=True)
        self.zone.refresh_from_db()
        asked = self.replace(WWW, "A", "192.0.2.1", "TXT", "moved", active_from=self.at)
        self.clock = start
        with self.lost():
            self.run_at(start)
        self.assertLess(self.ttl(), 3600)
        service.approve_change(
            self.approver, ChangeRequest.objects.get(pk=asked["change_request_id"]))
        self.go(self.at)
        self.assertEqual((self.pdns.contents(WWW, "A"), self.ttl()), (["192.0.2.2"], 3600))

    def test_a_replaced_set_that_arrived_unnoticed_keeps_its_ttl(self):
        self.lower()
        with self.lost(), self.assertRaises(BackendError):
            service.set_rrset(self.editor, self.zone, name="www", rtype="A",
                              contents=["192.0.2.9"])
        self.run_at(self.clock)
        self.add("www", "TXT", "the row of 192.0.2.1 ends with this")
        self.go(self.at)
        self.assertEqual(self.ttl(), 3600)

    def test_a_start_that_arrived_unnoticed_raises_the_ttl(self):
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.at + timedelta(hours=2))
        self.add("www", "A", "192.0.2.5", ttl=7200, active_from=self.now + timedelta(minutes=5))
        self.clock += timedelta(minutes=5)
        with self.lost():
            self.run_at(self.clock)
        for minutes in (6, 90):
            self.clock = self.now + timedelta(minutes=minutes)
            self.run_at(self.clock)
        self.assertLess(self.ttl(), 5400)
        self.go(self.at + timedelta(hours=2))
        self.assertEqual(self.ttl(), 7200)

    def test_a_set_that_cannot_be_written_again_does_not_hold_up_another_name(self):
        self.pdns.rrsets.append(rrset(HOST, "TXT", '"odd"', '"b"'))
        self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.5", active_from=self.at)
        self.expire(HOST, "TXT", '"b"', expires_at=self.at + timedelta(minutes=10))
        self.refuse('"odd"')
        self.go(self.at + timedelta(minutes=1))
        self.assertEqual(self.answers(), {"A": ["192.0.2.2", "192.0.2.5"]})

    def test_an_approved_change_whose_writer_died_is_recognised(self):
        self.lower()
        Zone.objects.filter(pk=self.zone.pk).update(approval_required=True)
        self.zone.refresh_from_db()
        asked = service.delete_record(self.editor, self.zone, self.ref(WWW, "A", "192.0.2.1"))
        request = ChangeRequest.objects.get(pk=asked["change_request_id"])
        real = service.apply_operations

        def killed(*args, **kwargs):
            real(*args, **kwargs)
            raise KeyboardInterrupt
        with mock.patch("apps.records.service.apply_operations", side_effect=killed), \
                self.assertRaises(KeyboardInterrupt):
            service.approve_change(self.approver, request)
        self.clock += service.INTERRUPTED_AFTER + timedelta(seconds=1)
        service.settle_interrupted_changes()
        request.refresh_from_db()
        self.assertEqual((request.state, self.ttl()), ("applied", 3600))


    def approve(self, request):
        return service.approve_change(self.approver, request)

    def needs_approval(self, needed=True):
        Zone.objects.filter(pk=self.zone.pk).update(approval_required=needed)
        self.zone.refresh_from_db()

    def edit(self, content="192.0.2.2", **kwargs):
        return service.update_record(self.editor, self.zone, self.ref(WWW, "A", "192.0.2.2"),
                                     content=content, **kwargs)

    def test_another_ttl_is_served_at_once_if_the_end_allows_it(self):
        end = self.now + timedelta(days=30)
        self.expire(WWW, "A", "192.0.2.1", expires_at=end)
        self.edit(ttl=7200)
        self.assertEqual(self.ttl(), 7200)
        self.edit(ttl=300)
        self.assertEqual(self.ttl(), 300)
        service.set_rrset(self.editor, self.zone, name="www", rtype="A", ttl=7200,
                          contents=["192.0.2.1", "192.0.2.2"])
        self.assertEqual(self.ttl(), 7200)
        self.needs_approval()
        self.edit(ttl=3600)
        self.approve(ChangeRequest.objects.get())
        self.assertEqual(self.ttl(), 3600)
        self.clock = end
        self.run_at(end)
        self.assertEqual(self.ttl(), 3600)

    def test_a_ttl_asked_for_while_it_is_lowered_applies_afterwards(self):
        self.lower()
        self.edit(ttl=self.ttl())
        self.go(self.at)
        self.assertLess(self.ttl(), 200)

    def test_a_later_end_brings_the_ttl_back(self):
        self.lower()
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.now + timedelta(days=30))
        self.assertEqual(self.ttl(), 3600)

    def test_the_next_end_in_the_set_decides_once_the_first_is_over(self):
        self.lower()
        self.expire(WWW, "A", "192.0.2.2", expires_at=self.now + timedelta(days=30))
        self.assertLess(self.ttl(), 200)
        self.go(self.at)
        self.assertEqual((self.answers(), self.ttl()), ({"A": ["192.0.2.2"]}, 3600))
        writes = len(self.pdns.patches)
        self.go(self.at + timedelta(minutes=5))
        self.assertEqual(len(self.pdns.patches), writes)

    def test_withdrawing_one_end_leaves_the_other_to_decide(self):
        first = self.lower()
        self.expire(WWW, "A", "192.0.2.2", expires_at=self.now + timedelta(days=30))
        schedule.cancel(self.editor, self.zone, first["schedule_id"])
        self.assertEqual(self.ttl(), 3600)

    def test_an_approved_end_does_not_bring_back_the_ttl_of_the_request(self):
        self.needs_approval()
        end = self.now + timedelta(days=10)
        self.expire(WWW, "A", "192.0.2.1", expires_at=end)
        asked = ChangeRequest.objects.get()
        self.edit(ttl=300)
        self.approve(ChangeRequest.objects.exclude(pk=asked.pk).get())
        self.approve(asked)
        self.assertEqual(self.ttl(), 300)
        self.clock = end
        self.run_at(end)
        self.assertEqual((self.answers(), self.ttl()), ({"A": ["192.0.2.2"]}, 300))

    def test_the_schedule_tells_the_ttl_that_was_asked_for(self):
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.now + timedelta(days=10))
        self.edit(ttl=300)
        self.assertEqual(schedule.describe(schedule.list_schedules(self.zone)[0])["ttl"], 300)

    def test_a_planned_move_leaves_the_ttl_of_the_set_it_joins(self):
        for ttl in (None, 3600):  # not given, and sent back as it was listed
            with self.subTest(ttl=ttl):
                self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1", "192.0.2.2")]
                self.clock = self.now
                self.edit(name="host", ttl=ttl, window={"active_from": self.at})
                self.add("host", "A", "192.0.2.9", ttl=300)
                self.go(self.at)
                self.assertEqual((self.answers(HOST), self.ttl(HOST), self.ttl()),
                                 ({"A": ["192.0.2.9", "192.0.2.2"]}, 300, 3600))

    def test_a_planned_replacement_takes_over_the_ttl_of_its_start(self):
        for rtype, content in (("A", "192.0.2.5"), ("CNAME", NEW)):
            with self.subTest(rtype=rtype):
                self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1")]
                self.clock = self.now
                self.replace(WWW, "A", "192.0.2.1", rtype, content, active_from=self.at)
                self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.1", ttl=300)
                self.go(self.at)
                self.assertEqual((self.answers(), self.ttl(rtype=rtype)),
                                 ({rtype: [content]}, 300))

    def test_a_form_shows_the_ttl_that_was_asked_for(self):
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.at)
        self.go(self.at - timedelta(minutes=20))
        self.client.force_login(self.editor)
        url = reverse("ui:record_edit", args=[self.zone.pk, self.ref(WWW, "A", "192.0.2.2")])
        page = self.client.get(url)
        shown = page.context["form"]["ttl"].value()
        self.assertContains(page, f"lowered to {self.ttl()}")
        self.assertContains(self.client.get(reverse("ui:zone_detail", args=[self.zone.pk])),
                            f"(now {self.ttl()})")
        was = self.ttl()
        self.go(self.at - timedelta(minutes=5))
        self.assertLess(self.ttl(), was)
        self.client.post(url, {"type": "A", "name": "www", "ttl": shown, "comment": "",
                               "f_address": "192.0.2.3"})
        self.assertIn("192.0.2.3", self.answers()["A"])
        self.go(self.at)
        self.assertEqual((self.answers(), self.ttl()), ({"A": ["192.0.2.3"]}, 3600))

    def test_a_withdrawal_that_is_interrupted_leaves_no_long_ttl(self):
        result = self.lower()
        real = self.pdns.patch_rrsets

        def killed(*args):
            real(*args)
            raise KeyboardInterrupt
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=killed), \
                self.assertRaises(KeyboardInterrupt):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.assertEqual(self.ttl(), 3600)
        self.run_at(self.clock)
        self.assertLess(self.ttl(), 200)


class InterruptedApprovalTests(FailureCase):
    """The writer of an approved change dies; the scheduler and others go on."""

    rrsets = (rrset(WWW, "A", "192.0.2.1"),)

    def setUp(self):
        super().setUp()
        self.clock = self.now
        patcher = mock.patch("django.utils.timezone.now", side_effect=lambda: self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)

    go = TtlTests.go
    ttl = TtlTests.ttl
    needs_approval = TtlTests.needs_approval

    def interrupted(self, *, arrives=True):
        """Approve the only request, and die at the write."""
        request = ChangeRequest.objects.get(state="pending")
        real = self.pdns.patch_rrsets

        def killed(*args):
            if arrives:
                real(*args)
            raise KeyboardInterrupt
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=killed), \
                self.assertRaises(KeyboardInterrupt):
            service.approve_change(self.approver, request)
        return request

    def recovered(self, request):
        self.go(self.clock + service.INTERRUPTED_AFTER + timedelta(minutes=1))
        service.settle_interrupted_changes()
        request.refresh_from_db()
        return request.state

    def test_an_edited_record_keeps_its_end(self):
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.tomorrow)
        self.needs_approval()
        self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.2")
        self.assertEqual(self.recovered(self.interrupted()), "applied")
        self.assertEqual(self.answers(), {"A": ["192.0.2.2"]})
        self.clock = self.tomorrow
        self.run_at(self.clock)
        self.assertEqual(self.answers(), {})

    def test_an_end_that_was_withdrawn_or_moved_since_stays_so(self):
        later = self.tomorrow + timedelta(days=1)
        for change, end in (
            (lambda row: schedule.cancel(self.editor, self.zone, row.pk), None),
            (lambda row: self.expire(HOST, "A", "192.0.2.2", expires_at=later), later),
        ):
            with self.subTest(end=end):
                self.pdns.rrsets = []
                RecordSchedule.objects.all().delete()
                self.needs_approval()
                self.add("host", "A", "192.0.2.2", expires_at=self.tomorrow)
                request = self.interrupted()
                self.go(self.clock + timedelta(minutes=1))
                self.needs_approval(False)
                change(RecordSchedule.objects.get(state="active"))
                self.assertEqual(self.recovered(request), "applied")
                self.assertEqual(list(RecordSchedule.objects.filter(state="active")
                                      .values_list("expires_at", flat=True)), [end] if end else [])

    def test_a_ttl_that_came_down_since_is_no_failure(self):
        self.needs_approval()
        self.add("host", "A", "192.0.2.2", valid_for="20m")
        request = self.interrupted()
        written = self.ttl(HOST)
        self.assertEqual(self.recovered(request), "applied")
        self.assertLess(self.ttl(HOST), written)

    def test_an_end_for_a_record_that_was_there_is_not_forgotten(self):
        self.needs_approval()
        self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.1", ttl=300, expires_at=self.tomorrow)
        self.assertEqual(self.recovered(self.interrupted()), "applied")
        self.assertEqual(RecordSchedule.objects.get().expires_at, self.tomorrow)

    def test_a_second_approval_does_not_write_the_lowered_ttl_of_the_first(self):
        result = self.expire(WWW, "A", "192.0.2.1", expires_at=self.at)
        self.needs_approval()
        self.go(self.at - timedelta(minutes=30))
        self.add("www", "A", "192.0.2.2")
        self.go(self.at - timedelta(minutes=10))
        request = self.interrupted(arrives=False)
        self.assertEqual(self.recovered(request), "pending")
        self.assertEqual(request.operations[0]["ttl"], 3600)
        self.needs_approval(False)
        schedule.cancel(self.editor, self.zone, result["schedule_id"])
        service.approve_change(self.approver, request)
        self.assertEqual((self.answers(), self.ttl()),
                         ({"A": ["192.0.2.1", "192.0.2.2"]}, 3600))


class SplitNeighbourTests(FailureCase):
    zone_fields = {"lua_records_enabled": True}
    rrsets = (rrset(WWW, "A", "192.0.2.1", "192.0.2.2"),)

    def limited(self, **window):
        return self.add("www", "A", "192.0.2.77", user=self.admin, **window)

    def public(self):
        return split_horizon.parse(self.pdns.contents(WWW, "LUA")[0])[1][-1].answers

    def test_split_answers_keep_the_addresses_they_took_over(self):
        for lost in (False, True):
            with self.subTest(lost=lost):
                self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1", "192.0.2.2")]
                RecordSchedule.objects.all().delete()
                self.split(public=("192.0.2.1", "192.0.2.2"), window={"active_from": self.at})
                self.replace(WWW, "A", "192.0.2.2", "TXT", "later", user=self.admin,
                             active_from=self.tomorrow)
                if lost:
                    real = self.pdns.patch_rrsets
                    with mock.patch.object(self.pdns, "patch_rrsets",
                                           side_effect=OutageTests._lost(real)):
                        self.run_minutes(1)
                self.run_minutes(3, start=1)
                self.assertEqual(self.public(), ["192.0.2.1", "192.0.2.2"])

    def test_answers_whose_write_got_no_answer_keep_their_ttl(self):
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.now + timedelta(days=10))
        real = self.pdns.patch_rrsets
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=OutageTests._lost(real)), \
                self.assertRaises(BackendError):
            self.split(public=("192.0.2.1", "192.0.2.2"), ttl=60)
        self.assertEqual(service.get_rrset(self.zone, WWW, "LUA")["ttl"], 60)
        self.run_minutes(2)
        self.assertEqual(self.pdns.find(WWW, "LUA")["ttl"], 60)
        # And another one asked for later is not overruled.
        self.split(public=("192.0.2.1", "192.0.2.2"), ttl=300)
        self.run_minutes(1, start=2)
        self.assertEqual((self.pdns.find(WWW, "LUA")["ttl"],
                          service.get_rrset(self.zone, WWW, "LUA")["ttl"]), (300, 300))

    def test_plain_records_keep_their_ttl_if_the_answers_never_arrive(self):
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.now + timedelta(minutes=10))
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=BackendError("down")), \
                self.assertRaises(BackendError):
            self.split(public=("192.0.2.1", "192.0.2.2"), ttl=60)
        self.run_at(self.at)
        self.assertEqual((self.answers(), self.pdns.find(WWW, "A")["ttl"]),
                         ({"A": ["192.0.2.2"]}, 3600))

    def test_an_interrupted_approval_of_answers_over_plain_records(self):
        self.expire(WWW, "A", "192.0.2.1", expires_at=self.now + timedelta(days=10))
        Zone.objects.filter(pk=self.zone.pk).update(approval_required=True)
        self.zone.refresh_from_db()
        self.split(public=("192.0.2.1", "192.0.2.2"), ttl=60)
        request = InterruptedApprovalTests.interrupted(self)
        when = self.now + service.INTERRUPTED_AFTER + timedelta(minutes=1)
        self.run_at(when)
        with mock.patch("django.utils.timezone.now", return_value=when):
            service.settle_interrupted_changes()
        request.refresh_from_db()
        self.assertEqual((request.state, self.pdns.find(WWW, "LUA")["ttl"]), ("applied", 60))

    def test_a_limited_record_does_not_join_answers_that_end_before_it(self):
        self.pdns.rrsets = []
        self.split(window={"expires_at": self.at})
        with self.assertRaises(ScheduleError):
            self.limited(expires_at=self.tomorrow)
        schedule.cancel(self.admin, self.zone, RecordSchedule.objects.get().pk)
        self.split(internal="10.1.1.2", replaces="www", replaces_type="A",
                   window={"active_from": self.at})
        with self.assertRaises(ScheduleError):
            self.limited(expires_at=self.tomorrow)
        # Gone before the answers change, it is in nobody's way.
        self.assertTrue(self.limited(expires_at=self.at - timedelta(minutes=5))["applied"])

    def test_a_planned_record_joins_answers_that_are_replaced_after_it(self):
        self.pdns.rrsets = []
        self.split()
        result = self.limited(active_from=self.at, valid_for="1h")
        self.split(internal="10.1.1.2", replaces="www", replaces_type="A",
                   window={"active_from": self.at + timedelta(hours=4)})
        self.run_minutes(1)
        self.assertEqual(self.row(result).state, "active")
        self.assertIn("192.0.2.77", self.public())
        self.run_minutes(1, start=60)
        self.assertEqual(self.public(), ["192.0.2.9"])

    def test_renamed_answers_take_the_meant_ttl_along(self):
        for ttl in (None, 600):  # not given, and sent back as it was listed
            with self.subTest(ttl=ttl):
                self.pdns.rrsets = []
                RecordSchedule.objects.all().delete()
                self.split(ttl=600, window={"expires_at": self.now + timedelta(minutes=4)})
                self.assertLess(self.pdns.find(WWW, "LUA")["ttl"], 600)
                listed = split_horizon.get_split_record(self.zone, "www", "A")
                self.assertEqual(listed["ttl"], 600)
                self.split(name="host", ttl=ttl, replaces="www", replaces_type="A")
                schedule.cancel(self.admin, self.zone,
                                RecordSchedule.objects.get(state="active").pk)
                self.assertEqual(self.pdns.find(HOST, "LUA")["ttl"], 600)

    def test_the_only_public_answer_is_swapped_in_one_step(self):
        self.pdns.rrsets = [rrset(WWW, "A", "192.0.2.1")]
        self.replace(WWW, "A", "192.0.2.1", "A", "192.0.2.4", user=self.admin,
                     active_from=self.at)
        self.split(public=("192.0.2.1",))
        self.run_minutes(1)
        self.assertEqual(self.public(), ["192.0.2.4"])
        self.assertFalse(self.failures().exists())
