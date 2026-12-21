"""Time-limited records end to end: services, schedules, scheduler, approval.

What is under test is what the zone holds after each step, and that a swap
happens in one PATCH.
"""

import json
from datetime import timedelta
from unittest import mock

from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import ApiToken, User
from apps.core.exceptions import BackendError, Conflict, NotFound, PermissionDenied
from apps.core.models import AuditEntry
from apps.records import schedule, service, split_horizon
from apps.records.models import RecordSchedule
from apps.records.schedule_rules import ScheduleError
from apps.records.split_horizon import Rule
from apps.zones import importer
from apps.zones.models import AccessLevel, ChangeRequest, Zone, ZoneAssignment

from .test_service import Stubbed, rrset

EVERYBODY = list(split_horizon.DEFAULT_NETWORKS)
APEX = "example.com."
WWW = "www.example.com."
MX = "mx.example.com."
OLD, NEW = "old.example.net.", "new.example.net."


class ScheduleCase(Stubbed, TestCase):
    rrsets = ()

    def setUp(self):
        super().setUp()
        self.pdns.rrsets += [dict(r) for r in self.rrsets]
        # No broker in tests: queueing the exact second has its own test.
        patcher = mock.patch("apps.records.schedule._queue_upcoming", return_value=0)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = timezone.now()
        self.tomorrow = self.now + timedelta(days=1)

    def run_at(self, when):
        with self.captureOnCommitCallbacks(execute=True):
            return schedule.run_due(now=when)

    def add(self, name, rtype, content, *, user=None, ttl=None, **window):
        return service.add_record(user or self.editor, self.zone, name=name, rtype=rtype,
                                  content=content, ttl=ttl, window=window)

    def replace(self, name, rtype, content, new_type, new_content, *, user=None, ttl=None,
                **window):
        return service.update_record(
            user or self.editor, self.zone, self.ref(name, rtype, content), rtype=new_type,
            content=new_content, ttl=ttl, window=window)

    def expire(self, name, rtype, content, *, user=None, **window):
        return schedule.set_expiry(user or self.editor, self.zone, self.ref(name, rtype, content),
                                   window)

    def split(self, name="www", internal="10.1.1.1", public=("192.0.2.9",), **kwargs):
        return split_horizon.save(
            self.admin, self.zone, name=name, query_type="A",
            rules=[Rule(["10.0.0.0/8"], [internal]), Rule(EVERYBODY, list(public))], **kwargs)

    def row(self, result):
        return RecordSchedule.objects.get(pk=result["schedule_id"])

    def events(self):
        return list(AuditEntry.objects.filter(object_type="record_schedule").order_by("pk")
                    .values_list("action", flat=True))


class FutureRecordTests(ScheduleCase):
    def test_a_future_record_waits_then_activates(self):
        start = self.now + timedelta(hours=1)
        result = self.add("new", "A", "192.0.2.10", active_from=start)

        self.assertTrue(result["scheduled"])
        self.assertEqual(self.pdns.contents("new.example.com.", "A"), [])
        self.assertEqual(self.events(), ["record_schedule"])

        self.run_at(start - timedelta(seconds=1))
        self.assertEqual(self.pdns.contents("new.example.com.", "A"), [])

        self.run_at(start)
        self.assertEqual(self.pdns.contents("new.example.com.", "A"), ["192.0.2.10"])
        self.assertEqual(self.events()[-1], "record_activate")
        self.assertEqual(self.row(result).state, "done")

    def test_valid_for_expires_and_lowers_the_ttl(self):
        result = self.add("_acme", "TXT", "token", ttl=86400, valid_for=10)
        rr = self.pdns.find("_acme.example.com.", "TXT")
        # Written right away, with a TTL that runs out before the end.
        self.assertLessEqual(rr["ttl"], 600)
        row = self.row(result)
        self.assertEqual(row.state, "active")
        self.assertAlmostEqual((row.expires_at - self.now).total_seconds(), 600, delta=5)
        self.assertIn("valid until", AuditEntry.objects.get(object_type="record").summary)

        self.run_at(row.expires_at)
        self.assertIsNone(self.pdns.find("_acme.example.com.", "TXT"))
        row.refresh_from_db()
        self.assertEqual(row.state, "expired")
        self.assertEqual(self.events()[-1], "record_expire")

    def test_what_the_scheduler_does_is_the_systems_doing(self):
        result = self.add("new", "A", "192.0.2.10", active_from=self.tomorrow)
        self.run_at(self.tomorrow)
        entry = AuditEntry.objects.get(action="record_activate")
        self.assertEqual((entry.actor_label, entry.source), ("system", "task"))
        self.assertEqual(entry.after["scheduled_by"], "editor")
        self.assertEqual(entry.object_id, str(result["schedule_id"]))

    def test_the_comment_comes_with_the_record(self):
        service.add_record(self.editor, self.zone, name="new", rtype="A", content="192.0.2.1",
                           comment="for the move", window={"active_from": self.tomorrow})
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.find("new.example.com.", "A")["comments"][0]["content"],
                         "for the move")

    def test_an_existing_record_only_gets_its_end(self):
        self.pdns.rrsets.append(rrset(WWW, "A", "192.0.2.1"))
        result = self.add("www", "A", "192.0.2.1", valid_for="7d")
        self.assertTrue(result["unchanged"])
        self.assertEqual(self.row(result).state, "active")
        self.assertEqual(self.pdns.contents(WWW, "A"), ["192.0.2.1"])

    def test_a_window_that_passed_unnoticed_is_not_written_any_more(self):
        result = self.add("new", "A", "192.0.2.1", active_from=self.tomorrow, valid_for="1h")
        self.run_at(self.tomorrow + timedelta(hours=2))
        self.assertEqual(self.pdns.contents("new.example.com.", "A"), [])
        self.assertEqual(self.row(result).state, "expired")
        self.assertEqual(self.events()[-1], "record_schedule_failed")

    def test_invalid_windows_change_nothing(self):
        for window in ({"valid_for": "ten"}, {"valid_for": 5, "expires_at": self.tomorrow},
                       {"expires_at": self.now - timedelta(days=1)}, {"active_from": "--5"}):
            with self.subTest(window), self.assertRaises(ScheduleError):
                self.add("new", "A", "192.0.2.1", **window)
        self.assertEqual(self.pdns.patches, [])
        self.assertFalse(RecordSchedule.objects.exists())

    def test_a_failed_write_leaves_no_window_behind(self):
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=BackendError("down")), \
                self.assertRaises(BackendError):
            self.add("new", "A", "192.0.2.1", valid_for=10)
        # It may have arrived all the same; that is settled by the scheduler.
        self.assertFalse(schedule.list_schedules(self.zone).exists())
        self.run_at(self.now + timedelta(minutes=6))
        self.assertFalse(RecordSchedule.objects.exists())

    def test_the_database_refuses_a_schedule_without_bounds(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            RecordSchedule.objects.create(zone=self.zone, name=WWW, rtype="A", ttl=60)


class SwapTests(ScheduleCase):
    rrsets = (rrset(WWW, "CNAME", OLD),)

    def swap_at_tomorrow(self, rtype, content):
        self.assertEqual(self.pdns.contents(WWW, "CNAME"), [OLD])
        self.run_at(self.tomorrow - timedelta(seconds=1))
        self.pdns.patches.clear()
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.contents(WWW, rtype), [content])
        # Old gone and new there in the same write: no NXDOMAIN in between.
        self.assertEqual(len(self.pdns.patches), 1)
        return self.pdns.patches[0]

    def test_replace_a_cname_by_an_a_record_in_one_patch(self):
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.20", active_from=self.tomorrow)
        patch = self.swap_at_tomorrow("A", "192.0.2.20")
        self.assertEqual(self.pdns.contents(WWW, "CNAME"), [])
        # PowerDNS works through the list in order.
        self.assertEqual([(op["changetype"], op["type"]) for op in patch],
                         [("DELETE", "CNAME"), ("REPLACE", "A")])
        self.assertIn("record_expire", self.events())
        self.assertIn("record_activate", self.events())

    def test_replace_a_cname_by_another(self):
        self.replace(WWW, "CNAME", OLD, "CNAME", NEW, active_from=self.tomorrow)
        self.swap_at_tomorrow("CNAME", NEW)

    def test_an_a_record_next_to_a_permanent_cname_is_refused(self):
        with self.assertRaises(ScheduleError) as caught:
            self.add("www", "A", "192.0.2.20", active_from=self.tomorrow)
        self.assertIn(OLD, str(caught.exception))
        self.assertTrue(str(caught.exception).endswith(
            "Let the existing record expire when the new one starts."))

    def test_the_same_swap_in_two_calls(self):
        self.expire(WWW, "CNAME", OLD, expires_at=self.tomorrow)
        self.add("www", "CNAME", NEW, active_from=self.tomorrow)
        self.swap_at_tomorrow("CNAME", NEW)

    def test_an_immediate_write_is_stopped_by_a_pending_window(self):
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.20", active_from=self.tomorrow)
        service.delete_record(self.editor, self.zone, self.ref(WWW, "CNAME", OLD))
        with self.assertRaises(ScheduleError):
            self.add("www", "CNAME", "other.example.net.")
        with self.assertRaises(ScheduleError):
            service.set_rrset(self.editor, self.zone, name="www", rtype="CNAME",
                              contents=["other.example.net."])
        # Until the A record starts, there is room.
        self.add("www", "CNAME", "other.example.net.", expires_at=self.tomorrow)

    def test_editing_the_record_that_is_about_to_be_replaced(self):
        self.replace(WWW, "CNAME", OLD, "A", "192.0.2.20", active_from=self.tomorrow)
        self.replace(WWW, "CNAME", OLD, "CNAME", "interim.example.net.")
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.contents(WWW, "CNAME"), [])
        self.assertEqual(self.pdns.contents(WWW, "A"), ["192.0.2.20"])

    def test_the_replacement_keeps_the_ttl_it_asked_for(self):
        self.pdns.rrsets.append(rrset(MX, "A", "192.0.2.1", ttl=86400))
        self.replace(MX, "A", "192.0.2.1", "A", "192.0.2.2", ttl=300, active_from=self.tomorrow)
        for hours in range(25):
            self.run_at(self.now + timedelta(hours=hours))
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.contents(MX, "A"), ["192.0.2.2"])
        self.assertEqual(self.pdns.find(MX, "A")["ttl"], 300)

    def test_without_a_ttl_the_replacement_gets_the_one_before_the_ramp(self):
        self.pdns.rrsets.append(rrset(MX, "A", "192.0.2.1", ttl=86400))
        self.expire(MX, "A", "192.0.2.1", expires_at=self.tomorrow + timedelta(days=1))
        self.run_at(self.tomorrow + timedelta(hours=20))
        self.assertLess(self.pdns.find(MX, "A")["ttl"], 86400)
        self.replace(MX, "A", "192.0.2.1", "A", "192.0.2.2", active_from=self.tomorrow)
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.find(MX, "A")["ttl"], 86400)


class TtlRampTests(ScheduleCase):
    rrsets = (rrset(MX, "A", "192.0.2.1", "192.0.2.2", ttl=86400),)

    def test_the_ttl_ramps_down_and_comes_back(self):
        end = self.now + timedelta(hours=3)
        self.expire(MX, "A", "192.0.2.1", expires_at=end)
        # Applied at once: the 24 h TTL would outlive the record.
        self.assertLessEqual(self.pdns.find(MX, "A")["ttl"], 3 * 3600)

        when = self.now
        while when < end:
            self.run_at(when)
            ttl = self.pdns.find(MX, "A")["ttl"]
            self.assertLessEqual((when + timedelta(seconds=ttl) - end).total_seconds(), 60)
            when += timedelta(minutes=1)
        self.assertLess(len(self.pdns.patches), 15)

        self.run_at(end)
        self.assertEqual(self.pdns.contents(MX, "A"), ["192.0.2.2"])
        self.assertEqual(self.pdns.find(MX, "A")["ttl"], 86400)

    def test_a_second_end_in_the_same_set_remembers_the_original_ttl(self):
        self.expire(MX, "A", "192.0.2.1", valid_for="1h")
        self.add("mx", "A", "192.0.2.3", valid_for="2h")
        self.run_at(self.now + timedelta(hours=1, minutes=1))
        self.run_at(self.now + timedelta(hours=2, minutes=1))
        self.assertEqual(self.pdns.contents(MX, "A"), ["192.0.2.2"])
        self.assertEqual(self.pdns.find(MX, "A")["ttl"], 86400)

    def test_a_manual_delete_cancels_the_end(self):
        result = self.expire(MX, "A", "192.0.2.1", valid_for="2h")
        service.delete_record(self.editor, self.zone, self.ref(MX, "A", "192.0.2.1"))
        self.assertEqual(self.row(result).state, "cancelled")

    def test_deleting_or_replacing_the_set_cancels_the_end(self):
        result = self.expire(MX, "A", "192.0.2.1", valid_for="2h")
        service.set_rrset(self.editor, self.zone, name="mx", rtype="A", contents=["192.0.2.2"])
        self.assertEqual(self.row(result).state, "cancelled")
        result = self.expire(MX, "A", "192.0.2.2", valid_for="2h")
        service.delete_rrset(self.editor, self.zone, name="mx", rtype="A")
        self.assertEqual(self.row(result).state, "cancelled")

    def test_a_manual_edit_moves_the_end(self):
        result = self.expire(MX, "A", "192.0.2.1", valid_for="2h")
        edited = self.replace(MX, "A", "192.0.2.1", "A", "192.0.2.9", ttl=300)
        row = self.row(result)
        self.assertEqual((row.state, row.content), ("active", "192.0.2.9"))
        self.assertEqual(edited["schedule_id"], row.pk)
        self.run_at(row.expires_at)
        self.assertEqual(self.pdns.contents(MX, "A"), ["192.0.2.2"])
        # The TTL somebody chose meanwhile, not the one from before.
        self.assertEqual(self.pdns.find(MX, "A")["ttl"], 300)

    def test_saving_the_ttl_that_was_listed_changes_nothing(self):
        result = self.expire(MX, "A", "192.0.2.1", valid_for="10")
        listed = service.list_records(self.zone, rtype="A")[0]
        served = self.pdns.find(MX, "A")["ttl"]
        self.assertLess(served, 600)
        self.assertEqual((listed["ttl"], listed["ttl_served"]), (86400, served))
        shown = listed["ttl"]
        self.replace(MX, "A", "192.0.2.1", "A", "192.0.2.9", ttl=shown)
        self.run_at(self.row(result).expires_at)
        self.assertEqual(self.pdns.find(MX, "A")["ttl"], 86400)

    def test_withdrawing_keeps_the_record_and_restores_the_ttl(self):
        result = self.expire(MX, "A", "192.0.2.1", valid_for="10")
        self.assertLess(self.pdns.find(MX, "A")["ttl"], 86400)
        schedule.cancel(self.editor, self.zone, result["schedule_id"])
        self.assertEqual(self.pdns.find(MX, "A")["ttl"], 86400)
        self.assertEqual(len(self.pdns.contents(MX, "A")), 2)
        self.assertEqual(self.events()[-1], "record_unschedule")
        with self.assertRaises(ScheduleError):
            schedule.cancel(self.editor, self.zone, result["schedule_id"])

    def test_withdrawing_a_plan_that_has_started_meanwhile_is_refused(self):
        """The page said "will not be created"; keeping it for good is the opposite."""
        result = self.add("new", "A", "192.0.2.10", active_from=self.tomorrow,
                          expires_at=self.tomorrow + timedelta(days=7))
        self.run_at(self.tomorrow)
        with self.assertRaises(ScheduleError):
            schedule.cancel(self.editor, self.zone, result["schedule_id"], seen="pending")
        self.assertIsNotNone(self.row(result).expires_at)
        self.assertEqual(self.row(result).state, "active")
        self.client.force_login(self.editor)
        url = reverse("ui:schedule_cancel", args=[self.zone.pk, result["schedule_id"]])
        self.client.post(url, {"state": "pending"})
        self.assertEqual(self.row(result).state, "active")
        self.client.post(url, {"state": "active"})
        self.assertEqual(self.row(result).state, "cancelled")

    def test_an_import_makes_no_end_and_is_not_stopped_by_a_window(self):
        self.add("later", "A", "192.0.2.7", active_from=self.tomorrow)
        patcher = mock.patch("apps.zones.importer.get_client", return_value=self.pdns)
        patcher.start()
        self.addCleanup(patcher.stop)
        record = importer.stage_import(
            self.admin, zone_name="example.com", content=(
                "$ORIGIN example.com.\n$TTL 300\n@ NS ns1.example.net.\n"
                "later CNAME x.example.net.\n"), replace_existing=False)
        importer.apply_import(self.admin, record)
        self.assertEqual(self.pdns.contents("later.example.com.", "CNAME"), ["x.example.net."])
        self.assertFalse(RecordSchedule.objects.filter(state="active").exists())


class SchedulerTests(ScheduleCase):
    def test_a_record_added_by_hand_fails_the_activation_cleanly(self):
        result = self.add("api", "A", "192.0.2.5", active_from=self.tomorrow)
        # Somebody put a CNAME there meanwhile, with pdnsutil.
        self.pdns.rrsets.append(rrset("api.example.com.", "CNAME", "elsewhere.example.net."))
        self.run_at(self.tomorrow)
        row = self.row(result)
        self.assertEqual(row.state, "failed")
        self.assertIn("CNAME", row.last_error)
        self.assertEqual(self.pdns.contents("api.example.com.", "A"), [])
        self.assertEqual(self.events()[-1], "record_schedule_failed")

    def test_nothing_is_given_up_while_powerdns_is_away(self):
        self.pdns.rrsets.append(rrset(WWW, "A", "192.0.2.1"))
        end = self.expire(WWW, "A", "192.0.2.1", expires_at=self.tomorrow)
        start = self.add("new", "A", "192.0.2.2", active_from=self.tomorrow)
        with mock.patch.object(self.pdns, "patch_rrsets",
                               side_effect=BackendError("http://pdns.internal: refused")):
            for _run in range(schedule.MAX_ATTEMPTS + 2):
                self.run_at(self.tomorrow)
        self.assertEqual(self.row(start).state, "pending")
        self.assertEqual(self.row(end).state, "active")
        self.assertNotIn("internal", self.row(end).last_error)
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.contents(WWW, "A"), [])
        self.assertEqual(self.pdns.contents("new.example.com.", "A"), ["192.0.2.2"])

    def test_a_zone_in_use_costs_no_attempt(self):
        result = self.add("new", "A", "192.0.2.2", active_from=self.tomorrow)
        with mock.patch("apps.records.service.zone_write_lock",
                        side_effect=service.ZoneBusy("busy")):
            self.run_at(self.tomorrow)
        self.assertEqual(self.row(result).attempts, 0)

    def test_one_broken_zone_does_not_stop_the_others(self):
        other = Zone.objects.create(name="example.org.")
        for zone in (self.zone, other):
            RecordSchedule.objects.create(
                zone=zone, name=f"new.{zone.name}", rtype="A", content="192.0.2.1", ttl=60,
                active_from=self.now)
        real = self.pdns.get_zone

        def get_zone(zone, **kwargs):
            if zone == APEX:
                raise BackendError("broken")
            return real(zone, **kwargs)
        with mock.patch.object(self.pdns, "get_zone", side_effect=get_zone):
            self.run_at(timezone.now())
        self.assertEqual(self.pdns.contents("new.example.org.", "A"), ["192.0.2.1"])

    def test_the_last_nameserver_stays(self):
        with self.assertRaises(ScheduleError):
            self.expire(APEX, "NS", "ns1.example.net.", user=self.admin, valid_for="1d")
        self.add("@", "NS", "ns2.example.net.", user=self.admin)
        result = self.expire(APEX, "NS", "ns1.example.net.", user=self.admin,
                             expires_at=self.tomorrow)
        # The other one is gone by then, removed behind our back.
        self.pdns.rrsets = [rrset(APEX, "NS", "ns1.example.net.")]
        for _run in range(3):
            self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.contents(APEX, "NS"), ["ns1.example.net."])
        self.assertEqual(self.row(result).state, "active")
        self.assertEqual(self.events().count("record_schedule_failed"), 1)
        self.pdns.rrsets = [rrset(APEX, "NS", "ns1.example.net.", "ns3.example.net.")]
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.contents(APEX, "NS"), ["ns3.example.net."])

    def test_boundaries_within_a_minute_are_queued_once_for_their_second(self):
        mock.patch.stopall()
        self.add_queue_patches()
        when = (timezone.now() + timedelta(seconds=30)).replace(microsecond=0)
        RecordSchedule.objects.create(zone=self.zone, name=WWW, rtype="A", content="192.0.2.1",
                                      ttl=60, active_from=when)
        with mock.patch("apps.records.tasks.apply_schedules_zone.apply_async") as queued:
            schedule.run_due()
            schedule.run_due()
        queued.assert_called_once_with((self.zone.pk,), eta=when + timedelta(seconds=1))

    def add_queue_patches(self):
        from django.core.cache import cache

        cache.clear()
        patcher = mock.patch("apps.records.service.get_client", return_value=self.pdns)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_periodic_task_is_seeded_once(self):
        from django_celery_beat.models import PeriodicTask

        call_command("seed_dnsmanager", verbosity=0)
        call_command("seed_dnsmanager", verbosity=0)
        task = PeriodicTask.objects.get(task="records.apply_schedules")
        self.assertEqual((task.interval.every, task.interval.period), (1, "minutes"))


class SplitTests(ScheduleCase):
    zone_fields = {"lua_records_enabled": True}

    def answers(self, name=WWW):
        return [split_horizon.parse(c)[1][-1].answers for c in self.pdns.contents(name, "LUA")]

    def test_split_answers_come_and_go(self):
        result = self.split(window={"active_from": self.tomorrow, "valid_for": "2h"})
        self.assertTrue(result["scheduled"])
        self.assertEqual(self.pdns.contents(WWW, "LUA"), [])
        self.run_at(self.tomorrow)
        self.assertEqual(self.answers(), [["192.0.2.9"]])
        self.run_at(self.tomorrow + timedelta(hours=2))
        self.assertIsNone(self.pdns.find(WWW, "LUA"))
        self.assertEqual(self.row(result).state, "expired")

    def test_split_answers_with_an_end_are_written_at_once(self):
        result = self.split(window={"valid_for": "2h"})
        self.assertEqual(self.answers(), [["192.0.2.9"]])
        self.assertEqual(self.row(result).kind, "split")
        split_horizon.delete(self.admin, self.zone, "www")
        self.assertEqual(self.row(result).state, "cancelled")

    def test_replacing_split_answers_at_a_set_time(self):
        self.split()
        with self.assertRaises(ScheduleError):  # without saying that it replaces them
            self.split(public=["192.0.2.10"], window={"active_from": self.tomorrow})
        self.split(public=["192.0.2.10"], replaces="www", replaces_type="A",
                   window={"active_from": self.tomorrow})
        # The ones in force can still be edited until then.
        self.split(public=["192.0.2.11"], replaces="www", replaces_type="A")
        self.pdns.patches.clear()
        self.run_at(self.tomorrow)
        self.assertEqual(self.answers(), [["192.0.2.10"]])
        self.assertEqual(len(self.pdns.patches), 1)

    def test_a_plain_record_at_a_split_name_is_part_of_its_public_answer(self):
        self.split()
        result = self.add("www", "A", "192.0.2.10", user=self.admin, valid_for="1h")
        self.assertEqual(self.answers(), [["192.0.2.9", "192.0.2.10"]])
        self.run_at(self.row(result).expires_at)
        self.assertEqual(self.answers(), [["192.0.2.9"]])
        with self.assertRaises(Conflict):  # nobody outside would get an answer
            self.add("www", "A", "192.0.2.9", user=self.admin, valid_for="1h")

    def test_the_lua_right_is_needed_also_if_the_name_became_split_later(self):
        result = self.add("www", "A", "192.0.2.10", active_from=self.tomorrow)
        self.split()
        self.run_at(self.tomorrow)
        self.assertEqual(self.row(result).state, "failed")
        self.assertEqual(self.answers(), [["192.0.2.9"]])

    def test_an_activation_needs_lua_to_be_allowed(self):
        result = self.split(window={"active_from": self.tomorrow})
        Zone.objects.update(lua_records_enabled=False)
        self.run_at(self.tomorrow)
        self.assertEqual(self.row(result).state, "failed")

    def test_a_window_is_found_through_the_lua_record_in_the_list(self):
        self.split()
        content = self.pdns.contents(WWW, "LUA")[0]
        result = self.expire(WWW, "LUA", content, user=self.admin, valid_for="1h")
        self.assertEqual(result["kind"], "split")
        listed = schedule.annotate(self.zone, split_horizon.list_split_records(self.zone))
        self.assertEqual(listed[0]["schedule_id"], result["schedule_id"])


class ApprovalTests(ScheduleCase):
    zone_fields = {"approval_required": True}
    rrsets = (rrset(WWW, "CNAME", OLD),)

    def approve(self, result, **kwargs):
        request = ChangeRequest.objects.get(pk=result["change_request_id"])
        with self.captureOnCommitCallbacks(execute=True):
            return service.approve_change(self.approver, request, **kwargs)

    def later(self, **delta):
        return mock.patch("django.utils.timezone.now", return_value=self.now + timedelta(**delta))

    def test_nothing_is_planned_before_approval(self):
        result = self.replace(WWW, "CNAME", OLD, "A", "192.0.2.20", active_from=self.tomorrow)
        self.assertFalse(result["applied"])
        self.assertFalse(RecordSchedule.objects.exists())
        request = ChangeRequest.objects.get()
        self.assertIn("from", request.schedule_text)
        self.assertIn("192.0.2.20", request.summary)

        self.assertEqual(self.approve(result).state, "applied")
        self.run_at(self.tomorrow)
        self.assertEqual(self.pdns.contents(WWW, "A"), ["192.0.2.20"])
        self.assertEqual(RecordSchedule.objects.get(rtype="A").created_by, self.editor)

    def test_a_start_that_has_passed_means_at_once(self):
        result = self.replace(WWW, "CNAME", OLD, "A", "192.0.2.20", active_from=self.tomorrow)
        with self.later(days=2):
            self.approve(result)
        self.assertEqual(self.pdns.contents(WWW, "A"), ["192.0.2.20"])
        self.assertEqual(len(self.pdns.patches), 1)

    def test_an_end_that_has_passed_rejects_the_request(self):
        result = self.add("new", "A", "192.0.2.1", expires_at=self.tomorrow)
        with self.later(days=2), self.assertRaises(ScheduleError):
            self.approve(result)
        request = ChangeRequest.objects.get()
        self.assertEqual(request.state, "rejected")
        self.assertIn("expires_at", request.error)
        self.assertEqual(self.pdns.patches, [])
        self.assertTrue(AuditEntry.objects.filter(action="reject").exists())

    def test_a_lifetime_counts_from_the_approval(self):
        result = self.add("new", "A", "192.0.2.1", valid_for="1h")
        self.assertIn("1 h", result["summary"])
        with self.later(days=2):
            self.approve(result)
        row = RecordSchedule.objects.get()
        self.assertEqual(row.expires_at, self.now + timedelta(days=2, hours=1))
        self.assertEqual(self.pdns.contents("new.example.com.", "A"), ["192.0.2.1"])

    def test_ends_and_withdrawals_need_approval_too(self):
        result = self.expire(WWW, "CNAME", OLD, expires_at=self.tomorrow)
        self.assertFalse(RecordSchedule.objects.exists())
        self.approve(result)
        row = RecordSchedule.objects.get()
        result = schedule.cancel(self.editor, self.zone, row.pk)
        self.assertEqual(self.row({"schedule_id": row.pk}).state, "active")
        self.approve(result)
        self.assertEqual(self.row({"schedule_id": row.pk}).state, "cancelled")

    def test_conflicts_are_checked_again(self):
        result = self.add("new", "A", "192.0.2.1", active_from=self.tomorrow)
        self.pdns.rrsets.append(rrset("new.example.com.", "CNAME", OLD))
        with self.assertRaises(ScheduleError):
            self.approve(result)
        self.assertEqual(ChangeRequest.objects.get().state, "pending")
        self.assertFalse(RecordSchedule.objects.exists())

    def test_an_interrupted_approval_still_gets_its_end(self):
        result = self.add("new", "A", "192.0.2.1", valid_for="1h")
        request = ChangeRequest.objects.get(pk=result["change_request_id"])
        # The write went out, and then the worker was killed.
        self.pdns.patch_rrsets(APEX, request.operations)
        request.schedule = schedule.renew(request.schedule)
        request.state = "approved"
        request.reviewed_at = self.now - timedelta(minutes=10)
        request.save()
        service.settle_interrupted_changes()
        self.assertEqual(ChangeRequest.objects.get().state, "applied")
        self.assertEqual(RecordSchedule.objects.get().state, "active")


class ApiTests(ScheduleCase):
    rrsets = (rrset(WWW, "CNAME", OLD),)

    def setUp(self):
        super().setUp()
        self.headers = self.bearer(self.editor)
        self.foreign = Zone.objects.create(name="example.org.")
        self.foreign_row = RecordSchedule.objects.create(
            zone=self.foreign, name="x.example.org.", rtype="A", content="192.0.2.1", ttl=60,
            active_from=self.tomorrow)

    def bearer(self, user):
        _token, raw = ApiToken.issue(user, "test")
        return {"HTTP_AUTHORIZATION": f"Bearer {raw}"}

    def call(self, method, path, body=None, zone=None):
        return getattr(self.client, method)(
            f"/api/v2/zones/{(zone or self.zone).pk}/{path}", json.dumps(body or {}),
            content_type="application/json", **self.headers)

    def get(self, path, zone=None):
        return self.client.get(f"/api/v2/zones/{(zone or self.zone).pk}/{path}", **self.headers)

    def test_a_swap_through_the_api(self):
        ref = self.ref(WWW, "CNAME", OLD)
        body = self.call("put", f"records/{ref}", {
            "type": "A", "content": "192.0.2.20", "active_from": self.tomorrow.isoformat()}).json()
        self.assertTrue(body["scheduled"])
        listed = self.get("schedules").json()
        self.assertEqual({r["state"] for r in listed}, {"active", "pending"})
        record = next(r for r in self.get("records").json() if r["type"] == "CNAME")
        self.assertIsNotNone(record["expires_at"])
        self.assertIsNotNone(record["schedule_id"])

        answer = self.call("delete", f"schedules/{body['schedule_id']}")
        self.assertEqual((answer.status_code, answer.json()["state"]), (200, "cancelled"))
        self.assertEqual(len(self.get("schedules").json()), 1)
        self.assertEqual(len(self.get("schedules?history=true").json()), 2)

    def test_what_was_read_can_be_written_back(self):
        end = self.now + timedelta(minutes=5)
        self.call("put", f"records/{self.ref(WWW, 'CNAME', OLD)}/expiry",
                  {"expires_at": end.isoformat()})
        record = next(r for r in self.get("records").json() if r["type"] == "CNAME")
        served = self.pdns.find(WWW, "CNAME")["ttl"]
        self.assertEqual((record["ttl"], record["ttl_served"]), (3600, served))
        self.assertLess(served, 300)
        self.call("put", f"records/{record['id']}", {"content": NEW, "ttl": record["ttl"]})
        row = RecordSchedule.objects.get(zone=self.zone)
        self.assertEqual((row.content, row.base_ttl, row.ttl_applied), (NEW, 3600, served))

    def test_setting_an_expiry(self):
        path = f"records/{self.ref(WWW, 'CNAME', OLD)}/expiry"
        self.assertEqual(self.call("put", path, {"valid_for": "2h"}).status_code, 200)
        for body in ({}, {"active_from": 5}, {"valid_for": "x"}):
            with self.subTest(body):
                answer = self.call("put", path, body)
                self.assertEqual(answer.status_code, 400)
                self.assertTrue(answer.json()["detail"])

    def test_permanent_records_say_so(self):
        body = self.call("post", "records", {"name": "a", "type": "A",
                                             "content": "192.0.2.1"}).json()
        self.assertEqual((body["expires_at"], body["schedule_id"]), (None, None))

    def test_a_window_on_a_whole_set_is_refused_not_ignored(self):
        answer = self.call("put", "rrsets", {"name": "a", "type": "A", "contents": ["192.0.2.1"],
                                             "valid_for": 10})
        self.assertEqual(answer.status_code, 400)

    def test_schedules_of_another_zone_are_out_of_reach(self):
        pk = self.foreign_row.pk
        self.assertEqual(self.call("delete", f"schedules/{pk}").status_code, 404)
        self.assertEqual(self.call("delete", f"schedules/{pk}", zone=self.foreign).status_code,
                         404)
        self.assertEqual(self.get("schedules", zone=self.foreign).status_code, 404)
        self.foreign_row.refresh_from_db()
        self.assertEqual(self.foreign_row.state, "pending")

    def test_a_reader_may_look_but_not_plan(self):
        result = self.add("new", "A", "192.0.2.1", active_from=self.tomorrow)
        reader = User.objects.create(username="reader")
        ZoneAssignment.objects.create(zone=self.zone, user=reader, level=AccessLevel.READ)
        self.headers = self.bearer(reader)
        self.assertEqual(self.get("schedules").status_code, 200)
        for method, path, body in (
                ("delete", f"schedules/{result['schedule_id']}", None),
                ("put", f"records/{self.ref(WWW, 'CNAME', OLD)}/expiry", {"valid_for": 10}),
                ("post", "records", {"name": "b", "type": "A", "content": "192.0.2.1",
                                     "active_from": self.tomorrow.isoformat()})):
            with self.subTest(path):
                self.assertEqual(self.call(method, path, body).status_code, 403)

    def test_an_editor_cannot_plan_around_the_type_rights(self):
        with self.assertRaises(PermissionDenied):
            self.add("@", "NS", "ns9.example.net.", active_from=self.tomorrow)
        with self.assertRaises(PermissionDenied):
            self.expire(APEX, "NS", "ns1.example.net.", valid_for="1d")

    def test_a_window_on_a_new_record(self):
        record = {"type": "A", "name": "a", "content": "192.0.2.1"}
        now = self.call("post", "records", {**record, "valid_for": "2h"}).json()
        self.assertTrue(now["applied"])
        self.assertIsNotNone(now["expires_at"])
        # Unix seconds as text, which is what a shell script sends.
        later = self.call("post", "records", {
            **record, "name": "b", "active_from": str(int(self.tomorrow.timestamp()))}).json()
        self.assertTrue(later["scheduled"])
        ends = {r["short_name"]: r["schedule_id"] for r in self.get("records").json()}
        self.assertEqual(ends["a"], now["schedule_id"])
        self.assertIsNone(ends["www"])

        refused = self.call("post", "records", {**record, "valid_for": "never"})
        self.assertEqual(refused.status_code, 400)
        self.assertIn("lifetime", refused.json()["detail"])


@override_settings(LOCAL_TOTP_POLICY="optional")
class InterfaceTests(ScheduleCase):
    rrsets = (rrset(WWW, "CNAME", OLD),)

    def setUp(self):
        super().setUp()
        self.client.force_login(self.editor)

    def url(self, name, *args):
        return reverse(f"ui:{name}", args=[self.zone.pk, *args])

    def local(self, when):
        return timezone.localtime(when).strftime("%Y-%m-%dT%H:%M")

    def test_the_list_shows_ends_and_schedules(self):
        self.assertNotContains(self.client.get(self.url("zone_detail")), "Scheduled records")
        self.expire(WWW, "CNAME", OLD, valid_for="2h")
        page = self.client.get(self.url("zone_detail"))
        self.assertContains(page, "Scheduled records")
        self.assertContains(page, "badge warn")
        self.assertContains(page, self.url("record_schedule", self.ref(WWW, "CNAME", OLD)))

    def test_planning_a_replacement_and_withdrawing_it(self):
        url = self.url("record_schedule", self.ref(WWW, "CNAME", OLD))
        self.assertEqual(self.client.get(url).status_code, 200)
        answer = self.client.post(url, {"action": "replace", "type": "A", "content": "192.0.2.20",
                                        "active_from": self.local(self.tomorrow)})
        self.assertRedirects(answer, self.url("zone_detail"))
        row = RecordSchedule.objects.get(state="pending")
        self.assertEqual(self.local(row.active_from), self.local(self.tomorrow))
        self.client.post(self.url("schedule_cancel", row.pk))
        row.refresh_from_db()
        self.assertEqual(row.state, "cancelled")
        page = self.client.get(self.url("zone_detail") + "?history=1")
        self.assertContains(page, "withdrawn")

    def test_setting_an_expiry_and_a_wrong_one(self):
        url = self.url("record_schedule", self.ref(WWW, "CNAME", OLD))
        page = self.client.post(url, {"action": "expire", "valid_for": "soon"})
        self.assertContains(page, "Invalid lifetime")
        self.client.post(url, {"action": "expire", "valid_for": "2h"})
        self.assertEqual(RecordSchedule.objects.get().state, "active")

    def test_the_record_form_takes_a_window(self):
        form = {"type": "A", "name": "new", "f_address": "192.0.2.1", "ttl": 300, "comment": ""}
        self.client.post(self.url("record_create"),
                         {**form, "active_from": self.local(self.tomorrow)})
        self.assertEqual(RecordSchedule.objects.get().state, "pending")
        self.assertIsNone(self.pdns.find("new.example.com.", "A"))

    def test_content_is_escaped(self):
        RecordSchedule.objects.create(
            zone=self.zone, name=WWW, rtype="TXT", content='"<script>alert(1)</script>"', ttl=60,
            active_from=self.tomorrow, last_error='"><script>x')
        page = self.client.get(self.url("zone_detail"))
        self.assertNotContains(page, "<script>alert")
        self.assertNotContains(page, "<script>x")

    def test_the_split_form_takes_a_window(self):
        Zone.objects.update(lua_records_enabled=True)
        self.client.force_login(self.admin)
        self.client.post(self.url("split_create"), {
            "name": "intra", "query_type": "A", "ttl": 60, "default_answers": "192.0.2.9",
            "active_from": self.local(self.tomorrow), "form-TOTAL_FORMS": 1,
            "form-INITIAL_FORMS": 0, "form-0-networks": "10.0.0.0/8",
            "form-0-answers": "10.1.1.1"})
        self.assertEqual(RecordSchedule.objects.get().kind, "split")

    def test_the_reviewer_sees_the_window(self):
        Zone.objects.update(approval_required=True)
        self.client.post(self.url("record_schedule", self.ref(WWW, "CNAME", OLD)),
                         {"action": "expire", "valid_for": "2h"})
        self.client.force_login(self.approver)
        page = self.client.get(reverse("ui:approval_detail",
                                       args=[ChangeRequest.objects.get().pk]))
        self.assertContains(page, "for 2 h from approval")

    def test_a_schedule_of_another_zone_cannot_be_withdrawn_here(self):
        other = Zone.objects.create(name="example.org.")
        row = RecordSchedule.objects.create(zone=other, name="x.example.org.", rtype="A",
                                            content="192.0.2.1", ttl=60, active_from=self.tomorrow)
        with self.assertRaises(NotFound):
            schedule.cancel(self.editor, self.zone, row.pk)
        self.client.post(self.url("schedule_cancel", row.pk))
        row.refresh_from_db()
        self.assertEqual(row.state, "pending")
