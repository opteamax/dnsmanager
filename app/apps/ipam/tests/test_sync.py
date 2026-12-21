"""The PTR ↔ NetBox synchronisation, end to end against two stubs."""

import time
from datetime import timedelta
from unittest import mock, skipUnless

from django.db import connection
from django.test import SimpleTestCase, TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import User
from apps.core.exceptions import BackendError
from apps.ipam import service, tasks
from apps.ipam.models import AddressSync, PullState
from apps.ipam.netbox import NetBoxClient, NetBoxUnavailable, authorization
from apps.records import service as record_service
from apps.zones.models import ChangeRequest, Zone

REVERSE = "2.0.192.in-addr.arpa."
POINTER = f"5.{REVERSE}"
ADDRESS = "192.0.2.5"


class FakePowerDNS:
    def __init__(self):
        self.ptr = {}

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [
            {"name": name, "type": "PTR", "ttl": 3600,
             "records": [{"content": c, "disabled": False} for c in contents]}
            for name, contents in self.ptr.items()]}

    def patch_rrsets(self, zone, rrsets):
        for op in rrsets:
            contents = [r["content"] for r in op.get("records", [])]
            self.ptr.pop(op["name"], None)
            if contents:
                self.ptr[op["name"]] = contents

    def notify(self, zone):
        pass


class FakeNetBox:
    def __init__(self):
        self.objects = {}
        self.error = None
        self.asked_since = []

    def put(self, address, name, changed_at=None):
        known = self.objects.get(address, {"id": len(self.objects) + 1})
        self.objects[address] = {"id": known["id"], "address": f"{address}/24",
                                 "dns_name": name,
                                 "last_updated": (changed_at or timezone.now()).isoformat()}

    def _check(self):
        if self.error:
            raise self.error

    def find_addresses(self, address):
        self._check()
        return [dict(o) for o in self.objects.values() if o["address"].split("/")[0] == address]

    def set_dns_name(self, object_id, name):
        self._check()
        obj = next(o for o in self.objects.values() if o["id"] == object_id)
        obj.update(dns_name=name, last_updated=timezone.now().isoformat())

    def iter_addresses(self, changed_since=None):
        self._check()
        self.asked_since.append(changed_since)
        return [dict(o) for o in self.objects.values()
                if changed_since is None or o["last_updated"] >= changed_since.isoformat()]


@override_settings(NETBOX={"enabled": True, "url": "https://netbox.example.com", "token": "t",
                           "timeout": 1, "poll_interval": 300})
class Base(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.zone = Zone.objects.create(name=REVERSE)
        self.pdns, self.netbox = FakePowerDNS(), FakeNetBox()
        for target, kwargs in (
            ("apps.records.service.get_client", {"return_value": self.pdns}),
            ("apps.ipam.service.get_client", {"return_value": self.netbox}),
            ("apps.zones.services.refresh_zone_mirror", {}),
            ("apps.ipam.tasks.push_ptr_changes.delay", {"side_effect": tasks.push_ptr_changes}),
        ):
            patcher = mock.patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def set_ptr(self, name, user=None):
        record_service.set_rrset(user or self.admin, self.zone, name=POINTER, rtype="PTR",
                                 contents=[name], ttl=3600)

    def agree(self, name="old.example.com"):
        """Both sides have the same name and know it."""
        self.netbox.put(ADDRESS, "")
        self.set_ptr(f"{name}.")
        self.assertEqual(self.netbox_name(), name)

    def ptr(self):
        return [c.rstrip(".") for c in self.pdns.ptr.get(POINTER, [])]

    def netbox_name(self):
        return self.netbox.objects[ADDRESS]["dns_name"]

    def state(self):
        return AddressSync.objects.get(address=ADDRESS)


class PullTests(Base):
    def test_a_name_from_netbox_reaches_dns(self):
        self.netbox.put(ADDRESS, "host.example.com")
        self.assertEqual(tasks.pull_changes()["applied"], 1)
        self.assertEqual(self.ptr(), ["host.example.com"])
        user = User.objects.get(username="ipam-sync")
        self.assertFalse(user.is_active or user.is_dns_admin)

    def test_a_rename_in_netbox_replaces_only_that_ptr(self):
        self.agree()
        self.pdns.ptr[POINTER].append("second.example.com.")
        self.netbox.put(ADDRESS, "new.example.com")
        tasks.pull_changes()
        self.assertEqual(self.ptr(), ["new.example.com", "second.example.com"])
        self.assertFalse(self.state().conflict)

    def test_an_empty_name_removes_no_ptr_netbox_never_had(self):
        self.pdns.ptr[POINTER] = ["host.example.com."]
        self.netbox.put(ADDRESS, "")
        tasks.pull_changes()
        tasks.pull_changes()
        self.assertEqual(self.ptr(), ["host.example.com"])

    def test_an_emptied_name_removes_the_ptr(self):
        self.agree()
        self.netbox.put(ADDRESS, "")
        tasks.pull_changes()
        self.assertEqual(self.ptr(), [])

    def test_an_edit_of_the_object_does_not_undo_a_ptr_change(self):
        self.agree()
        self.pdns.ptr[POINTER] = ["changed-elsewhere.example.com."]
        self.netbox.put(ADDRESS, "old.example.com")   # only its description changed
        tasks.pull_changes()
        self.assertEqual(self.ptr(), ["changed-elsewhere.example.com"])
        self.assertEqual(self.netbox_name(), "changed-elsewhere.example.com")

    def test_addresses_of_unsynchronised_zones_are_left_alone(self):
        Zone.objects.update(ipam_sync_enabled=False)
        self.netbox.put(ADDRESS, "host.example.com")
        self.netbox.put("198.51.100.7", "other.example.com")
        self.assertEqual(tasks.pull_changes()["skipped"], 2)
        self.assertEqual(self.ptr(), [])
        self.assertFalse(AddressSync.objects.exists())

    def test_the_next_run_starts_at_the_last_complete_one(self):
        tasks.pull_changes()
        last = timezone.now() - timedelta(hours=3)
        PullState.objects.update(last_complete_at=last)
        self.netbox.error = NetBoxUnavailable("down")
        with self.assertRaises(NetBoxUnavailable):
            tasks.pull_changes()
        self.netbox.error = None
        self.netbox.put(ADDRESS, "host.example.com", timezone.now() - timedelta(hours=2))
        tasks.pull_changes()
        self.assertLessEqual(self.netbox.asked_since[-1], last)
        self.assertEqual(self.ptr(), ["host.example.com"])

    def test_an_address_that_failed_is_tried_again(self):
        self.netbox.put(ADDRESS, "host.example.com")
        with mock.patch.object(self.pdns, "patch_rrsets", side_effect=BackendError("http://pdns")):
            self.assertEqual(tasks.pull_changes()["failed"], 1)
        self.assertNotIn("http://pdns", self.state().last_error)
        self.netbox.objects[ADDRESS]["last_updated"] = "2026-01-01T00:00:00+00:00"
        tasks.pull_changes()
        self.assertEqual(self.ptr(), ["host.example.com"])
        self.assertFalse(self.state().pull_pending)


class DuplicateTests(Base):
    """NetBox may hold one address in several VRFs."""

    def twin(self, name):
        self.netbox.objects["twin"] = {"id": 99, "address": f"{ADDRESS}/32", "dns_name": name,
                                       "last_updated": timezone.now().isoformat()}

    def test_only_the_object_that_is_known_counts(self):
        self.agree()
        for name in ("", "twin.example.com"):
            self.twin(name)
            tasks.pull_changes()
            self.assertEqual(self.ptr(), ["old.example.com"])
        self.set_ptr("new.example.com.")
        self.assertEqual(self.netbox_name(), "new.example.com")
        self.assertEqual(self.netbox.objects["twin"]["dns_name"], "twin.example.com")

    def test_of_unknown_ones_none_is_written_or_read(self):
        self.twin("twin.example.com")
        self.netbox.put(ADDRESS, "a.example.com")
        self.assertEqual(tasks.pull_changes()["failed"], 1)
        self.assertEqual(self.ptr(), [])
        self.set_ptr("mine.example.com.")
        self.assertEqual({o["dns_name"] for o in self.netbox.objects.values()},
                         {"twin.example.com", "a.example.com"})
        self.assertTrue(self.state().push_pending)
        self.assertIn("2 objects", self.state().status_text)

        del self.netbox.objects["twin"]
        tasks.pull_changes()
        self.assertEqual((self.netbox_name(), self.state().last_error), ("mine.example.com", ""))

    def test_an_object_that_was_replaced_has_removed_no_name(self):
        self.agree()
        del self.netbox.objects[ADDRESS]
        self.twin("")
        tasks.pull_changes()
        self.assertEqual(self.ptr(), ["old.example.com"])
        self.set_ptr("new.example.com.")
        self.assertEqual(self.netbox.objects["twin"]["dns_name"], "new.example.com")


class RunTests(Base):
    def test_a_run_that_is_cut_short_is_carried_on(self):
        for octet in range(1, 5):
            self.netbox.put(f"192.0.2.{octet}", f"h{octet}.example.com")
        with mock.patch("apps.ipam.service.time") as clock:
            clock.monotonic.side_effect = [0, 0, 0, 999, *range(1000, 1010)]
            result = tasks.pull_changes()
        self.assertEqual((result["status"], result["applied"]), ("unfinished", 2))
        real, killed = service._pull_address, []

        def kill_second(client, address):
            killed.append(address)
            if len(killed) == 2:
                raise SystemExit(1)
            return real(client, address)

        with mock.patch("apps.ipam.service._pull_address", kill_second), \
                self.assertRaises(SystemExit):
            tasks.pull_changes(minutes=0)
        # NetBox reports none of them again.
        for obj in self.netbox.objects.values():
            obj["last_updated"] = "2026-01-01T00:00:00+00:00"
        tasks.pull_changes()
        self.assertEqual(len(self.pdns.ptr), 4)
        self.assertFalse(AddressSync.objects.filter(pull_pending=True).exists())

    def test_a_push_that_is_cut_short_is_carried_on(self):
        for octet in range(1, 4):
            self.netbox.put(f"192.0.2.{octet}", "")
            service.note_dns_change(f"192.0.2.{octet}", "host.example.com")
        with mock.patch("apps.ipam.service.time") as clock:
            clock.monotonic.side_effect = [0, 0, 999]
            self.assertEqual(service.push_pending(),
                             {"status": "unfinished", "pushed": 1, "failed": 0})
        self.assertEqual(service.push_pending()["pushed"], 2)

    def test_a_look_at_the_last_minutes_does_not_skip_what_was_before(self):
        last = timezone.now() - timedelta(hours=3)
        PullState.objects.create(pk=1, last_complete_at=last)
        tasks.pull_changes(minutes=5)
        self.assertEqual(PullState.objects.get().last_complete_at, last)

    @skipUnless(connection.vendor == "postgresql", "advisory locks are PostgreSQL's")
    def test_only_one_run_at_a_time(self):
        other = connection.copy()
        self.addCleanup(other.close)
        with other.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_lock(%s, %s)", service._RUN_LOCK)
        self.netbox.put(ADDRESS, "host.example.com")
        self.assertEqual(tasks.pull_changes(), {"status": "running"})
        other.close()   # as when the worker is killed
        for _attempt in range(50):
            if tasks.pull_changes()["status"] == "ok":
                break
            time.sleep(0.1)
        self.assertEqual(self.ptr(), ["host.example.com"])


class ApprovalTests(Base):
    def setUp(self):
        super().setUp()
        self.agree()
        Zone.objects.update(approval_required=True)
        self.zone.refresh_from_db()
        self.netbox.put(ADDRESS, "new.example.com")

    def test_a_queued_change_is_not_reported_as_done_and_queued_once(self):
        self.assertEqual(tasks.pull_changes()["queued"], 1)
        tasks.pull_changes()
        request = ChangeRequest.objects.get()
        self.assertEqual(self.ptr(), ["old.example.com"])
        self.assertEqual(self.state().ipam_name, "old.example.com")

        record_service.approve_change(self.admin, request)
        self.assertEqual(self.ptr(), ["new.example.com"])
        self.assertEqual(self.netbox_name(), "new.example.com")
        self.assertEqual(self.state().ipam_name, "new.example.com")
        self.assertIsNone(self.state().change_request)

    def test_a_rejected_name_is_not_requested_again(self):
        tasks.pull_changes()
        record_service.reject_change(self.admin, ChangeRequest.objects.get())
        tasks.pull_changes()
        self.assertEqual(ChangeRequest.objects.count(), 1)
        self.assertTrue(self.state().conflict)

    def test_a_newer_name_replaces_the_open_request(self):
        tasks.pull_changes()
        self.netbox.put(ADDRESS, "newer.example.com")
        tasks.pull_changes()
        self.assertEqual(
            list(ChangeRequest.objects.order_by("pk").values_list("state", flat=True)),
            ["withdrawn", "pending"])

    def test_a_removal_is_queued_as_well(self):
        self.netbox.put(ADDRESS, "")
        tasks.pull_changes()
        tasks.pull_changes()
        self.assertEqual(self.ptr(), ["old.example.com"])
        self.assertEqual(ChangeRequest.objects.get().operations[0]["changetype"], "DELETE")

    def test_going_back_to_the_old_name_withdraws_the_request(self):
        tasks.pull_changes()
        self.netbox.put(ADDRESS, "old.example.com")
        tasks.pull_changes()
        self.assertEqual(ChangeRequest.objects.get().state, "withdrawn")


class PushTests(Base):
    def test_a_change_made_while_netbox_is_down_is_delivered_later(self):
        self.netbox.put(ADDRESS, "")
        self.netbox.error = NetBoxUnavailable("http://netbox down")
        self.set_ptr("host.example.com.")
        self.assertTrue(self.state().push_pending)
        self.assertNotIn("http://netbox", self.state().last_error)
        self.netbox.error = None
        tasks.pull_changes()
        self.assertEqual(self.netbox_name(), "host.example.com")
        self.assertFalse(self.state().push_pending)

    def test_a_removed_ptr_empties_the_name(self):
        self.agree()
        record_service.delete_rrset(self.admin, self.zone, name=POINTER, rtype="PTR")
        self.assertEqual(self.netbox_name(), "")

    def test_a_name_both_sides_changed_is_a_conflict_until_seen(self):
        self.agree()
        self.netbox.put(ADDRESS, "renamed.example.com", timezone.now() - timedelta(seconds=1))
        self.set_ptr("mine.example.com.")
        self.assertEqual(self.netbox_name(), "mine.example.com")
        tasks.pull_changes()
        state = self.state()
        self.assertTrue(state.conflict)
        self.assertIn("renamed.example.com", state.conflict_detail)
        service.acknowledge_conflict(state)
        tasks.pull_changes()
        self.assertFalse(self.state().conflict)

    def test_a_late_delivery_does_not_overwrite_a_newer_name(self):
        self.agree()
        self.netbox.error = NetBoxUnavailable("down")
        self.set_ptr("mine.example.com.")
        self.netbox.error = None
        self.netbox.put(ADDRESS, "newer.example.com")
        tasks.pull_changes()
        self.assertEqual(self.netbox_name(), "newer.example.com")
        self.assertEqual(self.ptr(), ["newer.example.com"])
        self.assertTrue(self.state().conflict)

    def test_an_overtaken_task_does_not_bring_back_an_old_name(self):
        self.agree()
        op = {"name": POINTER, "type": "PTR", "changetype": "REPLACE",
              "records": [{"content": "older.example.com."}]}
        earlier = (timezone.now() - timedelta(minutes=1)).isoformat()
        tasks.push_ptr_changes(self.zone.pk, [op], self.admin.pk, earlier)
        self.assertEqual(self.netbox_name(), "old.example.com")

    def test_one_refused_address_does_not_hold_up_the_others(self):
        for octet in (5, 6):
            self.netbox.put(f"192.0.2.{octet}", "")
            service.note_dns_change(f"192.0.2.{octet}", "host.example.com")
        original = self.netbox.set_dns_name

        def refuse_first(object_id, name):
            if object_id == 1:
                raise BackendError("NetBox returned 400")
            original(object_id, name)

        with mock.patch.object(self.netbox, "set_dns_name", side_effect=refuse_first):
            result = service.push_pending()
        self.assertEqual((result["pushed"], result["failed"]), (1, 1))
        self.assertEqual(self.netbox.objects["192.0.2.6"]["dns_name"], "host.example.com")

    def test_a_change_is_noted_even_if_the_task_cannot_be_queued(self):
        with mock.patch("apps.ipam.tasks.push_ptr_changes.delay", side_effect=OSError), \
                self.assertRaises(OSError):
            service.dns_changed(self.zone, [{"name": POINTER, "type": "PTR",
                                             "changetype": "DELETE"}], self.admin)
        self.assertTrue(self.state().push_pending)


class OvertakenTests(Base):
    def test_a_change_right_after_a_pull_still_reaches_netbox(self):
        self.agree()
        queued = []
        with mock.patch("apps.ipam.tasks.push_ptr_changes.delay",
                        side_effect=lambda *args: queued.append(args)):
            self.netbox.put(ADDRESS, "ipam.example.com")
            service.pull_changes()
            self.set_ptr("user.example.com.")
        for args in queued:
            tasks.push_ptr_changes(*args)
        self.assertEqual(self.netbox_name(), "user.example.com")

    def test_one_object_netbox_refuses_does_not_hold_up_the_others(self):
        self.agree()
        self.netbox.put("192.0.2.6", "")
        write = self.netbox.set_dns_name
        refused = self.netbox.objects[ADDRESS]["id"]

        def set_dns_name(object_id, name):
            if object_id == refused:
                raise BackendError("NetBox returned 403: permission constraint")
            return write(object_id, name)

        self.netbox.set_dns_name = set_dns_name
        with mock.patch("apps.ipam.tasks.push_ptr_changes.delay"):
            self.set_ptr("blocked.example.com.")
            record_service.set_rrset(self.admin, self.zone, name="6." + REVERSE, rtype="PTR",
                                     contents=["six.example.com."], ttl=3600)
        tasks.pull_changes()
        self.assertEqual(self.netbox.objects["192.0.2.6"]["dns_name"], "six.example.com")
        self.assertTrue(self.state().push_pending)

    def test_an_answer_about_one_object_is_not_an_outage(self):
        for status, outage in ((403, False), (500, False), (401, True), (503, True)):
            with (self.subTest(status), mock.patch("requests.Session.request") as request,
                  self.assertRaises(BackendError) as caught):
                request.return_value = mock.Mock(status_code=status, text="no")
                NetBoxClient(url="http://netbox", token="t", timeout=1).find_addresses(ADDRESS)
            self.assertEqual(isinstance(caught.exception, NetBoxUnavailable), outage)

    def test_many_changes_are_noted_with_few_queries(self):
        operations = [{"name": f"{i}.{REVERSE}", "type": "PTR", "changetype": "REPLACE",
                       "records": [{"content": "a.example."}]} for i in range(250)]
        service.note_operations(operations)  # looks up the sync account once
        with CaptureQueriesContext(connection) as queries:
            service.note_operations(operations)
        self.assertLess(len(queries), 10)


class TokenTests(SimpleTestCase):
    def test_the_scheme_follows_the_kind_of_token(self):
        self.assertEqual(authorization("0123abcd"), "Token 0123abcd")
        self.assertEqual(authorization("nbt_key.secret"), "Bearer nbt_key.secret")


class PageTests(Base):
    def test_open_work_is_shown_without_backend_details(self):
        self.agree()
        self.netbox.error = NetBoxUnavailable("http://netbox.internal down")
        self.set_ptr("host.example.com.")
        self.client.force_login(self.admin)
        page = self.client.get(reverse("ui:ipam_status"))
        self.assertContains(page, "IPAM not updated yet.")
        self.assertNotContains(page, "netbox.internal")
