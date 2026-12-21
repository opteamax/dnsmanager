"""The write path, with PowerDNS stubbed out.

These tests are about the rules dnsmanager adds on top of PowerDNS —
permissions, CNAME conflicts, approval queueing — not about PowerDNS itself.
"""

from unittest import mock

from django.test import TestCase

from apps.accounts.models import User
from apps.core.exceptions import Conflict, PermissionDenied
from apps.records import service as record_service
from apps.zones.models import AccessLevel, ChangeRequest, Zone, ZoneAssignment


class FakeClient:
    """Just enough PowerDNS to exercise the service layer."""

    def __init__(self, rrsets=None):
        self.rrsets = rrsets or []
        self.patched = []

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": self.rrsets, "dnssec": False}

    def patch_rrsets(self, zone, rrsets):
        self.patched.append((zone, rrsets))


class RecordServiceTests(TestCase):
    def setUp(self):
        self.zone = Zone.objects.create(name="example.com.")
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.reader = User.objects.create(username="reader")
        ZoneAssignment.objects.create(zone=self.zone, user=self.reader, level=AccessLevel.READ)

    def _patch(self, client):
        return mock.patch("apps.records.service.get_client", return_value=client)

    def test_adding_a_record_replaces_the_whole_rrset(self):
        client = FakeClient([{
            "name": "www.example.com.", "type": "A", "ttl": 3600,
            "records": [{"content": "192.0.2.10", "disabled": False}],
        }])
        with self._patch(client), mock.patch("apps.zones.services.refresh_zone_mirror"):
            record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.11"})

        _zone, rrsets = client.patched[0]
        contents = {r["content"] for r in rrsets[0]["records"]}
        self.assertEqual(contents, {"192.0.2.10", "192.0.2.11"})

    def test_duplicate_records_are_refused(self):
        client = FakeClient([{
            "name": "www.example.com.", "type": "A", "ttl": 3600,
            "records": [{"content": "192.0.2.10", "disabled": False}],
        }])
        with self._patch(client), self.assertRaises(Conflict):
            record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.10"})

    def test_cname_beside_other_records_is_refused(self):
        client = FakeClient([{
            "name": "www.example.com.", "type": "A", "ttl": 3600,
            "records": [{"content": "192.0.2.10", "disabled": False}],
        }])
        with self._patch(client), self.assertRaises(Conflict) as caught:
            record_service.add_record(self.admin, self.zone, name="www", rtype="CNAME",
                                      ttl=3600, values={"target": "other.example."})
        self.assertIn("CNAME", str(caught.exception))

    def test_a_record_beside_a_cname_is_refused(self):
        client = FakeClient([{
            "name": "www.example.com.", "type": "CNAME", "ttl": 3600,
            "records": [{"content": "other.example.", "disabled": False}],
        }])
        with self._patch(client), self.assertRaises(Conflict):
            record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.10"})

    def test_a_reader_may_not_write(self):
        with self._patch(FakeClient()), self.assertRaises(PermissionDenied):
            record_service.add_record(self.reader, self.zone, name="www", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.10"})

    def test_signature_records_are_not_editable(self):
        from apps.core.exceptions import ValidationFailed

        with self._patch(FakeClient()), self.assertRaises(ValidationFailed):
            record_service.add_record(self.admin, self.zone, name="www", rtype="RRSIG",
                                      ttl=3600, content="whatever")

    def test_deleting_an_absent_record_is_success(self):
        client = FakeClient([])
        ref = record_service.record_id("gone.example.com.", "A", "192.0.2.10")
        with self._patch(client):
            result = record_service.delete_record(self.admin, self.zone, ref)
        self.assertTrue(result["applied"])
        self.assertFalse(result["deleted"])
        self.assertEqual(client.patched, [])


class ApprovalTests(TestCase):
    def setUp(self):
        self.zone = Zone.objects.create(name="example.com.", approval_required=True)
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.other_admin = User.objects.create(username="admin2", is_dns_admin=True)

    def test_a_change_is_queued_instead_of_applied(self):
        client = FakeClient([])
        with mock.patch("apps.records.service.get_client", return_value=client):
            result = record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                               ttl=3600, values={"address": "192.0.2.10"})
        self.assertFalse(result["applied"])
        self.assertEqual(client.patched, [])
        self.assertEqual(ChangeRequest.objects.filter(state="pending").count(), 1)

    def test_the_requester_cannot_approve_their_own_change(self):
        client = FakeClient([])
        with mock.patch("apps.records.service.get_client", return_value=client):
            record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.10"})
        change = ChangeRequest.objects.get()
        with self.assertRaises(PermissionDenied):
            record_service.approve_change(self.admin, change)

    def test_approval_by_somebody_else_applies_the_change(self):
        client = FakeClient([])
        with mock.patch("apps.records.service.get_client", return_value=client):
            record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.10"})
            change = ChangeRequest.objects.get()
            with mock.patch("apps.zones.services.refresh_zone_mirror"):
                record_service.approve_change(self.other_admin, change)

        change.refresh_from_db()
        self.assertEqual(change.state, ChangeRequest.State.APPLIED)
        self.assertEqual(len(client.patched), 1)


class NotifyOnChangeTests(TestCase):
    """A change is announced immediately, not on PowerDNS' own cycle.

    PowerDNS notifies by itself, but only when its communicator next runs —
    measured at up to ~45 seconds in a test setup. That is a long time to
    stare at a page wondering whether the edit took.
    """

    def setUp(self):
        self.zone = Zone.objects.create(name="example.com.")
        self.admin = User.objects.create(username="admin", is_dns_admin=True)

    def test_a_record_change_notifies_the_secondaries(self):
        client = FakeClient([])
        client.notified = []
        client.notify = client.notified.append

        with mock.patch("apps.records.service.get_client", return_value=client), \
             mock.patch("apps.zones.services.refresh_zone_mirror"):
            record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.10"})

        self.assertEqual(client.notified, ["example.com."])

    def test_a_failing_notify_does_not_undo_the_change(self):
        client = FakeClient([])

        def boom(_name):
            raise RuntimeError("no route to the secondary")

        client.notify = boom
        with mock.patch("apps.records.service.get_client", return_value=client), \
             mock.patch("apps.zones.services.refresh_zone_mirror"):
            result = record_service.add_record(self.admin, self.zone, name="www", rtype="A",
                                               ttl=3600, values={"address": "192.0.2.10"})

        self.assertTrue(result["applied"])
        self.assertEqual(len(client.patched), 1)
