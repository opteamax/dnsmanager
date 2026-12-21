"""ACME challenges can be excepted from four-eyes approval, and nothing else."""

from apps.accounts.models import User
from apps.api.tests.test_records import ApiTestCase, rrset
from apps.core.exceptions import PermissionDenied
from apps.core.models import AuditEntry
from apps.records import schedule, service
from apps.records.models import RecordSchedule
from apps.zones.models import AccessLevel, ChangeRequest, Zone, ZoneAssignment
from apps.zones.services import update_zone_settings

NAME = "_acme-challenge.example.com."


class ExceptionTests(ApiTestCase):
    def setUp(self):
        super().setUp()
        self.zone.approval_required = self.zone.acme_without_approval = True
        self.zone.save()

    def queued(self, result):
        return "change_request_id" in result

    def test_off_by_default(self):
        self.assertFalse(Zone(name="example.net.").acme_without_approval)
        self.zone.acme_without_approval = False
        self.serve()
        self.assertTrue(self.queued(
            service.add_record(self.admin, self.zone, name=NAME, rtype="TXT", content="x")))

    def test_only_txt_at_the_challenge_name(self):
        self.serve()
        for name, rtype, content, queued in (
            (NAME, "TXT", "x", False),
            ("_ACME-Challenge.www", "TXT", "x", False),
            ("www", "TXT", "x", True),
            ("my_acme-challenge", "TXT", "x", True),
            ("_acme-challengex", "TXT", "x", True),
            ("_acme-challenge", "CNAME", "example.net.", True),
        ):
            with self.subTest(name=name, rtype=rtype):
                self.assertEqual(queued, self.queued(service.add_record(
                    self.admin, self.zone, name=name, rtype=rtype, content=content)))

    def test_moving_another_record_there_needs_approval(self):
        self.serve(rrset("www.example.com.", "TXT", '"x"'))
        ref = service.record_id("www.example.com.", "TXT", '"x"')
        self.assertTrue(self.queued(service.update_record(
            self.admin, self.zone, ref, name="_acme-challenge", content="x")))

    def test_windows_follow_the_same_rule(self):
        self.serve(rrset(NAME, "TXT", '"x"'), rrset("www.example.com.", "TXT", '"x"'))
        self.assertTrue(self.queued(schedule.set_expiry(
            self.admin, self.zone, service.record_id("www.example.com.", "TXT", '"x"'),
            {"valid_for": "1h"})))
        self.assertFalse(self.queued(schedule.set_expiry(
            self.admin, self.zone, service.record_id(NAME, "TXT", '"x"'), {"valid_for": "1h"})))
        row = RecordSchedule.objects.get(zone=self.zone)
        self.assertFalse(self.queued(schedule.cancel(self.admin, self.zone, row.pk)))
        self.assertEqual(ChangeRequest.objects.count(), 1)

    def test_split_answers_are_no_challenge(self):
        lua = "TXT \"view({{{'10.0.0.0/8'}, {'a'}}, {{'0.0.0.0/0', '::/0'}, {'b'}}})\""
        self.zone.lua_records_enabled = True
        self.zone.save()
        self.serve(rrset(NAME, "LUA", lua))
        self.assertTrue(self.queued(schedule.set_expiry(
            self.admin, self.zone, service.record_id(NAME, "LUA", lua), {"valid_for": "1h"})))

    def test_who_may_switch_it(self):
        manager = User.objects.create(username="manager")
        ZoneAssignment.objects.create(zone=self.zone, user=manager, level=AccessLevel.MANAGE)
        update_zone_settings(manager, self.zone, acme_without_approval=False)
        self.zone.refresh_from_db()
        self.assertFalse(self.zone.acme_without_approval)
        with self.assertRaises(PermissionDenied):
            update_zone_settings(manager, self.zone, acme_without_approval=True)
        update_zone_settings(self.admin, self.zone, acme_without_approval=True)
        entry = AuditEntry.objects.filter(zone="example.com.").latest("pk")
        self.assertEqual((entry.before["acme_without_approval"], entry.after),
                         (False, {"acme_without_approval": True}))

    def test_the_settings_page(self):
        manager = User.objects.create(username="manager")
        ZoneAssignment.objects.create(zone=self.zone, user=manager, level=AccessLevel.MANAGE)
        page = f"/zones/{self.zone.pk}/settings/"
        data = {"action": "settings", "description": "new", "approval_required": "on"}
        self.serve()
        # A manager does not see the switch, and saving the page leaves it alone.
        self.client.force_login(manager)
        self.client.post(page, data)
        self.zone.refresh_from_db()
        self.assertEqual((self.zone.description, self.zone.acme_without_approval), ("new", True))
        self.client.force_login(self.admin)
        self.client.post(page, data)
        self.zone.refresh_from_db()
        self.assertFalse(self.zone.acme_without_approval)
