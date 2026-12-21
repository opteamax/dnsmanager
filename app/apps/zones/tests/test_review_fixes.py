"""Rules of the write path, imports and approvals that are easy to lose."""

from unittest import mock

from django.test import TestCase

from apps.accounts.models import User
from apps.core.exceptions import Conflict, PermissionDenied, ValidationFailed
from apps.records import ptr as ptr_service
from apps.records import service as record_service
from apps.records import split_horizon
from apps.zones import importer, services
from apps.zones.models import (
    AccessLevel,
    ChangeRequest,
    NameserverSet,
    Zone,
    ZoneAssignment,
    ZoneImport,
)
from apps.zones.permissions import can_edit_record_type
from apps.zones.services import normalise_zone_name


class FakeClient:
    def __init__(self, rrsets=None):
        self.rrsets = rrsets or []
        self.patched = []

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [r for r in self.rrsets if r["name"].endswith(zone)],
                "dnssec": False}

    def patch_rrsets(self, zone, rrsets):
        self.patched.append((zone, rrsets))

    def notify(self, zone):
        pass


def _rrset(name, rtype, *contents, ttl=3600):
    return {"name": name, "type": rtype, "ttl": ttl,
            "records": [{"content": c, "disabled": False} for c in contents]}


class Base(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.editor = User.objects.create(username="editor")
        self.client_stub = FakeClient()
        for target in ("apps.records.service.get_client", "apps.zones.importer.get_client"):
            patcher = mock.patch(target, return_value=self.client_stub)
            patcher.start()
            self.addCleanup(patcher.stop)
        mirror = mock.patch("apps.zones.services.refresh_zone_mirror")
        mirror.start()
        self.addCleanup(mirror.stop)

    def written(self):
        return [op for _zone, ops in self.client_stub.patched for op in ops]


class PtrTests(Base):
    """What ``replace`` and an omitted TTL mean for a PTR."""

    def setUp(self):
        super().setUp()
        self.reverse = Zone.objects.create(name="2.0.192.in-addr.arpa.")
        self.client_stub.rrsets = [_rrset("10.2.0.192.in-addr.arpa.", "PTR",
                                          "old-1.example.", "old-2.example.")]
        forward = mock.patch("apps.records.ptr._ensure_forward", return_value={"status": "skipped"})
        forward.start()
        self.addCleanup(forward.stop)

    def test_replace_leaves_exactly_the_new_name_in_one_write(self):
        ptr_service.set_ptr(self.admin, "192.0.2.10", "new.example", replace=True,
                            sync_ipam=False)
        ops = self.written()
        self.assertEqual(len(ops), 1)
        self.assertEqual([r["content"] for r in ops[0]["records"]], ["new.example."])

    def test_without_replace_the_existing_names_stay(self):
        with self.assertRaises(Conflict):
            ptr_service.set_ptr(self.admin, "192.0.2.10", "new.example", replace=False,
                                sync_ipam=False)
        self.assertEqual(self.written(), [])

    def test_an_explicit_ttl_change_is_written(self):
        self.client_stub.rrsets = [_rrset("10.2.0.192.in-addr.arpa.", "PTR", "host.example.")]
        ptr_service.set_ptr(self.admin, "192.0.2.10", "host.example", ttl=300,
                            sync_ipam=False)
        self.assertEqual(self.written()[0]["ttl"], 300)

    def test_an_omitted_ttl_is_no_change(self):
        self.client_stub.rrsets = [_rrset("10.2.0.192.in-addr.arpa.", "PTR", "host.example.",
                                          ttl=300)]
        result = ptr_service.set_ptr(self.admin, "192.0.2.10", "host.example", ttl=None,
                                     sync_ipam=False)
        self.assertTrue(result["unchanged"])
        self.assertEqual(self.written(), [])

    def test_delete_removes_the_whole_set_in_one_write(self):
        ptr_service.delete_ptr(self.admin, "192.0.2.10", sync_ipam=False)
        ops = self.written()
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]["changetype"], "DELETE")


class SplitNameTests(Base):
    """A plain-record write on a split name changes only its public half."""

    def setUp(self):
        super().setUp()
        self.zone = Zone.objects.create(name="example.com.", lua_records_enabled=True)
        content = split_horizon.compose("A", [
            split_horizon.Rule(["10.0.0.0/8"], ["10.1.2.3"]),
            split_horizon.Rule(["0.0.0.0/0", "::/0"], ["203.0.113.10"]),
        ])
        self.client_stub.rrsets = [_rrset("vpn.example.com.", "LUA", content, ttl=60)]

    def test_adding_an_a_record_extends_the_public_answer(self):
        record_service.add_record(self.admin, self.zone, name="vpn", rtype="A", ttl=60,
                                  values={"address": "203.0.113.11"})
        op = self.written()[0]
        self.assertEqual(op["type"], "LUA", "no plain A rrset beside the split record")
        _type, rules = split_horizon.parse(op["records"][0]["content"])
        self.assertEqual(rules[0].answers, ["10.1.2.3"], "internal answer untouched")
        self.assertEqual(rules[-1].answers, ["203.0.113.10", "203.0.113.11"])

    def test_an_editor_without_the_lua_right_is_refused(self):
        ZoneAssignment.objects.create(zone=self.zone, user=self.editor, level=AccessLevel.EDIT)
        with self.assertRaises(PermissionDenied):
            record_service.add_record(self.editor, self.zone, name="vpn", rtype="A", ttl=60,
                                      values={"address": "203.0.113.11"})
        self.assertEqual(self.written(), [])

    def test_a_quote_cannot_reach_the_lua_code(self):
        with self.assertRaises(ValidationFailed):
            split_horizon.compose("TXT", [
                split_horizon.Rule(["0.0.0.0/0"], ["x'}}) os.execute('id') --"]),
            ])


class ZoneNameTests(Base):
    def test_valid_names(self):
        for raw, expected in (("Example.COM", "example.com."),
                              ("_dmarc.example.com.", "_dmarc.example.com."),
                              ("0/26.2.0.192.in-addr.arpa", "0/26.2.0.192.in-addr.arpa."),
                              ("bücher.example", "xn--bcher-kva.example.")):
            with self.subTest(raw=raw):
                self.assertEqual(normalise_zone_name(raw), expected)

    def test_invalid_names(self):
        for raw in ("", "exa mple.com", "a..b", "x" * 64 + ".com", "a/b.example.com"):
            with self.subTest(raw=raw), self.assertRaises(ValidationFailed):
                normalise_zone_name(raw)

    def test_a_record_under_a_hosted_child_zone_is_refused(self):
        parent = Zone.objects.create(name="example.com.")
        Zone.objects.create(name="sub.example.com.")
        with self.assertRaises(ValidationFailed):
            record_service.add_record(self.admin, parent, name="www.sub", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.1"})

    def test_a_record_outside_the_zone_is_refused(self):
        zone = Zone.objects.create(name="example.com.")
        with self.assertRaises(ValidationFailed):
            record_service.add_record(self.admin, zone, name="www.example.org.", rtype="A",
                                      ttl=3600, values={"address": "192.0.2.1"})


class ImportTests(Base):
    def setUp(self):
        super().setUp()
        self.zone = Zone.objects.create(name="example.com.")
        ZoneAssignment.objects.create(zone=self.zone, user=self.editor, level=AccessLevel.EDIT)

    def _staged(self, rrsets, user=None):
        diff = importer.build_diff("example.com.", rrsets, replace_existing=False,
                                   zone_exists=True)
        return ZoneImport.objects.create(zone_name="example.com.", raw_content="",
                                         parsed_rrsets=rrsets, diff=diff,
                                         created_by=user or self.editor)

    def test_an_editor_cannot_import_ns_records(self):
        record = self._staged([{"name": "sub.example.com.", "type": "NS", "ttl": 3600,
                                "records": ["ns.attacker.example."]}])
        with self.assertRaises(PermissionDenied):
            importer.apply_import(self.editor, record)
        self.assertEqual(self.written(), [])

    def test_generic_type_syntax_is_refused(self):
        record = self._staged([{"name": "x.example.com.", "type": "TYPE65402", "ttl": 60,
                                "records": ["\\# 1 00"]}])
        with self.assertRaises(ValidationFailed):
            importer.apply_import(self.editor, record)

    def test_an_import_into_an_approval_zone_is_queued(self):
        self.zone.approval_required = True
        self.zone.save()
        record = self._staged([{"name": "www.example.com.", "type": "A", "ttl": 3600,
                                "records": ["192.0.2.1"]}])
        record = importer.apply_import(self.editor, record)
        self.assertEqual(record.state, ZoneImport.State.QUEUED)
        self.assertEqual(self.written(), [])
        self.assertEqual(ChangeRequest.objects.filter(zone=self.zone).count(), 1)

    def test_someone_elses_import_cannot_be_applied(self):
        other = User.objects.create(username="other")
        ZoneAssignment.objects.create(zone=self.zone, user=other, level=AccessLevel.EDIT)
        record = self._staged([], user=other)
        with self.assertRaises(PermissionDenied):
            importer.apply_import(self.editor, record)


class ApprovalTests(Base):
    def setUp(self):
        super().setUp()
        self.zone = Zone.objects.create(name="example.com.", approval_required=True)
        ZoneAssignment.objects.create(zone=self.zone, user=self.editor, level=AccessLevel.EDIT)
        self.approver = User.objects.create(username="approver")
        ZoneAssignment.objects.create(zone=self.zone, user=self.approver,
                                      level=AccessLevel.APPROVE)

    def test_a_request_whose_rrset_changed_meanwhile_is_not_applied(self):
        self.client_stub.rrsets = [_rrset("www.example.com.", "A", "192.0.2.1")]
        result = record_service.add_record(self.editor, self.zone, name="www", rtype="A",
                                           ttl=3600, values={"address": "192.0.2.2"})
        request = ChangeRequest.objects.get(pk=result["change_request_id"])

        self.client_stub.rrsets = [_rrset("www.example.com.", "A", "192.0.2.1", "192.0.2.9")]
        with self.assertRaises(Conflict):
            record_service.approve_change(self.approver, request)
        self.assertEqual(self.written(), [])
        request.refresh_from_db()
        self.assertTrue(request.is_open)

    def test_a_manager_cannot_switch_approval_off(self):
        from apps.zones.services import update_zone_settings

        manager = User.objects.create(username="manager")
        ZoneAssignment.objects.create(zone=self.zone, user=manager, level=AccessLevel.MANAGE)
        with self.assertRaises(PermissionDenied):
            update_zone_settings(manager, self.zone, approval_required=False)


class SettingsOrderTests(TestCase):
    def test_a_refused_setting_leaves_the_nameserver_set_alone(self):
        manager = User.objects.create(username="manager")
        zone = Zone.objects.create(name="example.com.", approval_required=True)
        ZoneAssignment.objects.create(zone=zone, user=manager, level=AccessLevel.MANAGE)
        new_set = NameserverSet.objects.create(name="other")
        for setting in ({"approval_required": False}, {"lua_records_enabled": True}):
            with (self.subTest(setting),
                  mock.patch.object(services, "apply_nameserver_set") as push,
                  self.assertRaises(PermissionDenied)):
                services.update_zone_settings(manager, zone, nameserver_set=new_set, **setting)
            push.assert_not_called()

    def test_ds_records_need_manage(self):
        editor = User.objects.create(username="editor")
        zone = Zone.objects.create(name="example.com.")
        ZoneAssignment.objects.create(zone=zone, user=editor, level=AccessLevel.EDIT)
        self.assertTrue(can_edit_record_type(editor, zone, "A"))
        self.assertFalse(can_edit_record_type(editor, zone, "DS"))
