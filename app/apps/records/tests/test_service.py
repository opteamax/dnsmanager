"""What a write does to the records around it, and what an approval may apply."""

import threading
from datetime import timedelta
from unittest import mock, skipUnless

from django.db import connection, transaction
from django.test import TestCase, TransactionTestCase
from django.utils import timezone

from apps.accounts.models import User
from apps.core.exceptions import (
    BackendError,
    Conflict,
    NotFound,
    PermissionDenied,
    ValidationFailed,
)
from apps.records import service, split_horizon
from apps.records.split_horizon import Rule
from apps.zones.models import AccessLevel, ChangeRequest, Zone, ZoneAssignment

State = ChangeRequest.State


def rrset(name, rtype, *contents, ttl=3600, disabled=(), comment=""):
    return {"name": name, "type": rtype, "ttl": ttl,
            "records": [{"content": c, "disabled": c in disabled} for c in contents],
            "comments": [{"content": comment, "account": ""}] if comment else []}


class FakePowerDNS:
    """Applies a PATCH the way the server does, one rrset after the other."""

    def __init__(self, *rrsets):
        self.rrsets = list(rrsets)
        self.patches = []

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [dict(r) for r in self.rrsets]}

    def patch_rrsets(self, zone, operations):
        self.patches.append(operations)
        for op in operations:
            old = self.find(op["name"], op["type"])
            self.rrsets = [r for r in self.rrsets if r is not old]
            if op["changetype"] == "REPLACE" and op["records"]:
                types = {r["type"] for r in self.rrsets if r["name"] == op["name"]}
                if types and "CNAME" in types | {op["type"]}:
                    raise ValidationFailed("Conflicts with pre-existing RRset")
                self.rrsets.append({"comments": (old or {}).get("comments", []),
                                    **{k: v for k, v in op.items() if k != "changetype"}})

    def notify(self, zone):
        pass

    def find(self, name, rtype):
        return next((r for r in self.rrsets if (r["name"], r["type"]) == (name, rtype)), None)

    def contents(self, name, rtype):
        return [r["content"] for r in (self.find(name, rtype) or {}).get("records", [])]


class Stubbed:
    zone_fields = {}

    def setUp(self):
        super().setUp()
        self.zone = Zone.objects.create(name="example.com.", **self.zone_fields)
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.approver = User.objects.create(username="approver", is_dns_admin=True)
        self.editor = User.objects.create(username="editor")
        ZoneAssignment.objects.create(zone=self.zone, user=self.editor, level=AccessLevel.EDIT)
        self.pdns = FakePowerDNS(rrset("example.com.", "NS", "ns1.example.net."))
        for target, value in (("apps.records.service.get_client", self.pdns),
                              ("apps.zones.services.refresh_zone_mirror", None)):
            patcher = mock.patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def ref(self, name, rtype, content):
        return service.record_id(name, rtype, content)


class NeighbourTests(Stubbed, TestCase):
    """An edit changes the record it is about and nothing beside it."""

    def setUp(self):
        super().setUp()
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "192.0.2.1", "192.0.2.2",
                                      "192.0.2.3", ttl=300, disabled=("192.0.2.2",),
                                      comment="pool"))

    def flags(self, name="www.example.com."):
        return {r["content"]: r["disabled"] for r in self.pdns.find(name, "A")["records"]}

    def test_disabled_records_stay_disabled(self):
        service.add_record(self.admin, self.zone, name="www", rtype="A", content="192.0.2.4")
        service.update_record(self.admin, self.zone, self.ref("www.example.com.", "A", "192.0.2.1"),
                              content="192.0.2.5")
        service.delete_record(self.admin, self.zone, self.ref("www.example.com.", "A", "192.0.2.3"))
        self.assertEqual(self.flags(),
                         {"192.0.2.5": False, "192.0.2.2": True, "192.0.2.4": False})
        service.set_rrset(self.admin, self.zone, name="www", rtype="A",
                          contents=["192.0.2.2", "192.0.2.9"])
        self.assertEqual(self.flags(), {"192.0.2.2": True, "192.0.2.9": False})

    def test_an_omitted_ttl_keeps_the_one_of_the_set(self):
        service.add_record(self.admin, self.zone, name="www", rtype="A", content="192.0.2.4")
        service.update_record(self.admin, self.zone, self.ref("www.example.com.", "A", "192.0.2.1"),
                              content="192.0.2.5")
        service.set_rrset(self.admin, self.zone, name="www", rtype="A", contents=["192.0.2.1"])
        self.assertEqual([ops[0]["ttl"] for ops in self.pdns.patches], [300, 300, 300])
        service.add_record(self.admin, self.zone, name="new", rtype="A", content="192.0.2.4")
        self.assertEqual(self.pdns.find("new.example.com.", "A")["ttl"], 3600)

    def test_moving_a_record_leaves_the_others_as_they_were(self):
        service.update_record(self.admin, self.zone, self.ref("www.example.com.", "A", "192.0.2.1"),
                              name="other", content="192.0.2.1", ttl=60, comment="test")
        left = self.pdns.find("www.example.com.", "A")
        self.assertEqual((left["ttl"], left["comments"][0]["content"]), (300, "pool"))
        self.assertEqual(self.flags(), {"192.0.2.2": True, "192.0.2.3": False})
        moved = self.pdns.find("other.example.com.", "A")
        self.assertEqual((moved["ttl"], moved["comments"][0]["content"]), (60, "test"))

    def test_the_type_can_change_in_one_write(self):
        self.pdns.rrsets.append(rrset("one.example.com.", "A", "192.0.2.1"))
        service.update_record(self.admin, self.zone, self.ref("one.example.com.", "A", "192.0.2.1"),
                              rtype="CNAME", content="www.example.com.")
        self.assertEqual(len(self.pdns.patches), 1)
        self.assertIsNone(self.pdns.find("one.example.com.", "A"))
        self.assertEqual(self.pdns.contents("one.example.com.", "CNAME"), ["www.example.com."])

    def test_a_change_of_type_needs_the_right_to_both(self):
        for old, new, content in (("A", "NS", "ns.example.net."), ("NS", "A", "192.0.2.1")):
            self.pdns.rrsets = [rrset("x.example.com.", "A", "192.0.2.1"),
                                rrset("x.example.com.", "NS", "ns.example.net.")]
            source = self.pdns.contents("x.example.com.", old)[0]
            with self.subTest(old=old, new=new), self.assertRaises(PermissionDenied):
                service.update_record(self.editor, self.zone,
                                      self.ref("x.example.com.", old, source),
                                      rtype=new, content=content)
        self.assertEqual(self.pdns.patches, [])

    def test_a_cname_cannot_take_the_place_of_one_of_several(self):
        with self.assertRaises(Conflict):
            service.update_record(self.admin, self.zone,
                                  self.ref("www.example.com.", "A", "192.0.2.1"),
                                  rtype="CNAME", content="x.example.com.")
        self.assertEqual(self.pdns.patches, [])

    def test_a_record_cannot_be_moved_next_to_a_cname(self):
        self.pdns.rrsets.append(rrset("alias.example.com.", "CNAME", "x.example.com."))
        with self.assertRaises(Conflict):
            service.update_record(self.admin, self.zone,
                                  self.ref("www.example.com.", "A", "192.0.2.1"),
                                  name="alias", content="192.0.2.1")

    def test_an_edit_into_an_existing_record_is_a_conflict(self):
        with self.assertRaises(Conflict):
            service.update_record(self.admin, self.zone,
                                  self.ref("www.example.com.", "A", "192.0.2.1"),
                                  content="192.0.2.3")

    def test_the_same_text_in_another_spelling_is_a_duplicate(self):
        self.pdns.rrsets.append(rrset("t.example.com.", "TXT", '"caf\\195\\169"'))
        with self.assertRaises(Conflict):
            service.add_record(self.admin, self.zone, name="t", rtype="TXT",
                               values={"text": "café"})

    def test_a_broker_that_is_down_does_not_fail_the_change(self):
        reverse = Zone.objects.create(name="2.0.192.in-addr.arpa.", ipam_sync_enabled=True)
        self.assertTrue(reverse.is_reverse)
        with mock.patch("apps.ipam.tasks.push_ptr_changes.delay", side_effect=OSError("down")):
            result = service.set_rrset(self.admin, reverse, name="10", rtype="PTR",
                                       contents=["host.example.com."])
        self.assertTrue(result["applied"])


class ApexTests(Stubbed, TestCase):
    """A zone keeps its SOA and at least one nameserver."""

    SOA = "ns1.example.net. hostmaster.example.com. 1 10800 3600 604800 3600"

    def setUp(self):
        super().setUp()
        self.pdns.rrsets.append(rrset("example.com.", "SOA", self.SOA))

    def test_soa_and_last_ns_cannot_be_removed(self):
        ns, soa = ("NS", "ns1.example.net."), ("SOA", self.SOA)
        for rtype, content in (ns, soa):
            ref = self.ref("example.com.", rtype, content)
            attempts = {
                "record": lambda ref=ref: service.delete_record(self.admin, self.zone, ref),
                "rrset": lambda t=rtype: service.delete_rrset(self.admin, self.zone, name="@",
                                                              rtype=t),
                "empty": lambda t=rtype: service.set_rrset(self.admin, self.zone, name="@",
                                                           rtype=t, contents=[]),
                "move": lambda ref=ref, c=content: service.update_record(
                    self.admin, self.zone, ref, name="sub", content=c),
                "type": lambda ref=ref: service.update_record(
                    self.admin, self.zone, ref, rtype="TXT", content='"x"'),
            }
            for label, attempt in attempts.items():
                with self.subTest(type=rtype, way=label), self.assertRaises(ValidationFailed):
                    attempt()
        self.assertEqual(self.pdns.patches, [])

    def test_they_can_be_changed(self):
        service.update_record(self.admin, self.zone,
                              self.ref("example.com.", "NS", "ns1.example.net."),
                              content="ns2.example.net.")
        service.update_record(self.admin, self.zone, self.ref("example.com.", "SOA", self.SOA),
                              content=self.SOA.replace("3600 604800", "1800 604800"))
        service.add_record(self.admin, self.zone, name="@", rtype="NS", content="ns3.example.net.")
        service.delete_record(self.admin, self.zone,
                              self.ref("example.com.", "NS", "ns2.example.net."))
        self.assertEqual(self.pdns.contents("example.com.", "NS"), ["ns3.example.net."])

    def test_a_disabled_ns_record_does_not_count(self):
        self.pdns.rrsets[0] = rrset("example.com.", "NS", "ns1.example.net.", "ns2.example.net.",
                                    disabled=("ns2.example.net.",))
        with self.assertRaises(ValidationFailed):
            service.delete_record(self.admin, self.zone,
                                  self.ref("example.com.", "NS", "ns1.example.net."))

    def test_a_delegation_can_be_removed_completely(self):
        self.pdns.rrsets.append(rrset("sub.example.com.", "NS", "ns.example.net."))
        service.delete_rrset(self.admin, self.zone, name="sub", rtype="NS")
        self.assertIsNone(self.pdns.find("sub.example.com.", "NS"))


class DelegationTests(Stubbed, TestCase):
    """The parent holds what delegates a child zone, and nothing else of it."""

    def setUp(self):
        super().setUp()
        Zone.objects.create(name="sub.example.com.")
        Zone.objects.create(name="deep.sub.example.com.")

    def add(self, name, rtype, content):
        return service.add_record(self.admin, self.zone, name=name, rtype=rtype, content=content)

    def test_ns_ds_and_glue_belong_to_the_parent(self):
        self.add("sub", "NS", "ns1.sub.example.com.")
        self.add("sub", "DS", "12345 13 2 " + "ab" * 32)
        self.add("ns1.sub", "A", "192.0.2.53")
        self.add("ns1.sub", "AAAA", "2001:db8::53")
        self.assertEqual(len(self.pdns.patches), 4)

    def test_everything_else_belongs_to_the_child(self):
        self.add("sub", "NS", "ns1.sub.example.com.")
        for name, rtype, content in (
            ("sub", "A", "192.0.2.1"), ("sub", "TXT", '"x"'), ("www.sub", "A", "192.0.2.1"),
            ("ns1.sub", "TXT", '"x"'), ("x.sub", "NS", "ns.example.net."),
            ("deep.sub", "NS", "ns.example.net."), ("deep.sub", "DS", "1 13 2 " + "ab" * 32),
        ):
            with self.subTest(name=name, type=rtype), self.assertRaises(ValidationFailed):
                self.add(name, rtype, content)

    def test_glue_without_a_delegation_is_refused(self):
        with self.assertRaises(ValidationFailed):
            self.add("ns1.sub", "A", "192.0.2.53")

    def test_leftovers_can_be_removed_one_by_one(self):
        self.pdns.rrsets.append(rrset("www.sub.example.com.", "A", "192.0.2.1", "192.0.2.2"))
        service.delete_record(self.admin, self.zone,
                              self.ref("www.sub.example.com.", "A", "192.0.2.1"))
        self.assertEqual(self.pdns.contents("www.sub.example.com.", "A"), ["192.0.2.2"])


DEFAULT = ["0.0.0.0/0", "::/0"]


class SplitTests(Stubbed, TestCase):
    zone_fields = {"lua_records_enabled": True}

    def save(self, name, query_type, inside, outside, **kwargs):
        return split_horizon.save(
            self.admin, self.zone, name=name, query_type=query_type,
            rules=[Rule(["10.0.0.0/8"], [inside]), Rule(DEFAULT, [outside])], **kwargs)

    def types(self, name):
        return [c.split()[0] for c in self.pdns.contents(name, "LUA")]

    def test_each_type_of_a_name_is_a_record_of_its_own(self):
        self.save("vpn", "A", "10.1.2.3", "203.0.113.10")
        self.save("vpn", "AAAA", "2001:db8:1::3", "2001:db8::10")
        self.save("vpn", "A", "10.1.2.4", "203.0.113.10")
        self.assertEqual(self.types("vpn.example.com."), ["AAAA", "A"])
        row = split_horizon.get_split_record(self.zone, "vpn", "A")
        self.assertEqual(row["rules"][0].answers, ["10.1.2.4"])

        with self.assertRaises(Conflict):
            split_horizon.delete(self.admin, self.zone, "vpn")
        split_horizon.delete(self.admin, self.zone, "vpn", "AAAA")
        self.assertEqual(self.types("vpn.example.com."), ["A"])
        split_horizon.delete(self.admin, self.zone, "vpn")
        self.assertIsNone(self.pdns.find("vpn.example.com.", "LUA"))

    def test_a_plain_set_becomes_the_public_answer(self):
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "203.0.113.10"))
        self.pdns.rrsets.append(rrset("www.example.com.", "AAAA", "2001:db8::10"))
        self.save("www", "A", "10.1.2.3", "203.0.113.10")
        self.assertEqual(len(self.pdns.patches), 1)
        self.assertIsNone(self.pdns.find("www.example.com.", "A"))
        self.assertEqual(self.types("www.example.com."), ["A"])
        self.assertIsNotNone(self.pdns.find("www.example.com.", "AAAA"))

    def test_a_plain_cname_and_txt_can_be_split_too(self):
        self.pdns.rrsets += [rrset("a.example.com.", "CNAME", "pub.example.net."),
                             rrset("t.example.com.", "TXT", '"outside"')]
        self.save("a", "CNAME", "int.example.net", "pub.example.net")
        self.save("t", "TXT", "inside", "outside")
        self.assertEqual({(r["name"], r["type"]) for r in self.pdns.rrsets[1:]},
                         {("a.example.com.", "LUA"), ("t.example.com.", "LUA")})

    def test_a_plain_address_missing_from_the_answers_is_not_dropped(self):
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "203.0.113.10", "203.0.113.11"))
        with self.assertRaises(Conflict) as caught:
            self.save("www", "A", "10.1.2.3", "203.0.113.10")
        self.assertIn("203.0.113.11", str(caught.exception))
        self.assertEqual(self.pdns.patches, [])

    def test_a_rename_removes_the_old_name_in_the_same_write(self):
        self.save("intranet", "A", "10.1.2.3", "203.0.113.10")
        self.save("intranet", "AAAA", "2001:db8:1::3", "2001:db8::10")
        self.save("portal", "A", "10.1.2.3", "203.0.113.10", replaces="intranet")
        self.assertEqual(len(self.pdns.patches), 3)
        self.assertEqual(self.types("intranet.example.com."), ["AAAA"])
        self.assertEqual(self.types("portal.example.com."), ["A"])
        self.save("portal2", "AAAA", "2001:db8:1::3", "2001:db8::10", replaces="intranet")
        self.assertIsNone(self.pdns.find("intranet.example.com.", "LUA"))

    def test_an_edit_may_change_the_type(self):
        self.save("x", "A", "10.1.2.3", "203.0.113.10")
        self.save("x", "AAAA", "2001:db8:1::3", "2001:db8::10", replaces="x")
        self.assertEqual(self.types("x.example.com."), ["AAAA"])
        self.save("x", "A", "10.1.2.3", "203.0.113.10")
        self.save("x", "TXT", "in", "out", replaces="x", replaces_type="A")
        self.assertEqual(self.types("x.example.com."), ["AAAA", "TXT"])

    def test_a_rename_does_not_overwrite_another_split_record(self):
        self.save("a", "A", "10.1.2.3", "203.0.113.10")
        self.save("b", "A", "10.9.9.9", "203.0.113.99")
        with self.assertRaises(Conflict):
            self.save("b", "A", "10.1.2.3", "203.0.113.10", replaces="a")
        with self.assertRaises(NotFound):
            self.save("c", "A", "10.1.2.3", "203.0.113.10", replaces="gone")

    def test_a_handwritten_record_of_the_same_type_is_in_the_way(self):
        own = "A \"ifportup(443, {'192.0.2.1'})\""
        self.pdns.rrsets.append(rrset("www.example.com.", "LUA", own))
        with self.assertRaises(Conflict):
            self.save("www", "A", "10.1.2.3", "203.0.113.10")
        self.save("www", "AAAA", "2001:db8:1::3", "2001:db8::10")
        self.assertIn(own, self.pdns.contents("www.example.com.", "LUA"))

    def test_a_split_cname_tolerates_no_other_records(self):
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "192.0.2.1"))
        with self.assertRaises(Conflict):
            self.save("www", "CNAME", "a.example.net", "b.example.net")
        self.save("v", "CNAME", "a.example.net", "b.example.net")
        with self.assertRaises(Conflict):
            self.save("v", "A", "10.1.2.3", "203.0.113.10")
        with self.assertRaises(Conflict):
            service.add_record(self.admin, self.zone, name="v", rtype="CNAME",
                               content="c.example.net.")


class ApprovalTests(Stubbed, TestCase):
    zone_fields = {"approval_required": True, "lua_records_enabled": True}

    def request_for(self, content="192.0.2.1", name="www", rtype="A"):
        result = service.add_record(self.editor, self.zone, name=name, rtype=rtype,
                                    content=content)
        return ChangeRequest.objects.get(pk=result["change_request_id"])

    def assertDrift(self, request):
        with self.assertRaises(Conflict):
            service.approve_change(self.approver, request)
        self.assertEqual(self.pdns.patches, [])
        request.refresh_from_db()
        self.assertEqual(request.state, State.PENDING)

    def test_two_requests_for_the_same_new_name(self):
        first, second = self.request_for("192.0.2.1"), self.request_for("192.0.2.2")
        service.approve_change(self.approver, first)
        with self.assertRaises(Conflict):
            service.approve_change(self.approver, second)
        self.assertEqual(self.pdns.contents("www.example.com.", "A"), ["192.0.2.1"])

    def test_every_operation_has_a_snapshot_whatever_the_caller_passes(self):
        self.pdns.rrsets.append(rrset("old.example.com.", "A", "192.0.2.7"))
        operations = [service._delete_op("old.example.com.", "A"),
                      service._rrset_op("new.example.com.", "A", 60, [{"content": "192.0.2.8",
                                                                      "disabled": False}])]
        service._submit(self.editor, self.zone, operations, summary="bulk",
                        before=[{"added": [], "removed": []}], zone_name=self.zone.name)
        request = ChangeRequest.objects.get()
        self.assertEqual([(b.get("name"), b.get("absent", False)) for b in request.before],
                         [("old.example.com.", False), ("new.example.com.", True), (None, False)])
        self.pdns.rrsets.append(rrset("new.example.com.", "A", "192.0.2.9"))
        self.assertDrift(request)

    def test_a_request_without_snapshots_is_not_applied(self):
        request = self.request_for()
        ChangeRequest.objects.update(before=[])
        request.refresh_from_db()
        self.assertDrift(request)

    def test_ttl_and_disabled_count_as_changes(self):
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "192.0.2.9"))
        request = self.request_for()
        for changed in (rrset("www.example.com.", "A", "192.0.2.9", ttl=60),
                        rrset("www.example.com.", "A", "192.0.2.9", disabled=("192.0.2.9",))):
            self.pdns.rrsets[-1] = changed
            self.assertDrift(request)

    def test_a_split_record_that_appeared_meanwhile_is_a_change(self):
        request = self.request_for()
        self.pdns.rrsets.append(rrset("www.example.com.", "LUA", split_horizon.compose(
            "A", [Rule(["10.0.0.0/8"], ["10.1.2.3"]), Rule(DEFAULT, ["203.0.113.1"])])))
        self.assertDrift(request)

    def test_a_long_record_can_be_requested(self):
        request = self.request_for('"v=DKIM1; p=' + "A" * 240 + '" "' + "B" * 200 + '"',
                                   rtype="TXT")
        self.assertLessEqual(len(request.summary), 300)
        service.approve_change(self.approver, request)
        self.assertEqual(self.pdns.contents("www.example.com.", "TXT"),
                         [request.operations[0]["records"][0]["content"]])

    def test_a_decision_is_checked_against_the_database(self):
        for decide in (lambda r: service.reject_change(self.approver, r),
                       lambda r: service.withdraw_change(self.editor, r)):
            request = self.request_for(name=f"n{ChangeRequest.objects.count()}")
            stale = ChangeRequest.objects.get(pk=request.pk)
            service.approve_change(self.approver, request)
            with self.assertRaises(Conflict):
                decide(stale)
            request.refresh_from_db()
            self.assertEqual(request.state, State.APPLIED)

    def interrupted(self, *, written, age=timedelta(minutes=10)):
        """A request whose worker was killed right after, or right before, the write."""
        request = self.request_for()
        if written:
            self.pdns.patch_rrsets(self.zone.name, request.operations)
        ChangeRequest.objects.filter(pk=request.pk).update(
            state=State.APPROVED, reviewed_by=self.approver, reviewed_at=timezone.now() - age)
        self.pdns.patches.clear()
        request.refresh_from_db()
        return request

    def test_an_interrupted_change_that_went_out_is_applied_not_repeated(self):
        request = self.interrupted(written=True)
        self.assertEqual(service.settle_interrupted_changes(), 1)
        request.refresh_from_db()
        self.assertEqual(request.state, State.APPLIED)
        with self.assertRaises(Conflict):
            service.approve_change(self.approver, request)
        self.assertEqual(self.pdns.patches, [])

    def test_an_interrupted_change_that_did_not_go_out_needs_a_new_approval(self):
        request = self.interrupted(written=False)
        service.settle_interrupted_changes()
        self.assertEqual(self.pdns.patches, [], "recovery itself never writes")
        request.refresh_from_db()
        self.assertEqual((request.state, request.reviewed_by), (State.PENDING, None))
        request = service.approve_change(self.approver, request)
        self.assertEqual((request.state, len(self.pdns.patches)), (State.APPLIED, 1))

    def test_the_requester_cannot_revive_an_interrupted_change(self):
        ZoneAssignment.objects.create(zone=self.zone, user=self.editor, level=AccessLevel.APPROVE)
        request = self.interrupted(written=False)
        with self.assertRaises(PermissionDenied):
            service.approve_change(self.editor, request)
        self.assertEqual(self.pdns.patches, [])

    def test_an_interrupted_change_with_an_unclear_outcome_is_failed(self):
        request = self.interrupted(written=False)
        self.pdns.rrsets.append(rrset("www.example.com.", "A", "192.0.2.77"))
        with self.assertRaises(Conflict):
            service.approve_change(self.approver, request)
        request.refresh_from_db()
        self.assertEqual(request.state, State.FAILED)
        self.assertTrue(request.error)

    def test_an_interrupted_change_can_be_rejected_and_withdrawn(self):
        request = service.reject_change(self.approver, self.interrupted(written=False))
        self.assertEqual(request.state, State.REJECTED)
        request = service.withdraw_change(self.editor, self.interrupted(written=False))
        self.assertEqual(request.state, State.WITHDRAWN)

    def test_a_change_being_applied_right_now_is_left_alone(self):
        request = self.interrupted(written=False, age=timedelta(seconds=30))
        self.assertEqual(service.settle_interrupted_changes(), 0)
        with self.assertRaises(Conflict):
            service.approve_change(self.approver, request)
        request.refresh_from_db()
        self.assertEqual(request.state, State.APPROVED)

    def test_recovery_survives_a_nameserver_that_is_down(self):
        request = self.interrupted(written=False)
        with mock.patch.object(self.pdns, "get_zone", side_effect=BackendError("down")):
            self.assertEqual(service.settle_interrupted_changes(), 0)
        request.refresh_from_db()
        self.assertEqual(request.state, State.APPROVED)


@skipUnless(connection.vendor == "postgresql", "advisory locks are PostgreSQL's")
class ZoneLockTests(Stubbed, TransactionTestCase):
    def in_thread(self, func):
        errors = []

        def run():
            try:
                func()
            except Exception as exc:
                errors.append(exc)
            finally:
                connection.close()

        thread = threading.Thread(target=run)
        thread.start()
        return thread, errors

    def test_simultaneous_additions_to_one_name_are_all_kept(self):
        barrier = threading.Barrier(5)
        read = self.pdns.get_zone

        def slow_read(*args, **kwargs):
            data = read(*args, **kwargs)
            threading.Event().wait(0.05)
            return data

        def add(number):
            barrier.wait()
            service.add_record(self.admin, self.zone, name="pool", rtype="A",
                               content=f"192.0.2.{number}")

        with mock.patch.object(self.pdns, "get_zone", slow_read):
            workers = [self.in_thread(lambda n=n: add(n)) for n in range(1, 6)]
            for thread, errors in workers:
                thread.join()
                self.assertEqual(errors, [])
        self.assertEqual(len(self.pdns.contents("pool.example.com.", "A")), 5)

    def test_the_lock_is_reentrant_and_released(self):
        def acquire():
            with service.zone_write_lock(self.zone):
                pass

        def blocked():
            with mock.patch.object(service, "ZONE_LOCK_TIMEOUT", 0.1):
                thread, errors = self.in_thread(acquire)
                thread.join()
            return bool(errors) and isinstance(errors[0], Conflict)

        with service.zone_write_lock(self.zone):
            with service.zone_write_lock(self.zone):
                self.assertTrue(blocked())
            self.assertTrue(blocked(), "leaving the inner block keeps the lock")
            self.assertFalse(connection.in_atomic_block)
        self.assertFalse(blocked())

        with self.assertRaises(RuntimeError), transaction.atomic():
            with service.zone_write_lock(self.zone):
                raise RuntimeError
        self.assertFalse(blocked(), "a rollback releases it as well")
