"""Scripted and plain answers, disabled records, and writers outside this app."""

import threading
from datetime import timedelta
from unittest import mock

from django.db import connection
from django.test import TestCase, TransactionTestCase
from django.utils import timezone

from apps.core.exceptions import Conflict
from apps.ipam.models import AddressSync
from apps.records import ptr, service, split_horizon
from apps.records.split_horizon import Rule
from apps.zones import importer
from apps.zones.models import ChangeRequest, Zone

from .test_service import Stubbed, rrset

EVERYBODY = list(split_horizon.DEFAULT_NETWORKS)
WWW = "www.example.com."


def lua(rtype, internal, public):
    return split_horizon.compose(rtype, [Rule(["10.0.0.0/8"], [internal]),
                                         Rule(EVERYBODY, [public])])


SPLIT_A = lua("A", "10.1.1.1", "192.0.2.9")


class SideBySideTests(Stubbed, TestCase):
    zone_fields = {"lua_records_enabled": True}

    def test_a_lua_record_does_not_join_plain_records_of_its_type(self):
        old = "old.example.com."
        self.pdns.rrsets += [rrset(WWW, "A", "192.0.2.1"), rrset(old, "LUA", SPLIT_A)]
        operation = service._rrset_op(WWW, "LUA", 60, [{"content": SPLIT_A, "disabled": False}])
        ways = {
            "record editor": lambda: service.add_record(
                self.admin, self.zone, name="www", rtype="LUA", content=SPLIT_A),
            "rrset": lambda: service.set_rrset(
                self.admin, self.zone, name="www", rtype="LUA", contents=[SPLIT_A]),
            "move": lambda: service.update_record(
                self.admin, self.zone, self.ref(old, "LUA", SPLIT_A), name="www",
                content=SPLIT_A),
            "import": lambda: importer._check_names(self.zone, [operation]),
        }
        for way, write in ways.items():
            with self.subTest(way), self.assertRaises(Conflict):
                write()
        self.assertEqual(self.pdns.contents(WWW, "LUA"), [])

    def test_what_is_mixed_already_can_be_cleaned_up(self):
        split_aaaa = lua("AAAA", "2001:db8::1", "2001:db8::9")
        self.pdns.rrsets += [rrset(WWW, "A", "192.0.2.1"), rrset(WWW, "LUA", SPLIT_A, split_aaaa)]
        service.delete_record(self.admin, self.zone, self.ref(WWW, "LUA", split_aaaa))
        self.assertEqual(self.pdns.contents(WWW, "LUA"), [SPLIT_A])

    def test_nothing_joins_a_split_cname(self):
        self.pdns.rrsets.append(
            rrset(WWW, "LUA", lua("CNAME", "a.example.net.", "b.example.net.")))
        for rtype, content in (("A", "192.0.2.1"), ("TXT", "x"), ("LUA", SPLIT_A)):
            with self.subTest(rtype), self.assertRaises(Conflict):
                service.add_record(self.admin, self.zone, name="www", rtype=rtype,
                                   content=content)

    def test_split_answers_that_replace_live_records_are_live(self):
        off = lua("A", "10.1.1.1", "192.0.2.1")
        self.pdns.rrsets += [rrset(WWW, "LUA", off, disabled=(off,)),
                             rrset(WWW, "A", "192.0.2.1")]
        split_horizon.save(self.admin, self.zone, name="www", query_type="A",
                           rules=[Rule(["10.0.0.0/8"], ["10.1.1.2"]),
                                  Rule(EVERYBODY, ["192.0.2.1"])])
        self.assertIsNone(self.pdns.find(WWW, "A"))
        self.assertFalse(self.pdns.find(WWW, "LUA")["records"][0]["disabled"])

    def test_a_ttl_of_zero_is_a_ttl(self):
        self.pdns.rrsets.append(rrset(WWW, "A", "192.0.2.1", "192.0.2.2", ttl=0))
        service.delete_record(self.admin, self.zone, self.ref(WWW, "A", "192.0.2.1"))
        self.assertEqual(self.pdns.find(WWW, "A")["ttl"], 0)


class PtrTests(Stubbed, TestCase):
    name = "5.2.0.192.in-addr.arpa."

    def setUp(self):
        super().setUp()
        self.reverse = Zone.objects.create(name="2.0.192.in-addr.arpa.", is_reverse=True,
                                           ipam_sync_enabled=True)
        for target, value in (("apps.ipam.service.enabled", True),
                              ("apps.ipam.tasks.push_ptr_changes.delay", None)):
            patcher = mock.patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_a_ptr_that_is_set_is_live(self):
        for others in ((), ("b.example.com.",)):
            with self.subTest(others=others):
                self.pdns.rrsets[:] = [rrset(self.name, "PTR", "a.example.com.", *others,
                                             disabled=("a.example.com.",))]
                ptr.set_ptr(self.admin, "192.0.2.5", "a.example.com", ttl=None, force=True)
                self.assertEqual(self.pdns.find(self.name, "PTR")["records"],
                                 [{"content": "a.example.com.", "disabled": False}])

    def test_an_interrupted_change_that_arrived_reaches_ipam_too(self):
        Zone.objects.filter(pk=self.reverse.pk).update(approval_required=True)
        self.reverse.refresh_from_db()
        queued = service.add_record(self.admin, self.reverse, name=self.name, rtype="PTR",
                                    content="a.example.com.")
        request = ChangeRequest.objects.get(pk=queued["change_request_id"])
        self.pdns.patch_rrsets(self.reverse.name, request.operations)
        ChangeRequest.objects.filter(pk=request.pk).update(
            state="approved", reviewed_at=timezone.now() - timedelta(minutes=9))

        self.assertEqual(service.settle_interrupted_changes(), 1)
        self.assertTrue(AddressSync.objects.filter(address="192.0.2.5",
                                                   push_pending=True).exists())


class AcmeLockTests(Stubbed, TransactionTestCase):
    def test_a_challenge_and_an_edit_do_not_overwrite_each_other(self):
        if connection.vendor != "postgresql":
            self.skipTest("SQLite has no zone lock")
        from apps.tls.acme_client import DnsSolver

        main, read, started = threading.current_thread(), self.pdns.get_zone, []
        self.pdns.replace_rrset = lambda zone, name, rtype, ttl, records: self.pdns.patch_rrsets(
            zone, [service._rrset_op(name, rtype, ttl,
                                     [{"disabled": False, **r} for r in records])])

        def challenge():
            try:
                DnsSolver().setup("example.com", None, "acme-token")
            finally:
                connection.close()

        def get_zone(zone, with_records=True):
            snapshot = read(zone)
            if not started and threading.current_thread() is main:
                started.append(threading.Thread(target=challenge))
                started[0].start()
                started[0].join(1)  # time to write in between, if nothing stops it
            return snapshot

        self.pdns.get_zone = get_zone
        with mock.patch("apps.pdns.client.get_client", return_value=self.pdns):
            service.add_record(self.admin, self.zone, name="_acme-challenge", rtype="TXT",
                               content="other-client")
            started[0].join(40)
        self.assertEqual(set(self.pdns.contents("_acme-challenge.example.com.", "TXT")),
                         {'"acme-token"', '"other-client"'})
