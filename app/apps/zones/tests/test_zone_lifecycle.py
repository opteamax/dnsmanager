"""Creating, syncing, moving and deleting zones when something goes wrong."""

import time
from datetime import timedelta
from unittest import mock

import dns.message
import dns.rcode
import dns.rrset
from django.contrib import admin as django_admin
from django.db import transaction
from django.test import RequestFactory, SimpleTestCase, TestCase
from django.utils import timezone

from apps.accounts.models import ApiToken, Group, User
from apps.core.exceptions import BackendError, Conflict, ValidationFailed
from apps.core.models import AuditEntry
from apps.pdns.client import PowerDNSClient, ascii_name
from apps.records import schedule
from apps.records import service as record_service
from apps.zones import archive, importer, services, slaves, tasks
from apps.zones.models import (
    AccessLevel,
    ChangeRequest,
    Nameserver,
    NameserverSet,
    SlaveZoneState,
    Zone,
    ZoneAssignment,
)

from .fakes import FakePowerDNS, rrset, use_powerdns, use_secondaries


def _set(name, *hosts, api=True, **fields):
    nameserver_set = NameserverSet.objects.create(name=name, master_addresses=["192.0.2.1"],
                                                  soa_mail="hostmaster.example.com.", **fields)
    for position, host in enumerate(hosts):
        server = Nameserver(
            nameserver_set=nameserver_set, hostname=host, position=position,
            address=f"192.0.2.{50 + Nameserver.objects.count()}",
            provisioning=(Nameserver.Provisioning.API if api else Nameserver.Provisioning.MANUAL),
            api_url=f"https://{host}:8081" if api else "",
        )
        server.api_key = "key"
        server.save()
    return nameserver_set


class Base(TestCase):
    def setUp(self):
        self.pdns = use_powerdns(self)
        self.secondaries = use_secondaries(self)
        self.admin = User.objects.create(username="admin", is_dns_admin=True)

    def secondary(self, host):
        return self.secondaries.setdefault(f"https://{host}:8081", FakePowerDNS())


class CreateTests(Base):
    def test_adopting_a_zone_keeps_its_soa(self):
        self.pdns.add_zone("example.com.", serial=2026121501)
        before = self.pdns.contents("example.com.", "example.com.", "SOA")

        services.create_zone(self.admin, "example.com", nameserver_set=_set("a", "ns1.example.net"))

        self.assertEqual(self.pdns.contents("example.com.", "example.com.", "SOA"), before)

    def test_an_unknown_group_is_refused_before_anything_exists(self):
        with self.assertRaises(ValidationFailed):
            services.create_zone(self.admin, "example.com", assign_groups=[4711])
        self.assertEqual(self.pdns.zones, {})
        self.assertFalse(Zone.objects.exists())

    def test_an_unknown_kind_is_refused_before_anything_exists(self):
        with self.assertRaises(ValidationFailed):
            services.create_zone(self.admin, "example.com", kind="x" * 40)
        self.assertEqual(self.pdns.zones, {})

    def test_a_failure_after_the_creation_keeps_the_zone_and_its_settings(self):
        group = Group.objects.create(name="ops")
        self.pdns.fail = {"get_zone": BackendError("timeout"),
                          "set_metadata": BackendError("timeout")}
        zone = services.create_zone(self.admin, "example.com", assign_groups=[group.pk],
                                    approval_required=True, description="kept",
                                    nameserver_set=_set("a", "ns1.example.net"))

        zone = Zone.objects.get(pk=zone.pk)
        self.assertTrue(zone.approval_required)
        self.assertEqual(zone.description, "kept")
        self.assertEqual(zone.assignments.get().group, group)
        self.assertTrue(AuditEntry.objects.filter(zone=zone.name, success=False).exists())

    def test_a_refused_creation_leaves_no_local_zone(self):
        self.pdns.fail = {"create_zone": BackendError("down")}
        with self.assertRaises(BackendError):
            services.create_zone(self.admin, "example.com")
        self.assertFalse(Zone.objects.exists())

    def test_a_slave_zone_is_created_without_the_default_nameservers(self):
        client = PowerDNSClient(api_url="http://pdns.invalid", api_key="x")
        with mock.patch.object(client, "_request", return_value={}) as request:
            client.create_zone("example.com", kind="Slave", nameservers=[])
        self.assertEqual(request.call_args.kwargs["json"]["nameservers"], [])


class NameTests(SimpleTestCase):
    def test_unicode_names_follow_idna_2008(self):
        self.assertEqual(services.normalise_zone_name("straße.de"), "xn--strae-oqa.de.")
        self.assertEqual(services.normalise_zone_name("Bücher.example"),
                         "xn--bcher-kva.example.")

    def test_a_service_label_next_to_a_unicode_one(self):
        self.assertEqual(ascii_name("_dmarc.bücher.example"), "_dmarc.xn--bcher-kva.example")

    def test_a_name_without_an_ascii_form_is_refused(self):
        with self.assertRaises(ValidationFailed):
            services.normalise_zone_name("☃︎\u0301.example")


class DeleteTests(Base):
    def setUp(self):
        super().setUp()
        self.zone = services.create_zone(self.admin, "example.com",
                                         nameserver_set=_set("a", "ns1.example.net"))
        self.remote = self.secondary("ns1.example.net")
        self.assertIn("example.com.", self.remote.zones)

    def test_a_failed_deletion_leaves_the_secondaries_alone(self):
        self.pdns.fail = {"delete_zone": BackendError("timeout")}
        with self.assertRaises(BackendError):
            services.delete_zone(self.admin, self.zone)
        self.assertIn("example.com.", self.remote.zones)
        self.assertTrue(Zone.objects.filter(pk=self.zone.pk).exists())

    def test_deleting_removes_it_everywhere(self):
        services.delete_zone(self.admin, self.zone)
        self.assertEqual((self.pdns.zones, self.remote.zones), ({}, {}))
        self.assertFalse(Zone.objects.exists())

    def test_without_a_copy_for_the_audit_log_nothing_is_deleted(self):
        self.pdns.fail = {"export_zone": BackendError("timeout")}
        with self.assertRaises(Conflict):
            services.delete_zone(self.admin, self.zone)
        self.assertIn("example.com.", self.pdns.zones)
        self.assertTrue(Zone.objects.filter(pk=self.zone.pk).exists())

    def test_an_export_has_the_ttls_that_were_asked_for(self):
        www = "www.example.com."
        self.pdns.patch_rrsets("example.com.", [
            {**rrset(www, "A", "192.0.2.1", "192.0.2.2"), "changetype": "REPLACE"}])
        schedule.set_expiry(self.admin, self.zone, record_service.record_id(www, "A", "192.0.2.1"),
                            {"valid_for": "5m"})
        served = record_service.served(record_service.get_rrset(self.zone, www, "A"))
        self.assertLess(served, 300)
        # Only its own lines, and not what looks like one within a text.
        text = ("{0}\t{1}\tIN\tA\t192.0.2.1\n{0}\t{1}\tIN\tA\t192.0.2.2\n"
                "{0}\t{2}\tIN\tTXT\t\"a \\\" b\n{0}\t{2}\tIN\tA\t192.0.2.3\"\n"
                "mail.example.com.\t{2}\tIN\tA\t192.0.2.4 \n")
        with mock.patch.object(self.pdns, "export_zone",
                               return_value=text.format(www, served, served)):
            expected = text.format(www, 3600, served)
            self.assertEqual(services.export_zonefile(self.admin, self.zone), expected)
            services.delete_zone(self.admin, self.zone)
        entry = AuditEntry.objects.get(action="delete", object_type="zone")
        self.assertEqual(entry.before["zonefile"], expected)

    def test_what_stays_on_a_secondary_is_reported(self):
        self.assertEqual(services.left_behind(services.delete_zone(self.admin, self.zone)), [])
        zone = services.create_zone(self.admin, "example.org",
                                    nameserver_set=_set("b", "ns2.example.net", api=False))
        [left] = services.left_behind(services.delete_zone(self.admin, zone))
        self.assertIn("ns2.example.net", left)

    def test_a_copy_of_another_primary_is_not_deleted(self):
        self.zone.slave_states.update(placed=False)
        self.remote.zones["example.com."]["masters"] = ["198.51.100.1"]
        [result] = services.delete_zone(self.admin, self.zone)
        self.assertEqual(result["state"], "foreign")
        self.assertIn("example.com.", self.remote.zones)

    def test_a_zone_that_is_already_gone_from_powerdns_can_be_deleted(self):
        self.pdns.zones.clear()
        services.delete_zone(self.admin, self.zone)
        self.assertFalse(Zone.objects.exists())


class SecondaryTests(Base):
    def setUp(self):
        super().setUp()
        self.set = _set("a", "ns1.example.net", "ns2.example.net")
        self.zone = services.create_zone(self.admin, "example.com", nameserver_set=self.set)
        self.remote = self.secondary("ns2.example.net")

    def release(self, *hosts, delete_zones):
        """Take servers out of the set the way the form and the API do."""
        before = services.stored_servers(self.set)
        gone = self.set.servers.filter(hostname__in=hosts)
        with services.changing_servers() as carried:
            services.release_servers(self.admin, self.set, before,
                                     list(self.set.servers.exclude(hostname__in=hosts)),
                                     carried=carried, delete_zones=delete_zones)
            gone.delete()

    def test_new_primary_addresses_reach_the_zones_that_are_there(self):
        self.set.master_addresses = ["203.0.113.9"]
        self.set.save()
        services.apply_set_to_zones(self.admin, self.set)
        self.assertEqual(self.remote.updates, [("example.com.", {"masters": ["203.0.113.9"]})])

    def test_a_primary_zone_on_a_secondary_is_not_converted(self):
        self.remote.zones["example.com."]["kind"] = "Native"
        services.apply_set_to_zones(self.admin, self.set)
        state = self.zone.slave_states.get(nameserver__hostname="ns2.example.net.")
        self.assertEqual((state.state, state.placed), (SlaveZoneState.State.FAILED, False))
        self.assertIn("Native", state.message)
        self.assertEqual(self.remote.updates, [])

    def test_a_server_with_our_zones_stays_unless_they_are_deleted(self):
        with self.assertRaises(Conflict):
            self.release("ns2.example.net.", delete_zones=False)
        self.assertIn("example.com.", self.remote.zones)
        self.release("ns2.example.net.", delete_zones=True)
        self.assertNotIn("example.com.", self.remote.zones)
        self.assertIn("example.com.", self.secondary("ns1.example.net").zones)
        self.assertEqual(self.set.servers.count(), 1)

    def test_a_deletion_that_fails_keeps_the_server_and_is_on_record(self):
        services.create_zone(self.admin, "example.org", nameserver_set=self.set)
        delete = self.remote.delete_zone

        def fail_second(zone):
            if zone == "example.org.":
                raise BackendError("timeout")
            delete(zone)

        self.remote.delete_zone = fail_second
        with self.assertRaises(Conflict):
            self.release("ns2.example.net.", delete_zones=True)
        self.assertEqual(self.set.servers.count(), 2)
        entry = AuditEntry.objects.get(object_type="zone_secondaries", action="delete")
        self.assertEqual((entry.after, entry.success), ({"zones": ["example.com."]}, False))

    def test_a_machine_that_is_listed_again_keeps_its_zones(self):
        server = self.set.servers.get(hostname="ns2.example.net.")
        renamed = Nameserver(nameserver_set=self.set, hostname="new.example.net.",
                             address=server.address, api_url=server.api_url,
                             provisioning=Nameserver.Provisioning.API)
        renamed.save()
        self.release("ns2.example.net.", delete_zones=True)
        self.assertIn("example.com.", self.remote.zones)

    def test_a_set_without_servers_is_refused_before_anything_is_deleted(self):
        with self.assertRaises(ValidationFailed):
            self.release("ns1.example.net.", "ns2.example.net.", delete_zones=True)
        self.assertIn("example.com.", self.remote.zones)

    def submit(self, *ticked, first=None, new=None, **changes):
        """Save the form of the set, with changes to its second server.

        ``first`` are changes to the first one, ``new`` is one that is added.
        """
        self.client.force_login(self.admin, backend="apps.accounts.backends.LocalBackend")
        data = {"name": "a", "primary_role": "hidden", "master_addresses": "192.0.2.1",
                "soa_mail": "hostmaster.example.com.",
                "servers-TOTAL_FORMS": 2, "servers-INITIAL_FORMS": 2}
        for index, server in enumerate(self.set.servers.all()):
            data |= {f"servers-{index}-{field}": value for field, value in {
                "id": server.pk, "nameserver_set": self.set.pk, "hostname": server.hostname,
                "address": server.address, "provisioning": server.provisioning,
                "api_url": server.api_url, "api_server_id": "localhost", "position": index,
            }.items()}
        for index, fields in enumerate((first or {}, changes, new or {})):
            data |= {f"servers-{index}-{field}": value for field, value in fields.items()}
        data["servers-TOTAL_FORMS"] += bool(new)
        return self.client.post(f"/admin-area/nameserver-sets/{self.set.pk}/",
                                {**data, **dict.fromkeys(ticked, "on")}, follow=True)

    def test_the_form_asks_before_it_deletes_zones(self):
        self.assertContains(self.submit(DELETE="on"), "still holds 1 zone")
        self.assertIn("example.com.", self.remote.zones)
        self.assertEqual(self.set.servers.count(), 2)
        self.submit("delete_placed_zones", DELETE="on")
        self.assertNotIn("example.com.", self.remote.zones)
        self.assertEqual(self.set.servers.count(), 1)

    def test_another_machine_in_the_same_row_is_another_server(self):
        new = {"hostname": "ns9.example.net", "address": "192.0.2.99",
               "api_url": "https://ns9.example.net:8081", "api_key": "other"}
        foreign = self.secondary("ns9.example.net")
        foreign.add_zone("example.com.", kind="Slave", masters=["198.51.100.1"])
        # The same name does not make it the same machine.
        for changes in (new, {**new, "hostname": "ns2.example.net"},
                        {**new, "provisioning": "manual"}):
            self.assertContains(self.submit(**changes), "would become another machine")
        self.assertTrue(self.set.servers.filter(hostname="ns2.example.net.").exists())

        self.submit("delete_placed_zones", **new)
        self.assertNotIn("example.com.", self.remote.zones)
        self.assertTrue(self.set.servers.filter(hostname="ns9.example.net.").exists())
        # Nothing has been put on the new one yet.
        services.delete_zone(self.admin, self.zone)
        self.assertIn("example.com.", foreign.zones)

    def test_another_way_to_the_same_machine_removes_nothing(self):
        self.submit(hostname="new.example.net", api_url="https://192.0.2.51:8443", api_key="k")
        self.assertIn("example.com.", self.remote.zones)
        state = self.zone.slave_states.get(nameserver__hostname="new.example.net.")
        self.assertEqual((state.state, state.placed), (SlaveZoneState.State.CREATED, False))
        self.assertContains(self.submit(DELETE="on"), "still holds 1 zone")

    def test_a_server_may_give_up_its_api_and_keep_its_zones(self):
        for mode in ("supermaster", "manual"):
            self.submit("delete_placed_zones", provisioning=mode)
            self.assertEqual(self.set.servers.get(hostname="ns2.example.net.").provisioning, mode)
            self.assertIn("example.com.", self.remote.zones)
        services.apply_set_to_zones(self.admin, self.set)
        self.assertNotIn("Add this zone", self.zone.slave_states.get(
            nameserver__hostname="ns2.example.net.").message)
        # Whatever is deleted later, somebody has to be told.
        self.assertContains(self.submit(DELETE="on"), "Delete them there by hand: example.com")
        self.assertEqual(self.set.servers.count(), 1)

    def test_a_copy_that_was_only_seen_is_named_after_the_api_was_given_up(self):
        states = self.zone.slave_states.filter(nameserver__hostname="ns2.example.net.")
        State = SlaveZoneState.State
        for state in (State.CONFIRMED, State.CREATED, State.FAILED):
            with self.subTest(state=state):
                states.update(placed=False, state=state, serial=1)
                self.submit(provisioning="manual")
                self.assertTrue(states.get().placed)
                self.set.servers.filter(hostname="ns2.example.net.").update(
                    provisioning="pdns_api", api_url="https://ns2.example.net:8081",
                    api_key_encrypted=self.set.servers.first().api_key_encrypted)
        # The same after nothing but another way to the server.
        self.submit(api_url="https://192.0.2.51:8443", api_key="k")
        self.submit(provisioning="manual")
        self.assertContains(self.submit(DELETE="on"), "Delete them there by hand: example.com")

    def put(self, *servers, **fields):
        auth = {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(self.admin, 't')[1]}"}
        return self.client.put(
            f"/api/v2/nameserver-sets/{self.set.pk}",
            {"name": "a", "master_addresses": ["192.0.2.1"], "servers": servers, **fields},
            content_type="application/json", **auth)

    def rows(self):
        return [{"hostname": s.hostname, "address": s.address, "api_url": s.api_url,
                 "provisioning": s.provisioning} for s in self.set.servers.all()]

    def same_servers_elsewhere(self, *urls):
        """The servers without addresses, reached at other URLs."""
        for server, url in zip(self.set.servers.all(), urls, strict=True):
            self.secondaries[url] = self.secondaries.pop(server.api_url)
            Nameserver.objects.filter(pk=server.pk).update(api_url=url, address="")

    def test_another_api_host_without_an_address_takes_two_steps(self):
        new = {"api_url": "https://api.example.net:8443", "api_key": "new key"}
        elsewhere = self.secondaries[new["api_url"]] = FakePowerDNS()
        # It has our zones, as every secondary of the set. That proves nothing.
        elsewhere.add_zone("example.com.", kind="Slave", masters=["192.0.2.1"])
        elsewhere.api_key = "new key"
        self.remote.api_key = "key"
        self.set.servers.update(address="")
        one, two = self.rows()
        page = self.submit(**new)
        self.assertContains(page, "would become another machine. If it is still the same server")
        response = self.put(one, {**two, **new})
        self.assertEqual(response.status_code, 409)
        self.assertIn("in a second step", response.json()["detail"])
        self.assertEqual(elsewhere.keys, [], "a key was sent to a host nobody has confirmed")

        # The way the message names, in the form and through the API.
        for save in (lambda **changes: self.assertEqual(
                         self.submit(**changes).redirect_chain[-1][1], 302),
                     lambda **changes: self.assertEqual(
                         self.put(one, {**two, "address": "192.0.2.77", **changes}).status_code,
                         200)):
            Nameserver.objects.filter(hostname=two["hostname"]).update(
                address="", api_url=two["api_url"])
            save(address="192.0.2.77")
            save(address="192.0.2.77", **new)
            server = self.set.servers.get(hostname=two["hostname"])
            self.assertEqual((server.api_url, server.api_key), (new["api_url"], "new key"))
            Nameserver.objects.filter(pk=server.pk).update(
                api_key_encrypted=self.set.servers.first().api_key_encrypted)
        self.assertEqual(elsewhere.keys, [])
        self.assertIn("example.com.", self.remote.zones)

    def test_a_row_that_takes_over_another_server_gives_up_its_own(self):
        first = self.secondary("ns1.example.net")
        for urls in (("https://ns1.example.net:8081", "https://ns2.example.net:8081"),
                     ("https://api.example.net/ns1", "https://api.example.net/ns2")):
            with self.subTest(urls):
                self.same_servers_elsewhere(*urls)
                page = self.submit(DELETE="on", first={"api_url": urls[1], "api_key": "key"})
                self.assertContains(page, "ns1.example.net would become another machine")
                self.assertEqual(self.set.servers.count(), 2)
        self.submit("delete_placed_zones", DELETE="on",
                    first={"api_url": urls[1], "api_key": "key"})
        self.assertNotIn("example.com.", first.zones)
        self.assertIn("example.com.", self.remote.zones)
        self.assertTrue(self.zone.slave_states.get().placed)

    def test_two_servers_on_one_host_are_two_servers(self):
        first = self.secondary("ns1.example.net")
        for address, urls in (
            ("", ("https://api.example.net/ns1", "https://api.example.net/ns2")),
            ("", ("https://api.example.net:8081", "https://api.example.net:8082")),
            ("192.0.2.80", ("http://192.0.2.80:8081", "http://192.0.2.80:8082")),
        ):
            with self.subTest(urls):
                self.same_servers_elsewhere(*urls)
                self.set.servers.update(address=address)
                self.assertContains(self.submit(DELETE="on"), "still holds 1 zone")
        self.submit("delete_placed_zones", DELETE="on")
        self.assertNotIn("example.com.", self.remote.zones)
        self.assertIn("example.com.", first.zones)
        self.assertTrue(self.zone.slave_states.get().placed)

    def test_copies_that_are_not_ours_are_named_when_they_stay(self):
        self.zone.slave_states.update(placed=False)
        NameserverSet.objects.update(master_addresses=["203.0.113.9"])
        with transaction.atomic():
            page = self.submit("delete_placed_zones", DELETE="on")
            self.assertContains(page, "so they were left there")
            transaction.set_rollback(True)
        one, _two = self.rows()
        [left] = self.put(one, delete_placed_zones=True).json()["left_behind"]
        self.assertIn("ns2.example.net still has 1 zone(s)", left)
        self.assertIn("example.com", left)
        self.assertIn("example.com.", self.remote.zones)

    def test_of_two_rows_for_one_machine_the_better_knowledge_stays(self):
        State = SlaveZoneState.State
        two = self.set.servers.get(hostname="ns2.example.net.")
        own = SlaveZoneState.objects.filter(nameserver=two)
        for known, other, expected in (
            ({"state": State.CONFIRMED}, {"state": State.PENDING}, (State.CONFIRMED, False)),
            ({"state": State.PENDING}, {"state": State.CONFIRMED}, (State.CONFIRMED, False)),
            ({"state": State.CONFIRMED}, {"state": State.FAILED, "placed": True},
             (State.FAILED, True)),
        ):
            with self.subTest(known=known, other=other):
                own.update(**{"placed": False, "serial": None, **known})
                again = Nameserver.objects.create(
                    nameserver_set=self.set, hostname="alt.example.net", address=two.address,
                    provisioning=two.provisioning, api_url=two.api_url,
                    api_key_encrypted=two.api_key_encrypted)
                SlaveZoneState.objects.create(zone=self.zone, nameserver=again, **other)
                self.release("alt.example.net.", delete_zones=False)
                self.assertEqual((own.get().state, own.get().placed), expected)

    def test_a_server_renamed_through_the_api_keeps_its_zones_on_record(self):
        auth = {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(self.admin, 't')[1]}"}
        one, two = [{"hostname": s.hostname, "address": s.address, "api_url": s.api_url,
                     "provisioning": s.provisioning, "api_key": "k"}
                    for s in self.set.servers.all()]

        def put(*servers):
            return self.client.put(
                f"/api/v2/nameserver-sets/{self.set.pk}",
                {"name": "a", "master_addresses": ["192.0.2.1"], "servers": servers},
                content_type="application/json", **auth)

        self.assertEqual(put(one, {**two, "hostname": "new.example.net"}).status_code, 200)
        state = self.zone.slave_states.get(nameserver__hostname="new.example.net.")
        self.assertTrue(state.placed)
        self.assertEqual(put(one).status_code, 409)

    def test_a_server_deleted_and_added_again_keeps_its_zones_on_record(self):
        old = self.set.servers.get(hostname="ns2.example.net.")
        again = {"hostname": "new.example.net", "address": old.address, "position": 2,
                 "api_server_id": "localhost", "api_key": "k"}
        for mode in ({"provisioning": "manual"},
                     {"provisioning": "pdns_api", "api_url": old.api_url}):
            with self.subTest(mode), transaction.atomic():
                self.submit(DELETE="on", new={**again, **mode})
                [server] = self.set.servers.exclude(hostname="ns1.example.net.")
                self.assertEqual(server.hostname, "new.example.net.")
                self.assertTrue(self.zone.slave_states.get(nameserver=server).placed)
                transaction.set_rollback(True)

    def test_two_servers_entered_in_each_others_rows_keep_their_zones_on_record(self):
        one, two = self.set.servers.all()
        only_two = services.create_zone(self.admin, "example.org", nameserver_set=self.set)
        only_two.slave_states.filter(nameserver=one).delete()
        self.submit(address=one.address, api_url=one.api_url, api_key="k", first={
            "address": two.address, "api_url": two.api_url, "api_key": "k"})
        one.refresh_from_db()
        self.assertEqual(one.api_url, two.api_url)
        self.assertEqual(list(only_two.slave_states.values_list("nameserver", "placed")),
                         [(one.pk, True)])
        self.assertEqual(self.zone.slave_states.filter(placed=True).count(), 2)

    def test_a_zone_deleted_after_the_api_was_given_up_is_reported(self):
        self.submit(provisioning="manual")
        [left] = services.left_behind(services.delete_zone(self.admin, self.zone))
        self.assertIn("ns2.example.net", left)

    def test_a_repeated_preparation_that_fails_forgets_nothing(self):
        for method in ("get_zone", "update_zone"):
            self.set.master_addresses = [f"203.0.113.{len(method)}"]
            self.set.save()
            self.remote.fail = {method: BackendError("timeout")}
            slaves.provision_zone(self.zone)
            state = self.zone.slave_states.get(nameserver__hostname="ns2.example.net.")
            self.assertEqual((state.state, state.placed), (SlaveZoneState.State.FAILED, True))
        with self.assertRaises(Conflict):
            self.release("ns2.example.net.", delete_zones=False)

    def test_a_copy_that_was_seen_counts_although_nothing_says_who_put_it_there(self):
        states = self.zone.slave_states.filter(nameserver__hostname="ns2.example.net.")
        states.update(placed=False, state=SlaveZoneState.State.FAILED, serial=1)
        with self.assertRaises(Conflict):
            self.release("ns2.example.net.", delete_zones=False)

    def names(self):
        return {server.address: server.hostname for server in self.set.servers.all()}

    def test_names_change_hands_in_the_form(self):
        one, two = self.set.servers.all()
        self.submit(hostname="ns1.example.net", first={"hostname": "ns2.example.net."})
        self.assertEqual(self.names(), {one.address: two.hostname, two.address: one.hostname})
        self.assertEqual(self.zone.slave_states.filter(placed=True).count(), 2)
        self.submit(hostname=two.hostname, first={"hostname": one.hostname})
        self.assertEqual(self.names(), {one.address: one.hostname, two.address: two.hostname})

        self.submit("delete_placed_zones", DELETE="on", first={"hostname": "NS2.example.net"})
        self.assertEqual(self.names(), {one.address: "ns2.example.net."})
        self.assertNotIn("example.com.", self.remote.zones)
        self.assertIn("example.com.", self.secondary("ns1.example.net").zones)

    def test_a_name_used_twice_is_refused_before_anything_is_deleted(self):
        third = {"hostname": "NS1.example.net.", "provisioning": "manual", "position": 2,
                 "api_server_id": "localhost"}
        self.assertContains(self.submit(hostname="ns1.example.net"), "has this host name")
        self.assertContains(self.submit("delete_placed_zones", DELETE="on", new=third),
                            "has this host name")
        one, two = self.rows()
        for servers in ((one, {**one, "hostname": "NS1.example.net"}), (one, two, one)):
            response = self.put(*servers, delete_placed_zones=True)
            self.assertEqual(response.status_code, 400)
            self.assertIn("more than once", response.json()["detail"])
        self.assertIn("example.com.", self.remote.zones)
        self.assertEqual(self.set.servers.count(), 2)

    def test_names_change_hands_in_the_django_admin(self):
        self.admin.is_staff = self.admin.is_superuser = True
        self.admin.save()
        request = RequestFactory().post("/")
        request.user = self.admin
        inline = django_admin.site.get_model_admin(NameserverSet).get_inline_instances(request)[0]

        def formset(*hosts):
            data = {"servers-TOTAL_FORMS": 2, "servers-INITIAL_FORMS": 2}
            for index, (server, host) in enumerate(zip(self.set.servers.all(), hosts,
                                                       strict=True)):
                data |= {f"servers-{index}-id": server.pk, f"servers-{index}-hostname": host,
                         f"servers-{index}-nameserver_set": self.set.pk,
                         f"servers-{index}-provisioning": server.provisioning,
                         f"servers-{index}-api_server_id": "localhost",
                         f"servers-{index}-position": index}
            return inline.get_formset(request, self.set)(data, instance=self.set)

        self.assertFalse(formset("ns1.example.net", "ns1.example.net.").is_valid())
        swapped = formset("ns2.example.net", "ns1.example.net")
        self.assertTrue(swapped.is_valid(), swapped.errors)
        swapped.save()
        self.assertEqual([server.hostname for server in self.set.servers.all()],
                         ["ns2.example.net.", "ns1.example.net."])

    def test_zones_that_are_gone_are_on_record_whatever_fails_afterwards(self):
        self.client.raise_request_exception = False
        with mock.patch("apps.ui.forms.NameserverFormSet.save", side_effect=RuntimeError("x")):
            response = self.submit("delete_placed_zones", DELETE="on")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(self.set.servers.count(), 2)
        entry = AuditEntry.objects.get(object_type="zone_secondaries", action="delete")
        self.assertEqual((entry.after, entry.success), ({"zones": ["example.com."]}, False))
        self.assertIn("ns2.example.net", entry.summary)

    def test_giving_up_the_api_needs_no_key_and_keeps_none(self):
        one, two = self.rows()
        for mode in ("manual", "supermaster"):
            with self.subTest(mode=mode):
                server = self.set.servers.get(hostname="ns2.example.net.")
                server.provisioning, server.api_url = "pdns_api", "https://ns2.example.net:8081"
                server.api_key = "key"
                server.save()
                new = {"hostname": two["hostname"], "address": two["address"],
                       "provisioning": mode}
                self.assertEqual(self.put(one, new).status_code, 200)
                server.refresh_from_db()
                self.assertEqual((server.provisioning, server.api_url, server.api_key_encrypted),
                                 (mode, "", ""))
        # The key still does not follow a new address by itself.
        moved = {**one, "api_url": "https://ns9.example.net:8081"}
        moved.pop("api_key", None)
        self.assertEqual(self.put(moved).status_code, 400)

    def test_a_zone_created_without_an_answer_is_not_forgotten(self):
        create = self.remote.create_zone

        def answer_lost(*args, **kwargs):
            create(*args, **kwargs)
            raise BackendError("timeout")

        self.remote.create_zone = answer_lost
        self.remote.zones.clear()
        self.zone.slave_states.all().delete()
        slaves.provision_zone(self.zone)
        self.assertContains(self.submit(DELETE="on"), "may have 1 zone")
        self.assertEqual(self.set.servers.count(), 2)
        self.submit("delete_placed_zones", DELETE="on")
        self.assertNotIn("example.com.", self.remote.zones)
        self.assertEqual(self.set.servers.count(), 1)

    def test_a_server_that_was_never_reached_can_be_removed(self):
        self.remote.zones.clear()
        self.remote.fail = dict.fromkeys(("create_zone", "get_zone", "delete_zone"),
                                         BackendError("unreachable"))
        self.zone.slave_states.all().delete()
        services.create_zone(self.admin, "example.org", nameserver_set=self.set)
        slaves.provision_zone(self.zone)
        self.assertContains(self.submit(DELETE="on"), "may have 2 zone")
        self.remote.calls.clear()
        page = self.submit("delete_placed_zones", DELETE="on")
        self.assertContains(page, "could not be asked about 2 zone")
        self.assertContains(page, "example.com, example.org")
        self.assertEqual(self.set.servers.count(), 1)
        # Not one timeout per zone.
        self.assertEqual(len(self.remote.calls), 1)

    def test_a_server_that_is_gone_can_be_removed_after_its_api_is_given_up(self):
        self.remote.fail = dict.fromkeys(("get_zone", "delete_zone"), BackendError("unreachable"))
        self.assertContains(self.submit("delete_placed_zones", DELETE="on"), "keeps its place")
        self.submit(provisioning="manual")
        self.assertContains(self.submit(DELETE="on"), "Delete them there by hand: example.com")
        self.assertEqual(self.set.servers.count(), 1)

    def test_deleting_a_set_names_a_way_that_works(self):
        self.pdns.replace_rrset("example.com.", "example.com.", "NS", 3600, [
            {"content": "ns1.example.net."}, {"content": "ns2.example.net."}])
        other = _set("b", "ns5.example.net")
        services.apply_nameserver_set(self.admin, self.zone, other)
        with self.assertRaises(Conflict) as caught:
            services.delete_nameserver_set(self.admin, self.set)
        self.assertIn("prepare their secondaries", str(caught.exception))
        self.assertNotIn("Ask for", str(caught.exception))
        services.apply_nameserver_set(self.admin, self.zone, update_ns_records=True)
        services.apply_nameserver_set(self.admin, self.zone)
        self.assertEqual(services.delete_nameserver_set(self.admin, self.set), [])

    def test_deleting_a_set_says_what_is_left_to_do_by_hand(self):
        self.submit(provisioning="manual")
        services.apply_nameserver_set(self.admin, self.zone, _set("b", "ns5.example.net"),
                                      update_ns_records=True)
        services.apply_nameserver_set(self.admin, self.zone)
        auth = {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(self.admin, 't')[1]}"}
        response = self.client.delete(f"/api/v2/nameserver-sets/{self.set.pk}", **auth)
        self.assertEqual(response.status_code, 200)
        self.assertIn("ns2.example.net", response.json()["left_behind"][0])

    def test_the_api_asks_before_it_deletes_zones(self):
        auth = {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(self.admin, 't')[1]}"}
        path = f"/api/v2/nameserver-sets/{self.set.pk}"
        body = self.client.get("/api/v2/nameserver-sets", **auth).json()[0]
        payload = {"name": "a", "master_addresses": ["192.0.2.1"], "servers": [
            {key: server[key] for key in ("hostname", "address", "provisioning", "api_url")}
            for server in body["servers"][:1]]}
        response = self.client.put(path, payload, content_type="application/json", **auth)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.set.servers.count(), 2)
        response = self.client.put(path, {**payload, "delete_placed_zones": True},
                                   content_type="application/json", **auth)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn("example.com.", self.remote.zones)

    def test_the_api_says_where_a_deleted_zone_is_left(self):
        auth = {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(self.admin, 't')[1]}"}
        path = f"/api/v2/zones/{self.zone.pk}"
        self.remote.fail = {"delete_zone": BackendError("timeout")}
        response = self.client.delete(path, **auth)
        self.assertEqual(response.status_code, 200)
        [left] = response.json()["left_behind"]
        self.assertIn("ns2.example.net", left)

    def test_ns_records_can_be_written_for_the_set_a_zone_has(self):
        self.pdns.replace_rrset("example.com.", "example.com.", "NS", 3600,
                                [{"content": "old.example.net."}])
        services.update_zone_settings(self.admin, self.zone, update_ns_records=True)
        self.assertEqual(self.pdns.contents("example.com.", "example.com.", "NS"),
                         ["ns1.example.net.", "ns2.example.net."])
        with self.assertRaises(ValidationFailed):
            services.update_zone_settings(
                self.admin, Zone.objects.create(name="example.org."), update_ns_records=True)

    def test_ns_records_that_wait_for_approval_are_not_reported_as_written(self):
        Zone.objects.update(approval_required=True)
        self.zone.refresh_from_db()
        result = services.apply_nameserver_set(self.admin, self.zone, update_ns_records=True)
        self.assertEqual(result["ns_records"], [])
        self.assertEqual(result["ns_change_request"], ChangeRequest.objects.get().pk)


class InputTests(Base):
    def test_a_netmask_is_stored_the_way_powerdns_reads_it(self):
        zone = services.create_zone(self.admin, "example.com")
        services.update_transfer_settings(
            self.admin, zone, allow_axfr_from=["192.0.2.0/255.255.255.0", "192.0.2.9", "AUTO-NS"])
        self.assertEqual(self.pdns.metadata["example.com."]["ALLOW-AXFR-FROM"],
                         ["192.0.2.0/24", "192.0.2.9", "AUTO-NS"])
        saved = services.save_nameserver_set(
            self.admin, NameserverSet(name="n", allow_axfr=["192.0.2.0/255.255.255.0"]))
        self.assertEqual(saved.allow_axfr, ["192.0.2.0/24"])

    def test_a_restored_zone_goes_on_above_its_serial(self):
        Zone.objects.create(name="example.com.", serial=3026122109, missing_since=timezone.now(),
                            nameserver_set=_set("a", "ns1.example.net"))
        services.create_zone(self.admin, "example.com")
        soa = self.pdns.contents("example.com.", "example.com.", "SOA")[0]
        self.assertGreater(int(soa.split()[2]), 3026122109)

    def test_null_characters_are_refused(self):
        zone = services.create_zone(self.admin, "example.com")
        for call in (
            lambda: services.create_zone(self.admin, "a\0.example"),
            lambda: services.create_zone(self.admin, "a.example", description="a\0"),
            lambda: services.update_zone_settings(self.admin, zone, description="a\0"),
            lambda: services.save_nameserver_set(self.admin, NameserverSet(name="a\0")),
            lambda: importer.stage_import(self.admin, zone_name="example.com", content="",
                                          filename="a\0"),
            lambda: importer.stage_import(self.admin, zone_name="a\0.example", content=""),
            lambda: importer.stage_bulk_import(self.admin, filename="a\0.zip", data=b""),
        ):
            with self.assertRaises(ValidationFailed):
                call()

    def test_the_origin_of_a_file_is_found_in_linear_time(self):
        started = time.monotonic()
        archive.guess_zone_name("unknown", "\n" * 200_000)
        archive.guess_zone_name("unknown", "@ IN SOA " + "( " * 100_000)
        self.assertLess(time.monotonic() - started, 5)


class SyncTests(Base):
    def test_healthy_zones_are_neither_repaired_nor_asked_one_by_one(self):
        for name in ("a.example.", "b.example."):
            self.pdns.add_zone(name, soa_edit_api="INCREASE")
        services.sync_zone_list()
        self.pdns.calls.clear()

        result = services.sync_zone_list()

        self.assertEqual(result["serial_repairs"], 0)
        self.assertEqual(self.pdns.updates, [])
        self.assertEqual(self.pdns.calls, [("list_zones", "")])
        self.assertFalse(AuditEntry.objects.filter(summary__contains="repaired").exists())

    def test_a_broken_zone_is_repaired_when_it_is_adopted(self):
        self.pdns.add_zone("a.example.", soa_edit_api="")
        self.assertEqual(services.sync_zone_list()["serial_repairs"], 1)
        self.assertEqual(self.pdns.updates, [("a.example.", {"soa_edit_api": "DEFAULT"})])

    def test_a_zone_that_breaks_later_is_repaired_by_the_refresh(self):
        self.pdns.add_zone("a.example.")
        services.sync_zone_list()
        self.pdns.zones["a.example."]["soa_edit_api"] = "INCEPTION-INCREMENT"
        tasks.refresh_mirrors()
        self.assertEqual(self.pdns.updates, [("a.example.", {"soa_edit_api": "DEFAULT"})])

    def test_a_transferred_zone_is_not_repaired(self):
        self.pdns.add_zone("a.example.", kind="Slave", soa_edit_api="")
        services.sync_zone_list()
        self.assertEqual(self.pdns.updates, [])

    def test_a_missing_zone_keeps_everything_and_recovers(self):
        user = User.objects.create(username="editor")
        self.pdns.add_zone("a.example.")
        services.sync_zone_list()
        zone = Zone.objects.get()
        Zone.objects.update(approval_required=True)
        ZoneAssignment.objects.create(zone=zone, user=user, level=AccessLevel.EDIT)
        ChangeRequest.objects.create(zone=zone, summary="x", operations=[], requested_by=user)
        kept = self.pdns.zones

        self.pdns.zones = {}
        for _run in range(3):
            result = services.sync_zone_list()
        zone.refresh_from_db()
        self.assertEqual(result["missing"], 1)
        self.assertIsNotNone(zone.missing_since)
        self.assertTrue(zone.sync_error)
        self.assertEqual(AuditEntry.objects.filter(summary__contains="missing").count(), 1)

        self.pdns.zones = kept
        services.sync_zone_list()
        zone.refresh_from_db()
        self.assertIsNone(zone.missing_since)
        self.assertEqual(zone.sync_error, "")
        self.assertTrue(zone.approval_required)
        self.assertEqual((zone.assignments.count(), zone.change_requests.count()), (1, 1))

    def test_a_zone_created_during_the_sync_is_not_missing(self):
        def list_zones(**kwargs):
            Zone.objects.create(name="new.example.", approval_required=True)
            return []

        self.pdns.list_zones = list_zones
        self.assertEqual(services.sync_zone_list()["missing"], 0)

    def test_a_zone_created_during_the_sync_is_not_adopted_twice(self):
        self.pdns.add_zone("new.example.")
        listed = self.pdns.list_zones()

        def list_zones(**kwargs):
            Zone.objects.create(name="new.example.", approval_required=True)
            return listed

        self.pdns.list_zones = list_zones
        self.assertEqual(services.sync_zone_list()["created"], 0)
        self.assertTrue(Zone.objects.get().approval_required)


class RefreshOrderTests(Base):
    def test_new_zones_come_first_and_failing_ones_go_to_the_back(self):
        now = timezone.now()
        Zone.objects.create(name="old.example.", refresh_attempted_at=now - timedelta(days=1))
        Zone.objects.create(name="new.example.")
        for name in ("old.example.", "new.example."):
            self.pdns.add_zone(name)
        Zone.objects.create(name="broken.example.",
                            refresh_attempted_at=now - timedelta(days=2))

        refreshed = []
        for _run in range(3):
            self.pdns.calls.clear()
            tasks.refresh_mirrors(limit=1)
            refreshed += [zone for method, zone in self.pdns.calls if method == "get_zone"]

        self.assertEqual(refreshed, ["new.example.", "broken.example.", "old.example."])
        self.assertTrue(Zone.objects.get(name="broken.example.").sync_error)


class AssignTests(Base):
    def test_an_unknown_level_is_refused_before_it_is_stored(self):
        zone = Zone.objects.create(name="example.com.")
        with self.assertRaises(ValidationFailed):
            services.assign(self.admin, zone, target_user=self.admin, level="admin")
        self.assertFalse(ZoneAssignment.objects.exists())


class TransferSettingsTests(Base):
    def setUp(self):
        super().setUp()
        self.zone = Zone.objects.create(name="example.com.")

    def _resolve(self, name, rdtype, **kwargs):
        if name == "ns3.example.net" and rdtype == "A":
            return ["198.51.100.7"]
        raise Exception("no such name")

    def test_names_are_resolved_for_notify(self):
        with mock.patch("dns.resolver.resolve", side_effect=self._resolve):
            after = services.update_transfer_settings(
                self.admin, self.zone,
                also_notify=["ns3.example.net", "192.0.2.1:5300", "[2001:db8::1]:53",
                             "2001:db8::2"])
        self.assertEqual(after["also_notify"],
                         ["198.51.100.7", "192.0.2.1:5300", "[2001:db8::1]:53", "2001:db8::2"])

    def test_a_name_that_does_not_resolve_is_refused_and_nothing_written(self):
        with mock.patch("dns.resolver.resolve", side_effect=self._resolve), \
                self.assertRaises(ValidationFailed) as caught:
            services.update_transfer_settings(self.admin, self.zone,
                                              also_notify=["192.0.2.1", "gone.example.net"],
                                              allow_axfr_from=["192.0.2.0/24"])
        self.assertIn("gone.example.net", str(caught.exception))
        self.assertEqual(self.pdns.metadata, {})

    def test_a_transfer_acl_entry_powerdns_cannot_read_is_refused(self):
        with self.assertRaises(ValidationFailed):
            services.update_transfer_settings(self.admin, self.zone,
                                              allow_axfr_from=["ns3.example.net"])
        services.update_transfer_settings(self.admin, self.zone,
                                          allow_axfr_from=["192.0.2.0/24", "AUTO-NS"])
        nameserver_set = _set("a", "ns1.example.net", allow_axfr=["not-a-network"])
        with self.assertRaises(ValidationFailed):
            services.save_nameserver_set(self.admin, nameserver_set)


class MoveTests(Base):
    """A zone that changes its nameserver set."""

    def setUp(self):
        super().setUp()
        self.old = _set("old", "old.example.net")
        self.new = _set("new", "new.example.net")
        self.zone = services.create_zone(self.admin, "example.com", nameserver_set=self.old)
        self.remote = self.secondary("old.example.net")

    def _point_ns_to(self, *hosts):
        self.pdns.replace_rrset("example.com.", "example.com.", "NS", 3600,
                                [{"content": host} for host in hosts])

    def test_an_old_secondary_clients_are_still_sent_to_keeps_the_zone(self):
        services.apply_nameserver_set(self.admin, self.zone, self.new)
        self.assertIn("example.com.", self.remote.zones)
        state = self.zone.slave_states.get(nameserver__hostname="old.example.net.")
        self.assertEqual(state.state, SlaveZoneState.State.LEFTOVER)

        # Once the NS records have moved, preparing the secondaries clears it.
        self._point_ns_to("new.example.net.")
        slaves.provision_zone(self.zone)
        self.assertNotIn("example.com.", self.remote.zones)
        self.assertEqual([s.nameserver.hostname for s in self.zone.slave_states.all()],
                         ["new.example.net."])

    def test_an_old_secondary_nobody_is_sent_to_loses_the_zone_at_once(self):
        self._point_ns_to("other.example.net.")
        services.apply_nameserver_set(self.admin, self.zone, self.new)
        self.assertNotIn("example.com.", self.remote.zones)

    def test_unreadable_ns_records_keep_the_zone(self):
        self._point_ns_to("other.example.net.")
        self.pdns.fail = {"get_zone": BackendError("timeout")}
        services.apply_nameserver_set(self.admin, self.zone, self.new)
        self.assertIn("example.com.", self.remote.zones)

    def test_a_server_that_is_in_both_sets_is_not_touched(self):
        self._point_ns_to("other.example.net.")
        both = _set("both", "old.example.net")
        services.apply_nameserver_set(self.admin, self.zone, both)
        self.assertIn("example.com.", self.remote.zones)
        self.assertEqual(self.zone.slave_states.count(), 1)

    def test_a_manual_secondary_is_named_until_it_stops_answering(self):
        manual = _set("manual", "manual.example.net", api=False)
        zone = services.create_zone(self.admin, "second.example", nameserver_set=manual)
        self.pdns.replace_rrset(zone.name, zone.name, "NS", 3600,
                                [{"content": "new.example.net."}])
        services.apply_nameserver_set(self.admin, zone, self.new)
        state = zone.slave_states.get(nameserver__hostname="manual.example.net.")
        self.assertIn("by hand", state.message)

        with mock.patch("dns.query.udp", side_effect=_answers(serial=1)):
            slaves.check_zone(zone)
        self.assertIn("Still answers", zone.slave_states.get(pk=state.pk).message)
        with mock.patch("dns.query.udp", side_effect=_answers(rcode=dns.rcode.REFUSED)):
            slaves.check_zone(zone)
        self.assertFalse(zone.slave_states.filter(pk=state.pk).exists())

    def test_deleting_the_zone_reaches_the_old_secondaries_too(self):
        services.apply_nameserver_set(self.admin, self.zone, self.new)
        services.delete_zone(self.admin, self.zone)
        self.assertNotIn("example.com.", self.remote.zones)


def _answers(serial=None, rcode=dns.rcode.NOERROR):
    def udp(query, address, timeout):
        response = dns.message.make_response(query)
        response.set_rcode(rcode)
        if serial is not None:
            response.answer.append(dns.rrset.from_text(
                query.question[0].name, 300, "IN", "SOA",
                f"ns1.example.com. h.example.com. {serial} 1 1 1 1"))
        return response
    return udp


class CheckTests(Base):
    def test_a_missed_change_shows_although_the_served_serial_is_ahead(self):
        zone = services.create_zone(self.admin, "example.com",
                                    nameserver_set=_set("a", "ns1.example.net"))
        # default-soa-edit=INCEPTION-INCREMENT from Thursday to Saturday.
        self.pdns.zones["example.com."].update(serial=2026121802, edited_serial=2026121803)
        Zone.objects.update(serial=2026121802)
        zone.refresh_from_db()

        with mock.patch("dns.query.udp", side_effect=_answers(serial=2026121802)):
            slaves.check_zone(zone)
        state = zone.slave_states.get()
        self.assertTrue(state.is_behind)
        self.assertIn("behind", state.message)

        with mock.patch("dns.query.udp", side_effect=_answers(serial=2026121803)):
            slaves.check_zone(zone)
        self.assertFalse(zone.slave_states.get().is_behind)


class RolloutTests(Base):
    def setUp(self):
        super().setUp()
        self.set = _set("a", "ns1.example.net")
        self.zones = [services.create_zone(self.admin, name, nameserver_set=self.set)
                      for name in ("a.example", "b.example", "c.example")]
        self.pdns.metadata.clear()

    def test_a_rollout_reaches_every_zone_and_records_failures(self):
        del self.pdns.zones["b.example."]
        original = self.pdns.set_metadata
        self.pdns.set_metadata = lambda zone, *args: (self.pdns._zone(zone),
                                                      original(zone, *args))
        with self.captureOnCommitCallbacks(execute=True):
            started = services.start_set_rollout(self.admin, self.set)
        self.assertEqual((started["state"], started["total"]), ("running", 3))

        self.set.refresh_from_db()
        self.assertEqual(self.set.rollout["state"], "done")
        self.assertEqual(self.set.rollout["applied"], 2)
        self.assertEqual([f["zone"] for f in self.set.rollout["failed"]], ["b.example."])
        self.assertEqual(set(self.pdns.metadata), {"a.example.", "c.example."})

    def test_saving_with_apply_starts_it_in_the_background(self):
        with self.captureOnCommitCallbacks() as callbacks:
            services.save_nameserver_set(self.admin, self.set, apply_to_zones=True)
        self.assertEqual(len(callbacks), 1)
        self.assertEqual(self.pdns.metadata, {})

    def test_it_continues_where_it_stopped_and_a_newer_run_replaces_it(self):
        started = services.start_set_rollout(self.admin, self.set)
        with mock.patch("apps.zones.services.time") as clock:
            clock.monotonic.side_effect = [0, 0, 99]
            self.assertTrue(services.continue_set_rollout(self.set.pk, self.admin,
                                                          started["run"], seconds=10))
        self.assertEqual(set(self.pdns.metadata), {"a.example."})
        self.pdns.metadata.clear()
        self.assertFalse(services.continue_set_rollout(self.set.pk, self.admin,
                                                       started["run"], seconds=60))
        self.assertEqual(set(self.pdns.metadata), {"b.example.", "c.example."})

        first = services.start_set_rollout(self.admin, self.set)
        second = services.start_set_rollout(self.admin, self.set)
        self.pdns.metadata.clear()
        services.continue_set_rollout(self.set.pk, self.admin, first["run"], seconds=60)
        self.assertEqual(self.pdns.metadata, {})
        services.continue_set_rollout(self.set.pk, self.admin, second["run"], seconds=60)
        self.assertEqual(len(self.pdns.metadata), 3)

    def test_a_broker_that_is_down_is_reported(self):
        with mock.patch("apps.zones.tasks.apply_nameserver_set_to_zones.delay",
                        side_effect=OSError("refused")), self.assertRaises(BackendError), \
                self.captureOnCommitCallbacks(execute=True):
            services.start_set_rollout(self.admin, self.set)
        self.set.refresh_from_db()
        self.assertEqual(self.set.rollout["state"], "failed")


class DjangoAdminTests(TestCase):
    def test_zones_and_change_requests_cannot_be_changed_in_the_django_admin(self):
        request = RequestFactory().get("/admin/")
        request.user = User.objects.create(username="root", is_superuser=True, is_staff=True,
                                           is_dns_admin=True)
        for model in (Zone, ChangeRequest):
            with self.subTest(model=model.__name__):
                model_admin = django_admin.site._registry[model]
                self.assertTrue(model_admin.has_view_permission(request))
                self.assertFalse(model_admin.has_add_permission(request))
                self.assertFalse(model_admin.has_change_permission(request))
                self.assertFalse(model_admin.has_delete_permission(request))
        for inline in django_admin.site._registry[Zone].get_inline_instances(request):
            self.assertFalse(inline.has_change_permission(request))
            self.assertFalse(inline.has_add_permission(request, None))
            self.assertFalse(inline.has_delete_permission(request))
