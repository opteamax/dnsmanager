"""Nameserver sets: what a zone inherits, and what is never changed silently."""

from unittest import mock

from django.test import TestCase

from apps.accounts.models import User
from apps.core.exceptions import Conflict, PermissionDenied, ValidationFailed
from apps.zones import services
from apps.zones.models import Nameserver, NameserverSet, SlaveZoneState, Zone


class FakeClient:
    """PowerDNS, reduced to what these tests need to observe."""

    def __init__(self):
        self.created = []
        self.metadata = {}
        self.rrsets = []
        self.notified = []

    def create_zone(self, name, soa_edit_api="DEFAULT", **kwargs):
        self.created.append({"name": name, "soa_edit_api": soa_edit_api, **kwargs})
        return {"name": name}

    def replace_rrset(self, zone, name, rtype, ttl, records, comments=None):
        self.rrsets.append({"zone": zone, "name": name, "type": rtype,
                            "records": [r["content"] for r in records]})

    def set_metadata(self, zone, kind, values):
        self.metadata.setdefault(zone, {})[kind] = values

    def get_metadata(self, zone, kind):
        return self.metadata.get(zone, {}).get(kind, [])

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [], "dnssec": False, "soa_edit_api": "DEFAULT"}

    def update_zone(self, zone, **fields):
        self.metadata.setdefault(zone, {}).update(fields)

    def patch_rrsets(self, zone, rrsets):
        self.rrsets.append({"zone": zone, "patch": rrsets})

    def notify(self, zone):
        self.notified.append(zone)


class NameserverSetTestCase(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.operator = User.objects.create(username="operator")
        self.client_stub = FakeClient()

        patcher = mock.patch("apps.zones.services.get_client", return_value=self.client_stub)
        patcher.start()
        self.addCleanup(patcher.stop)
        mirror = mock.patch("apps.zones.services.refresh_zone_mirror")
        mirror.start()
        self.addCleanup(mirror.stop)

        self.public = NameserverSet.objects.create(
            name="Public", is_default=True,
            allow_axfr=["192.0.2.0/24"],
            tsig_keys=["transfer-key"],
            soa_mail="hostmaster.example.com.",
            master_addresses=["203.0.113.1"],
        )
        Nameserver.objects.create(nameserver_set=self.public, hostname="ns1.example.com.",
                                  address="192.0.2.53", position=0,
                                  provisioning=Nameserver.Provisioning.SUPERMASTER)
        Nameserver.objects.create(nameserver_set=self.public, hostname="ns2.example.com.",
                                  address="2001:db8::53", position=1,
                                  provisioning=Nameserver.Provisioning.MANUAL)

        self.internal = NameserverSet.objects.create(name="Internal")
        Nameserver.objects.create(nameserver_set=self.internal,
                                  hostname="ns1.internal.example.", address="10.0.0.53")


class ModelTests(NameserverSetTestCase):
    def test_only_one_set_is_the_default(self):
        self.internal.is_default = True
        self.internal.save()

        self.public.refresh_from_db()
        self.assertFalse(self.public.is_default)
        self.assertEqual(NameserverSet.get_default(), self.internal)

    def test_nameservers_are_canonicalised(self):
        nameserver_set = NameserverSet.objects.create(name="Sloppy")
        Nameserver.objects.create(nameserver_set=nameserver_set, hostname="ns1.example.net")
        Nameserver.objects.create(nameserver_set=nameserver_set, hostname=" ns2.example.net ")
        self.assertEqual(nameserver_set.nameservers,
                         ["ns1.example.net.", "ns2.example.net."])

    def test_a_stealth_secondary_is_notified_but_not_published(self):
        stealth = Nameserver.objects.create(
            nameserver_set=self.public, hostname="hidden.example.com.",
            address="192.0.2.99", include_in_ns=False, position=9,
        )
        self.assertNotIn(stealth.hostname, self.public.nameservers)
        self.assertIn("192.0.2.99", self.public.notify_targets)

    def test_the_soa_primary_falls_back_to_the_first_nameserver(self):
        self.assertEqual(self.public.primary, "ns1.example.com.")
        self.public.soa_primary = "hidden.example.com"
        self.public.save()
        self.assertEqual(self.public.primary, "hidden.example.com.")


class ZoneCreationTests(NameserverSetTestCase):
    def test_a_new_zone_uses_the_default_set(self):
        zone = services.create_zone(self.admin, "example.com")

        self.assertEqual(zone.nameserver_set, self.public)
        self.assertEqual(self.client_stub.created[0]["nameservers"],
                         ["ns1.example.com.", "ns2.example.com."])

    def test_the_sets_notify_and_transfer_values_reach_powerdns(self):
        services.create_zone(self.admin, "example.com")
        metadata = self.client_stub.metadata["example.com."]

        # Addresses, not names: PowerDNS ignores host names in ALSO-NOTIFY.
        self.assertEqual(metadata["ALSO-NOTIFY"], ["192.0.2.53", "2001:db8::53"])
        self.assertEqual(metadata["ALLOW-AXFR-FROM"], ["192.0.2.0/24"])
        self.assertEqual(metadata["TSIG-ALLOW-AXFR"], ["transfer-key"])

    def test_the_soa_is_built_from_the_set(self):
        services.create_zone(self.admin, "example.com")
        soa = next(r for r in self.client_stub.rrsets if r.get("type") == "SOA")
        self.assertTrue(soa["records"][0].startswith(
            "ns1.example.com. hostmaster.example.com."
        ))

    def test_notify_targets_are_resolved_before_they_are_written(self):
        Nameserver.objects.create(nameserver_set=self.public, hostname="by-name.example.com.",
                                  position=5)

        def resolve(name, rdtype, **kwargs):
            if rdtype != "A":
                raise Exception("no AAAA record")
            return ["198.51.100.7"]

        with mock.patch("dns.resolver.resolve", side_effect=resolve):
            addresses, unresolved = self.public.resolved_notify_targets()

        self.assertIn("198.51.100.7", addresses)
        self.assertEqual(unresolved, [])

    def test_a_notify_name_that_does_not_resolve_is_reported_not_dropped(self):
        Nameserver.objects.create(nameserver_set=self.public, hostname="gone.example.com.",
                                  position=5)

        with mock.patch("dns.resolver.resolve", side_effect=Exception("NXDOMAIN")):
            addresses, unresolved = self.public.resolved_notify_targets()

        self.assertEqual(unresolved, ["gone.example.com"])
        self.assertEqual(addresses, ["192.0.2.53", "2001:db8::53"])

    def test_an_explicit_set_wins_over_the_default(self):
        zone = services.create_zone(self.admin, "internal.example",
                                    nameserver_set=self.internal)
        self.assertEqual(zone.nameserver_set, self.internal)
        self.assertEqual(self.client_stub.metadata["internal.example."]["ALSO-NOTIFY"],
                         ["10.0.0.53"])

    def test_explicit_nameservers_still_work_without_a_set(self):
        zone = services.create_zone(self.admin, "special.example",
                                    nameservers=["ns.special.example."])
        self.assertIsNone(zone.nameserver_set)
        self.assertEqual(self.client_stub.created[0]["nameservers"],
                         ["ns.special.example."])


class ApplyTests(NameserverSetTestCase):
    def setUp(self):
        super().setUp()
        self.zone = services.create_zone(self.admin, "example.com")
        self.client_stub.rrsets.clear()

    def test_changing_the_set_rewrites_the_metadata_immediately(self):
        services.apply_nameserver_set(self.admin, self.zone, self.internal)

        self.zone.refresh_from_db()
        self.assertEqual(self.zone.nameserver_set, self.internal)
        self.assertEqual(self.client_stub.metadata["example.com."]["ALSO-NOTIFY"],
                         ["10.0.0.53"])

    def test_the_ns_records_are_not_touched_unless_asked(self):
        services.apply_nameserver_set(self.admin, self.zone, self.internal)
        self.assertEqual(self.client_stub.rrsets, [],
                         "apex NS records must never change as a side effect")

    def test_the_ns_records_are_rewritten_on_request(self):
        with mock.patch("apps.records.service.get_client", return_value=self.client_stub):
            services.apply_nameserver_set(self.admin, self.zone, self.internal,
                                          update_ns_records=True)
        patched = [r for r in self.client_stub.rrsets if "patch" in r]
        self.assertTrue(patched)
        contents = [rec["content"] for rec in patched[0]["patch"][0]["records"]]
        self.assertEqual(contents, ["ns1.internal.example."])

    def test_applying_to_every_zone_reports_failures_without_stopping(self):
        services.create_zone(self.admin, "second.example")
        calls = {"n": 0}

        def flaky(user, zone, nameserver_set=None, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("PowerDNS said no")

        with mock.patch("apps.zones.services.apply_nameserver_set", side_effect=flaky):
            result = services.apply_set_to_zones(self.admin, self.public)

        self.assertEqual(result["applied"], 1)
        self.assertEqual(len(result["failed"]), 1)


class AdministrationTests(NameserverSetTestCase):
    def test_only_administrators_may_manage_sets(self):
        with self.assertRaises(PermissionDenied):
            services.save_nameserver_set(self.operator, NameserverSet(name="x"))

    def test_a_saved_set_without_nameservers_is_refused(self):
        empty = NameserverSet.objects.create(name="empty")
        with self.assertRaises(ValidationFailed):
            services.save_nameserver_set(self.admin, empty)

    def test_a_set_still_in_use_cannot_be_deleted(self):
        services.create_zone(self.admin, "example.com")
        with self.assertRaises(Conflict) as caught:
            services.delete_nameserver_set(self.admin, self.public)
        self.assertIn("still use this set", str(caught.exception))

    def test_an_unused_set_can_be_deleted(self):
        services.delete_nameserver_set(self.admin, self.internal)
        self.assertFalse(NameserverSet.objects.filter(name="Internal").exists())

    def test_a_zones_protected_set_survives_a_delete_attempt(self):
        zone = services.create_zone(self.admin, "example.com")
        with self.assertRaises(Conflict):
            services.delete_nameserver_set(self.admin, self.public)
        zone.refresh_from_db()
        self.assertEqual(zone.nameserver_set, self.public)


class SlaveProvisioningTests(NameserverSetTestCase):
    """How a zone reaches each secondary — the part a hidden primary hides."""

    def setUp(self):
        super().setUp()
        self.api_server = Nameserver.objects.create(
            nameserver_set=self.public, hostname="ns3.example.com.", address="192.0.2.63",
            provisioning=Nameserver.Provisioning.API, api_url="https://ns3.example.com:8081",
            position=2,
        )
        self.api_server.api_key = "secret-key"
        self.api_server.save()

    def test_the_api_key_is_encrypted_at_rest_and_readable_back(self):
        stored = Nameserver.objects.get(pk=self.api_server.pk)
        self.assertNotIn("secret-key", stored.api_key_encrypted)
        self.assertEqual(stored.api_key, "secret-key")

    def test_creating_a_zone_provisions_each_secondary_in_its_own_way(self):

        created = {}

        class SlaveClient:
            def __init__(self, **kwargs):
                created["kwargs"] = kwargs

            def create_zone(self, name, **kwargs):
                created["zone"] = {"name": name, **kwargs}

        with mock.patch("apps.zones.slaves.PowerDNSClient", SlaveClient):
            zone = services.create_zone(self.admin, "example.com")

        states = {s.nameserver.hostname: s for s in zone.slave_states.all()}
        self.assertEqual(states["ns1.example.com."].state, SlaveZoneState.State.NOTIFIED)
        self.assertEqual(states["ns2.example.com."].state, SlaveZoneState.State.MANUAL)
        self.assertEqual(states["ns3.example.com."].state, SlaveZoneState.State.CREATED)

        # The API secondary is created as a slave pointing back at this primary.
        self.assertEqual(created["zone"]["name"], "example.com.")
        self.assertEqual(created["zone"]["kind"], "Slave")
        self.assertEqual(created["zone"]["masters"], ["203.0.113.1"])
        self.assertEqual(created["kwargs"]["api_key"], "secret-key")

    def test_an_api_secondary_without_master_addresses_is_refused_clearly(self):

        self.public.master_addresses = []
        self.public.save()
        zone = services.create_zone(self.admin, "example.com")

        state = zone.slave_states.get(nameserver=self.api_server)
        self.assertEqual(state.state, SlaveZoneState.State.FAILED)
        self.assertIn("no primary addresses", state.message)

    def test_a_failing_secondary_does_not_stop_the_others_or_the_zone(self):
        class BrokenClient:
            def __init__(self, **kwargs):
                pass

            def create_zone(self, name, **kwargs):
                raise RuntimeError("connection refused")

        with mock.patch("apps.zones.slaves.PowerDNSClient", BrokenClient):
            zone = services.create_zone(self.admin, "example.com")

        self.assertTrue(Zone.objects.filter(pk=zone.pk).exists())
        states = {s.nameserver.hostname: s.state for s in zone.slave_states.all()}
        self.assertEqual(states["ns3.example.com."], SlaveZoneState.State.FAILED)
        self.assertEqual(states["ns1.example.com."], SlaveZoneState.State.NOTIFIED)

    def test_an_existing_zone_on_the_secondary_is_success_not_failure(self):
        class ExistingClient:
            def __init__(self, **kwargs):
                pass

            def create_zone(self, name, **kwargs):
                raise RuntimeError("Domain 'example.com.' already exists")

            def get_zone(self, name, with_records=True):
                return {"name": name, "kind": "Slave", "masters": ["203.0.113.1:53"]}

        with mock.patch("apps.zones.slaves.PowerDNSClient", ExistingClient):
            zone = services.create_zone(self.admin, "example.com")

        state = zone.slave_states.get(nameserver=self.api_server)
        self.assertEqual(state.state, SlaveZoneState.State.CREATED)
        self.assertIn("Already present", state.message)

    def test_deleting_a_zone_removes_it_from_api_secondaries_only(self):
        from apps.zones import slaves

        deleted = []

        class SlaveClient:
            def __init__(self, **kwargs):
                pass

            def create_zone(self, name, **kwargs):
                return {}

            def delete_zone(self, name):
                deleted.append(name)

        with mock.patch("apps.zones.slaves.PowerDNSClient", SlaveClient):
            zone = services.create_zone(self.admin, "example.com")
            results = slaves.deprovision_zone(zone)

        self.assertEqual(deleted, ["example.com."])
        manual = [r for r in results if r["state"] == "manual"]
        self.assertTrue(manual, "a manual secondary must be reported, not silently skipped")

    def test_checking_reports_the_serial_each_secondary_answers_with(self):
        from apps.zones import slaves

        zone = services.create_zone(self.admin, "example.com")
        zone.serial = 5
        zone.save()

        class Rdata:
            serial = 4

        class RRset(list):
            rdtype = __import__("dns.rdatatype", fromlist=["SOA"]).SOA

        answer = mock.Mock()
        answer.answer = [RRset([Rdata()])]

        with mock.patch("dns.query.udp", return_value=answer):
            results = slaves.check_zone(zone)

        self.assertTrue(all(r["serial"] == 4 for r in results))
        state = zone.slave_states.first()
        self.assertEqual(state.state, SlaveZoneState.State.CONFIRMED)
        self.assertIn("behind", state.message)


class PrimaryRoleTests(NameserverSetTestCase):
    """Whether this installation's own nameserver is published, or hidden."""

    def test_a_hidden_primary_is_not_in_the_ns_set(self):
        self.public.primary_hostname = "dnsmanager.example.com."
        self.public.save()

        self.assertTrue(self.public.is_hidden_primary)
        self.assertEqual(self.public.nameservers,
                         ["ns1.example.com.", "ns2.example.com."])

    def test_a_public_primary_is_published_first(self):
        self.public.primary_role = NameserverSet.PrimaryRole.PUBLIC
        self.public.primary_hostname = "dns.example.com"
        self.public.save()

        self.assertEqual(
            self.public.nameservers,
            ["dns.example.com.", "ns1.example.com.", "ns2.example.com."],
        )

    def test_a_public_primary_names_itself_in_the_soa(self):
        self.public.primary_role = NameserverSet.PrimaryRole.PUBLIC
        self.public.primary_hostname = "dns.example.com."
        self.public.save()
        self.assertEqual(self.public.primary, "dns.example.com.")

    def test_a_hidden_primary_puts_a_reachable_name_in_the_soa(self):
        # Never the hidden server: resolvers do query the SOA primary, and a
        # name nobody can reach looks like a broken zone.
        self.public.primary_hostname = "dnsmanager.example.com."
        self.public.save()
        self.assertEqual(self.public.primary, "ns1.example.com.")

    def test_an_explicit_soa_primary_still_wins(self):
        self.public.primary_role = NameserverSet.PrimaryRole.PUBLIC
        self.public.primary_hostname = "dns.example.com."
        self.public.soa_primary = "chosen.example.com."
        self.public.save()
        self.assertEqual(self.public.primary, "chosen.example.com.")

    def test_a_public_primary_without_a_name_is_refused(self):
        self.public.primary_role = NameserverSet.PrimaryRole.PUBLIC
        self.public.primary_hostname = ""
        self.public.save()

        with self.assertRaises(ValidationFailed) as caught:
            services.save_nameserver_set(self.admin, self.public)
        self.assertIn("published under a name", str(caught.exception))

    def test_the_published_name_reaches_the_zone_that_is_created(self):
        self.public.primary_role = NameserverSet.PrimaryRole.PUBLIC
        self.public.primary_hostname = "dns.example.com."
        self.public.save()

        services.create_zone(self.admin, "example.com")

        self.assertEqual(
            self.client_stub.created[0]["nameservers"],
            ["dns.example.com.", "ns1.example.com.", "ns2.example.com."],
        )
        soa = next(r for r in self.client_stub.rrsets if r.get("type") == "SOA")
        self.assertTrue(soa["records"][0].startswith("dns.example.com."))


class NotifyAfterProvisioningTests(NameserverSetTestCase):
    """A freshly created slave zone has to be told about, or it waits.

    PowerDNS notifies when the zone is created here — before any secondary has
    been given it. Without a NOTIFY afterwards the secondary holds an empty
    zone until its refresh timer expires, which in a test setup meant a zone
    that existed everywhere and answered nowhere.
    """

    def test_a_notify_follows_provisioning(self):
        from apps.zones import slaves

        Nameserver.objects.create(
            nameserver_set=self.public, hostname="ns9.example.com.", address="192.0.2.9",
            provisioning=Nameserver.Provisioning.SUPERMASTER, position=8,
        )
        zone = services.create_zone(self.admin, "example.com")
        self.client_stub.notified = []

        def notify(name):
            self.client_stub.notified.append(name)

        self.client_stub.notify = notify
        with mock.patch("apps.zones.slaves.get_client", return_value=self.client_stub):
            slaves.provision_zone(zone)

        self.assertEqual(self.client_stub.notified, ["example.com."])

    def test_nothing_is_notified_when_every_secondary_is_manual(self):
        from apps.zones import slaves

        manual_only = NameserverSet.objects.create(name="Manual only")
        Nameserver.objects.create(nameserver_set=manual_only, hostname="ns.manual.example.",
                                  provisioning=Nameserver.Provisioning.MANUAL)
        zone = services.create_zone(self.admin, "manual.example",
                                    nameserver_set=manual_only)

        self.client_stub.notified = []
        self.client_stub.notify = lambda name: self.client_stub.notified.append(name)
        with mock.patch("apps.zones.slaves.get_client", return_value=self.client_stub):
            slaves.provision_zone(zone)

        self.assertEqual(self.client_stub.notified, [],
                         "nobody is waiting for it, so there is nothing to announce")


class SerialUpdateTests(NameserverSetTestCase):
    """A zone whose serial cannot move is a zone the secondaries never re-read.

    PowerDNS accepts any string as SOA-EDIT-API and honours only a handful.
    An invalid one leaves the stored serial at 1 forever while the SERVED SOA
    still shows a plausible date, because default-soa-edit rewrites it at
    query time. Every secondary that transferred once then serves that
    snapshot indefinitely — which is exactly what happened in a test setup.
    """

    def test_a_new_zone_gets_a_mode_powerdns_actually_honours(self):
        from apps.pdns.client import PowerDNSClient

        services.create_zone(self.admin, "example.com")
        mode = self.client_stub.created[0]["soa_edit_api"].upper()
        self.assertIn(mode, PowerDNSClient.SOA_EDIT_API_MODES)

    def test_an_invalid_mode_is_refused_at_the_client(self):
        from apps.core.exceptions import ValidationFailed as VF
        from apps.pdns.client import PowerDNSClient

        client = PowerDNSClient(api_url="http://pdns.invalid", api_key="x")
        with self.assertRaises(VF) as caught:
            client.create_zone("example.com", soa_edit_api="INCEPTION-INCREMENT")
        self.assertIn("SOA-EDIT-API", str(caught.exception))

    def test_an_existing_broken_zone_is_repaired(self):
        updates = []

        class Client:
            def get_zone(self, name, with_records=True):
                return {"name": name, "soa_edit_api": "INCEPTION-INCREMENT"}

            def update_zone(self, name, **fields):
                updates.append((name, fields))

        repaired = services.ensure_serial_updates(Client(), "example.com.")

        self.assertTrue(repaired)
        self.assertEqual(updates, [("example.com.", {"soa_edit_api": "DEFAULT"})])

    def test_a_healthy_zone_is_left_alone(self):
        class Client:
            def get_zone(self, name, with_records=True):
                return {"name": name, "soa_edit_api": "DEFAULT"}

            def update_zone(self, name, **fields):
                raise AssertionError("a healthy zone must not be rewritten")

        self.assertFalse(services.ensure_serial_updates(Client(), "example.com."))


class SettingsComparisonTests(NameserverSetTestCase):
    """update_zone_settings must not trust the object it is handed.

    A ModelForm writes the submitted values onto its instance while
    validating. A caller passing that instance used to make every comparison
    here answer "unchanged", so the page reported success and saved nothing —
    including the nameserver set, which then also meant no secondaries.
    """

    def test_a_pre_mutated_instance_is_still_saved_correctly(self):
        zone = services.create_zone(self.admin, "example.com")

        # Exactly what a validated ModelForm hands over: the desired state
        # already applied in memory, nothing written.
        zone.description = "set by the form"
        zone.approval_required = True
        zone.nameserver_set = self.internal

        services.update_zone_settings(
            self.admin, zone, description="set by the form", approval_required=True,
            nameserver_set=self.internal,
        )

        zone.refresh_from_db()
        self.assertEqual(zone.description, "set by the form")
        self.assertTrue(zone.approval_required)
        self.assertEqual(zone.nameserver_set, self.internal)
