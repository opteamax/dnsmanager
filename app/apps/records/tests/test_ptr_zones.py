"""Which zone a PTR goes into, and what happens to its forward record."""

from unittest import mock

from django.test import TestCase, override_settings

from apps.accounts.models import User
from apps.core.exceptions import Conflict, NotFound, ValidationFailed
from apps.records import ptr, split_horizon
from apps.records.reverse import address_from_reverse_name, locate_ptr
from apps.zones.models import ChangeRequest, Zone

REVERSE = "2.0.192.in-addr.arpa."
BLOCK = "0/25.2.0.192.in-addr.arpa."


class FakePowerDNS:
    def __init__(self):
        self.zones = {}
        self.writes = []

    def add(self, zone, name, rtype, *contents, ttl=3600):
        self.zones.setdefault(zone, {})[name, rtype] = {
            "name": name, "type": rtype, "ttl": ttl,
            "records": [{"content": c, "disabled": False} for c in contents]}

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": list(self.zones.get(zone, {}).values())}

    def patch_rrsets(self, zone, rrsets):
        for op in rrsets:
            self.writes.append((zone, op["name"], op["type"],
                                [r["content"] for r in op.get("records", [])]))
            self.zones.setdefault(zone, {})[op["name"], op["type"]] = op

    def notify(self, zone):
        pass


class Base(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.pdns = FakePowerDNS()
        for target, value in (("apps.records.service.get_client", self.pdns),
                              ("apps.zones.services.refresh_zone_mirror", None)):
            patcher = mock.patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def zone(self, name, **kwargs):
        return Zone.objects.create(name=name, **kwargs)


class LocateTests(Base):
    def test_an_rfc2317_cname_in_the_parent_leads_to_the_block(self):
        self.zone(REVERSE)
        block = self.zone(BLOCK)
        self.pdns.add(REVERSE, f"5.{REVERSE}", "CNAME", f"5.{BLOCK}")
        self.assertEqual(locate_ptr("192.0.2.5"), (block, f"5.{BLOCK}"))

    def test_an_address_without_cname_stays_in_the_parent(self):
        parent = self.zone(REVERSE)
        self.zone(BLOCK)
        self.assertEqual(locate_ptr("192.0.2.5"), (parent, f"5.{REVERSE}"))

    def test_a_cname_out_of_our_zones_is_not_ours(self):
        self.zone(REVERSE)
        self.pdns.add(REVERSE, f"5.{REVERSE}", "CNAME", "5.rev.example.net.")
        self.assertEqual(locate_ptr("192.0.2.5"), (None, ""))

    def test_a_block_whose_parent_is_at_the_provider(self):
        block = self.zone(BLOCK)
        upper = self.zone("128-255.2.0.192.in-addr.arpa.")
        self.assertEqual(locate_ptr("192.0.2.5"), (block, f"5.{BLOCK}"))
        self.assertEqual(locate_ptr("192.0.2.200"), (upper, f"200.{upper.name}"))

    def test_a_delegated_part_of_a_reverse_zone_is_not_ours(self):
        self.zone("0.192.in-addr.arpa.")
        self.pdns.add("0.192.in-addr.arpa.", REVERSE, "NS", "ns1.example.net.")
        self.assertEqual(locate_ptr("192.0.2.5"), (None, ""))

    def test_range_labels_are_no_octets(self):
        self.assertEqual(address_from_reverse_name("5.0-127.2.0.192.in-addr.arpa."), "192.0.2.5")


class SetPtrTests(Base):
    def setUp(self):
        super().setUp()
        self.reverse = self.zone(REVERSE)
        self.forward = self.zone("example.com.", lua_records_enabled=True)

    def test_the_ptr_is_written_into_the_block(self):
        self.zone(BLOCK)
        self.pdns.add(REVERSE, f"5.{REVERSE}", "CNAME", f"5.{BLOCK}")
        ptr.set_ptr(self.admin, "192.0.2.5", "host.example.com")
        self.assertIn((BLOCK, f"5.{BLOCK}", "PTR", ["host.example.com."]), self.pdns.writes)

    def test_a_refused_ptr_leaves_no_forward_record(self):
        self.pdns.add(REVERSE, f"5.{REVERSE}", "PTR", "old.example.com.")
        with self.assertRaises(Conflict):
            ptr.set_ptr(self.admin, "192.0.2.5", "new.example.com", replace=False)
        with self.assertRaises(ValidationFailed):
            ptr.set_ptr(self.admin, "192.0.2.5", "new host.example.com")
        self.assertEqual(self.pdns.writes, [])

    def _split(self):
        self.pdns.add("example.com.", "vpn.example.com.", "LUA", split_horizon.compose("A", [
            split_horizon.Rule(["10.0.0.0/8"], ["192.0.2.5"]),
            split_horizon.Rule(["0.0.0.0/0", "::/0"], ["203.0.113.10"])]))

    def test_an_internal_answer_of_a_split_name_is_a_forward_record(self):
        self._split()
        result = ptr.set_ptr(self.admin, "192.0.2.5", "vpn.example.com")
        self.assertEqual(result["forward"]["status"], "exists")
        self.assertEqual([w[0] for w in self.pdns.writes], [REVERSE])

    def test_an_address_is_never_added_to_a_split_name(self):
        self._split()
        with self.assertRaises(ValidationFailed):
            ptr.set_ptr(self.admin, "192.0.2.6", "vpn.example.com")
        self.assertEqual(self.pdns.writes, [])

    def test_nor_next_to_a_script_nobody_can_read(self):
        self.pdns.add("example.com.", "lb.example.com.", "LUA", 'A "pickrandom({\'192.0.2.1\'})"')
        with self.assertRaises(ValidationFailed):
            ptr.set_ptr(self.admin, "192.0.2.5", "lb.example.com")

    def test_a_queued_forward_record_is_reported_and_queued_once(self):
        Zone.objects.filter(pk=self.forward.pk).update(approval_required=True)
        for _attempt in range(2):
            result = ptr.set_ptr(self.admin, "192.0.2.5", "host.example.com")
            self.assertEqual(result["forward"]["status"], "queued")
        request = ChangeRequest.objects.get()
        self.assertEqual(result["forward"]["change_request_id"], request.pk)

    def test_a_delegated_name_counts_as_hosted_elsewhere(self):
        self.pdns.add("example.com.", "lab.example.com.", "NS", "ns1.example.net.")
        with mock.patch.object(ptr, "resolve_forward", return_value=False), \
                self.assertRaises(ValidationFailed):
            ptr.set_ptr(self.admin, "192.0.2.5", "host.lab.example.com")
        self.assertEqual(self.pdns.writes, [])
        with mock.patch.object(ptr, "resolve_forward", return_value=True):
            result = ptr.set_ptr(self.admin, "192.0.2.5", "host.lab.example.com")
        self.assertEqual(result["forward"]["status"], "external_ok")

    def test_the_ttl_of_a_ptr_does_not_change_other_addresses(self):
        self.pdns.add("example.com.", "host.example.com.", "A", "192.0.2.4", ttl=60)
        ptr.set_ptr(self.admin, "192.0.2.5", "host.example.com", ttl=7200)
        self.assertEqual(self.pdns.zones["example.com."]["host.example.com.", "A"]["ttl"], 60)

    def test_a_mistyped_address_is_a_validation_error(self):
        for call in (lambda: ptr.delete_ptr(self.admin, "192.0.2.300"),
                     lambda: ptr.set_ptr(self.admin, "x" * 400, "host.example.com")):
            with self.assertRaises(ValidationFailed):
                call()

    def test_no_zone_for_the_address(self):
        with self.assertRaises(NotFound):
            ptr.set_ptr(self.admin, "198.51.100.1", "host.example.com")


@override_settings(NETBOX={"enabled": True, "url": "https://netbox.example.com", "token": "t",
                           "timeout": 1, "poll_interval": 300})
class PtrIpamTests(Base):
    def _set_and_delete(self, **zone):
        self.zone("example.com.")
        self.zone(REVERSE, **zone)
        with mock.patch("apps.ipam.service.get_client") as netbox, \
                mock.patch("apps.ipam.tasks.push_ptr_changes.delay") as queued:
            results = [ptr.set_ptr(self.admin, "192.0.2.5", "host.example.com"),
                       ptr.delete_ptr(self.admin, "192.0.2.5")]
        netbox.assert_not_called()
        return results, queued.call_count

    def test_a_zone_without_ipam_sync_never_reaches_netbox(self):
        results, queued = self._set_and_delete(ipam_sync_enabled=False)
        self.assertEqual([r["ipam"]["status"] for r in results], ["disabled"] * 2)
        self.assertEqual(queued, 0)

    def test_a_synchronised_zone_is_pushed_once_in_the_background(self):
        results, queued = self._set_and_delete()
        self.assertEqual([r["ipam"]["status"] for r in results], ["queued"] * 2)
        self.assertEqual(queued, 2)
