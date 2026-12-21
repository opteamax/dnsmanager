"""The zone settings page, exercised the way a browser uses it.

These go through the view rather than the service on purpose: the service is
handed a clean object in its own tests, and the bug this file exists for lived
precisely in the gap between the two.
"""

from unittest import mock

from django.test import TestCase
from django.urls import reverse

from apps.accounts.models import User
from apps.zones.models import Nameserver, NameserverSet, Zone


class FakeClient:
    """PowerDNS, reduced to what the settings page touches."""

    def __init__(self):
        self.metadata = {}
        self.rrsets = []

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [], "dnssec": False, "soa_edit_api": "DEFAULT"}

    def set_metadata(self, zone, kind, values):
        self.metadata.setdefault(zone, {})[kind] = values

    def get_metadata(self, zone, kind):
        return self.metadata.get(zone, {}).get(kind, [])

    def update_zone(self, zone, **fields):
        pass

    def notify(self, zone):
        pass

    def patch_rrsets(self, zone, rrsets):
        self.rrsets.append(rrsets)


class ZoneSettingsViewTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.admin.set_password("secret-for-the-test")
        self.admin.save()
        self.client.force_login(self.admin)

        self.zone = Zone.objects.create(name="dnsmanager-demo.test.",
                                        description="before")
        self.set = NameserverSet.objects.create(name="Test secondaries")
        Nameserver.objects.create(nameserver_set=self.set, hostname="ns1.example.com.",
                                  address="192.0.2.53")

        self.pdns = FakeClient()
        for target in ("apps.zones.services.get_client",
                       "apps.records.service.get_client",
                       "apps.zones.slaves.get_client"):
            patcher = mock.patch(target, return_value=self.pdns)
            patcher.start()
            self.addCleanup(patcher.stop)
        mirror = mock.patch("apps.zones.services.refresh_zone_mirror")
        mirror.start()
        self.addCleanup(mirror.stop)

    def _post(self, **overrides):
        data = {
            "action": "settings",
            "description": self.zone.description,
            "nameserver_set": str(self.set.pk),
        }
        data.update(overrides)
        return self.client.post(
            reverse("ui:zone_settings", args=[self.zone.pk]), data, follow=True
        )

    def test_choosing_a_nameserver_set_actually_stores_it(self):
        response = self._post()

        self.zone.refresh_from_db()
        self.assertEqual(self.zone.nameserver_set, self.set)
        self.assertContains(response, "Settings saved")

    def test_the_set_is_applied_to_powerdns_not_only_recorded(self):
        self._post()

        metadata = self.pdns.metadata.get("dnsmanager-demo.test.", {})
        self.assertEqual(metadata.get("ALSO-NOTIFY"), ["192.0.2.53"])

    def test_the_secondaries_are_prepared(self):
        self._post()

        self.zone.refresh_from_db()
        self.assertEqual(
            [s.nameserver.hostname for s in self.zone.slave_states.all()],
            ["ns1.example.com."],
        )

    def test_changing_the_description_is_stored(self):
        self._post(description="after")

        self.zone.refresh_from_db()
        self.assertEqual(self.zone.description, "after")

    def test_turning_on_four_eyes_approval_is_stored(self):
        self._post(approval_required="on")

        self.zone.refresh_from_db()
        self.assertTrue(self.zone.approval_required)

    def test_clearing_a_checkbox_is_stored(self):
        self.zone.ipam_sync_enabled = True
        self.zone.save()

        self._post()  # the checkbox is simply absent from the payload

        self.zone.refresh_from_db()
        self.assertFalse(self.zone.ipam_sync_enabled)
