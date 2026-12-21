"""Setting a PTR from the interface.

Two failures this covers, both seen in practice: a refused
PTR that left no trace anywhere, and a created PTR that "did not appear"
because the page it was submitted from lists zones rather than records.
"""

from unittest import mock

from django.test import TestCase
from django.urls import reverse

from apps.accounts.models import User
from apps.core.models import AuditEntry
from apps.zones.models import Zone


class FakeClient:
    def __init__(self):
        self.patched = []
        self.rrsets = {}

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": list(self.rrsets.get(zone, [])),
                "dnssec": False, "soa_edit_api": "DEFAULT"}

    def patch_rrsets(self, zone, rrsets):
        self.patched.append((zone, rrsets))

    def notify(self, zone):
        pass

    def get_metadata(self, zone, kind):
        return []


class PtrFlowTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.client.force_login(self.admin)
        self.reverse_zone = Zone.objects.create(name="10.in-addr.arpa.")
        self.forward_zone = Zone.objects.create(name="example.test.")

        self.pdns = FakeClient()
        for target in ("apps.records.service.get_client", "apps.zones.services.get_client",
                       "apps.zones.slaves.get_client"):
            patcher = mock.patch(target, return_value=self.pdns)
            patcher.start()
            self.addCleanup(patcher.stop)
        mirror = mock.patch("apps.zones.services.refresh_zone_mirror")
        mirror.start()
        self.addCleanup(mirror.stop)

    def _post(self, hostname, **extra):
        data = {"address": "10.0.0.1", "hostname": hostname, "ttl": "3600",
                "next": reverse("ui:reverse_list"), "create_forward": "on"}
        data.update(extra)
        return self.client.post(reverse("ui:ptr_save"), data, follow=True)

    def test_a_hostname_in_no_local_zone_is_refused_with_a_reason(self):
        with mock.patch("apps.records.ptr.resolve_forward", return_value=False):
            response = self._post("host.nozone.invalid")

        self.assertContains(response, "not hosted here")
        self.assertEqual(self.pdns.patched, [], "nothing may be written")

    def test_a_refused_ptr_is_recorded_in_the_audit_log(self):
        with mock.patch("apps.records.ptr.resolve_forward", return_value=False):
            self._post("host.nozone.invalid")

        entry = AuditEntry.objects.filter(action="error", object_id="10.0.0.1").first()
        self.assertIsNotNone(entry, "a refusal has to leave a trace")
        self.assertFalse(entry.success)
        self.assertIn("not hosted here", entry.detail)

    def test_a_successful_ptr_lands_on_the_zone_page_that_shows_it(self):
        response = self._post("www.example.test")

        self.assertRedirects(
            response, reverse("ui:reverse_zone", args=[self.reverse_zone.pk])
        )
        self.assertContains(response, "PTR set in 10.in-addr.arpa")

    def test_the_message_names_the_zone_the_record_went_into(self):
        response = self._post("www.example.test")
        self.assertContains(response, "10.in-addr.arpa")

    def test_submitting_from_a_zone_page_stays_on_that_page(self):
        zone_url = reverse("ui:reverse_zone", args=[self.reverse_zone.pk])
        response = self._post("www.example.test", next=zone_url)
        self.assertRedirects(response, zone_url)
