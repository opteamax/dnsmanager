"""The reverse-zone pages.

`block` is not a name a template context may use: inside a `{% block %}`
Django puts its own BlockNode into the context under exactly that name, and it
wins. A variable called `block` therefore renders as the repr of the template
node — which is what the reverse-zone page showed where the covered prefix
should have been.
"""

from unittest import mock

from django.test import TestCase
from django.urls import reverse

from apps.accounts.models import User
from apps.zones.models import Zone


class FakeClient:
    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [], "dnssec": False, "soa_edit_api": "DEFAULT"}

    def get_metadata(self, zone, kind):
        return []


class ReversePageTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.client.force_login(self.admin)
        self.zone = Zone.objects.create(name="10.in-addr.arpa.")

        for target in ("apps.records.service.get_client", "apps.zones.services.get_client"):
            patcher = mock.patch(target, return_value=FakeClient())
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_zone_page_states_the_prefix_it_covers(self):
        response = self.client.get(reverse("ui:reverse_zone", args=[self.zone.pk]))

        self.assertContains(response, "10.0.0.0/8")
        self.assertNotContains(response, "Block Node")
        self.assertNotContains(response, "TextNode")

    def test_the_list_states_the_prefix_of_each_zone(self):
        response = self.client.get(reverse("ui:reverse_list"))

        self.assertContains(response, "10.0.0.0/8")
        self.assertNotContains(response, "Block Node")
