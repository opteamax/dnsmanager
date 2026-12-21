"""Choosing a record type.

Selecting a type used to fall straight back to A: the inline onchange handler
submitted the reload form before the listener that copied the chosen value
into it, so the request carried an empty type and the view used its default.
"""

from unittest import mock

from django.test import TestCase
from django.urls import reverse

from apps.accounts.models import User
from apps.zones.models import Zone


class FakeClient:
    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": [], "dnssec": False, "soa_edit_api": "DEFAULT"}


class RecordTypeSelectionTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.client.force_login(self.admin)
        self.zone = Zone.objects.create(name="example.test.")

        patcher = mock.patch("apps.records.service.get_client", return_value=FakeClient())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_asking_for_dname_gives_the_dname_form(self):
        response = self.client.get(
            reverse("ui:record_create", args=[self.zone.pk]), {"type": "DNAME"}
        )

        self.assertContains(response, 'value="DNAME" selected')
        self.assertContains(response, "Target subtree")
        # The A record's own field, not its entry in the type list.
        self.assertNotContains(response, 'name="f_address"')

    def test_the_live_swap_returns_the_fields_of_the_chosen_type(self):
        response = self.client.get(
            reverse("ui:record_fields", args=[self.zone.pk]), {"type": "DNAME"}
        )

        self.assertContains(response, "Target subtree")
        # The explanation beside the form is swapped too, so it cannot describe
        # the previous type next to the new fields.
        self.assertContains(response, 'id="type-info"')
        self.assertContains(response, 'hx-swap-oob="true"')

    def test_the_reload_fallback_carries_the_value_in_one_handler(self):
        # Two handlers meant the submit ran before the value was set. The
        # markup must not go back to that shape.
        response = self.client.get(reverse("ui:record_create", args=[self.zone.pk]))
        body = response.content.decode()

        self.assertIn("type-form-value", body)
        self.assertNotIn("addEventListener('change'", body)
        select = body[body.index('id="type-select"'):body.index("</select>")]
        self.assertIn("hx-get", select)
        # The fallback lives in the static script (no inline handlers under
        # the CSP), which copies and submits in one handler.
        self.assertIn('data-fallback-form="type-form"', select)
        self.assertNotIn("onchange", select)

    def test_every_offered_type_can_actually_be_selected(self):
        for rtype, marker in (("DNAME", "Target subtree"), ("MX", "Mail server"),
                              ("SVCB", "Parameters"), ("CAA", "Property"),
                              ("TLSA", "Certificate usage")):
            with self.subTest(type=rtype):
                response = self.client.get(
                    reverse("ui:record_create", args=[self.zone.pk]), {"type": rtype}
                )
                self.assertContains(response, marker)
