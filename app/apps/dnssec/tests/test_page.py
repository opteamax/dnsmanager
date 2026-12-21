"""What the DNSSEC page offers at each stage."""

from unittest import mock

from django.contrib.admin.sites import site
from django.urls import reverse

from apps.accounts.models import User
from apps.dnssec.models import DelegationState, KeyRollover
from apps.dnssec.tests.test_rollover import Base


class PageTests(Base):
    def setUp(self):
        super().setUp()
        patcher = mock.patch("apps.zones.services.get_client", return_value=self.pdns)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client.force_login(self.user)

    def page(self):
        response = self.client.get(reverse("ui:dnssec", args=[self.zone.pk]))
        self.assertEqual(response.status_code, 200)
        return response

    def test_only_rollovers_that_fit_the_keys_are_offered(self):
        self.sign()
        page = self.page()
        self.assertContains(page, '<option value="csk">')
        self.assertNotContains(page, '<option value="zsk">')
        self.assertContains(page, 'name="algorithm"')

    def test_cancelling_is_offered_only_while_it_is_safe(self):
        self.sign()
        rollover = self.start("csk")
        self.assertContains(self.page(), 'value="cancel"')
        rollover = self.advance(rollover, "ds_submitted")
        page = self.page()
        self.assertNotContains(page, 'value="cancel"')
        self.assertContains(page, 'value="ds_withdrawn"')
        self.assertContains(page, "2 13 2 aa2")
        self.advance(rollover, "ds_confirmed")
        page = self.page()
        self.assertNotContains(page, 'value="cancel"')
        self.assertNotContains(page, 'value="ds_withdrawn"')

    def test_unsigning_waits_after_the_ds_is_gone_and_says_how_long(self):
        self.sign()
        self.client.post(reverse("ui:dnssec_ds_confirm", args=[self.zone.pk]), {})
        page = self.page()
        self.assertContains(page, "48 hour(s)")
        self.assertContains(page, 'name="force"')

        self.client.post(reverse("ui:dnssec_disable", args=[self.zone.pk]))
        self.assertEqual(self.keys(), {1: "AP"})
        self.client.post(reverse("ui:dnssec_disable", args=[self.zone.pk]), {"force": "1"})
        self.assertEqual(self.keys(), {})

    def test_a_key_that_takes_over_signing_asks_first(self):
        self.sign()
        service_key = self.pdns.create_cryptokey("example.com.", keytype="zsk", active=False)
        self.assertContains(self.page(), 'value="take_over"')
        url = reverse("ui:dnssec_key_action", args=[self.zone.pk, service_key["id"]])
        self.client.post(url, {"action": "activate"})
        self.assertEqual(self.keys(), {1: "AP", 2: "-P"})
        self.client.post(url, {"action": "take_over"})
        self.assertEqual(self.keys(), {1: "AP", 2: "AP"})


class AdminTests(Base):
    def test_the_record_that_guards_the_keys_is_only_to_look_at(self):
        request = mock.Mock(user=User(is_superuser=True, is_staff=True, is_active=True))
        for model in (DelegationState, KeyRollover):
            with self.subTest(model=model.__name__):
                self.assertFalse(site.get_model_admin(model).has_change_permission(request))
                self.assertFalse(site.get_model_admin(model).has_add_permission(request))
