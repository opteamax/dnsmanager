"""The split-horizon pages."""

from unittest import mock

from django.test import TestCase
from django.urls import reverse

from apps.accounts.models import User
from apps.zones.models import Zone


class FakeClient:
    def __init__(self):
        self.rrsets = {}
        self.patched = []

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": list(self.rrsets.get(zone, [])),
                "dnssec": False, "soa_edit_api": "DEFAULT"}

    def patch_rrsets(self, zone, rrsets):
        self.patched.append(rrsets)
        for rrset in rrsets:
            current = self.rrsets.setdefault(zone, [])
            current[:] = [r for r in current
                          if (r["name"], r["type"]) != (rrset["name"], rrset["type"])]
            if rrset["changetype"] == "REPLACE":
                current.append(rrset)

    def notify(self, zone):
        pass

    def config(self):
        return [{"name": "enable-lua-records", "value": "yes"}]


class SplitHorizonViewTests(TestCase):
    def setUp(self):
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.client.force_login(self.admin)
        self.zone = Zone.objects.create(name="example.test.", lua_records_enabled=True)

        self.pdns = FakeClient()
        for target in ("apps.records.service.get_client", "apps.zones.services.get_client",
                       "apps.pdns.client.get_client"):
            patcher = mock.patch(target, return_value=self.pdns)
            patcher.start()
            self.addCleanup(patcher.stop)
        mirror = mock.patch("apps.zones.services.refresh_zone_mirror")
        mirror.start()
        self.addCleanup(mirror.stop)

    def _create(self, **overrides):
        data = {
            "name": "intranet", "query_type": "A", "ttl": "60",
            "default_answers": "203.0.113.10", "comment": "",
            "form-TOTAL_FORMS": "3", "form-INITIAL_FORMS": "0",
            "form-MIN_NUM_FORMS": "0", "form-MAX_NUM_FORMS": "20",
            "form-0-networks": "10.0.0.0/8\n192.168.0.0/16",
            "form-0-answers": "10.1.2.3",
            "form-1-networks": "", "form-1-answers": "",
            "form-2-networks": "", "form-2-answers": "",
        }
        data.update(overrides)
        return self.client.post(reverse("ui:split_create", args=[self.zone.pk]), data,
                                follow=True)

    def test_the_default_ttl_of_the_form_does_not_change_other_answers(self):
        aaaa = {"query_type": "AAAA", "default_answers": "2001:db8::1",
                "form-0-answers": "fd00::1"}
        self._create(ttl="600")
        self._create(**aaaa)
        self.assertEqual(self.pdns.patched[-1][0]["ttl"], 600)
        self._create(**aaaa, ttl="300")
        self.assertEqual(self.pdns.patched[-1][0]["ttl"], 300)
        # In the form of answers that exist, 60 is not what was shown.
        self.client.post(reverse("ui:split_edit", args=[self.zone.pk, "intranet", "AAAA"]), {
            "name": "intranet", "ttl": "60", "form-TOTAL_FORMS": "1", "form-INITIAL_FORMS": "0",
            "form-0-networks": "10.0.0.0/8", **aaaa})
        self.assertEqual(self.pdns.patched[-1][0]["ttl"], 60)

    def test_the_form_shows_the_ttl_asked_for_and_the_one_served(self):
        self._create(ttl="600", valid_for="5m")
        served = self.pdns.patched[-1][0]["ttl"]
        self.assertLess(served, 300)
        page = self.client.get(reverse("ui:split_edit", args=[self.zone.pk, "intranet", "A"]))
        self.assertEqual(page.context["form"]["ttl"].value(), 600)
        self.assertContains(page, f"lowered to {served}")
        self.assertContains(self.client.get(reverse("ui:split_horizon", args=[self.zone.pk])),
                            f"(now {served})")

    def test_a_split_record_is_written_as_a_view_expression(self):
        response = self._create()

        self.assertContains(response, "Split answers saved")
        content = self.pdns.patched[0][0]["records"][0]["content"]
        self.assertIn("view(", content)
        self.assertIn("'10.0.0.0/8', '192.168.0.0/16'", content)
        self.assertIn("'203.0.113.10'", content)
        self.assertTrue(content.startswith('A "'))

    def test_the_default_rule_comes_last(self):
        self._create()
        content = self.pdns.patched[0][0]["records"][0]["content"]
        self.assertLess(content.index("10.0.0.0/8"), content.index("0.0.0.0/0"))

    def test_the_rules_are_read_back_for_editing(self):
        self._create()
        response = self.client.get(reverse("ui:split_edit",
                                           args=[self.zone.pk, "intranet", "A"]))

        self.assertContains(response, "10.0.0.0/8")
        self.assertContains(response, "10.1.2.3")
        self.assertContains(response, "203.0.113.10")

    def test_a_bad_network_is_reported_not_written(self):
        response = self._create(**{"form-0-networks": "the office"})

        self.assertContains(response, "is not a network")
        self.assertEqual(self.pdns.patched, [])

    def test_a_zone_without_the_lua_opt_in_refuses(self):
        self.zone.lua_records_enabled = False
        self.zone.save()

        response = self._create()

        self.assertContains(response, "has to allow them for this zone")
        self.assertEqual(self.pdns.patched, [])

    def test_the_list_warns_when_the_server_has_lua_switched_off(self):
        self.pdns.config = lambda: [{"name": "enable-lua-records", "value": "no"}]

        response = self.client.get(reverse("ui:split_horizon", args=[self.zone.pk]))

        self.assertContains(response, "stored and never answered")

    def _edit(self, current, query_type, **overrides):
        data = {
            "name": current, "query_type": query_type, "ttl": "60",
            "default_answers": "203.0.113.10", "comment": "",
            "form-TOTAL_FORMS": "1", "form-INITIAL_FORMS": "1",
            "form-MIN_NUM_FORMS": "0", "form-MAX_NUM_FORMS": "20",
            "form-0-networks": "10.0.0.0/8", "form-0-answers": "10.1.2.3",
        }
        data.update(overrides)
        return self.client.post(
            reverse("ui:split_edit", args=[self.zone.pk, current, query_type]), data, follow=True)

    def _stored(self):
        return {(r["name"], record["content"].split(" ")[0])
                for r in self.pdns.rrsets["example.test."] for record in r["records"]}

    def test_renaming_moves_the_record(self):
        self._create()
        response = self._edit("intranet", "A", name="portal")

        self.assertContains(response, "Split answers saved")
        self.assertEqual(self._stored(), {("portal.example.test.", "A")})

    def test_clearing_the_name_moves_it_to_the_zone_itself(self):
        self._create()
        self._edit("intranet", "A", name="")

        self.assertEqual(self._stored(), {("example.test.", "A")})

    def test_each_type_of_a_name_is_edited_and_deleted_on_its_own(self):
        self._create()
        self._create(query_type="AAAA", default_answers="2001:db8::10",
                     **{"form-0-networks": "2001:db8:1::/48", "form-0-answers": "2001:db8:1::3"})
        self.assertEqual(self._stored(), {("intranet.example.test.", "A"),
                                          ("intranet.example.test.", "AAAA")})

        page = self.client.get(reverse("ui:split_edit", args=[self.zone.pk, "intranet", "AAAA"]))
        self.assertContains(page, "2001:db8:1::3")

        self.client.post(reverse("ui:split_delete", args=[self.zone.pk, "intranet", "AAAA"]))
        self.assertEqual(self._stored(), {("intranet.example.test.", "A")})

    def test_a_name_with_a_slash_can_be_listed_and_edited(self):
        self._create(name="0/26")
        page = self.client.get(reverse("ui:split_horizon", args=[self.zone.pk]))
        self.assertEqual(page.status_code, 200)
        page = self.client.get(reverse("ui:split_edit", args=[self.zone.pk, "0/26", "A"]))
        self.assertContains(page, "10.1.2.3")

    def test_a_zone_with_approval_says_submitted_not_saved(self):
        self.zone.approval_required = True
        self.zone.save()
        response = self._create()

        self.assertNotContains(response, "Split answers saved")
        self.assertEqual(self.pdns.patched, [])
