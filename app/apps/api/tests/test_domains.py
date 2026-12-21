"""The calls the published acme.sh and certbot plugins make."""

import json

from apps.accounts.models import ApiToken, User
from apps.api.tests.test_records import ApiTestCase, rrset
from apps.zones.models import AccessLevel, ChangeRequest, Zone, ZoneAssignment

CHALLENGE = "_acme-challenge.www.example.com."


class DomainsTests(ApiTestCase):
    def setUp(self):
        super().setUp()
        self.user = User.objects.create(username="acme")
        self.grant = ZoneAssignment.objects.create(zone=self.zone, user=self.user,
                                                   level=AccessLevel.EDIT)
        self.other = Zone.objects.create(name="example.org.")
        self.auth = self.token(self.user)
        self.records = f"/api/v2/dns/domains/{self.zone.pk}/records/"

    def token(self, user, **options):
        return {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(user, 'acme', **options)[1]}"}

    def add(self, **data):
        return self.send(self.records, {"type": "TXT", "name": CHALLENGE,
                                        "content": "tok-1_x", "ttl": 300, **data})

    def test_lists_only_the_zones_of_the_account(self):
        Zone.objects.create(name="2.0.192.in-addr.arpa.", is_reverse=True)
        answer = self.client.get("/api/v2/dns/domains/", **self.auth)
        self.assertEqual(answer.json(), [
            {"domain_id": self.zone.pk, "domain": "example.com.", "is_ptr": False}])
        everything = self.client.get("/api/v2/dns/domains/?with_ptr=true",
                                     **self.token(self.admin)).json()
        self.assertEqual([z["is_ptr"] for z in everything], [True, False, False])

    def test_the_list_is_not_cut_off(self):
        Zone.objects.bulk_create(Zone(name=f"z{i}.example.") for i in range(250))
        answer = self.client.get("/api/v2/dns/domains/", **self.token(self.admin))
        self.assertEqual(len(answer.json()), 252)

    def test_adds_a_challenge(self):
        pdns = self.serve()
        answer = self.add()
        self.assertEqual(answer.status_code, 200, answer.content)
        body = answer.json()
        self.assertEqual((body["name"], body["content"], body["ttl"]),
                         (CHALLENGE, '"tok-1_x"', 300))
        written = pdns.patches[0][0]
        self.assertEqual((written["name"], written["type"], written["ttl"]),
                         (CHALLENGE, "TXT", 300))

        # The id is the one the list has, so it can be used to delete.
        self.serve(rrset(CHALLENGE, "TXT", '"tok-1_x"', '"tok-2"', ttl=300))
        listed = self.client.get(self.records, **self.auth).json()
        self.assertIn(body["data_id"], [r["data_id"] for r in listed])

    def test_a_lifetime_is_kept(self):
        self.serve()
        body = self.add(valid_for="1h").json()
        self.assertIsNotNone(body["expires_at"])
        self.assertIsNotNone(body["schedule_id"])

    def test_deletes_one_of_two_values(self):
        pdns = self.serve(rrset(CHALLENGE, "TXT", '"tok-1"', '"tok-2"', ttl=300))
        ref = next(r["data_id"] for r in self.client.get(self.records, **self.auth).json()
                   if "tok-1" in r["content"])
        answer = self.client.delete(f"{self.records}{ref}/", **self.auth)
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual([r["content"] for r in pdns.patches[0][0]["records"]], ['"tok-2"'])

    def test_a_zone_with_approval_refuses_at_once(self):
        self.zone.approval_required = True
        self.zone.save()
        pdns = self.serve(rrset(CHALLENGE, "TXT", '"tok-1"'))
        self.assertEqual(self.add().status_code, 409)
        ref = self.client.get(self.records, **self.auth).json()[0]["data_id"]
        self.assertEqual(self.client.delete(f"{self.records}{ref}/", **self.auth).status_code, 409)
        self.assertEqual(pdns.patches, [])
        self.assertFalse(ChangeRequest.objects.exists())

    def test_the_exception_lets_challenges_through(self):
        Zone.objects.update(approval_required=True, acme_without_approval=True)
        pdns = self.serve(rrset(CHALLENGE, "TXT", '"tok-1"'))
        self.assertIsNotNone(self.add(valid_for="1h").json()["schedule_id"])
        ref = self.client.get(self.records, **self.auth).json()[0]["data_id"]
        self.assertEqual(self.client.delete(f"{self.records}{ref}/", **self.auth).status_code, 200)
        self.assertEqual({op["name"] for patch in pdns.patches for op in patch}, {CHALLENGE})
        for other in ({"type": "A", "name": CHALLENGE, "content": "192.0.2.1"},
                      {"name": "www.example.com."}, {"name": "x_acme-challenge.example.com."}):
            self.assertEqual(self.add(**other).status_code, 409, other)
        self.assertFalse(ChangeRequest.objects.exists())

    def test_a_split_challenge_name_is_not_excepted(self):
        Zone.objects.update(approval_required=True, acme_without_approval=True,
                            lua_records_enabled=True)
        content = "TXT \"view({{{'0.0.0.0/0'}, {'tok-1'}}})\""
        pdns = self.serve(rrset(CHALLENGE, "LUA", content))
        self.auth = self.token(self.admin)
        self.assertEqual(self.add().status_code, 409)
        self.assertEqual(pdns.patches, [])
        self.assertFalse(ChangeRequest.objects.exists())

    def test_access_is_that_of_the_account(self):
        pdns = self.serve()
        foreign = f"/api/v2/dns/domains/{self.other.pk}/records/"
        data = {"type": "TXT", "name": "_acme-challenge", "content": "x"}
        self.assertEqual(self.client.get(foreign, **self.auth).status_code, 404)
        self.assertEqual(self.send(foreign, data).status_code, 404)
        self.assertEqual(self.client.get(self.records).status_code, 401)
        self.assertEqual(self.client.post(
            self.records, json.dumps(data), content_type="application/json",
            **self.token(self.user, read_only=True)).status_code, 401)
        self.grant.level = AccessLevel.READ
        self.grant.save()
        self.assertEqual(self.add().status_code, 403)
        self.assertEqual(pdns.patches, [])
