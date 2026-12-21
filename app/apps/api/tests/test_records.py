"""What reaches PowerDNS when a client writes through the API."""

import json
from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from apps.accounts.models import ApiToken, User
from apps.core.models import AuditEntry
from apps.records import service as record_service
from apps.zones.models import Zone

DKIM = "v=DKIM1; k=rsa; p=" + "A" * 392


def rrset(name, rtype, *contents, ttl=60):
    return {"name": name, "type": rtype, "ttl": ttl, "comments": [],
            "records": [{"content": c, "disabled": False} for c in contents]}


class FakePowerDNS:
    def __init__(self, *rrsets):
        self.rrsets = list(rrsets)
        self.patches = []

    def get_zone(self, zone, with_records=True):
        return {"name": zone, "rrsets": self.rrsets, "dnssec": False, "serial": 1}

    def patch_rrsets(self, zone, rrsets):
        self.patches.append(rrsets)

    def notify(self, zone):
        pass


class ApiTestCase(TestCase):
    def setUp(self):
        cache.clear()
        self.zone = Zone.objects.create(name="example.com.")
        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        _token, raw = ApiToken.issue(self.admin, "script")
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {raw}"}

    def serve(self, *rrsets):
        pdns = FakePowerDNS(*rrsets)
        for target in ("apps.records.service.get_client", "apps.pdns.client.get_client",
                       "apps.zones.services.get_client"):
            patcher = mock.patch(target, return_value=pdns)
            patcher.start()
            self.addCleanup(patcher.stop)
        return pdns

    def send(self, path, data, method="post"):
        return getattr(self.client, method)(path, json.dumps(data),
                                            content_type="application/json", **self.auth)


class TtlTests(ApiTestCase):
    """A call that names no TTL does not change one."""

    def test_v2(self):
        base = f"/api/v2/zones/{self.zone.pk}"
        ref = record_service.record_id("www.example.com.", "A", "192.0.2.1")
        for method, path, data in (
            ("post", f"{base}/records", {"name": "www", "type": "A", "content": "192.0.2.2"}),
            ("put", f"{base}/records/{ref}", {"content": "192.0.2.2"}),
            ("put", f"{base}/rrsets", {"name": "www", "type": "A", "contents": ["192.0.2.2"]}),
        ):
            with self.subTest(method=method, path=path):
                pdns = self.serve(rrset("www.example.com.", "A", "192.0.2.1"))
                response = self.send(path, data, method)
                self.assertEqual(response.status_code, 200, response.content)
                self.assertEqual(pdns.patches[0][0]["ttl"], 60)
                # And one that names it does.
                self.send(path, {**data, "ttl": 300}, method)
                self.assertEqual(pdns.patches[1][0]["ttl"], 300)

    def test_v2_new_record_gets_the_default(self):
        pdns = self.serve()
        self.send(f"/api/v2/zones/{self.zone.pk}/records",
                  {"name": "new", "type": "A", "content": "192.0.2.2"})
        self.assertEqual(pdns.patches[0][0]["ttl"], 3600)

    def test_v2_ptr(self):
        with mock.patch("apps.api.v2.ptr_service.set_ptr", return_value={}) as set_ptr:
            self.send("/api/v2/ptr", {"address": "192.0.2.1", "hostname": "www.example.com"})
        self.assertIsNone(set_ptr.call_args.kwargs["ttl"])

    def test_v2_split_horizon(self):
        content = "A \"view({{{'10.0.0.0/8'}, {'10.1.2.3'}}, {{'0.0.0.0/0'}, {'192.0.2.1'}}})\""
        self.zone.lua_records_enabled = True
        self.zone.save()
        pdns = self.serve(rrset("www.example.com.", "LUA", content, ttl=30))
        response = self.send(f"/api/v2/zones/{self.zone.pk}/split-horizon",
                             {"name": "www", "default_answers": ["192.0.2.2"]}, "put")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(pdns.patches[0][0]["ttl"], 30)

    def test_answers_for_another_type_leave_the_ttl_of_the_name(self):
        content = "A \"view({{{'10.0.0.0/8'}, {'10.1.2.3'}}, {{'0.0.0.0/0'}, {'192.0.2.1'}}})\""
        self.zone.lua_records_enabled = True
        self.zone.save()
        pdns = self.serve(rrset("www.example.com.", "LUA", content, ttl=600))
        for name in ("www", "new"):
            response = self.send(f"/api/v2/zones/{self.zone.pk}/split-horizon", {
                "name": name, "query_type": "AAAA", "default_answers": ["2001:db8::1"]}, "put")
            self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual([patch[0]["ttl"] for patch in pdns.patches], [600, 60])

    def test_a_record_at_a_split_name_keeps_its_ttl(self):
        content = "A \"view({{{'10.0.0.0/8'}, {'10.1.2.3'}}, {{'0.0.0.0/0'}, {'192.0.2.1'}}})\""
        self.zone.lua_records_enabled = True
        self.zone.save()
        pdns = self.serve(rrset("intranet.example.com.", "LUA", content))
        response = self.send(f"/api/v2/zones/{self.zone.pk}/records",
                             {"name": "intranet", "type": "A", "content": "192.0.2.2"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual((pdns.patches[0][0]["type"], pdns.patches[0][0]["ttl"]), ("LUA", 60))


class RecordTests(ApiTestCase):
    def test_the_type_of_a_record_can_be_changed(self):
        pdns = self.serve(rrset("www.example.com.", "CNAME", "old.example.net."))
        ref = record_service.record_id("www.example.com.", "CNAME", "old.example.net.")
        response = self.send(f"/api/v2/zones/{self.zone.pk}/records/{ref}",
                             {"type": "A", "content": "192.0.2.1"}, "put")
        self.assertEqual(response.status_code, 200, response.content)
        # Both halves in one request, so the name is never without an answer.
        self.assertEqual(len(pdns.patches), 1)
        changes = {op["type"]: op for op in pdns.patches[0]}
        self.assertEqual(changes["CNAME"]["changetype"], "DELETE")
        self.assertEqual([r["content"] for r in changes["A"]["records"]], ["192.0.2.1"])

    def test_the_id_of_a_long_record_works(self):
        pdns = self.serve(rrset("k1._domainkey.example.com.", "TXT",
                                f'"{DKIM[:255]}" "{DKIM[255:]}"'))
        path = f"/api/v2/zones/{self.zone.pk}/records"
        ref = self.client.get(path, **self.auth).json()[0]["id"]
        response = self.client.delete(f"{path}/{ref}", **self.auth)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(pdns.patches[0][0]["changetype"], "DELETE")


class CommentTests(ApiTestCase):
    def test_a_call_that_names_no_comment_does_not_change_one(self):
        base = f"/api/v2/zones/{self.zone.pk}"
        ref = record_service.record_id("www.example.com.", "A", "192.0.2.1")
        for path, data in (
            (f"{base}/records/{ref}", {"content": "192.0.2.2"}),
            (f"{base}/rrsets", {"name": "www", "type": "A", "contents": ["192.0.2.2"]}),
        ):
            with self.subTest(path=path):
                pdns = self.serve(rrset("www.example.com.", "A", "192.0.2.1"))
                self.assertEqual(self.send(path, data, "put").status_code, 200)
                self.assertNotIn("comments", pdns.patches[0][0])
                self.send(path, {**data, "comment": ""}, "put")
                self.assertEqual(pdns.patches[1][0]["comments"], [])


class ActorTests(ApiTestCase):
    def test_a_change_with_a_token_names_its_owner(self):
        from apps.api.auth import issue_jwt

        self.serve(rrset("www.example.com.", "A", "192.0.2.1"))
        ref = record_service.record_id("www.example.com.", "A", "192.0.2.1")
        jwt = {"HTTP_AUTHORIZATION": f"Bearer {issue_jwt(self.admin)['access_token']}"}
        for auth in (self.auth, jwt):
            AuditEntry.objects.all().delete()
            self.client.delete(f"/api/v2/zones/{self.zone.pk}/records/{ref}", **auth)
            entry = AuditEntry.objects.get(object_type="record")
            self.assertEqual((entry.actor, entry.source), (self.admin, "api"))

    def test_the_actor_does_not_stay_behind(self):
        from apps.core.middleware import get_current_actor

        self.client.get("/api/v2/auth/whoami", **self.auth)
        self.assertIsNone(get_current_actor())
