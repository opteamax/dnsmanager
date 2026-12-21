"""Invalid input is the caller's problem, and is reported as that."""

import json
from unittest import mock

from django.core.cache import cache
from django.test import TestCase

from apps.accounts.models import ApiToken, User
from apps.api.tests.test_records import ApiTestCase
from apps.core.models import AuditEntry
from apps.tls.models import Certificate
from apps.zones.models import NameserverSet, Zone


class InvalidInputTests(TestCase):
    def setUp(self):
        cache.clear()
        admin = User.objects.create(username="admin", is_dns_admin=True)
        _token, raw = ApiToken.issue(admin, "script")
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {raw}"}
        self.zone = Zone.objects.create(name="example.com.")
        self.set = NameserverSet.objects.create(name="Default")
        self.set.servers.create(hostname="ns1.example.com.")

    def send(self, path, data, method="post"):
        return getattr(self.client, method)(f"/api/v2{path}", json.dumps(data),
                                            content_type="application/json", **self.auth)

    def test_certificates(self):
        valid = {"name": "web", "domains": ["dns.example.com"], "mode": "csr"}
        for change, status in (
            ({"domains": []}, 422),
            ({"mode": "magic"}, 422),
            ({"key_type": "dsa"}, 422),
            ({"name": "Not A Slug!"}, 400),
            ({"domains": ["no host;name"]}, 400),
            ({"renew_before_days": -1}, 400),
            ({"acme_account_id": 999}, 404),
            ({}, 201),
            ({}, 409),
        ):
            with self.subTest(change=change):
                response = self.send("/tls/certificates", {**valid, **change})
                self.assertEqual(response.status_code, status, response.content)
                self.assertIn("detail" if status != 201 else "id", response.json())
        self.assertEqual(Certificate.objects.count(), 1)

    def test_nameserver_sets(self):
        server = {"hostname": "ns1.example.com"}
        valid = {"name": "New", "servers": [server]}
        for change, status in (
            ({"name": "Default"}, 409),
            ({"name": ""}, 400),
            ({"name": "x" * 101}, 400),
            ({"primary_role": "secret"}, 422),
            ({"servers": [{**server, "provisioning": "magic"}]}, 422),
            ({"servers": [{**server, "address": "x" * 46}]}, 400),
            ({"servers": [{**server, "position": -1}]}, 400),
            # A server on an internal network has no dot in its name.
            ({"servers": [{**server, "api_url": "http://ns1:8081"}]}, 201),
        ):
            with self.subTest(change=change):
                response = self.send("/nameserver-sets", {**valid, **change})
                self.assertEqual(response.status_code, status, response.content)
        self.assertEqual(NameserverSet.objects.count(), 2, "a refused set leaves nothing behind")
        response = self.send(f"/nameserver-sets/{self.set.pk}", {**valid, "name": "New"}, "put")
        self.assertEqual(response.status_code, 409)

    def test_assignments_and_zones(self):
        path = f"/zones/{self.zone.pk}/assignments"
        self.assertEqual(self.send(path, {"user_id": 1, "level": "god"}).status_code, 422)
        with mock.patch("apps.zones.services.create_zone") as create_zone:
            response = self.send("/zones", {"name": "new.example", "assign_groups": [999]})
            self.assertEqual(response.status_code, 400)
            response = self.send("/zones", {"name": "new.example", "kind": "x" * 20})
            self.assertEqual(response.status_code, 422)
            create_zone.assert_not_called()
        for query in ("limit=-1", "offset=-1"):
            self.assertEqual(self.client.get(f"/api/v2/zones?{query}", **self.auth).status_code,
                             422)

    def test_a_ttl_out_of_range(self):
        for ttl in (-1, 2**31):
            response = self.send(f"/zones/{self.zone.pk}/records",
                                 {"name": "www", "type": "A", "content": "192.0.2.1", "ttl": ttl})
            self.assertEqual(response.status_code, 422)


class FailedSignInTests(TestCase):
    """Guessing leaves the same trace on every surface."""

    def setUp(self):
        cache.clear()
        User.objects.create_user("root", password="the right one")

    def _entry(self):
        entry = AuditEntry.objects.get(action="login_failed")
        return entry.object_id, entry.source, entry.success

    def test_v2(self):
        response = self.client.post("/api/v2/auth/token", {"username": "root", "password": "x"},
                                    content_type="application/json")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self._entry(), ("root", "api", False))

    def test_a_wrong_code(self):
        import pyotp
        from django.utils import timezone

        user = User.objects.get()
        user.totp_secret, user.totp_confirmed_at = pyotp.random_base32(), timezone.now()
        user.save()
        self.client.post("/api/v2/auth/token", {"username": "root", "password": "the right one",
                                                "code": "x"}, content_type="application/json")
        self.assertEqual(self._entry()[1:], ("api", False))

    def test_user_names_no_account_can_have(self):
        for name, status in (("x" * 5000, 401), ("a\x00b", 400)):
            response = self.client.post("/api/v2/auth/token", {"username": name, "password": "x"},
                                        content_type="application/json")
            self.assertEqual(response.status_code, status)


class UnstorableTextTests(ApiTestCase):
    """What the database cannot hold is refused before PowerDNS has it."""

    def test_nothing_is_written(self):
        pdns = self.serve()
        base = f"/api/v2/zones/{self.zone.pk}"
        record = {"name": "www", "type": "A", "content": "192.0.2.1"}
        for bad in ("a\x00b", "\ud800"):
            for method, path, data in (
                ("post", "/records", {**record, "comment": bad}),
                ("post", "/records", {"name": "www", "type": "TXT", "values": {"text": bad}}),
                ("post", "/records", {**record, "values": {"list": [{bad: 1}]}}),
                ("put", "/rrsets", {"name": "www", "type": "TXT", "contents": [bad]}),
                ("patch", "", {"description": bad}),
            ):
                with self.subTest(bad=bad, path=path, data=data):
                    response = self.send(base + path, data, method)
                    self.assertEqual(response.status_code, 400, response.content)
                    self.assertIn("cannot be stored", response.json()["detail"])
        self.assertEqual(pdns.patches, [])
        self.assertFalse(AuditEntry.objects.exists())

    def test_query_parameters(self):
        for path in ("zones?search=%00", "change-requests?state=%00",
                     f"zones/{self.zone.pk}/records?search=a%00"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(f"/api/v2/{path}", **self.auth).status_code, 400)

    def test_a_body_that_is_no_json(self):
        response = self.client.post(f"/api/v2/zones/{self.zone.pk}/records", "{",
                                    content_type="application/json", **self.auth)
        self.assertEqual((response.status_code, response.json()),
                         (400, {"detail": "Cannot parse request body"}))


class NumberTests(ApiTestCase):
    def test_numbers_no_column_holds(self):
        self.serve()
        self.assertEqual(self.client.get(f"/api/v2/zones?offset={2**63}",
                                         **self.auth).status_code, 422)
        for field in ("active_from", "expires_at", "valid_for"):
            for value in (10**400, -(10**400), 2**63 - 1):
                with self.subTest(field=field, value=str(value)[:20]):
                    response = self.send(
                        f"/api/v2/zones/{self.zone.pk}/records",
                        {"name": "www", "type": "A", "content": "192.0.2.1", field: value})
                    self.assertIn(response.status_code, (400, 422))

    def test_the_kind_of_a_zone_in_any_spelling(self):
        for kind in ("master", "MASTER", "Master"):
            with mock.patch("apps.zones.services.create_zone",
                            return_value=self.zone) as create_zone:
                self.send("/api/v2/zones", {"name": "new.example", "kind": kind})
            self.assertEqual(create_zone.call_args.kwargs["kind"], "Master")
