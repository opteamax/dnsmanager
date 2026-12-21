"""Access rules the API has to enforce."""

import json
import re
from unittest import mock

import pyotp
from django.core.cache import cache
from django.test import TestCase

from apps.accounts.models import ApiToken, User
from apps.api.v2 import api
from apps.core.exceptions import BackendError
from apps.zones.models import (
    AccessLevel,
    ChangeRequest,
    NameserverSet,
    Zone,
    ZoneAssignment,
    ZoneImport,
    ZoneImportBatch,
)


def _post(client, path, data, **extra):
    return client.post(path, json.dumps(data), content_type="application/json", **extra)


class TokenTests(TestCase):
    def setUp(self):
        self.zone = Zone.objects.create(name="example.com.")
        self.user = User.objects.create(username="ops")
        ZoneAssignment.objects.create(zone=self.zone, user=self.user, level=AccessLevel.MANAGE)

    def _bearer(self, **options):
        return {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(self.user, 't', **options)[1]}"}

    def test_a_read_only_token_reads_and_does_not_write(self):
        auth, path = self._bearer(read_only=True), f"/api/v2/zones/{self.zone.pk}"
        self.assertEqual(self.client.get(path, **auth).status_code, 200)
        self.assertEqual(self.client.delete(path, **auth).status_code, 401)
        self.assertTrue(Zone.objects.filter(pk=self.zone.pk).exists())

    def test_a_password_alone_is_not_enough_with_a_second_factor(self):
        cache.clear()
        self.user.auth_provider = "local"
        self.user.set_password("secret password")
        self.user.totp_secret = pyotp.random_base32()
        self.user.totp_confirmed_at = self.user.date_joined
        self.user.save()
        response = _post(self.client, "/api/v2/auth/token",
                         {"username": "ops", "password": "secret password"})
        self.assertEqual(response.status_code, 401)

    def test_backend_errors_do_not_reach_the_client(self):
        with mock.patch("apps.api.v2.record_service.list_records",
                        side_effect=BackendError("PowerDNS unreachable: http://10.0.0.5:8081")):
            response = self.client.get(f"/api/v2/zones/{self.zone.pk}/records", **self._bearer())
        self.assertEqual(response.status_code, 502)
        self.assertNotIn("10.0.0.5", response.json()["detail"])
        self.assertIn("reference", response.json()["detail"])


class VisibilityTests(TestCase):
    """What an account may not see is answered like what does not exist."""

    IDS = ("zone_id", "domain_id", "request_id")

    def setUp(self):
        self.user = User.objects.create(username="outsider")
        self.auth = {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(self.user, 't')[1]}"}
        self.zone = Zone.objects.create(name="secret.example.")
        self.change = ChangeRequest.objects.create(
            zone=self.zone, summary="Add secret", requested_by=self.user,
            operations=[{"name": "secret.example.", "type": "A"}])

    def _calls(self):
        """Every operation of the API that is about one zone or one change."""
        for path, methods in api.get_openapi_schema(path_prefix="")["paths"].items():
            if not any(f"{{{name}}}" in path for name in self.IDS):
                continue
            for method, operation in methods.items():
                yield method, path, self._body(operation)

    def _body(self, operation):
        content = operation.get("requestBody", {}).get("content", {})
        reference = content.get("application/json", {}).get("schema", {}).get("$ref", "")
        return {"SplitRecordIn": {"default_answers": ["192.0.2.1"]},
                "RecordIn": {"name": "www", "type": "A", "content": "192.0.2.1"},
                "DomainRecordIn": {"name": "www", "type": "A", "content": "192.0.2.1"},
                "RRsetIn": {"name": "www", "type": "A", "contents": ["192.0.2.1"]},
                "RolloverStepIn": {"action": "advance"},
                "DsConfirmIn": {"ds_records": ["1 13 2 00"]},
                }.get(reference.rsplit("/", 1)[-1], {})

    def _answer(self, method, path, body, pk):
        path = re.sub(r"\{(zone_id|domain_id|request_id)\}", str(pk), path)
        path = re.sub(r"\{\w+\}", "1", path)
        response = getattr(self.client, method)(
            f"/api/v2{path}", json.dumps(body), content_type="application/json", **self.auth
        ) if method != "get" else self.client.get(f"/api/v2{path}", **self.auth)
        return response.status_code, response.content

    def test_every_call_answers_both_alike(self):
        calls = list(self._calls())
        self.assertGreater(len(calls), 35)
        for method, path, body in calls:
            with self.subTest(method=method, path=path):
                pk = self.change.pk if "{request_id}" in path else self.zone.pk
                hidden = self._answer(method, path, body, pk)
                self.assertEqual(hidden[0], 404, hidden)
                self.assertEqual(hidden, self._answer(method, path, body, 999999))
        self.change.refresh_from_db()
        self.assertEqual(self.change.state, "pending")

    def test_the_catalogue_of_a_zone(self):
        answers = [self.client.get(f"/api/v2/record-types?zone_id={pk}", **self.auth)
                   for pk in (self.zone.pk, 999999)]
        self.assertEqual([a.status_code for a in answers], [404, 404])
        self.assertEqual(answers[0].content, answers[1].content)

    def test_uploads_of_others(self):
        other = User.objects.create(username="other")
        batch = ZoneImportBatch.objects.create(created_by=other)
        record = ZoneImport.objects.create(created_by=other, zone_name="secret.example.")
        for method, path, pk in (("get", "/imports/batches/{}", batch.pk),
                                 ("post", "/imports/batches/{}/apply", batch.pk),
                                 ("post", "/imports/{}/apply", record.pk)):
            with self.subTest(path=path):
                hidden = self._answer(method, path.format(pk), {}, 0)
                self.assertEqual(hidden[0], 404)
                self.assertEqual(hidden, self._answer(method, path.format(999999), {}, 0))

    def test_a_level_that_is_too_low_is_said(self):
        ZoneAssignment.objects.create(zone=self.zone, user=self.user, level=AccessLevel.READ)
        response = self.client.delete(f"/api/v2/zones/{self.zone.pk}", **self.auth)
        self.assertEqual(response.status_code, 403)


class ChangeRequestTests(TestCase):
    def setUp(self):
        self.zone = Zone.objects.create(name="example.com.", approval_required=True)
        self.editor = User.objects.create(username="editor")
        self.colleague = User.objects.create(username="colleague")
        for user in (self.editor, self.colleague):
            ZoneAssignment.objects.create(zone=self.zone, user=user, level=AccessLevel.EDIT)
        self.before = [{"name": "www.example.com.", "type": "A", "ttl": 60,
                        "records": [{"content": "192.0.2.1", "disabled": False}]}]
        self.operations = [{**self.before[0], "changetype": "REPLACE", "ttl": 300}]
        self.change = ChangeRequest.objects.create(
            zone=self.zone, summary="Change TTL", requested_by=self.editor,
            before=self.before, operations=self.operations)
        self.path = f"/api/v2/change-requests/{self.change.pk}"

    def _auth(self, user):
        return {"HTTP_AUTHORIZATION": f"Bearer {ApiToken.issue(user, 't')[1]}"}

    def test_the_detail_shows_what_changes(self):
        body = self.client.get(self.path, **self._auth(self.colleague)).json()
        self.assertEqual((body["before"], body["operations"]), (self.before, self.operations))
        self.assertEqual((body["zone_id"], body["state"]), (self.zone.pk, "pending"))

    def test_whoever_sees_a_change_sees_why_it_failed(self):
        manager = User.objects.create(username="manager")
        ZoneAssignment.objects.create(zone=self.zone, user=manager, level=AccessLevel.MANAGE)
        admin = User.objects.create(username="admin", is_dns_admin=True)
        own, raw = "CNAME in the way", "PowerDNS unreachable: http://192.0.2.5:8081"
        for user, error, visible in ((self.editor, own, True), (manager, own, True),
                                     (self.editor, raw, False), (manager, raw, False),
                                     (admin, raw, True)):
            with self.subTest(user=user, error=error):
                ChangeRequest.objects.update(state="failed", error=error)
                body = self.client.get(self.path, **self._auth(user)).json()
                self.assertEqual(body["error"] == error, visible)
                self.assertTrue(body["error"])

    def test_the_requester_can_withdraw(self):
        path = f"{self.path}/withdraw"
        self.assertEqual(self.client.post(path, **self._auth(self.colleague)).status_code, 403)
        response = self.client.post(path, **self._auth(self.editor))
        self.assertEqual(response.json(), {"id": self.change.pk, "state": "withdrawn"})
        # Decided is decided.
        self.assertEqual(self.client.post(path, **self._auth(self.editor)).status_code, 409)


class NameserverSetApiTests(TestCase):
    def setUp(self):
        self.reader = User.objects.create(username="reader")
        zone = Zone.objects.create(name="example.com.")
        ZoneAssignment.objects.create(zone=zone, user=self.reader, level=AccessLevel.READ)
        self.set = NameserverSet.objects.create(name="Default", is_default=True)
        _token, self.raw = ApiToken.issue(self.reader, "rw")

    def test_a_non_admin_cannot_rewrite_a_set(self):
        payload = {"name": "Hijacked", "servers": []}
        response = self.client.put(f"/api/v2/nameserver-sets/{self.set.pk}",
                                   json.dumps(payload), content_type="application/json",
                                   HTTP_AUTHORIZATION=f"Bearer {self.raw}")
        self.assertEqual(response.status_code, 403)
        self.set.refresh_from_db()
        self.assertEqual(self.set.name, "Default")

    def test_a_non_admin_cannot_list_sets(self):
        response = self.client.get("/api/v2/nameserver-sets",
                                   HTTP_AUTHORIZATION=f"Bearer {self.raw}")
        self.assertEqual(response.status_code, 403)


class SecondaryErrorTests(TestCase):
    def test_only_managers_see_what_a_secondary_answered(self):
        zone = Zone.objects.create(name="example.com.")
        server = NameserverSet.objects.create(name="Default").servers.create(hostname="ns2")
        zone.slave_states.create(nameserver=server, state="failed",
                                 message="unreachable: http://10.0.0.5:8081")
        rows = [{"state": "failed", "message": "unreachable: http://10.0.0.5:8081"}]
        for level, visible in ((AccessLevel.READ, False), (AccessLevel.MANAGE, True)):
            with self.subTest(level=level):
                user = User.objects.create(username=level)
                ZoneAssignment.objects.create(zone=zone, user=user, level=level)
                _token, raw = ApiToken.issue(user, "t")
                auth = {"HTTP_AUTHORIZATION": f"Bearer {raw}"}
                path = f"/api/v2/zones/{zone.pk}/secondaries"
                listed = self.client.get(path, **auth)
                self.assertEqual(listed.status_code, 200)
                self.assertEqual(b"10.0.0.5" in listed.content, visible)
                with mock.patch("apps.zones.slaves.check_zone", return_value=rows) as check:
                    checked = self.client.post(f"{path}/check", **auth)
                self.assertEqual(checked.status_code, 200 if visible else 403)
                self.assertEqual(check.called, visible)


class HealthTests(TestCase):
    def test_health_does_not_name_internal_hosts(self):
        client = mock.Mock()
        client.server_info.side_effect = BackendError("PowerDNS unreachable: http://pdns:8081")
        with mock.patch("apps.pdns.client.get_client", return_value=client):
            body = self.client.get("/api/v2/health").json()
        self.assertEqual(body["powerdns"], "unreachable")
