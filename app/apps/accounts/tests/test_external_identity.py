"""LDAP sign-in, group mapping, and finding the account of an external identity."""

import uuid
from unittest import mock

import ldap
from django.conf import settings
from django.contrib.auth import authenticate
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings

from apps.accounts.backends import LDAPBackend, SAMLBackend, _ldap_external_id
from apps.accounts.models import Group, GroupMembership, User
from apps.accounts.providers import is_enabled
from apps.accounts.provisioning import parse_group_map, sync_user
from apps.core.exceptions import PermissionDenied
from apps.core.models import AuditEntry

DN = "CN=Alice,OU=Users,DC=example,DC=com"
GUID = uuid.UUID("5f0c0f54-5a0b-4d1c-9a55-0123456789ab")


def provider(name, **conf):
    """Settings with one provider enabled and configured."""
    return override_settings(
        AUTH_PROVIDERS=["local", name],
        AUTH_PROVIDER_CONFIG={**settings.AUTH_PROVIDER_CONFIG,
                              name: {**settings.AUTH_PROVIDER_CONFIG[name], **conf}})


def ldap_provider(**conf):
    return provider("ldap", **{"server_uri": "ldaps://dc.example.com",
                               "user_search_base": "DC=example,DC=com", **conf})


class Directory:
    """One entry behind the calls python-ldap would make."""

    def __init__(self, dn=DN, start_tls_error=None, **attrs):
        self.dn, self.start_tls_error = dn, start_tls_error
        self.attrs = {"sAMAccountName": [b"alice"], **attrs}
        self.calls = []

    def set_option(self, *args):
        pass

    def unbind_s(self):
        pass

    def start_tls_s(self):
        self.calls.append("start_tls")
        if self.start_tls_error:
            raise self.start_tls_error

    def simple_bind_s(self, dn, password):
        self.calls.append("bind")
        if password != "right":
            raise ldap.INVALID_CREDENTIALS

    def search_s(self, base, scope, search_filter, attributes):
        self.search_filter = search_filter
        return [(self.dn, self.attrs)]

    def sign_in(self, username="alice", password="right"):
        with mock.patch("ldap.initialize", return_value=self):
            return LDAPBackend().authenticate(None, username=username, password=password)


class LdapSignInTests(TestCase):
    @ldap_provider()
    def test_the_user_is_searched_and_bound(self):
        directory = Directory()
        self.assertEqual(directory.sign_in("al(ice*").auth_provider, "ldap")
        self.assertEqual(directory.search_filter, r"(uid=al\28ice\2a)")

    @ldap_provider()
    def test_a_wrong_password_signs_nobody_in(self):
        self.assertIsNone(Directory().sign_in(password="wrong"))
        self.assertFalse(User.objects.exists())

    @ldap_provider(server_uri="ldap://dc.example.com", bind_dn="cn=svc", bind_password="right")
    def test_a_plain_connection_is_encrypted_before_any_password(self):
        directory = Directory()
        self.assertIsNotNone(directory.sign_in())
        self.assertEqual(directory.calls, ["start_tls", "bind", "bind"])

    @ldap_provider(server_uri="ldap://dc.example.com", bind_dn="cn=svc", bind_password="right")
    def test_no_password_is_sent_when_tls_fails(self):
        directory = Directory(start_tls_error=ldap.PROTOCOL_ERROR())
        self.assertIsNone(directory.sign_in())
        self.assertEqual(directory.calls, ["start_tls"])

    @ldap_provider(server_uri="ldap://dc.example.com", start_tls=False)
    def test_clear_text_has_to_be_asked_for(self):
        directory = Directory()
        self.assertIsNotNone(directory.sign_in())
        self.assertNotIn("start_tls", directory.calls)

    @ldap_provider(required_group_dn="cn=dns,ou=groups,dc=example,dc=com")
    def test_the_required_group_is_compared_as_a_dn(self):
        member = Directory(memberOf=[b"CN=DNS,OU=Groups,DC=example,DC=com"])
        self.assertIsNotNone(member.sign_in())
        self.assertIsNone(Directory(memberOf=[b"CN=Other,DC=example,DC=com"]).sign_in())
        self.assertIsNone(Directory().sign_in())

    @ldap_provider(group_map="CN=dns,OU=Groups,DC=example,DC=com:Hostmasters")
    def test_mapped_groups_are_joined_and_left(self):
        user = Directory(memberOf=[b"CN=dns,OU=Groups,DC=example,DC=com"]).sign_in()
        self.assertEqual([g.name for g in user.dns_groups.all()], ["Hostmasters"])
        user = Directory().sign_in()
        self.assertFalse(user.dns_groups.exists())


class LdapBudgetTests(TestCase):
    @override_settings(THROTTLE_FAILURES_PER_USER=3)
    @ldap_provider()
    def test_an_entry_has_one_budget_whatever_it_is_called(self):
        cache.clear()
        for name in ("alice", "\u00e1lice", "alice@example.com"):
            self.assertIsNone(Directory().sign_in(name, "wrong"))
        self.assertIsNone(Directory().sign_in("Alice Example"))
        self.assertIsNotNone(Directory(dn="CN=Bob,DC=example,DC=com").sign_in("bob"))

    def test_a_silent_server_does_not_hold_the_request(self):
        import socket
        import time

        with socket.create_server(("127.0.0.1", 0)) as server:
            uri = f"ldap://127.0.0.1:{server.getsockname()[1]}"
            for start_tls in (True, False):
                with (self.subTest(start_tls=start_tls),
                      ldap_provider(server_uri=uri, start_tls=start_tls),
                      mock.patch("apps.accounts.backends.LDAP_TIMEOUT", 1)):
                    started = time.monotonic()
                    self.assertIsNone(LDAPBackend().authenticate(
                        None, username="alice", password="x"))
                    self.assertLess(time.monotonic() - started, 10)


class RequiredGroupTests(TestCase):
    """Refused for the group, an account loses what it can still do."""

    def _sync(self, groups):
        return sync_user(provider="oidc", external_id="sub-1", username="alice", groups=groups)

    @provider("oidc", required_group="dns")
    def test_sessions_and_tokens_end_and_come_back(self):
        from apps.accounts.models import ApiToken
        from apps.api.auth import _user_from_jwt, issue_jwt

        user = self._sync(["dns"])
        _token, raw = ApiToken.issue(user, "script")
        jwt = issue_jwt(user)["access_token"]
        self.client.force_login(user)
        self.assertEqual(self.client.get("/tokens/").status_code, 200)

        for _ in range(2):
            with self.assertRaises(PermissionDenied):
                self._sync([])
        self.assertEqual(self.client.get("/tokens/").status_code, 302)
        self.assertIsNone(_user_from_jwt(jwt))
        self.assertIsNone(ApiToken.resolve(raw))
        self.assertEqual(AuditEntry.objects.filter(summary__startswith="Access suspended").count(),
                         1)
        user.refresh_from_db()
        self.assertTrue(user.is_active)

        self._sync(["dns"])
        self.assertIsNotNone(ApiToken.resolve(raw))
        self.assertIsNone(_user_from_jwt(jwt))

    @provider("oidc", required_group="dns")
    def test_an_unknown_person_changes_nothing(self):
        other = User.objects.create(username="alice", auth_provider="ldap", external_id="sub-1")
        with self.assertRaises(PermissionDenied):
            self._sync([])
        other.refresh_from_db()
        self.assertIsNone(other.access_suspended_at)
        self.assertEqual(User.objects.count(), 1)


class ProvisioningTests(TestCase):
    @provider("oidc", group_map="g:Hostmasters")
    def test_mapped_memberships_are_audited(self):
        def recorded():
            return list(AuditEntry.objects.filter(object_type="group_membership")
                        .order_by("pk").values_list("action", flat=True))

        for groups, expected in ((["g"], ["create"]), (["g"], ["create"]),
                                 ([], ["create", "delete"]), ([], ["create", "delete"])):
            sync_user(provider="oidc", external_id="1", username="x", groups=groups)
            self.assertEqual(recorded(), expected)

    def test_values_longer_than_the_columns(self):
        user = sync_user(provider="oidc", external_id="1", username="x", display_name="d" * 500,
                         email="e" * 300 + "@example.com")
        user.refresh_from_db()
        self.assertEqual((len(user.display_name), user.email), (200, ""))

    def test_a_sign_in_does_not_undo_what_an_administrator_just_did(self):
        user = sync_user(provider="oidc", external_id="1", username="x")
        User.objects.filter(pk=user.pk).update(is_dns_admin=True)
        real = User.save

        def save(instance, *args, **kwargs):
            User.objects.filter(pk=user.pk).update(is_active=False, is_dns_admin=False)
            real(instance, *args, **kwargs)

        with mock.patch.object(User, "save", save):
            sync_user(provider="oidc", external_id="1", username="x")
        user.refresh_from_db()
        self.assertFalse(user.is_active or user.is_dns_admin)


class PermanentIdentifierTests(TestCase):
    @ldap_provider()
    def test_a_moved_entry_keeps_its_account(self):
        user = Directory(objectGUID=[GUID.bytes_le]).sign_in()
        self.assertEqual(user.external_id, f"objectGUID:{GUID}")
        moved = Directory(dn="CN=Alice B,OU=Sales,DC=example,DC=com",
                          objectGUID=[GUID.bytes_le], sAMAccountName=[b"alice.b"]).sign_in()
        self.assertEqual(moved, user)

    @ldap_provider()
    def test_an_account_stored_under_its_dn_is_found_once(self):
        old = User.objects.create(username="alice", auth_provider="ldap", external_id=DN)
        GroupMembership.objects.create(user=old, group=Group.objects.create(name="Ops"))

        user = Directory(entryUUID=[b"uuid-1"]).sign_in()
        self.assertEqual(user, old)
        self.assertEqual(user.external_id, "entryUUID:uuid-1")
        self.assertTrue(user.dns_groups.exists())
        self.assertTrue(AuditEntry.objects.filter(object_id=str(old.pk), action="update").exists())

        # The name is free again, and somebody else gets it.
        stranger = Directory(entryUUID=[b"uuid-2"]).sign_in()
        self.assertNotEqual(stranger, old)
        self.assertFalse(stranger.dns_groups.exists())

    @ldap_provider()
    def test_the_old_identifier_finds_no_account_of_another_provider(self):
        User.objects.create(username="alice", auth_provider="local", external_id=DN)
        User.objects.create(username="alice2", auth_provider="saml", external_id=DN)
        user = Directory(entryUUID=[b"uuid-1"]).sign_in()
        self.assertNotIn(user.username, ("alice", "alice2"))

    @ldap_provider()
    def test_a_deactivated_account_is_not_opened_through_its_old_identifier(self):
        User.objects.create(username="alice", auth_provider="ldap", external_id=DN,
                            is_active=False)
        self.assertIsNone(Directory(entryUUID=[b"uuid-1"]).sign_in())
        self.assertEqual(User.objects.count(), 1)

    @ldap_provider()
    def test_a_directory_without_identifiers_still_works(self):
        self.assertEqual(Directory().sign_in(), Directory().sign_in())
        self.assertEqual(User.objects.get().external_id, DN)

    @ldap_provider(id_attribute="employeeNumber")
    def test_a_configured_identifier_that_is_missing_is_refused(self):
        self.assertIsNone(Directory().sign_in())
        self.assertFalse(User.objects.exists())
        user = Directory(EMPLOYEENUMBER=[b"4711"]).sign_in()
        self.assertEqual(user.external_id, "employeenumber:4711")

    @provider("saml", idp_metadata_url="https://idp.example.com/", sp_entity_id="sp",
              id_attribute="oid")
    def test_saml_accounts_move_from_the_name_id_to_the_attribute(self):
        def sign_in(name_id, oid):
            return SAMLBackend().authenticate(
                None, saml_name_id=name_id, saml_attributes={"oid": [oid], "uid": ["alice"]})

        old = User.objects.create(username="alice", auth_provider="saml",
                                  external_id="alice@example.com")
        self.assertEqual(sign_in("alice@example.com", "1"), old)
        self.assertEqual(sign_in("alice.b@example.com", "1"), old)
        self.assertNotEqual(sign_in("alice@example.com", "2"), old)
        # A name id that imitates the stored identifier.
        self.assertNotEqual(sign_in("oid:1", "3"), old)
        with self.assertRaises(PermissionDenied):
            SAMLBackend().authenticate(None, saml_name_id="alice@example.com",
                                       saml_attributes={"uid": ["alice"]})

    def test_an_identifier_longer_than_the_column(self):
        first = sync_user(provider="saml", external_id="x" * 300, username="long")
        self.assertEqual(sync_user(provider="saml", external_id="x" * 300, username="long"), first)
        self.assertNotEqual(sync_user(provider="saml", external_id="x" * 301, username="long"),
                            first)


class GroupMapTests(SimpleTestCase):
    def test_every_accepted_form(self):
        dn, other = "CN=dns,OU=Groups,DC=example,DC=com", "CN=ops,DC=example,DC=com"
        for raw, expected in (
            ("", {}),
            ("a:One", {"a": "One"}),
            ("a:One,b:Two", {"a": "One", "b": "Two"}),
            (f"{dn}:One", {dn: "One"}),
            (f"{dn}:One;{other}:Two;", {dn: "One", other: "Two"}),
            (f"{dn}:One,{other}:Two", {dn: "One", other: "Two"}),
            ("a:One,nonsense,b:Two", {"a": "One", "b": "Two"}),
            ('{"urn:example:dns": "One"}', {"urn:example:dns": "One"}),
            ("{broken", {}),
            (["a:One"], {"a": "One"}),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(parse_group_map(raw), expected)

    def test_the_setting_reaches_the_parser_unsplit(self):
        import os
        import subprocess
        import sys

        value = "CN=dns,OU=Groups,DC=example,DC=com:Hostmasters"
        printed = subprocess.run(
            [sys.executable, "-c", "from django.conf import settings; "
             "print(settings.AUTH_PROVIDER_CONFIG['ldap']['group_map'])"],
            env={**os.environ, "LDAP_GROUP_MAP": value}, cwd=settings.BASE_DIR,
            capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(printed, value)


class UnknownUserTests(TestCase):
    @ldap_provider()
    def test_the_whole_chain_of_backends_is_passed(self):
        with mock.patch("ldap.initialize", return_value=Directory()):
            user = authenticate(None, username="alice", password="right")
        self.assertEqual(user.auth_provider, "ldap")


class LdapSettingsTests(SimpleTestCase):
    def test_the_spelling_of_the_id_attribute_does_not_change_who_somebody_is(self):
        entry = {"entryUUID": [b"abc-1"]}
        found = {_ldap_external_id({"id_attribute": name}, "cn=a", entry)
                 for name in ("", "entryUUID", "entryuuid", "ENTRYUUID")}
        self.assertEqual(found, {"entryUUID:abc-1"})

    def test_mixed_transports_are_a_configuration_problem(self):
        both = "ldaps://a.example.com ldap://b.example.com"
        for uris, start_tls, usable in ((both, True, False), (both, False, True),
                                        ("ldap://a ldap://b", True, True)):
            with (self.subTest(uris=uris, start_tls=start_tls),
                  ldap_provider(server_uri=uris, start_tls=start_tls)):
                self.assertEqual(is_enabled("ldap"), usable)
