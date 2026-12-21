"""The second factor has to hold on every way in, not only on the login page.

A session that has seen the password but not the code used to be able to read
the confirmed TOTP secret, enrol a new one over it, remove it with a GET, and
call the whole API with its cookie.
"""

import time

import pyotp
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from apps.accounts.middleware import SESSION_KEY
from apps.accounts.models import User


class HalfSignedInTests(TestCase):
    def setUp(self):
        self.secret = pyotp.random_base32()
        self.user = User.objects.create(username="alice", auth_provider="local",
                                        totp_secret=self.secret)
        self.user.set_password("correct horse battery staple")
        self.user.totp_confirmed_at = self.user.date_joined
        self.user.save()
        response = self.client.post(reverse("accounts:login"),
                                    {"username": "alice",
                                     "password": "correct horse battery staple"})
        self.assertEqual(response.status_code, 302)
        self.assertFalse(self.client.session.get(SESSION_KEY))

    def test_the_confirmed_secret_is_never_served(self):
        response = self.client.get(reverse("accounts:totp_qr"))
        self.assertNotEqual(response.status_code, 200)

    def test_setup_is_out_of_reach(self):
        response = self.client.get(reverse("accounts:totp_setup"))
        self.assertRedirects(response, reverse("accounts:totp_verify") + "?next=%2F2fa%2Fsetup%2F",
                             fetch_redirect_response=False)

    def test_disable_is_out_of_reach(self):
        self.client.post(reverse("accounts:totp_disable"), {"code": "000000"})
        self.user.refresh_from_db()
        self.assertTrue(self.user.has_totp)

    def test_the_api_does_not_accept_the_half_session(self):
        response = self.client.get("/api/v2/auth/whoami")
        self.assertEqual(response.status_code, 401)

    def test_a_code_completes_the_sign_in_once(self):
        code = pyotp.TOTP(self.secret).now()
        response = self.client.post(reverse("accounts:totp_verify"), {"code": code})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.client.session.get(SESSION_KEY))
        self.assertEqual(self.client.get("/api/v2/auth/whoami").status_code, 200)

        # The same code a second time is a replay.
        self.user.refresh_from_db()
        self.assertFalse(self.user.verify_totp(code))

    def test_verify_does_not_redirect_off_site(self):
        code = pyotp.TOTP(self.secret).now()
        response = self.client.post(reverse("accounts:totp_verify") + "?next=https://evil.example/",
                                    {"code": code})
        self.assertEqual(response["Location"], "/")


class DisableTests(TestCase):
    def setUp(self):
        self.secret = pyotp.random_base32()
        self.user = User.objects.create(username="bob", auth_provider="local",
                                        totp_secret=self.secret)
        self.user.totp_confirmed_at = self.user.date_joined
        self.user.save()
        self.client.force_login(self.user)
        session = self.client.session
        session[SESSION_KEY] = self.user.factor_marker
        session.save()

    def test_get_does_not_remove_the_factor(self):
        self.client.get(reverse("accounts:totp_disable"))
        self.user.refresh_from_db()
        self.assertTrue(self.user.has_totp)

    def test_removal_needs_a_current_code(self):
        self.client.post(reverse("accounts:totp_disable"), {"code": "123456"})
        self.user.refresh_from_db()
        self.assertTrue(self.user.has_totp)

        self.client.post(reverse("accounts:totp_disable"),
                         {"code": pyotp.TOTP(self.secret).now()})
        self.user.refresh_from_db()
        self.assertFalse(self.user.has_totp)

    def test_logout_is_post_only(self):
        self.assertEqual(self.client.get(reverse("accounts:logout")).status_code, 405)


@override_settings(THROTTLE_FAILURES_PER_USER=3, THROTTLE_FAILURES_PER_IP=100)
class LoginThrottleTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create(username="carol", auth_provider="local")
        self.user.set_password("the right one")
        self.user.save()

    def _login(self, password):
        return self.client.post(reverse("accounts:login"),
                                {"username": "carol", "password": password})

    def test_the_right_password_is_refused_once_the_budget_is_spent(self):
        for _ in range(3):
            self._login("wrong")
        response = self._login("the right one")
        self.assertEqual(response.status_code, 200, "no redirect: still on the login page")
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_login_does_not_redirect_off_site(self):
        response = self.client.post(reverse("accounts:login") + "?next=//evil.example/",
                                    {"username": "carol", "password": "the right one"})
        self.assertEqual(response["Location"], "/")


class ExternalProvisioningTests(TestCase):
    def test_an_external_identity_does_not_take_over_a_local_admin(self):
        from apps.accounts.provisioning import sync_user

        admin = User.objects.create(username="admin", auth_provider="local", is_dns_admin=True)
        user = sync_user(provider="ldap", external_id="cn=admin,dc=example", username="admin")
        self.assertNotEqual(user.pk, admin.pk)
        admin.refresh_from_db()
        self.assertEqual(admin.auth_provider, "local")

    def test_a_deactivated_account_stays_deactivated(self):
        from apps.accounts.provisioning import sync_user
        from apps.core.exceptions import PermissionDenied

        User.objects.create(username="dave", auth_provider="oidc", external_id="sub-1",
                            is_active=False)
        with self.assertRaises(PermissionDenied):
            sync_user(provider="oidc", external_id="sub-1", username="dave")


class JwtTests(TestCase):
    def test_a_password_change_ends_existing_tokens(self):
        from apps.api.auth import _user_from_jwt, issue_jwt

        user = User.objects.create(username="erin")
        user.set_password("first")
        user.save()
        token = issue_jwt(user)["access_token"]
        self.assertEqual(_user_from_jwt(token), user)

        user.set_password("second")
        user.save()
        self.assertIsNone(_user_from_jwt(token))

    def test_an_unsigned_token_is_refused(self):
        import base64
        import json

        from apps.api.auth import _user_from_jwt

        user = User.objects.create(username="frank")

        def part(obj):
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

        forged = ".".join([part({"alg": "none"}),
                           part({"sub": str(user.pk), "iss": "dnsmanager",
                                 "exp": int(time.time()) + 60}), ""])
        self.assertIsNone(_user_from_jwt(forged))


class OlderSessionTests(TestCase):
    """What was signed in before there was a factor has not passed it."""

    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("grace", password="correct horse battery")
        self.client.post(reverse("accounts:login"),
                         {"username": "grace", "password": "correct horse battery"})
        self.assertEqual(self.client.get(reverse("accounts:api_tokens")).status_code, 200)

    def _enrol(self):
        secret = pyotp.random_base32()
        self.user.set_totp(secret, used_step=None)
        return secret

    def _replace(self, client, current_code=None):
        client.get(reverse("accounts:totp_setup"))
        secret = client.session["totp_pending_secret"]
        data = {"code": pyotp.TOTP(secret).now()}
        if current_code:
            data["current_code"] = current_code
        client.post(reverse("accounts:totp_setup"), data)
        self.user.refresh_from_db()
        return secret

    def test_an_older_session_has_to_pass_the_factor(self):
        secret = self._enrol()
        for path in (reverse("accounts:api_tokens"), reverse("accounts:totp_setup")):
            self.assertIn("/2fa/verify/", self.client.get(path)["Location"])
        self.assertEqual(self.client.get("/api/v2/auth/whoami").status_code, 401)
        self.client.post(reverse("accounts:totp_verify"), {"code": pyotp.TOTP(secret).now()})
        self.assertEqual(self.client.get(reverse("accounts:api_tokens")).status_code, 200)

    def test_an_older_jwt_ends(self):
        from apps.api.auth import _user_from_jwt, issue_jwt

        token = issue_jwt(self.user)["access_token"]
        self.assertEqual(_user_from_jwt(token), self.user)
        self._enrol()
        self.assertIsNone(_user_from_jwt(token))
        self.assertEqual(_user_from_jwt(issue_jwt(self.user)["access_token"]), self.user)

    def test_the_session_that_enrols_goes_on(self):
        self._replace(self.client)
        self.assertTrue(self.user.has_totp)
        self.assertEqual(self.client.get(reverse("accounts:api_tokens")).status_code, 200)

    def test_replacing_takes_a_code_of_the_old_factor(self):
        old = self._enrol()
        session = self.client.session
        session[SESSION_KEY] = self.user.factor_marker
        session.save()

        self._replace(self.client)
        self.assertEqual(self.user.totp_secret, old)
        self._replace(self.client, "000000")
        self.assertEqual(self.user.totp_secret, old)
        new = self._replace(self.client, pyotp.TOTP(old).now())
        self.assertEqual(self.user.totp_secret, new)
        self.assertEqual(self.client.get(reverse("accounts:api_tokens")).status_code, 200)
