"""How the TOTP secret is stored, and what happens when it cannot be read."""

import io

import pyotp
from django.core.management import CommandError, call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from apps.accounts.middleware import SESSION_KEY
from apps.accounts.models import User
from apps.core.crypto import encrypt

PASSWORD = "correct horse battery staple"


def _user_with_factor(**extra):
    secret = pyotp.random_base32()
    user = User.objects.create_user("alice", password=PASSWORD, totp_secret=secret,
                                    totp_confirmed_at=timezone.now(), **extra)
    return user, secret


class StoredSecretTests(TestCase):
    def test_the_secret_is_not_in_the_database_in_clear(self):
        user, secret = _user_with_factor()
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM accounts_user WHERE id = %s", [user.pk])
            self.assertNotIn(secret, repr(cursor.fetchone()))
        self.assertEqual(User.objects.get(pk=user.pk).totp_secret, secret)

    def test_one_code_is_accepted_once_by_requests_that_overlap(self):
        user, secret = _user_with_factor()
        code = pyotp.TOTP(secret).now()
        # Both requests have loaded the account before either has used the code.
        first, second = User.objects.get(pk=user.pk), User.objects.get(pk=user.pk)
        self.assertEqual([first.verify_totp(code), second.verify_totp(code)], [True, False])

    def test_the_enrolment_code_is_spent(self):
        user = User.objects.create_user("bob", password=PASSWORD)
        self.client.force_login(user)
        self.client.get(reverse("accounts:totp_setup"))
        code = pyotp.TOTP(self.client.session["totp_pending_secret"]).now()
        self.client.post(reverse("accounts:totp_setup"), {"code": code})
        user.refresh_from_db()
        self.assertTrue(user.has_totp)
        self.assertFalse(user.verify_totp(code))


class ChangedSecretKeyTests(TestCase):
    def setUp(self):
        with override_settings(SECRET_KEY="the key before"):
            self.user, self.secret = _user_with_factor()

    def test_the_factor_is_never_skipped(self):
        self.assertTrue(self.user.has_totp)
        self.client.post(reverse("accounts:login"), {"username": "alice", "password": PASSWORD})
        self.assertFalse(self.client.session.get(SESSION_KEY))
        self.assertRedirects(self.client.get("/"), "/2fa/verify/?next=%2F",
                             fetch_redirect_response=False)
        for code in (pyotp.TOTP(self.secret).now(), "000000", ""):
            self.client.post(reverse("accounts:totp_verify"), {"code": code})
            self.assertFalse(self.client.session.get(SESSION_KEY))
        self.assertEqual(self.client.get(reverse("accounts:totp_setup")).status_code, 302)
        response = self.client.post(
            "/api/v2/auth/token", {"username": "alice", "password": PASSWORD},
            content_type="application/json")
        self.assertEqual(response.status_code, 401)

    def test_the_page_says_who_can_help(self):
        self.client.post(reverse("accounts:login"), {"username": "alice", "password": PASSWORD})
        response = self.client.post(reverse("accounts:totp_verify"), {"code": "123456"})
        self.assertContains(response, "administrator")

    def test_an_operator_can_reset_it(self):
        call_command("reset_second_factor", "alice", stdout=io.StringIO())
        self.user.refresh_from_db()
        self.assertFalse(self.user.has_totp)
        with self.assertRaises(CommandError):
            call_command("reset_second_factor", "nobody", stdout=io.StringIO())


class EncryptionMigrationTests(TransactionTestCase):
    before = [("accounts", "0002_user_totp_last_step")]
    after = [("accounts", "0003_encrypt_totp_secret")]
    latest = [("accounts", "0004_user_access_suspended_at")]

    def _migrate(self, target):
        executor = MigrationExecutor(connection)
        executor.migrate(target)
        return MigrationExecutor(connection).loader.project_state(target).apps

    def tearDown(self):
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())

    def test_secrets_survive_both_directions(self):
        OldUser = self._migrate(self.before).get_model("accounts", "User")
        OldUser.objects.create(username="alice", totp_secret="JBSWY3DPEHPK3PXP",
                               totp_confirmed_at=timezone.now())
        OldUser.objects.create(username="bob")

        self._migrate(self.after)
        self._migrate(self.latest)
        alice = User.objects.get(username="alice")
        self.assertEqual(alice.totp_secret, "JBSWY3DPEHPK3PXP")
        self.assertNotIn("JBSWY3DPEHPK3PXP", alice.totp_secret_encrypted)
        self.assertFalse(User.objects.get(username="bob").has_totp)

        OldUser = self._migrate(self.before).get_model("accounts", "User")
        self.assertEqual(OldUser.objects.get(username="alice").totp_secret, "JBSWY3DPEHPK3PXP")

    def test_going_back_does_not_drop_a_factor_it_cannot_read(self):
        with override_settings(SECRET_KEY="another key"):
            value = encrypt("JBSWY3DPEHPK3PXP")
        User.objects.create(username="alice", totp_secret_encrypted=value,
                                   totp_confirmed_at=timezone.now())
        with self.assertRaisesMessage(RuntimeError, "another SECRET_KEY"):
            self._migrate(self.before)
