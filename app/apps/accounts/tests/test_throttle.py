"""The failure budget has to hold for requests that run at the same time."""

from django.contrib.messages import get_messages
from django.core.cache import cache
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse

from apps.accounts.models import User
from apps.accounts.signin import check_password
from apps.core import throttle
from apps.core.models import AuditEntry


@override_settings(THROTTLE_FAILURES_PER_USER=3, THROTTLE_FAILURES_PER_IP=5)
class BudgetTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_attempts_are_counted_before_their_outcome_is_known(self):
        # Ten requests that all started before any of them finished.
        allowed = [throttle.attempt("login", username="alice", ip="192.0.2.1")
                   for _ in range(10)]
        self.assertEqual(allowed, [True] * 3 + [False] * 7)

    def test_refused_attempts_do_not_use_up_the_budget_of_the_address(self):
        for _ in range(20):
            throttle.attempt("login", username="alice", ip="192.0.2.1")
        self.assertTrue(throttle.attempt("login", username="bob", ip="192.0.2.1"))

    def test_a_success_refunds_only_itself_to_the_address(self):
        for name in ("a", "b", "c", "d"):
            throttle.attempt("login", username=name, ip="192.0.2.1")
        for _ in range(10):
            self.assertTrue(throttle.attempt("login", username="own", ip="192.0.2.1"))
            throttle.succeeded("login", username="own", ip="192.0.2.1")
        self.assertTrue(throttle.attempt("login", username="e", ip="192.0.2.1"))
        self.assertFalse(throttle.attempt("login", username="f", ip="192.0.2.1"))

    def test_many_successful_sign_ins_never_block(self):
        User.objects.create_user("carol", password="the right one")
        for _ in range(8):
            response = self.client.post(reverse("accounts:login"),
                                        {"username": "carol", "password": "the right one"})
            self.assertEqual(response.status_code, 302)
            self.client.logout()


class AdminLoginTests(TestCase):
    def setUp(self):
        cache.clear()
        User.objects.create_user("root", password="the right one", is_staff=True,
                                 is_superuser=True)

    def test_the_admin_has_no_sign_in_of_its_own(self):
        response = self.client.post("/admin/login/?next=/admin/",
                                    {"username": "root", "password": "the right one"})
        self.assertRedirects(response, "/login/?next=%2Fadmin%2F", fetch_redirect_response=False)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_the_admin_is_reached_through_the_normal_sign_in(self):
        response = self.client.get("/admin/", follow=True)
        self.assertEqual(response.request["PATH_INFO"], "/login/")
        url = f"{response.request['PATH_INFO']}?{response.request['QUERY_STRING']}"
        response = self.client.post(url, {"username": "root", "password": "the right one"},
                                    follow=True)
        self.assertEqual(response.request["PATH_INFO"], "/admin/")
        self.assertEqual(response.status_code, 200)

    def test_it_does_not_redirect_off_site(self):
        response = self.client.get("/admin/login/?next=https://evil.example/")
        self.assertEqual(response["Location"], "/login/?next=%2Fadmin%2F")

    def test_a_failure_is_audited(self):
        response = self.client.post("/login/?next=/admin/", {"username": "root", "password": "x"})
        self.assertEqual(len(list(get_messages(response.wsgi_request))), 1)
        entry = AuditEntry.objects.get(action="login_failed")
        self.assertEqual(entry.object_id, "root")


@override_settings(THROTTLE_FAILURES_PER_USER=3, THROTTLE_FAILURES_PER_IP=100)
class SpellingTests(TestCase):
    """No spelling of a name may come with a budget of its own."""

    def setUp(self):
        cache.clear()

    def _token(self, username, password):
        return self.client.post("/api/v2/auth/token",
                                {"username": username, "password": password},
                                content_type="application/json").status_code

    def test_every_spelling_that_signs_in_shares_the_budget(self):
        User.objects.create_user("simsi", password="the right one")
        for spelling in ("simsi", "SIMSI", " simsi  ", "\u017fimsi", "s\u0131msi", "\uff53imsi"):
            with self.subTest(spelling=spelling):
                cache.clear()
                if self._token(spelling, "the right one") == 401:
                    continue    # does not find the account at all
                cache.clear()
                for _ in range(3):
                    self._token("simsi", "wrong")
                self.assertEqual(self._token(spelling, "the right one"), 401)

    def test_accounts_that_differ_in_case_only_can_both_sign_in(self):
        for name in ("Alice", "alice"):
            User.objects.create_user(name, password=f"password of {name}")
        for name in ("Alice", "alice"):
            self.assertEqual(self._token(name, f"password of {name}"), 200)

    def test_long_names_do_not_share_a_budget(self):
        for _ in range(4):
            throttle.attempt("login", username="x" * 300 + "a")
        self.assertTrue(throttle.attempt("login", username="x" * 300 + "b"))

    def test_an_ipv6_client_has_one_budget_for_its_network(self):
        def allowed(ip):
            return throttle.attempt("login", ip=ip)

        for number in range(100):
            self.assertTrue(allowed(f"2001:db8:1:2::{number:x}"))
        self.assertFalse(allowed("2001:db8:1:2:ffff::1"))
        self.assertTrue(allowed("2001:db8:1:3::1"))
        self.assertTrue(allowed("192.0.2.1"))

    def test_text_that_cannot_be_encoded_is_a_wrong_password(self):
        User.objects.create_user("carol", password="the right one")
        request = RequestFactory().post("/")
        for username, password in (("\ud800", "x"), ("carol", "\ud800"), ("carol", "\x00")):
            self.assertIsNone(check_password(request, username, password))
        self.assertEqual(AuditEntry.objects.filter(action="login_failed").count(), 3)
