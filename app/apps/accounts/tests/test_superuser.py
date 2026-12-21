"""A DNS administrator is not a superuser, and cannot make themselves one."""

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.accounts.models import ApiToken, Group, User
from apps.core.models import AuditEntry

PASSWORD = "another-long-Passphrase-42"


class UserFormTests(TestCase):
    def setUp(self):
        self.root = User.objects.create_user("root", password="old", is_superuser=True,
                                             is_staff=True, is_dns_admin=True)
        self.admin = User.objects.create_user("admin", is_dns_admin=True)
        self.client.force_login(self.admin)

    def _save(self, user, **data):
        return self.client.post(reverse("ui:user_edit", args=[user.pk]), {
            "username": user.username, "is_active": "on", "language": "", **data})

    def test_an_administrator_cannot_change_a_superuser(self):
        for data in ({"password1": PASSWORD}, {"is_active": ""}, {"username": "renamed"}):
            response = self._save(self.root, **data)
            self.assertContains(response, "Only another superuser")
        before, self.root = self.root, User.objects.get(pk=self.root.pk)
        self.assertEqual((self.root.password, self.root.username, self.root.is_active),
                         (before.password, "root", True))

    def test_a_superuser_can(self):
        self.client.force_login(self.root)
        other = User.objects.create_user("root2", is_superuser=True)
        self.assertEqual(self._save(other, password1=PASSWORD).status_code, 302)
        self.assertTrue(User.objects.get(pk=other.pk).check_password(PASSWORD))

    def test_an_administrator_still_manages_everybody_else(self):
        user = User.objects.create_user("alice")
        self.assertEqual(self._save(user, password1=PASSWORD).status_code, 302)

    def test_no_second_account_of_the_same_name(self):
        User.objects.create_user("alice")
        response = self.client.post(reverse("ui:user_create"),
                                    {"username": "Alice", "is_active": "on", "language": ""})
        self.assertContains(response, "already an account with this name")


class DjangoAdminTests(TestCase):
    def setUp(self):
        self.client.force_login(User.objects.create_user("root", is_superuser=True,
                                                         is_staff=True))

    def test_changes_are_in_our_audit_log(self):
        self.client.post("/admin/accounts/group/add/", {
            "name": "ops", "memberships-TOTAL_FORMS": 0, "memberships-INITIAL_FORMS": 0})
        group = Group.objects.get()
        self.client.post(f"/admin/accounts/group/{group.pk}/delete/", {"post": "yes"})
        self.assertEqual(list(AuditEntry.objects.filter(object_type="group").order_by("pk")
                              .values_list("action", "actor_label")),
                         [("create", "root"), ("delete", "root")])

    def test_a_token_cannot_be_made_or_handed_over(self):
        owner = User.objects.create_user("alice")
        token, _raw = ApiToken.issue(owner, "script")
        self.assertEqual(self.client.get("/admin/accounts/apitoken/add/").status_code, 403)
        root = User.objects.get(username="root")
        self.client.post(f"/admin/accounts/apitoken/{token.pk}/change/",
                         {"name": "renamed", "user": root.pk})
        token.refresh_from_db()
        self.assertEqual((token.name, token.user), ("renamed", owner))

    def test_a_suspension_ends_when_the_account_becomes_local(self):
        alice = User.objects.create_user("alice", auth_provider="oidc", external_id="1",
                                         access_suspended_at=timezone.now())
        _token, raw = ApiToken.issue(alice, "script")
        self.assertIsNone(ApiToken.resolve(raw))
        page = self.client.get(f"/admin/accounts/user/{alice.pk}/change/")
        data = {name: value for name, value in page.context["adminform"].form.initial.items()
                if isinstance(value, str)}
        response = self.client.post(f"/admin/accounts/user/{alice.pk}/change/", {
            **data, "is_active": "on", "auth_provider": "local",
            "date_joined_0": "2030-01-01", "date_joined_1": "00:00:00"})
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(ApiToken.resolve(raw))


class SuspensionTests(TestCase):
    def test_the_user_form_shows_it(self):
        self.client.force_login(User.objects.create_user("admin", is_dns_admin=True))
        user = User.objects.create_user("alice", auth_provider="oidc")
        url = reverse("ui:user_edit", args=[user.pk])
        self.assertNotContains(self.client.get(url), "Access suspended")
        User.objects.filter(pk=user.pk).update(access_suspended_at=timezone.now())
        self.assertContains(self.client.get(url), "Access suspended since")

    def test_signing_in_locally_ends_one_that_was_left_over(self):
        user = User.objects.create_user("bob", password="the right one")
        User.objects.filter(pk=user.pk).update(access_suspended_at=timezone.now())
        self.client.post(reverse("accounts:login"),
                         {"username": "bob", "password": "the right one"})
        user.refresh_from_db()
        self.assertIsNone(user.access_suspended_at)


class ClosedPageTests(TestCase):
    """A page that does not accept somebody must not send them in circles."""

    def _reach(self, user, path):
        self.client.force_login(user)
        return self.client.get(path, follow=True)

    def test_the_django_admin_without_staff_rights(self):
        admin = User.objects.create_user("admin", is_dns_admin=True)
        response = self._reach(admin, "/admin/")
        self.assertContains(response, "only open to superusers", status_code=403)
        self.assertNotContains(self._reach(admin, reverse("ui:admin_home")), 'href="/admin/"')

    def test_the_django_admin_with_them(self):
        root = User.objects.create_user("root", is_superuser=True, is_staff=True,
                                        is_dns_admin=True)
        self.assertEqual(self._reach(root, "/admin/login/?next=/admin/").status_code, 200)
        self.assertContains(self._reach(root, reverse("ui:admin_home")), 'href="/admin/"')

    def test_the_administration_area_for_everybody_else(self):
        response = self._reach(User.objects.create_user("alice"), reverse("ui:admin_home"))
        self.assertEqual((response.status_code, response.request["PATH_INFO"]), (200, "/"))
