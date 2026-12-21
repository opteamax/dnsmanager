"""The certificate pages, end to end through the views."""

from datetime import timedelta
from unittest import mock

from django.contrib.messages import get_messages
from django.urls import reverse
from django.utils import timezone

from apps.core.exceptions import ValidationFailed
from apps.core.models import AuditEntry
from apps.tls import keys, service, storage
from apps.tls.models import (
    ISSUE_TIMEOUT,
    LETSENCRYPT_PRODUCTION,
    LETSENCRYPT_STAGING,
    AcmeAccount,
    Certificate,
)
from apps.tls.tests.test_keys import _issue
from apps.tls.tests.test_service import TlsTestCase


class TlsViewTestCase(TlsTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)
        self.account = AcmeAccount.objects.create(
            name="ca", email="ops@example.com", tos_agreed=True,
            account_uri="https://ca.example/acct/1", registered_at=timezone.now(),
        )

    def form(self, **values):
        return {"name": "web", "domains": "dns.example.com\nwww.example.com",
                "mode": "csr", "key_type": "ecdsa-p256", "challenge": "http-01",
                "acme_sh_ca": "letsencrypt", "renew_before_days": "30",
                "auto_renew": "on", **values}

    def uploaded(self, name="web", domain="dns.example.com", **fields):
        certificate = service.create_certificate(
            self.admin, name=name, primary_domain=domain,
            mode=Certificate.Mode.UPLOAD, **fields)
        key, pem = _issue([domain])
        service.upload_certificate(self.admin, certificate, certificate_pem=pem.decode(),
                                   key_pem=keys.private_key_pem(key).decode())
        return certificate


class CertificateFormTests(TlsViewTestCase):
    def test_a_certificate_can_be_created_in_every_mode(self):
        for mode in Certificate.Mode.values:
            with self.subTest(mode=mode):
                response = self.client.post(reverse("tls:create"), self.form(
                    name=f"web-{mode.replace('_', '-')}", mode=mode,
                    acme_account=self.account.pk if mode == "acme" else ""))
                self.assertEqual(response.status_code, 302, _errors(response))
                created = Certificate.objects.get(mode=mode)
                self.assertEqual(created.domains, ["dns.example.com", "www.example.com"])

    def test_an_invalid_domain_is_reported_once_and_where_it_was_typed(self):
        response = self.client.post(reverse("tls:create"),
                                    self.form(domains="x.example.com; } server {"))
        form = response.context["form"]
        self.assertIn("domains", form.errors)
        self.assertEqual(form.non_field_errors(), [])
        self.assertFalse(Certificate.objects.exists())

    def test_a_mistyped_dns_api_is_a_form_error(self):
        response = self.client.post(reverse("tls:create"),
                                    self.form(mode="acme_sh", acme_sh_dns_plugin="cloudflare"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("acme_sh_dns_plugin", response.context["form"].errors)

    def test_zerossl_needs_an_email_address(self):
        data = self.form(mode="acme_sh", acme_sh_ca="zerossl")
        response = self.client.post(reverse("tls:create"), data)
        self.assertIn("acme_sh_email", response.context["form"].errors)

        response = self.client.post(reverse("tls:create"),
                                    {**data, "acme_sh_email": "ops@example.com"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(Certificate.objects.get().acme_sh_email, "ops@example.com")


class CertificateEditTests(TlsViewTestCase):
    def test_a_new_default_reaches_the_web_server_and_the_log(self):
        self.uploaded("first", "first.example.com", is_default=True)
        second = self.uploaded("second", "second.example.com")

        response = self.client.post(reverse("tls:edit", args=[second.pk]), self.form(
            mode="upload", domains="second.example.com", is_default="on"))

        self.assertEqual(response.status_code, 302, _errors(response))
        blocks = {p.name: p.read_text() for p in storage.servers_dir().glob("*.conf")}
        self.assertIn("default_server", blocks["second.conf"])
        self.assertNotIn("default_server", blocks["first.conf"])
        entry = AuditEntry.objects.filter(object_type="certificate", action="update").latest("pk")
        self.assertEqual(entry.after, {"is_default": True})

    def test_changed_credentials_are_logged_without_their_value(self):
        certificate = service.create_certificate(
            self.admin, name="web", primary_domain="dns.example.com",
            mode=Certificate.Mode.ACME_SH)
        self.client.post(reverse("tls:edit", args=[certificate.pk]), self.form(
            mode="acme_sh", domains="dns.example.com", acme_sh_dns_plugin="dns_cf",
            acme_sh_env="CF_Token=very-secret"))

        certificate.refresh_from_db()
        self.assertEqual(certificate.acme_sh_env, {"CF_Token": "very-secret"})
        entry = AuditEntry.objects.filter(object_type="certificate", action="update").latest("pk")
        self.assertEqual(entry.after["acme_sh_credentials"], "replaced")
        self.assertNotIn("very-secret", str(entry.after))
        self.assertNotIn(certificate.acme_sh_env_encrypted, str(entry.after))


class AccountTests(TlsViewTestCase):
    def _save(self, directory):
        def register(account):
            account.account_uri = f"{account.directory_url}/acct/9"
            account.save(update_fields=["account_uri"])

        with mock.patch("apps.tls.acme_client.register", side_effect=register) as registered:
            response = self.client.post(
                reverse("tls:account_edit", args=[self.account.pk]),
                {"name": "ca", "email": "ops@example.com", "tos_agreed": "on",
                 "directory_preset": directory})
        self.assertEqual(response.status_code, 302)
        self.account.refresh_from_db()
        return registered

    def test_another_ca_means_registering_again(self):
        AcmeAccount.objects.update(directory_url=LETSENCRYPT_STAGING)
        registered = self._save(LETSENCRYPT_PRODUCTION)
        registered.assert_called_once()
        self.assertTrue(self.account.account_uri.startswith(LETSENCRYPT_PRODUCTION))

    def test_the_same_ca_does_not(self):
        self._save(LETSENCRYPT_PRODUCTION).assert_not_called()
        self.assertEqual(self.account.account_uri, "https://ca.example/acct/1")


class IssueTests(TlsViewTestCase):
    def setUp(self):
        super().setUp()
        self.certificate = service.create_certificate(
            self.admin, name="web", primary_domain="dns.example.com",
            mode=Certificate.Mode.ACME, acme_account=self.account)

    def _post(self, **data):
        return self.client.post(reverse("tls:issue", args=[self.certificate.pk]), data)

    def test_the_request_only_starts_a_task(self):
        with mock.patch("apps.tls.tasks.issue_certificate.delay") as delay, \
             mock.patch("apps.tls.service.issue") as issue:
            self._post(force="1")

        self.assertEqual(delay.call_args.args[:3], (self.certificate.pk, self.admin.pk, True))
        issue.assert_not_called()
        page = self.client.get(reverse("tls:detail", args=[self.certificate.pk]))
        self.assertContains(page, "is being requested")
        self.assertContains(page, "every 5s")
        # The list recomputes every state; a running attempt must survive that.
        self.client.get(reverse("tls:list"))
        self.certificate.refresh_from_db()
        self.assertEqual(self.certificate.state, Certificate.State.ISSUING)

    def test_a_second_request_is_refused_while_one_runs(self):
        with mock.patch("apps.tls.tasks.issue_certificate.delay") as delay:
            self._post()
            response = self._post()
        delay.assert_called_once()
        self.assertIn("right now", str(list(get_messages(response.wsgi_request))[-1]))
        for change in (service.generate_csr, service.delete_certificate):
            with self.subTest(change=change.__name__), self.assertRaises(ValidationFailed):
                change(self.admin, self.certificate)

    def test_the_task_issues_and_keeps_settings_changed_meanwhile(self):
        key, pem = _issue(["dns.example.com"])

        def slow_order(certificate):
            Certificate.objects.filter(pk=certificate.pk).update(renew_before_days=7)
            return keys.private_key_pem(key), pem

        with mock.patch("apps.tls.service._issue_acme", side_effect=slow_order):
            self._post()

        self.certificate.refresh_from_db()
        self.assertEqual(self.certificate.state, Certificate.State.ACTIVE)
        self.assertEqual(self.certificate.renew_before_days, 7)
        self.assertTrue((storage.servers_dir() / "web.conf").exists())
        self.assertEqual(self.certificate.events.filter(kind="issued").get().actor, self.admin)

    def test_a_failure_ends_up_on_the_certificate(self):
        with mock.patch("apps.tls.service._issue_acme", side_effect=RuntimeError("CA said no")):
            self._post()
        self.assertContains(self.client.get(
            reverse("tls:detail", args=[self.certificate.pk])), "CA said no")

    def test_an_unreachable_broker_is_reported(self):
        with mock.patch("apps.tls.tasks.issue_certificate.delay",
                        side_effect=OSError("connection refused")):
            self._post()
        self.certificate.refresh_from_db()
        self.assertEqual(self.certificate.state, Certificate.State.FAILED)

    def test_a_lost_attempt_does_not_stay_in_progress_forever(self):
        Certificate.objects.update(
            state=Certificate.State.ISSUING,
            last_attempt_at=timezone.now() - ISSUE_TIMEOUT - timedelta(minutes=1))
        service.refresh_all_states()
        self.certificate.refresh_from_db()
        self.assertEqual(self.certificate.state, Certificate.State.FAILED)
        self.assertIn("interrupted", self.certificate.last_error)

    def test_renew_now_forces(self):
        uploaded = self.uploaded("live", "live.example.com")
        Certificate.objects.filter(pk=uploaded.pk).update(mode=Certificate.Mode.ACME_SH)
        for page in (reverse("tls:detail", args=[uploaded.pk]), reverse("tls:list")):
            with self.subTest(page=page):
                self.assertContains(self.client.get(page),
                                    '<input type="hidden" name="force" value="1">', count=1)


def _errors(response):
    return response.context["form"].errors if response.context else ""


class DjangoAdminTests(TlsViewTestCase):
    def test_deleting_there_removes_the_files_too(self):
        self.admin.is_staff = self.admin.is_superuser = True
        self.admin.save()
        certificate = self.uploaded()
        self.client.post(reverse("admin:tls_certificate_delete", args=[certificate.pk]),
                         {"post": "yes"})
        self.assertFalse(Certificate.objects.exists())
        self.assertFalse(certificate.directory.exists())
        self.assertFalse((storage.servers_dir() / "web.conf").exists())
