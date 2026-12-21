"""Certificate service and nginx generation, with the filesystem redirected."""

import tempfile
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone

from apps.accounts.models import User
from apps.core.exceptions import BackendError, PermissionDenied, ValidationFailed
from apps.tls import keys, nginx, service, storage
from apps.tls.models import ISSUE_TIMEOUT, Certificate, CertificateEvent
from apps.tls.tasks import issue_certificate
from apps.tls.tests.test_keys import _issue


class TlsTestCase(TestCase):
    """Every test writes into its own temporary certificate root."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        patcher = override_settings(TLS={"directory": str(self.root),
                                         "acme_sh_path": "/nonexistent/acme.sh"})
        patcher.enable()
        self.addCleanup(patcher.disable)
        self.addCleanup(self._tmp.cleanup)

        self.admin = User.objects.create(username="admin", is_dns_admin=True)
        self.operator = User.objects.create(username="operator")


class PermissionTests(TlsTestCase):
    def test_only_administrators_may_manage_certificates(self):
        with self.assertRaises(PermissionDenied):
            service.create_certificate(self.operator, name="web",
                                       primary_domain="example.com")


class ManualFlowTests(TlsTestCase):
    def setUp(self):
        super().setUp()
        self.certificate = service.create_certificate(
            self.admin, name="web", primary_domain="example.com",
            additional_domains=["www.example.com"], mode=Certificate.Mode.CSR,
        )

    def test_generating_a_csr_writes_a_private_key_that_only_we_can_read(self):
        service.generate_csr(self.admin, self.certificate, organisation="Example GmbH")

        self.assertTrue(self.certificate.has_key)
        self.assertTrue(self.certificate.csr_path.exists())
        self.assertEqual(oct(self.certificate.key_path.stat().st_mode)[-3:], "600")

    def test_the_csr_covers_every_domain(self):
        csr_pem = service.generate_csr(self.admin, self.certificate)
        from cryptography import x509

        csr = x509.load_pem_x509_csr(csr_pem)
        names = csr.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
        self.assertEqual(names, ["example.com", "www.example.com"])

    def test_uploading_a_certificate_for_the_generated_key_installs_it(self):
        service.generate_csr(self.admin, self.certificate)
        key = keys.load_private_key(self.certificate.key_path.read_text())
        _key, pem = _issue(["example.com", "www.example.com"], key)

        service.upload_certificate(self.admin, self.certificate, certificate_pem=pem.decode())

        self.certificate.refresh_from_db()
        self.assertEqual(self.certificate.state, Certificate.State.ACTIVE)
        self.assertTrue(self.certificate.has_certificate)
        self.assertTrue(self.certificate.not_after > timezone.now())

    def test_a_certificate_for_a_different_key_is_refused(self):
        service.generate_csr(self.admin, self.certificate)
        _other, pem = _issue(["example.com", "www.example.com"])

        with self.assertRaises(ValidationFailed):
            service.upload_certificate(self.admin, self.certificate,
                                       certificate_pem=pem.decode())
        self.assertFalse(self.certificate.has_certificate)

    def test_uploading_key_and_certificate_together_works_without_a_csr(self):
        key, pem = _issue(["example.com", "www.example.com"])
        service.upload_certificate(
            self.admin, self.certificate, certificate_pem=pem.decode(),
            key_pem=keys.private_key_pem(key).decode(),
        )
        self.assertTrue(self.certificate.has_key)
        self.assertEqual(self.certificate.mode, Certificate.Mode.UPLOAD)

    def test_uploading_without_any_key_says_so(self):
        _key, pem = _issue(["example.com", "www.example.com"])
        with self.assertRaises(ValidationFailed) as caught:
            service.upload_certificate(self.admin, self.certificate,
                                       certificate_pem=pem.decode())
        self.assertIn("no private key", str(caught.exception))

    def test_the_history_records_what_happened(self):
        service.generate_csr(self.admin, self.certificate)
        kinds = list(self.certificate.events.values_list("kind", flat=True))
        self.assertIn(CertificateEvent.Kind.CSR_CREATED, kinds)
        self.assertIn(CertificateEvent.Kind.CREATED, kinds)


class NginxGenerationTests(TlsTestCase):
    def _install(self, name="web", domains=("example.com",), default=False):
        certificate = service.create_certificate(
            self.admin, name=name, primary_domain=domains[0],
            additional_domains=list(domains[1:]), mode=Certificate.Mode.UPLOAD,
            is_default=default,
        )
        key, pem = _issue(list(domains))
        service.upload_certificate(self.admin, certificate, certificate_pem=pem.decode(),
                                   key_pem=keys.private_key_pem(key).decode())
        return certificate

    def test_a_server_block_is_written_for_a_usable_certificate(self):
        certificate = self._install()
        block = (storage.servers_dir() / "web.conf").read_text()

        self.assertIn("listen 443 ssl", block)
        self.assertIn("server_name example.com", block)
        self.assertIn(str(certificate.certificate_path), block)
        self.assertIn("default_server", block)
        # The proxy lives in a location, not at server level: a bare redirect
        # at server level would also catch the ACME challenge and the health
        # probe, and both have to keep answering over plain HTTP.
        self.assertIn("location / {", block)

    def test_the_application_sees_the_port_the_browser_used(self):
        self._install()
        block = (storage.servers_dir() / "web.conf").read_text()
        self.assertRegex(block, r"proxy_set_header Host\s+\$http_host;")

    def test_nothing_is_written_for_a_certificate_that_was_never_issued(self):
        service.create_certificate(self.admin, name="later",
                                   primary_domain="later.example.com")
        nginx.deploy()
        self.assertFalse((storage.servers_dir() / "later.conf").exists())

    def test_only_one_block_carries_default_server(self):
        self._install(name="first", domains=("first.example.com",))
        self._install(name="second", domains=("second.example.com",), default=True)
        nginx.deploy()

        blocks = {p.name: p.read_text() for p in storage.servers_dir().glob("*.conf")}
        defaults = [name for name, text in blocks.items() if "default_server" in text]
        self.assertEqual(defaults, ["second.conf"])

    def test_the_redirect_appears_only_once_tls_works(self):
        redirect = storage.tls_root() / "redirect-on.conf"
        nginx.deploy()
        self.assertFalse(redirect.exists(), "plain HTTP must keep working without a cert")

        self._install()
        self.assertTrue(redirect.exists())
        self.assertIn("set $dnsmanager_tls on;", redirect.read_text())

    def test_removing_the_last_certificate_removes_the_redirect(self):
        certificate = self._install()
        service.delete_certificate(self.admin, certificate)

        self.assertFalse((storage.tls_root() / "redirect-on.conf").exists())
        self.assertFalse((storage.servers_dir() / "web.conf").exists())
        self.assertFalse(certificate.directory.exists())

    def test_a_reload_is_requested(self):
        self._install()
        self.assertTrue((storage.tls_root() / "reload.stamp").exists())


class RenewalTests(TlsTestCase):
    def _certificate(self, **kwargs):
        defaults = {"name": "web", "primary_domain": "example.com",
                    "mode": Certificate.Mode.ACME, "auto_renew": True}
        return Certificate.objects.create(**{**defaults, **kwargs})

    def test_a_certificate_close_to_expiry_is_due(self):
        certificate = self._certificate(not_after=timezone.now() + timedelta(days=10))
        self.assertTrue(certificate.is_due_for_renewal)

    def test_a_fresh_certificate_is_not_due(self):
        certificate = self._certificate(not_after=timezone.now() + timedelta(days=80))
        self.assertFalse(certificate.is_due_for_renewal)

    def test_a_manual_certificate_is_never_renewed_automatically(self):
        certificate = self._certificate(mode=Certificate.Mode.UPLOAD,
                                        not_after=timezone.now() + timedelta(days=1))
        self.assertFalse(certificate.is_due_for_renewal)

    def test_one_failure_does_not_stop_the_other_renewals(self):
        from apps.tls.tasks import renew_due

        first = self._certificate(name="first", not_after=timezone.now() + timedelta(days=5))
        second = self._certificate(name="second", primary_domain="two.example.com",
                                   not_after=timezone.now() + timedelta(days=5))

        def issue(_user, certificate, **_kwargs):
            if certificate.pk == first.pk:
                raise RuntimeError("the CA said no")
            return certificate

        with mock.patch("apps.tls.service.issue", side_effect=issue) as issued:
            result = renew_due()

        self.assertEqual(result["started"], [first.name, second.name])
        self.assertEqual([call.args[1].pk for call in issued.call_args_list],
                         [first.pk, second.pk])

    def test_state_follows_the_certificate_on_disk(self):
        certificate = self._certificate(not_after=timezone.now() - timedelta(days=1))
        certificate.certificate_path.parent.mkdir(parents=True, exist_ok=True)
        certificate.certificate_path.write_text("placeholder")
        self.assertEqual(certificate.refresh_state(), Certificate.State.EXPIRED)


class ClaimTests(TlsTestCase):
    """One click, one order — however often the task is delivered."""

    def setUp(self):
        super().setUp()
        self.certificate = Certificate.objects.create(name="web", primary_domain="example.com",
                                                      mode=Certificate.Mode.ACME)
        self.queued = []
        for target, effect in (("apps.tls.tasks.issue_certificate.delay",
                                lambda *args: self.queued.append(args)),
                               ("apps.tls.service._issue_acme", self._order)):
            patcher = mock.patch(target, side_effect=effect)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.orders = 0

    def _order(self, certificate):
        self.orders += 1
        raise BackendError("the CA said no")

    def test_a_task_delivered_twice_orders_once(self):
        service.request_issue(self.admin, self.certificate)
        for _delivery in range(2):
            issue_certificate(*self.queued[0])
        self.assertEqual(self.orders, 1)

    def test_a_task_that_was_replaced_while_it_waited_does_nothing(self):
        service.request_issue(self.admin, self.certificate)
        Certificate.objects.update(
            last_attempt_at=timezone.now() - ISSUE_TIMEOUT - timedelta(minutes=1))
        service.request_issue(self.admin, Certificate.objects.get())
        issue_certificate(*self.queued[0])
        self.assertEqual(self.orders, 0)
        self.assertEqual(Certificate.objects.get().state, Certificate.State.ISSUING)
        issue_certificate(*self.queued[1])
        self.assertEqual(self.orders, 1)


class StorageTests(TlsTestCase):
    def test_a_name_that_escapes_the_directory_is_refused(self):
        for name in ("../etc", "/absolute", "we ird"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                storage.certificate_dir(name)


class AcmeDeadlineTests(TlsTestCase):
    """The ACME library compares deadlines against naive *local* time.

    This is not a detail: a naive UTC deadline is in the past on any host east
    of Greenwich, and every order then fails with "the CA did not finish in
    time" — a message that sends you looking at the CA, the firewall and the
    DNS before you look at the clock. It cost an afternoon once.
    """

    def test_the_deadline_is_in_the_future_in_local_time(self):
        from datetime import datetime, timedelta
        from unittest import mock

        from apps.tls import acme_client

        captured = {}

        class FakeOrder:
            authorizations = []
            fullchain_pem = "-----BEGIN CERTIFICATE-----\n"

        class FakeClient:
            directory = {}

            def new_order(self, csr):
                return FakeOrder()

            def poll_and_finalize(self, order, deadline=None):
                captured["deadline"] = deadline
                return FakeOrder()

        from apps.tls.models import AcmeAccount

        account = AcmeAccount.objects.create(
            name="ca", email="ops@example.com", tos_agreed=True,
            account_uri="https://ca.example/acct/1",
        )
        certificate = Certificate.objects.create(
            name="acme", primary_domain="example.com", mode=Certificate.Mode.ACME,
            acme_account=account,
        )

        with mock.patch.object(acme_client, "_account_key", return_value=mock.Mock()), \
             mock.patch.object(acme_client, "_client", return_value=FakeClient()):
            acme_client.issue(certificate, csr_pem=b"csr")

        deadline = captured["deadline"]
        self.assertIsNone(deadline.tzinfo, "the library expects a naive datetime")
        self.assertGreater(deadline, datetime.now() + timedelta(minutes=5))
