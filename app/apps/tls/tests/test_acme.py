"""The two ACME clients, up to the point where they leave this host."""

from datetime import timedelta
from unittest import mock

from acme import challenges, messages
from django.utils import timezone

from apps.core.exceptions import BackendError
from apps.tls import acme_client, acme_sh, keys, nginx, service, storage
from apps.tls.models import Certificate, CertificateEvent
from apps.tls.tasks import check_expiry
from apps.tls.tests.test_keys import _issue
from apps.tls.tests.test_service import TlsTestCase


class PendingKeyTests(TlsTestCase):
    """A new CSR must leave the pair nginx is using alone."""

    def setUp(self):
        super().setUp()
        self.certificate = service.create_certificate(
            self.admin, name="web", primary_domain="example.com", mode=Certificate.Mode.CSR)
        service.generate_csr(self.admin, self.certificate)
        self._sign(self.certificate.key_path)

    def _sign(self, key_path):
        _key, pem = _issue(["example.com"], keys.load_private_key(key_path.read_bytes()))
        service.upload_certificate(self.admin, self.certificate, certificate_pem=pem.decode())

    def _assert_pair(self):
        self.assertTrue(nginx._is_pair(self.certificate))

    def test_the_current_key_stays_until_the_certificate_arrives(self):
        before = self.certificate.key_path.read_bytes()
        service.generate_csr(self.admin, self.certificate)

        self.assertEqual(self.certificate.key_path.read_bytes(), before)
        self._assert_pair()
        pending = self.certificate.pending_key_path
        self.assertEqual(oct(pending.stat().st_mode)[-3:], "600")

        self._sign(pending)
        self._assert_pair()
        self.assertNotEqual(self.certificate.key_path.read_bytes(), before)
        self.assertFalse(pending.exists())

    def test_a_certificate_for_the_current_key_is_still_accepted(self):
        service.generate_csr(self.admin, self.certificate)
        self._sign(self.certificate.key_path)
        self._assert_pair()
        self.assertTrue(self.certificate.pending_key_path.exists())

    def test_a_mismatched_pair_gets_no_server_block(self):
        storage.write_private(self.certificate.key_path,
                              keys.private_key_pem(keys.generate_private_key()))
        self.assertEqual(nginx.deploy(), 0)
        self.assertFalse((storage.servers_dir() / "web.conf").exists())
        self.assertFalse((storage.tls_root() / "redirect-on.conf").exists())


class AcmeShTests(TlsTestCase):
    def setUp(self):
        super().setUp()
        self.calls = []
        self.exit_code = 0
        self.key, self.pem = _issue(["example.com"])
        patcher = mock.patch.multiple(
            "apps.tls.acme_sh", available=lambda: True,
            subprocess=mock.Mock(run=self._acme_sh, TimeoutExpired=TimeoutError))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _acme_sh(self, command, **_kwargs):
        self.calls.append(command)
        if "--issue" in command:
            return mock.Mock(returncode=self.exit_code, stdout="Skipping.", stderr="")
        with open(command[command.index("--key-file") + 1], "wb") as handle:
            handle.write(keys.private_key_pem(self.key))
        with open(command[command.index("--fullchain-file") + 1], "wb") as handle:
            handle.write(self.pem)
        return mock.Mock(returncode=0, stdout="", stderr="")

    def _certificate(self, **fields):
        return service.create_certificate(
            self.admin, name="web", primary_domain="example.com",
            mode=Certificate.Mode.ACME_SH, **fields)

    def test_the_key_type_decides_which_certificate_is_installed(self):
        for key_type, ecc in (("ecdsa-p256", True), ("rsa-2048", False)):
            with self.subTest(key_type=key_type):
                acme_sh.issue(Certificate(name="web", primary_domain="example.com",
                                          key_type=key_type))
                self.assertEqual("--ecc" in self.calls[-1], ecc)

    def test_p256_is_always_forced_because_acme_sh_refuses_it_otherwise(self):
        for key_type, force, expected in (("ecdsa-p256", False, True), ("rsa-2048", False, False),
                                          ("rsa-2048", True, True)):
            with self.subTest(key_type=key_type, force=force):
                acme_sh.issue(Certificate(name="web", primary_domain="example.com",
                                          key_type=key_type), force=force)
                self.assertEqual("--force" in self.calls[-2], expected)

    def test_the_email_address_is_handed_over(self):
        service.issue(self.admin, self._certificate(acme_sh_email="ops@example.com"))
        command = self.calls[0]
        self.assertEqual(command[command.index("-m") + 1], "ops@example.com")

    def test_not_due_yet_is_neither_a_failure_nor_a_renewal(self):
        certificate = self._certificate(key_type="rsa-2048")
        service.issue(self.admin, certificate)
        issued_at = certificate.last_issued_at

        self.exit_code = acme_sh.EXIT_NOT_DUE
        service.issue(None, certificate)

        certificate.refresh_from_db()
        self.assertEqual(certificate.state, Certificate.State.ACTIVE)
        self.assertEqual(certificate.last_error, "")
        self.assertEqual(certificate.last_issued_at, issued_at)
        self.assertFalse(certificate.events.filter(
            kind__in=[CertificateEvent.Kind.FAILED, CertificateEvent.Kind.RENEWED]).exists())

    def test_any_other_exit_code_is_a_failure(self):
        self.exit_code = 1
        with self.assertRaises(BackendError):
            service.issue(self.admin, self._certificate())


class ChallengeTests(TlsTestCase):
    def test_a_validation_that_still_holds_is_not_repeated(self):
        """The CA then offers only the challenge type used at that time."""
        def authorization(domain, status, challenge):
            return messages.AuthorizationResource(body=messages.Authorization(
                identifier=messages.Identifier(typ=messages.IDENTIFIER_FQDN, value=domain),
                status=status,
                challenges=[messages.ChallengeBody(chall=challenge, uri="https://ca.example/1")]))

        order = mock.Mock(authorizations=[
            authorization("example.com", messages.STATUS_VALID, challenges.HTTP01(token=b"x" * 8)),
            authorization("example.com", messages.STATUS_PENDING, challenges.DNS01(token=b"y" * 8)),
        ])
        ca = mock.Mock()
        ca.new_order.return_value = order
        ca.poll_and_finalize.return_value = mock.Mock(fullchain_pem="chain")
        certificate = mock.Mock(challenge="dns-01")
        solver = mock.Mock()

        with mock.patch.object(acme_client, "_account_key",
                               return_value=acme_client.jose.JWKRSA(
                                   key=keys.generate_private_key("rsa-2048"))), \
             mock.patch.object(acme_client, "_client", return_value=ca), \
             mock.patch.object(acme_client, "_solver_for", return_value=solver):
            self.assertEqual(acme_client.issue(certificate, csr_pem=b""), b"chain")

        solver.setup.assert_called_once()
        ca.answer_challenge.assert_called_once()

    def test_every_nameserver_has_to_have_the_record(self):
        has_it = {"192.0.2.1"}

        def resolve(resolver, *_args, **_kwargs):
            # As dnspython does: the first server that answers wins.
            if resolver.nameservers[0] not in has_it:
                raise RuntimeError("NXDOMAIN")
            return [mock.Mock(strings=[b"value"])]

        servers = ["192.0.2.1", "192.0.2.2"]
        with mock.patch("dns.resolver.Resolver.resolve", resolve):
            visible = acme_client.DnsSolver._visible
            self.assertFalse(visible("_acme-challenge.example.com.", {"value"}, servers))
            has_it.add("192.0.2.2")
            self.assertTrue(visible("_acme-challenge.example.com.", {"value"}, servers))


class ExpiryWarningTests(TlsTestCase):
    def setUp(self):
        super().setUp()
        self.certificate = service.create_certificate(
            self.admin, name="web", primary_domain="example.com", mode=Certificate.Mode.UPLOAD)
        storage.write_public(self.certificate.certificate_path, "placeholder")

    def _warnings(self, **fields):
        Certificate.objects.filter(pk=self.certificate.pk).update(**fields)
        check_expiry()
        return self.certificate.events.filter(kind=CertificateEvent.Kind.FAILED).count()

    def test_one_warning_per_expiry_date_in_any_language(self):
        soon = timezone.now() + timedelta(days=5)
        with mock.patch("apps.tls.tasks._", side_effect=lambda text: f"übersetzt {text}"):
            self.assertEqual(self._warnings(not_after=soon), 1)
            self.assertEqual(self._warnings(), 1)
            self.assertEqual(self._warnings(not_after=soon + timedelta(days=1)), 2)

    def test_an_automatic_certificate_that_is_not_renewed_is_warned_about(self):
        soon = timezone.now() + timedelta(days=5)
        self.assertEqual(self._warnings(not_after=soon, mode=Certificate.Mode.ACME), 0)
        self.assertEqual(self._warnings(auto_renew=False), 1)
