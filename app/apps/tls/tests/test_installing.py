"""What is written for nginx: only what it can start with, and nothing else."""

import threading
import time
from datetime import UTC, datetime, timedelta
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.contrib.admin.sites import site
from django.utils import timezone

from apps.accounts.models import User
from apps.core.exceptions import ValidationFailed
from apps.tls import acme_client, keys, nginx, service, storage
from apps.tls.models import AcmeAccount, Certificate
from apps.tls.tests.test_keys import _issue
from apps.tls.tests.test_service import TlsTestCase


def _chain(leaf_key, ca_key):
    """``(leaf, intermediate)`` for example.com."""
    def certificate(subject, issuer, key):
        now = datetime.now(UTC)
        return (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
                .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=60))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), False)
                .sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())
    return certificate("example.com", "Intermediate", leaf_key), certificate(
        "Intermediate", "Root", ca_key)


class UploadTests(TlsTestCase):
    def setUp(self):
        super().setUp()
        self.certificate = service.create_certificate(
            self.admin, name="web", primary_domain="example.com", mode=Certificate.Mode.UPLOAD)

    def upload(self, chain, key):
        return service.upload_certificate(self.admin, self.certificate,
                                          certificate_pem=chain, key_pem=key)

    def test_text_around_the_key_and_the_certificates_is_not_stored(self):
        key, pem = _issue(["example.com"])
        text = keys.private_key_pem(key).decode()
        self.upload(f"id\n{pem.decode()}\nid\n", f"id > /tmp/x\n{text}\nid\n")
        self.assertEqual(self.certificate.key_path.read_text(), text)
        self.assertEqual(self.certificate.certificate_path.read_text(), pem.decode())

    def test_the_order_of_the_chain_does_not_matter(self):
        key, ca_key = keys.generate_private_key(), keys.generate_private_key()
        leaf, intermediate = _chain(key, ca_key)
        self.upload(intermediate + leaf, keys.private_key_pem(key).decode())
        self.assertEqual(self.certificate.certificate_path.read_text(), leaf + intermediate)

    def test_keys_nginx_does_not_load_are_refused(self):
        good = keys.generate_private_key()
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        for key, ca_key in ((weak, good), (good, weak)):
            leaf, intermediate = _chain(key, ca_key)
            with self.subTest(leaf=key is weak), self.assertRaises(ValidationFailed):
                self.upload(leaf + intermediate, keys.private_key_pem(key).decode())
        self.assertFalse(self.certificate.has_key)

    def test_a_weak_pair_installed_earlier_gets_no_server_block(self):
        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        _key, pem = _issue(["example.com"], weak)
        storage.write_private(self.certificate.key_path, keys.private_key_pem(weak))
        storage.write_public(self.certificate.certificate_path, pem)
        self.assertEqual(nginx.deploy(), 0)


class CsrTests(TlsTestCase):
    def subject(self, *domains, **fields):
        csr = x509.load_pem_x509_csr(
            keys.build_csr(keys.generate_private_key(), list(domains), **fields))
        return [a.value for a in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]

    def test_a_name_that_is_too_long_is_left_out_not_cut_off(self):
        long = f"{'a' * 60}.example.com"
        self.assertEqual(self.subject(long, "example.com"), ["example.com"])
        self.assertEqual(self.subject(long), [])

    def test_a_subject_the_library_refuses_is_the_callers_mistake(self):
        with self.assertRaises(ValidationFailed):
            self.subject("example.com", country="DEU")


class AccountKeyTests(TlsTestCase):
    def test_a_lost_account_key_means_registering_again(self):
        account = AcmeAccount.objects.create(
            name="ca", email="ops@example.com", tos_agreed=True,
            account_uri="https://ca.example/acct/1", registered_at=timezone.now())
        acme_client._account_key(account)
        account.refresh_from_db()
        self.assertFalse(account.is_registered)

        # With the key in place, the registration stays.
        AcmeAccount.objects.update(account_uri="https://ca.example/acct/2")
        account.refresh_from_db()
        acme_client._account_key(account)
        self.assertTrue(account.is_registered)

        certificate = mock.Mock(acme_account=account)
        (storage.acme_account_dir(account.pk) / "account.key").unlink()
        with (mock.patch.object(acme_client, "register", side_effect=RuntimeError) as register,
              self.assertRaises(RuntimeError)):
            acme_client.issue(certificate, csr_pem=b"")
        register.assert_called_once()


class VolumeTests(TlsTestCase):
    def test_one_writer_at_a_time(self):
        order = []

        def other():
            with storage.locked():
                order.append("other")

        with storage.locked(), storage.locked():
            thread = threading.Thread(target=other)
            thread.start()
            time.sleep(0.2)
            order.append("first")
        thread.join(5)
        self.assertEqual(order, ["first", "other"])

    def test_installing_and_deploying_wait_for_each_other(self):
        for function in (nginx.deploy, lambda: service._install_pair(
                Certificate(name="web"), *_pair())):
            with mock.patch.object(storage, "locked", wraps=storage.locked) as lock:
                function()
                lock.assert_called()

    def test_two_reload_requests_never_look_the_same(self):
        stamp = storage.tls_root() / "reload.stamp"
        seen = set()
        for _i in range(3):
            storage.request_reload()
            seen.add(stamp.read_text())
        self.assertEqual(len(seen), 3)


def _pair():
    key, pem = _issue(["example.com"])
    return keys.private_key_pem(key), pem


class AdminTests(TlsTestCase):
    def test_the_directory_name_and_the_state_cannot_be_edited(self):
        request = mock.Mock(user=User(is_superuser=True, is_staff=True, is_active=True))
        admin = site.get_model_admin(Certificate)
        self.assertNotIn("name", admin.get_readonly_fields(request))
        fields = admin.get_readonly_fields(request, Certificate(name="web"))
        self.assertIn("name", fields)
        self.assertIn("state", fields)
