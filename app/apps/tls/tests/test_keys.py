"""Key, CSR and certificate handling — the checks that stop an outage."""

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from django.test import SimpleTestCase

from apps.core.exceptions import ValidationFailed
from apps.tls import keys


def _issue(domains, key=None, *, issuer_key=None, issuer_name=None,
           not_before=None, not_after=None):
    """Mint a certificate for testing, optionally signed by another key."""
    key = key or keys.generate_private_key("ecdsa-p256")
    issuer_key = issuer_key or key
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0][:64])])
    issuer = issuer_name or subject
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(days=1))
        .not_valid_after(not_after or now + timedelta(days=60))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]), critical=False
        )
        .sign(issuer_key, hashes.SHA256())
    )
    return key, certificate.public_bytes(serialization.Encoding.PEM)


class KeyTests(SimpleTestCase):
    def test_every_supported_key_type_generates(self):
        for key_type in ("ecdsa-p256", "rsa-2048"):
            with self.subTest(key_type=key_type):
                key = keys.generate_private_key(key_type)
                self.assertIn(b"PRIVATE KEY", keys.private_key_pem(key))

    def test_unknown_key_type_is_refused(self):
        with self.assertRaises(ValidationFailed):
            keys.generate_private_key("magic-9000")

    def test_encrypted_key_is_refused_with_advice(self):
        key = keys.generate_private_key("ecdsa-p256")
        encrypted = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(b"secret"),
        )
        with self.assertRaises(ValidationFailed) as caught:
            keys.load_private_key(encrypted)
        self.assertIn("decrypted", str(caught.exception))


class CsrTests(SimpleTestCase):
    def test_csr_carries_every_domain_in_the_san(self):
        key = keys.generate_private_key("ecdsa-p256")
        csr_pem = keys.build_csr(key, ["example.com", "www.example.com"])
        csr = x509.load_pem_x509_csr(csr_pem)
        names = csr.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
        self.assertEqual(names, ["example.com", "www.example.com"])

    def test_subject_fields_are_included_when_given(self):
        key = keys.generate_private_key("ecdsa-p256")
        csr = x509.load_pem_x509_csr(
            keys.build_csr(key, ["example.com"], organisation="Example GmbH", country="DE")
        )
        self.assertEqual(
            csr.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value,
            "Example GmbH",
        )

    def test_a_csr_needs_a_domain(self):
        with self.assertRaises(ValidationFailed):
            keys.build_csr(keys.generate_private_key("ecdsa-p256"), [])


class ValidationTests(SimpleTestCase):
    def test_a_matching_certificate_and_key_pass(self):
        key, pem = _issue(["example.com"])
        info = keys.validate_certificate_for(
            pem, key_pem=keys.private_key_pem(key), domains=["example.com"]
        )
        self.assertIn("example.com", info["domains"])

    def test_a_certificate_from_a_different_key_is_refused(self):
        _key, pem = _issue(["example.com"])
        other = keys.generate_private_key("ecdsa-p256")
        with self.assertRaises(ValidationFailed) as caught:
            keys.validate_certificate_for(pem, key_pem=keys.private_key_pem(other),
                                          domains=["example.com"])
        self.assertIn("does not match", str(caught.exception))

    def test_an_expired_certificate_is_refused(self):
        now = datetime.now(UTC)
        key, pem = _issue(["example.com"], not_before=now - timedelta(days=40),
                          not_after=now - timedelta(days=1))
        with self.assertRaises(ValidationFailed) as caught:
            keys.validate_certificate_for(pem, key_pem=keys.private_key_pem(key),
                                          domains=["example.com"])
        self.assertIn("expired", str(caught.exception))

    def test_a_certificate_for_the_wrong_name_is_refused(self):
        key, pem = _issue(["other.example"])
        with self.assertRaises(ValidationFailed) as caught:
            keys.validate_certificate_for(pem, key_pem=keys.private_key_pem(key),
                                          domains=["example.com"])
        self.assertIn("does not cover", str(caught.exception))

    def test_a_wildcard_covers_its_subdomains(self):
        key, pem = _issue(["*.example.com", "example.com"])
        info = keys.validate_certificate_for(pem, key_pem=keys.private_key_pem(key),
                                             domains=["www.example.com", "example.com"])
        self.assertIn("*.example.com", info["domains"])

    def test_garbage_is_rejected_before_anything_is_installed(self):
        with self.assertRaises(ValidationFailed):
            keys.validate_certificate_for("hello", key_pem=None, domains=["example.com"])


class ChainTests(SimpleTestCase):
    def test_the_leaf_comes_first_and_the_root_is_dropped(self):
        root_key = keys.generate_private_key("ecdsa-p256")
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root")])
        _root_key, root_pem = _issue(["Test Root"], root_key, issuer_name=root_name)
        _leaf_key, leaf_pem = _issue(["example.com"], issuer_key=root_key,
                                     issuer_name=root_name)

        # Deliberately the wrong way round, which is how they arrive by mail.
        ordered = keys.order_chain(root_pem + leaf_pem)
        certificates = keys.load_certificates(ordered)
        self.assertEqual(
            certificates[0].subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
            "example.com",
        )
        self.assertEqual(len(certificates), 1, "a self-signed root should be dropped")

    def test_a_single_certificate_survives_unchanged(self):
        _key, pem = _issue(["example.com"])
        self.assertEqual(len(keys.load_certificates(keys.order_chain(pem))), 1)
