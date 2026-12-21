"""Key, CSR and certificate handling.

Everything here is pure cryptography with no side effects on the model, so it
can be tested without a database and reused by all three issuance paths.
"""

from __future__ import annotations

from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID
from django.utils.translation import gettext as _

from apps.core.exceptions import ValidationFailed

KEY_TYPES = {
    "ecdsa-p256": ("ec", ec.SECP256R1),
    "rsa-2048": ("rsa", 2048),
    "rsa-4096": ("rsa", 4096),
}


def generate_private_key(key_type: str = "ecdsa-p256"):
    """Return a new private key object of the requested type."""
    try:
        kind, parameter = KEY_TYPES[key_type]
    except KeyError:
        raise ValidationFailed(
            _("Unsupported key type '%(type)s'.") % {"type": key_type}
        ) from None
    if kind == "ec":
        return ec.generate_private_key(parameter())
    return rsa.generate_private_key(public_exponent=65537, key_size=parameter)


def private_key_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key(pem: str | bytes):
    data = pem.encode() if isinstance(pem, str) else pem
    try:
        return serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as exc:
        raise ValidationFailed(
            _("That is not a readable private key. Encrypted keys must be decrypted first "
              "(openssl rsa -in key.pem -out key-plain.pem).")
        ) from exc


def build_csr(key, domains: list[str], *, country: str = "", state: str = "",
              locality: str = "", organisation: str = "",
              organisational_unit: str = "") -> bytes:
    """Build a CSR for ``domains``.

    The subject carries only what a public CA still looks at — the common name
    and, when given, the organisation details some internal CAs insist on. The
    names that matter are in the SAN extension, because that is what every
    client has validated against for a decade.
    """
    if not domains:
        raise ValidationFailed(_("A certificate needs at least one domain."))

    attributes = []
    # A common name holds 64 characters. One that is cut off is another name,
    # which an ACME CA would want validated as well.
    common_name = next((name for name in domains if len(name) <= 64), "")
    for oid, value in (
        (NameOID.COMMON_NAME, common_name),
        (NameOID.COUNTRY_NAME, country),
        (NameOID.STATE_OR_PROVINCE_NAME, state),
        (NameOID.LOCALITY_NAME, locality),
        (NameOID.ORGANIZATION_NAME, organisation),
        (NameOID.ORGANIZATIONAL_UNIT_NAME, organisational_unit),
    ):
        if value:
            try:
                attributes.append(x509.NameAttribute(oid, value))
            except ValueError as exc:
                raise ValidationFailed(
                    _("'%(value)s' cannot be used in a certificate request: %(error)s")
                    % {"value": value, "error": exc}
                ) from exc

    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name(attributes))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in domains]),
            critical=False,
        )
    )
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def load_certificates(pem: str | bytes) -> list[x509.Certificate]:
    """Parse every certificate in a PEM blob, in file order."""
    data = pem.encode() if isinstance(pem, str) else pem
    try:
        certificates = x509.load_pem_x509_certificates(data)
    except ValueError as exc:
        raise ValidationFailed(
            _("That does not look like a PEM certificate. Expected a block starting "
              "with -----BEGIN CERTIFICATE-----.")
        ) from exc
    if not certificates:
        raise ValidationFailed(_("No certificate found in that file."))
    return certificates


def certificate_names(certificate: x509.Certificate) -> list[str]:
    try:
        extension = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        return list(extension.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        common = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return [common[0].value] if common else []


def describe(certificate: x509.Certificate) -> dict:
    """The metadata the interface and the model care about."""
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex().upper()
    return {
        "serial": format(certificate.serial_number, "x"),
        "fingerprint_sha256": ":".join(
            fingerprint[i:i + 2] for i in range(0, len(fingerprint), 2)
        ),
        "issuer": certificate.issuer.rfc4514_string(),
        "subject": certificate.subject.rfc4514_string(),
        "not_before": certificate.not_valid_before_utc,
        "not_after": certificate.not_valid_after_utc,
        "domains": certificate_names(certificate),
    }


def key_matches_certificate(key, certificate: x509.Certificate) -> bool:
    """Do this key and this certificate belong together?"""
    return (
        key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        == certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def check_loadable(key, certificates: list[x509.Certificate]) -> None:
    """Refuse what nginx would not load.

    OpenSSL refuses keys below 112 bits of security, also those of the
    intermediates, and nginx then does not start at all.
    """
    for public in (key.public_key(), *(c.public_key() for c in certificates)):
        if isinstance(public, rsa.RSAPublicKey):
            usable = public.key_size >= 2048
        elif isinstance(public, ec.EllipticCurvePublicKey):
            usable = public.key_size >= 224
        else:
            usable = isinstance(public, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey)
        if not usable:
            raise ValidationFailed(
                _("A key in this certificate or its chain is too weak or of a kind the web "
                  "server does not accept. RSA keys need at least 2048 bits.")
            )


def validate_certificate_for(pem: str | bytes, *, key_pem: str | bytes | None,
                            domains: list[str]) -> dict:
    """Check an uploaded certificate before it is allowed anywhere near nginx.

    Every one of these has been someone's outage: a certificate that does not
    match its key, one that expired last week, one for the wrong host, or a
    leaf pasted without its chain.
    """
    certificates = load_certificates(order_chain(pem))
    leaf = certificates[0]
    info = describe(leaf)

    if key_pem:
        key = load_private_key(key_pem)
        if not key_matches_certificate(key, leaf):
            raise ValidationFailed(
                _("This certificate does not match the private key — they are from "
                  "different requests.")
            )
        check_loadable(key, certificates)

    now = datetime.now(UTC)
    if info["not_after"] <= now:
        raise ValidationFailed(
            _("This certificate expired on %(date)s.")
            % {"date": info["not_after"].strftime("%Y-%m-%d")}
        )
    if info["not_before"] > now:
        raise ValidationFailed(
            _("This certificate is not valid until %(date)s.")
            % {"date": info["not_before"].strftime("%Y-%m-%d")}
        )

    covered = set(info["domains"])
    missing = [name for name in domains if not _covered(name, covered)]
    if missing:
        raise ValidationFailed(
            _("This certificate does not cover %(names)s. It is valid for: %(covered)s.")
            % {"names": ", ".join(missing), "covered": ", ".join(sorted(covered)) or "—"}
        )

    info["chain_length"] = len(certificates)
    info["self_signed"] = leaf.issuer == leaf.subject
    return info


def _covered(name: str, covered: set[str]) -> bool:
    """Is ``name`` covered, directly or by a wildcard?"""
    name = name.lower().rstrip(".")
    if name in {c.lower().rstrip(".") for c in covered}:
        return True
    parent = name.split(".", 1)[1] if "." in name else ""
    return bool(parent) and f"*.{parent}" in {c.lower().rstrip(".") for c in covered}


def order_chain(pem: str | bytes) -> bytes:
    """Return leaf-first PEM, dropping a self-signed root if one is included.

    Servers must send leaf → intermediates and nothing else; a root in the
    chain is wasted bytes on every handshake, and the wrong order makes some
    clients reject the lot.
    """
    certificates = load_certificates(pem)
    if len(certificates) == 1:
        return certificates[0].public_bytes(serialization.Encoding.PEM)

    by_subject = {c.subject.rfc4514_string(): c for c in certificates}
    issuers = {c.issuer.rfc4514_string() for c in certificates}
    leaves = [c for c in certificates if c.subject.rfc4514_string() not in issuers]
    leaf = leaves[0] if leaves else certificates[0]

    ordered = [leaf]
    current = leaf
    seen = {current.subject.rfc4514_string()}
    while True:
        issuer_name = current.issuer.rfc4514_string()
        if issuer_name in seen:
            break
        issuer = by_subject.get(issuer_name)
        if issuer is None or issuer.subject == issuer.issuer:
            break
        ordered.append(issuer)
        seen.add(issuer_name)
        current = issuer

    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in ordered)
