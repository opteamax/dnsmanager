"""Encryption for the few secrets that have to live in the database.

Most secrets here do not: private keys are files on the certificate volume,
and API credentials for PowerDNS or NetBox come from the environment. What is
left has to be used again in clear later: the DNS-provider credentials for
acme.sh, the API key of a remote nameserver, the HMAC key of an ACME account,
the token, URL or signing key of a notification channel, and the TOTP secret
of an account with a second factor. Those are encrypted at rest with a key
derived from ``SECRET_KEY``.

The consequence is worth stating plainly: **rotating SECRET_KEY makes these
values unreadable**, and they have to be entered again. An account whose TOTP
secret cannot be read still has a second factor and cannot pass it until an
administrator resets it. Sessions and JWTs end as well; everything else in the
application survives a rotation.
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings


def _fernet() -> Fernet:
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"dnsmanager.tls",
        info=b"field-encryption",
    ).derive(settings.SECRET_KEY.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt(value: str) -> str:
    if not value:
        return ""
    return _fernet().encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    """Return the plaintext, or "" when it cannot be read.

    A value encrypted under a previous SECRET_KEY is unreadable, not an error
    to crash on: the operator needs to reach the form that lets them enter it
    again. A caller that checks a secret must treat "" as "cannot be checked",
    never as "none set".
    """
    if not value:
        return ""
    try:
        return _fernet().decrypt(value.encode()).decode()
    except (InvalidToken, ValueError):
        return ""
