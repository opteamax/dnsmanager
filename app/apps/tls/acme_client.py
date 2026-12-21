"""The built-in ACME client.

Uses the ``acme`` library (the one certbot is built on) so the protocol
details — nonces, JWS signing, order polling, EAB — are handled by code that
is exercised by millions of renewals a day, and this module is only about the
two things that are ours:

* **HTTP-01** — the token is written into the webroot the bundled nginx
  serves, so no extra listener is needed.
* **DNS-01** — the TXT record is created in *our own PowerDNS*, because this
  application already manages it. No plugin, no third-party API credentials,
  and it is the only challenge type that works for a wildcard certificate.

The DNS-01 path deliberately waits until the zone's *public* nameservers
answer with the record. On a hidden primary the CA never talks to us at all,
so "PowerDNS has it" is not the question — "have the secondaries transferred
it yet" is.
"""

from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from datetime import datetime, timedelta

import josepy as jose
from acme import challenges, client, errors, messages
from cryptography.hazmat.primitives import serialization
from django.utils import timezone
from django.utils.translation import gettext as _

from apps.core.exceptions import BackendError, ValidationFailed
from apps.tls import keys as key_tools
from apps.tls import storage

logger = logging.getLogger(__name__)

USER_AGENT = "dnsmanager"

# How long to wait for a DNS-01 record to become visible on the zone's public
# nameservers before handing the challenge to the CA anyway.
DNS_PROPAGATION_TIMEOUT = timedelta(minutes=10)
DNS_POLL_INTERVAL = 15


# ─────────────────────────────────────────────────────────────────────────────
# Account
# ─────────────────────────────────────────────────────────────────────────────

def _account_key(account) -> jose.JWKRSA:
    """Load the account key, creating it on first use."""
    # Two orders at once must not each create one.
    with storage.locked():
        directory = storage.acme_account_dir(account.pk, create=True)
        path = directory / "account.key"

        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            # RSA rather than EC: a handful of ACME endpoints still reject EC
            # account keys, and this key signs requests rather than protecting
            # traffic, so the size costs nothing that matters.
            key = key_tools.generate_private_key("rsa-2048")
            storage.write_private(path, key_tools.private_key_pem(key))
            if account.is_registered:
                # Restored without the certificate volume. The CA knows that
                # account by the lost key and would refuse this one forever.
                account.account_uri = ""
                account.registered_at = None
                account.save(update_fields=["account_uri", "registered_at"])
    return jose.JWKRSA(key=jose.ComparableRSAKey(key))


def _network(account, jwk, registration=None) -> client.ClientNetwork:
    return client.ClientNetwork(jwk, account=registration, user_agent=USER_AGENT)


def _client(account, jwk, registration=None) -> client.ClientV2:
    net = _network(account, jwk, registration)
    try:
        directory = client.ClientV2.get_directory(account.directory_url, net)
    except Exception as exc:
        raise BackendError(
            _("Could not reach the certificate authority at %(url)s: %(error)s")
            % {"url": account.directory_url, "error": exc}
        ) from exc
    return client.ClientV2(directory, net=net)


def register(account) -> str:
    """Register (or look up) the account at the CA. Returns the account URI."""
    if not account.tos_agreed:
        raise ValidationFailed(
            _("The certificate authority's terms of service have to be accepted before "
              "it will issue anything.")
        )

    jwk = _account_key(account)
    acme = _client(account, jwk)

    registration = messages.NewRegistration.from_data(
        email=account.email, terms_of_service_agreed=True
    )
    if account.eab_kid:
        hmac = account.eab_hmac
        if not hmac:
            raise ValidationFailed(
                _("This account has an EAB key identifier but no HMAC key — the CA "
                  "will refuse the registration. Enter the HMAC key again.")
            )
        registration = messages.NewRegistration.from_data(
            email=account.email,
            terms_of_service_agreed=True,
            external_account_binding=messages.ExternalAccountBinding.from_data(
                account_public_key=jwk.public_key(),
                kid=account.eab_kid,
                hmac_key=hmac,
                directory=acme.directory,
            ),
        )

    try:
        resource = acme.new_account(registration)
    except errors.ConflictError as exc:
        # Already registered with this key — the CA hands back the URI.
        account.account_uri = exc.location
        account.registered_at = account.registered_at or timezone.now()
        account.last_error = ""
        account.save(update_fields=["account_uri", "registered_at", "last_error"])
        return exc.location
    except Exception as exc:
        raise BackendError(_("The CA rejected the registration: %(error)s")
                           % {"error": exc}) from exc

    account.account_uri = resource.uri
    account.registered_at = timezone.now()
    account.last_error = ""
    account.save(update_fields=["account_uri", "registered_at", "last_error"])
    return resource.uri


# ─────────────────────────────────────────────────────────────────────────────
# Issuance
# ─────────────────────────────────────────────────────────────────────────────

def issue(certificate, *, csr_pem: bytes) -> bytes:
    """Run one ACME order for ``certificate`` and return the full chain."""
    account = certificate.acme_account
    if account is None:
        raise ValidationFailed(_("This certificate has no ACME account configured."))
    jwk = _account_key(account)
    if not account.is_registered:
        register(account)

    registration = messages.RegistrationResource(
        uri=account.account_uri, body=messages.Registration()
    )
    acme = _client(account, jwk, registration)

    order = acme.new_order(csr_pem)
    solver = _solver_for(certificate)

    solved = []
    try:
        for authorization in order.authorizations:
            if authorization.body.status == messages.STATUS_VALID:
                # Proven by an earlier order and still accepted. The CA then
                # lists only the challenge used at that time, which need not
                # be the one configured now.
                continue
            challenge = _pick_challenge(authorization, certificate.challenge)
            validation = challenge.validation(jwk)
            solver.setup(authorization.body.identifier.value, challenge, validation)
            solved.append((authorization.body.identifier.value, challenge, validation))

        solver.wait_until_ready(solved)

        for _identifier, challenge, _validation in solved:
            acme.answer_challenge(challenge, challenge.response(jwk))

        # The acme library compares this against datetime.now() — naive LOCAL
        # time. Handing it a naive UTC deadline puts it in the past wherever
        # the machine is not on UTC, and the order "times out" instantly.
        deadline = datetime.now() + timedelta(minutes=10)
        finalized = acme.poll_and_finalize(order, deadline=deadline)
    except errors.ValidationError as exc:
        raise BackendError(_("The CA could not validate the challenge: %(detail)s")
                           % {"detail": _validation_detail(exc)}) from exc
    except errors.TimeoutError as exc:
        raise BackendError(
            _("The CA did not finish the order in time. For DNS-01 this usually means "
              "the TXT record had not reached the public nameservers yet.")
        ) from exc
    except Exception as exc:
        raise BackendError(_("Issuing failed: %(error)s") % {"error": exc}) from exc
    finally:
        for identifier, challenge, validation in solved:
            try:
                solver.cleanup(identifier, challenge, validation)
            except Exception:
                logger.warning("could not clean up the challenge for %s", identifier,
                               exc_info=True)

    return finalized.fullchain_pem.encode()


def _pick_challenge(authorization, preferred: str):
    """Return the requested challenge, or say plainly that the CA did not offer it."""
    wanted = challenges.HTTP01 if preferred == "http-01" else challenges.DNS01
    for challenge in authorization.body.challenges:
        if isinstance(challenge.chall, wanted):
            return challenge

    offered = ", ".join(sorted({c.chall.typ for c in authorization.body.challenges}))
    raise BackendError(
        _("The CA does not offer %(wanted)s for %(domain)s (it offers: %(offered)s). "
          "A wildcard name can only be validated with DNS-01.")
        % {"wanted": preferred, "domain": authorization.body.identifier.value,
           "offered": offered}
    )


def _validation_detail(exc) -> str:
    parts = []
    for authzr in getattr(exc, "failed_authzrs", []) or []:
        for challenge in authzr.body.challenges:
            if challenge.error:
                parts.append(f"{authzr.body.identifier.value}: {challenge.error.detail}")
    return "; ".join(parts) or str(exc)


# ─────────────────────────────────────────────────────────────────────────────
# Solvers
# ─────────────────────────────────────────────────────────────────────────────

def _solver_for(certificate):
    return HttpSolver() if certificate.challenge == "http-01" else DnsSolver()


class HttpSolver:
    """Writes the token where nginx serves ``/.well-known/acme-challenge/``."""

    def setup(self, identifier: str, challenge, validation: str) -> None:
        directory = storage.challenge_dir(create=True)
        path = directory / challenge.chall.encode("token")
        storage.write_public(path, validation)
        logger.info("HTTP-01 token placed for %s", identifier)

    def wait_until_ready(self, solved) -> None:
        # Nothing to wait for: the file is already visible to the very server
        # that will answer the CA's request.
        return

    def cleanup(self, identifier: str, challenge, validation: str) -> None:
        path = storage.challenge_dir() / challenge.chall.encode("token")
        path.unlink(missing_ok=True)


class DnsSolver:
    """Creates ``_acme-challenge`` TXT records in the zones we host.

    Only zones this installation actually serves can be solved this way, which
    is the point: no credentials for anybody else's DNS are needed, and the
    record is removed again whether the order succeeds or fails.
    """

    def setup(self, identifier: str, challenge, validation: str) -> None:
        from apps.pdns.client import canonical, get_client
        from apps.records.reverse import forward_zone_for, is_delegated

        record_name = canonical(f"_acme-challenge.{identifier}")
        zone = forward_zone_for(record_name)
        if zone is None or is_delegated(zone, record_name):
            raise ValidationFailed(
                _("DNS-01 needs %(record)s in a zone this server hosts, and %(domain)s "
                  "is not one of them. Use HTTP-01, or add the zone here.")
                % {"record": record_name.rstrip("."), "domain": identifier}
            )

        client = get_client()
        content = f'"{validation}"'
        with self._locked(zone):
            existing = self._existing(client, zone, record_name)
            # Several orders can be in flight for the same name (a certificate
            # with both example.com and *.example.com), and each needs its own
            # TXT — so the value is added to the set rather than replacing it.
            contents = sorted({*existing, content})
            client.replace_rrset(zone.name, record_name, "TXT", 60,
                                 [{"content": value} for value in contents])
        logger.info("DNS-01 record created: %s in %s", record_name, zone.name)

    def wait_until_ready(self, solved) -> None:
        """Wait until the zone's public nameservers answer with the records.

        On a hidden primary the CA never queries us, so what matters is
        whether the secondaries have transferred the zone. Waiting here turns
        a confusing CA-side validation failure into a delay.
        """

        from apps.pdns.client import canonical
        from apps.records.reverse import forward_zone_for

        wanted: dict[str, set[str]] = {}
        for identifier, _challenge, validation in solved:
            record_name = canonical(f"_acme-challenge.{identifier}")
            wanted.setdefault(record_name, set()).add(validation)

        deadline = timezone.now() + DNS_PROPAGATION_TIMEOUT
        pending = dict(wanted)

        while pending and timezone.now() < deadline:
            for record_name, values in list(pending.items()):
                zone = forward_zone_for(record_name)
                servers = self._nameserver_addresses(zone) if zone else []
                if self._visible(record_name, values, servers):
                    pending.pop(record_name)
            if pending:
                time.sleep(DNS_POLL_INTERVAL)

        if pending:
            logger.warning(
                "DNS-01 records not visible on the public nameservers after %s: %s",
                DNS_PROPAGATION_TIMEOUT, ", ".join(pending),
            )

    @staticmethod
    def _nameserver_addresses(zone) -> list[str]:
        """Resolve the zone's NS records to addresses to query directly."""
        import dns.resolver

        from apps.records import service as record_service

        addresses = []
        try:
            for record in record_service.list_records(zone, rtype="NS"):
                if record["name"] != zone.name:
                    continue
                try:
                    answer = dns.resolver.resolve(record["content"].rstrip("."), "A",
                                                  lifetime=5)
                    addresses.extend(str(rdata) for rdata in answer)
                except Exception:
                    continue
        except Exception:
            logger.debug("could not list NS records for %s", zone.name, exc_info=True)
        return addresses

    @classmethod
    def _visible(cls, record_name: str, values: set[str], servers: list[str]) -> bool:
        """Does *every* nameserver have the values? The CA may ask any of them."""
        if not servers:
            return cls._answers(record_name, values, None)
        # One resolver with all of them would stop at the first answer.
        return all(cls._answers(record_name, values, server) for server in servers)

    @staticmethod
    def _answers(record_name: str, values: set[str], server: str | None) -> bool:
        import dns.resolver

        resolver = dns.resolver.Resolver(configure=server is None)
        if server is not None:
            resolver.nameservers = [server]
        resolver.lifetime = 5

        try:
            answer = resolver.resolve(record_name.rstrip("."), "TXT")
        except Exception:
            return False

        published = {
            b"".join(rdata.strings).decode("utf-8", "replace") for rdata in answer
        }
        return values.issubset(published)

    @staticmethod
    @contextmanager
    def _locked(zone):
        """One change at a time, record edits included: reading the TXT set
        and writing it back is two requests."""
        from apps.records.service import zone_write_lock

        with zone_write_lock(zone):
            yield

    @staticmethod
    def _existing(client, zone, record_name: str) -> list[str]:
        from apps.records.service import get_rrset

        rrset = get_rrset(zone, record_name, "TXT")
        return [record["content"] for record in (rrset or {}).get("records", [])]

    def cleanup(self, identifier: str, challenge, validation: str) -> None:
        from apps.pdns.client import canonical, get_client
        from apps.records.reverse import forward_zone_for

        record_name = canonical(f"_acme-challenge.{identifier}")
        zone = forward_zone_for(record_name)
        if zone is None:
            return

        client = get_client()
        with self._locked(zone):
            remaining = [
                value for value in self._existing(client, zone, record_name)
                if value.strip('"') != validation
            ]
            if remaining:
                client.replace_rrset(zone.name, record_name, "TXT", 60,
                                     [{"content": value} for value in remaining])
            else:
                client.delete_rrset(zone.name, record_name, "TXT")
        logger.info("DNS-01 record cleaned up: %s", record_name)
