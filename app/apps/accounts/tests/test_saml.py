"""SAML, with responses an identity provider could really have signed."""

import base64
import datetime as dt
import zlib
from unittest import mock
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.core.cache import cache
from django.test import Client, TestCase, override_settings

from apps.accounts import idp_metadata, saml
from apps.accounts.models import User
from apps.accounts.tests.test_external_identity import provider
from apps.core.models import AuditEntry

IDP = "https://idp.example.com/"
SP = "https://dns.example.com/saml/metadata/"
ACS = "https://dns.example.com/saml/acs/"
FETCH = ("onelogin.saml2.idp_metadata_parser.OneLogin_Saml2_IdPMetadataParser.get_metadata")


def _key_and_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example.com")])
    now = dt.datetime.now(dt.UTC)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(1)
                   .not_valid_before(now - dt.timedelta(days=1))
                   .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return (key.private_bytes(pem, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()).decode(),
            certificate.public_bytes(pem).decode())


KEY, CERTIFICATE = _key_and_certificate()
METADATA = f"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
  xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IDP}">
 <md:IDPSSODescriptor WantAuthnRequestsSigned="true"
   protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
   {"".join(CERTIFICATE.splitlines()[1:-1])}
  </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
  <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
    Location="{IDP}sso"/>
 </md:IDPSSODescriptor>
</md:EntityDescriptor>""".encode()


def saml_response(in_response_to: str | None, user="alice") -> str:
    from onelogin.saml2.utils import OneLogin_Saml2_Utils

    now = dt.datetime.now(dt.UTC)

    def at(minutes):
        return (now + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")

    irt = f'InResponseTo="{in_response_to}"' if in_response_to else ""
    ns = 'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
    assertion = f"""<saml:Assertion {ns} ID="_a{now.timestamp()}" Version="2.0"
 IssueInstant="{at(0)}"><saml:Issuer>{IDP}</saml:Issuer>
 <saml:Subject><saml:NameID>{user}@example.com</saml:NameID>
 <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
 <saml:SubjectConfirmationData NotOnOrAfter="{at(5)}" Recipient="{ACS}" {irt}/>
 </saml:SubjectConfirmation></saml:Subject>
 <saml:Conditions NotBefore="{at(-5)}" NotOnOrAfter="{at(5)}"><saml:AudienceRestriction>
 <saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
 <saml:AuthnStatement AuthnInstant="{at(0)}" SessionNotOnOrAfter="{at(60)}"><saml:AuthnContext>
 <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password
 </saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
 <saml:AttributeStatement><saml:Attribute Name="uid"><saml:AttributeValue>{user}
</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"""
    signed = OneLogin_Saml2_Utils.add_sign(assertion, KEY, CERTIFICATE).decode()
    document = f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" {ns}
 ID="_r{now.timestamp()}" Version="2.0" IssueInstant="{at(0)}" Destination="{ACS}" {irt}>
 <saml:Issuer>{IDP}</saml:Issuer><samlp:Status>
 <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
 {signed}</samlp:Response>"""
    return base64.b64encode(document.encode()).decode()


@override_settings(ALLOWED_HOSTS=["dns.example.com"])
@provider("saml", idp_metadata_url=f"{IDP}metadata", sp_entity_id=SP)
class SamlSignInTests(TestCase):
    # python3-saml takes no host name without a dot, such as "testserver".
    @staticmethod
    def client_class():
        return Client(SERVER_NAME="dns.example.com")

    def setUp(self):
        cache.clear()
        patcher = mock.patch(FETCH, return_value=METADATA)
        self.fetch = patcher.start()
        self.addCleanup(patcher.stop)

    def _start(self, client) -> str:
        """Begin a sign-in; return the id of the request sent to the provider."""
        response = client.get("/login/saml/", secure=True)
        self.assertTrue(response["Location"].startswith(f"{IDP}sso?"), response["Location"])
        query = parse_qs(urlsplit(response["Location"]).query)
        request = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15)
        return ElementTree.fromstring(request).get("ID")

    def _answer(self, client, document):
        return client.post("/saml/acs/", {"SAMLResponse": document}, secure=True)

    def _signed_in(self, client):
        return "_auth_user_id" in client.session

    def test_the_whole_sign_in(self):
        response = self._answer(self.client, saml_response(self._start(self.client)))
        self.assertRedirects(response, "/", fetch_redirect_response=False)
        self.assertEqual(User.objects.get().external_id, "alice@example.com")
        self.assertTrue(self._signed_in(self.client))

    def test_it_leads_to_the_page_that_was_asked_for(self):
        for wanted, reached in (("/approvals/?state=pending", "/approvals/?state=pending"),
                                ("https://evil.example/", "/"), ("/" + "x" * 5000, "/")):
            client = self.client_class()
            response = client.get("/login/saml/", {"next": wanted}, secure=True)
            query = parse_qs(urlsplit(response["Location"]).query)
            request = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15)
            request_id = ElementTree.fromstring(request).get("ID")
            response = self._answer(client, saml_response(request_id))
            self.assertEqual(response["Location"], reached)

    def test_the_cookie_survives_the_cross_site_post(self):
        self._start(self.client)
        cookie = self.client.cookies[saml.REQUEST_COOKIE]
        self.assertEqual((cookie["samesite"], bool(cookie["secure"]), bool(cookie["httponly"])),
                         ("None", True, True))

    def test_a_response_for_another_browser_is_refused(self):
        attacker = self.client_class()
        document = saml_response(self._start(attacker), user="mallory")
        # The victim has started nothing, then something of their own.
        self._answer(self.client, document)
        self.assertFalse(self._signed_in(self.client))
        self._start(self.client)
        self._answer(self.client, document)
        self.assertFalse(self._signed_in(self.client))
        self.assertEqual(AuditEntry.objects.filter(action="login_failed").count(), 2)

    def test_an_unsolicited_response_is_refused(self):
        self._start(self.client)
        self._answer(self.client, saml_response(None, user="mallory"))
        self.assertFalse(self._signed_in(self.client))

    def test_a_response_counts_once(self):
        document = saml_response(self._start(self.client))
        cookie = self.client.cookies[saml.REQUEST_COOKIE].value
        self._answer(self.client, document)
        replay = self.client_class()
        replay.cookies[saml.REQUEST_COOKIE] = cookie
        self._answer(replay, document)
        self.assertFalse(self._signed_in(replay))

    def test_metadata_is_fetched_once(self):
        for _ in range(3):
            self._start(self.client_class())
        self.assertEqual(self.fetch.call_count, 1)

    def test_anonymous_posts_fetch_nothing(self):
        self._answer(self.client, "x")
        self.assertEqual(self.client.get("/saml/metadata/", secure=True).status_code, 200)
        self.fetch.assert_not_called()

    def test_an_unreachable_provider_is_a_message_and_not_asked_again_at_once(self):
        self.fetch.side_effect = OSError("no route to host")
        for _ in range(3):
            response = self.client.get("/login/saml/", secure=True)
            self.assertRedirects(response, "/login/", fetch_redirect_response=False)
        self.assertEqual(self.fetch.call_count, 1)

    def test_known_metadata_bridges_an_outage(self):
        self._start(self.client)
        self.fetch.side_effect = OSError("no route to host")
        later = idp_metadata.time.time() + idp_metadata.FRESH_SECONDS + 1
        with mock.patch.object(idp_metadata.time, "time", return_value=later):
            data = saml._idp_metadata()
        self.assertEqual(data["idp"]["entityId"], IDP)
        self.assertEqual(self.fetch.call_count, 2)


class SamlOffTests(TestCase):
    def test_the_endpoints_do_not_exist(self):
        self.assertEqual(self.client.get("/saml/metadata/").status_code, 404)
        self.assertEqual(self.client.post("/saml/acs/").status_code, 404)
