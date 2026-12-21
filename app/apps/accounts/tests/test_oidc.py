"""Starting and finishing an OIDC sign-in without a provider at hand."""

from unittest import mock

import requests
from django.core.cache import cache
from django.test import TestCase

from apps.accounts import idp_metadata
from apps.accounts.models import User
from apps.accounts.tests.test_external_identity import provider

ISSUER = "https://idp.example.com"
SEND = "requests.adapters.HTTPAdapter.send"
AUTHORIZE = "authlib.integrations.django_client.apps.DjangoOAuth2App.authorize_access_token"


@provider("oidc", issuer=ISSUER, client_id="dnsmanager", client_secret="x")
class OidcSignInTests(TestCase):
    def setUp(self):
        cache.clear()
        self.requests = []
        self.down = False
        patcher = mock.patch(SEND, autospec=True, side_effect=self._send)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _send(self, _adapter, request, **kwargs):
        self.requests.append((request.url, kwargs.get("timeout")))
        if self.down:
            raise requests.ConnectionError("no route to host")
        response = requests.Response()
        response.status_code = 200
        response.request, response.url = request, request.url
        response._content = (f'{{"issuer": "{ISSUER}", "authorization_endpoint": "{ISSUER}/a", '
                             f'"token_endpoint": "{ISSUER}/t"}}').encode()
        return response

    def test_starting_a_sign_in_fetches_the_metadata_once(self):
        for _ in range(3):
            response = self.client.get("/login/oidc/")
            self.assertTrue(response["Location"].startswith(f"{ISSUER}/a?"))
        self.assertEqual(self.requests, [(f"{ISSUER}/.well-known/openid-configuration",
                                          idp_metadata.TIMEOUT)])

    def test_an_unreachable_provider_is_a_message_and_not_asked_again_at_once(self):
        self.down = True
        for _ in range(3):
            response = self.client.get("/login/oidc/")
            self.assertRedirects(response, "/login/", fetch_redirect_response=False)
        self.assertEqual(len(self.requests), 1)

    def test_no_later_request_waits_for_ever(self):
        from urllib.parse import parse_qs, urlsplit

        state = parse_qs(urlsplit(self.client.get("/login/oidc/")["Location"]).query)["state"][0]
        self.requests.clear()
        self.client.get("/login/oidc/callback/", {"state": state, "code": "c"})
        self.assertEqual(self.requests, [(f"{ISSUER}/t", idp_metadata.TIMEOUT)])

    def test_it_leads_to_the_page_that_was_asked_for(self):
        page = self.client.get("/login/", {"next": "/approvals/"})
        self.assertContains(page, "/login/oidc/?next=%2Fapprovals%2F")
        for wanted, reached in (("/approvals/", "/approvals/"), ("https://evil.example/", "/")):
            # Somebody else is signed in here; the new session must not lose the way.
            self.client.force_login(User.objects.get_or_create(username="other")[0])
            self.client.get("/login/oidc/", {"next": wanted})
            with mock.patch(AUTHORIZE, return_value={"userinfo": {"sub": "1", "name": "A"}}):
                response = self.client.get("/login/oidc/callback/")
            self.assertEqual(response["Location"], reached)
