"""The service-provider side of SAML: settings, metadata and request state."""

from __future__ import annotations

from hashlib import sha256

from django.conf import settings
from django.core import signing
from django.core.cache import cache
from django.urls import reverse

from apps.accounts import idp_metadata

# How long a sign-in may take at the identity provider.
REQUEST_MAX_AGE = 15 * 60
REQUEST_COOKIE = "dnsmanager_saml"
_REQUEST_SALT = "dnsmanager.saml.request"

# A cookie holds about 4 KB; a longer way back is not worth losing the sign-in.
MAX_NEXT = 1000


def request_data(request) -> dict:
    """The request in the form python3-saml expects."""
    return {
        "https": "on" if request.is_secure() else "off",
        "http_host": request.get_host(),
        "script_name": request.path,
        "get_data": request.GET.copy(),
        "post_data": request.POST.copy(),
    }


def sp_settings(request) -> dict:
    """Our own half of the settings. Needs nothing from the provider."""
    conf = settings.AUTH_PROVIDER_CONFIG["saml"]
    return {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": conf["sp_entity_id"],
            "assertionConsumerService": {
                "url": request.build_absolute_uri(reverse("accounts:saml_acs")),
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            "NameIDFormat": conf["name_id_format"],
        },
    }


def full_settings(request) -> dict:
    # Only the provider's description of itself is taken from its metadata.
    # python3-saml also returns an "sp" block (the name id format it lists
    # first) and "security" (that it wants signed requests, which takes a key
    # we do not have); merged in, they would overwrite or invalidate ours.
    return {**sp_settings(request), "idp": _idp_metadata()["idp"]}


def _idp_metadata() -> dict:
    from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser

    url = settings.AUTH_PROVIDER_CONFIG["saml"]["idp_metadata_url"]

    def fetch():
        data = OneLogin_Saml2_IdPMetadataParser.parse_remote(url, timeout=idp_metadata.TIMEOUT)
        if not data.get("idp"):
            raise ValueError("no identity provider in the metadata")
        return data

    return idp_metadata.cached("saml", url, fetch)


# ── Tying a response to the sign-in that asked for it ───────────────────────

def remember_request(request, response, request_id: str, target: str = "/") -> None:
    """Leave the id of the request in the browser that is making it.

    Not in the session: its cookie is SameSite=Lax, and the provider answers
    with a cross-site POST, which such a cookie does not accompany. This one
    holds nothing but the id and the page to open afterwards, signed, for the
    minutes the sign-in takes.
    """
    response.set_cookie(
        REQUEST_COOKIE, signing.dumps(
            [request_id, target if len(target) <= MAX_NEXT else "/"], salt=_REQUEST_SALT),
        max_age=REQUEST_MAX_AGE, path=reverse("accounts:saml_acs"), httponly=True,
        secure=request.is_secure(),
        # Browsers take SameSite=None only together with Secure. Over plain
        # HTTP the attribute is left out, which most of them treat leniently.
        samesite="None" if request.is_secure() else None,
    )


def pending_request(request) -> tuple[str | None, str]:
    """``(id, page to open)`` of the sign-in this browser started; id None if none."""
    try:
        request_id, target = signing.loads(request.COOKIES.get(REQUEST_COOKIE, ""),
                                           salt=_REQUEST_SALT, max_age=REQUEST_MAX_AGE)
    except (signing.BadSignature, ValueError):
        return None, "/"
    return request_id, target


def forget_request(response) -> None:
    response.delete_cookie(REQUEST_COOKIE, path=reverse("accounts:saml_acs"))


def claim_request(request_id: str) -> bool:
    """True the first time an answered request is seen, so no response counts twice."""
    return cache.add(f"saml:answered:{sha256(request_id.encode()).hexdigest()}", 1,
                     REQUEST_MAX_AGE)
