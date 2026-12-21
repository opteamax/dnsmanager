"""Sign-in flows for every configured provider, plus profile and tokens."""

from __future__ import annotations

import logging
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from apps.accounts import idp_metadata, providers, saml
from apps.accounts.forms import ApiTokenForm, LoginForm, TotpSetupForm, TotpVerifyForm
from apps.accounts.middleware import SESSION_KEY, session_needs_totp
from apps.accounts.models import ApiToken, matching_totp_step
from apps.accounts.signin import check_code, check_password
from apps.core import audit
from apps.core.exceptions import PermissionDenied
from apps.core.http import client_ip, safe_next

logger = logging.getLogger(__name__)


def _client_ip(request):
    return client_ip(request)


def _finish_login(request, user, provider: str):
    login(request, user)
    user.last_login_ip = _client_ip(request)
    user.save(update_fields=["last_login_ip", "last_login"])
    audit.record("login", "user", summary=_("Signed in via %(provider)s") % {"provider": provider},
                 object_id=user.pk, actor=user, client_ip=_client_ip(request))


@require_http_methods(["GET", "POST"])
def login_view(request):
    """Username/password sign-in, used by the local and LDAP providers."""
    if request.user.is_authenticated:
        # Not to ``next``: a page that does not accept this account sends it
        # here, and would again.
        return redirect("/")

    form = LoginForm(request.POST or None)
    enabled = providers.enabled_providers()

    if request.method == "POST" and form.is_valid():
        user = check_password(request, form.cleaned_data["username"],
                              form.cleaned_data["password"])
        if user is not None:
            _finish_login(request, user, user.auth_provider)
            return redirect(safe_next(request, request.GET.get("next")))
        messages.error(request, _("Wrong user name or password."))

    return render(request, "accounts/login.html", {
        "form": form,
        "providers": enabled,
        "password_providers": providers.password_providers(),
        "sso_providers": [p for p in enabled if p.name in ("oidc", "saml")],
        "sso_query": _next_query(request),
    })


def _next_query(request) -> str:
    """``?next=…`` for the links that start a sign-in elsewhere, or ""."""
    target = safe_next(request, request.GET.get("next"), default="")
    return f"?{urlencode({'next': target})}" if target else ""


def admin_login(request):
    """Django's admin has a login page of its own, without our failure budget,
    audit entry or second factor. There is one way in, so it leads here."""
    target = safe_next(request, request.GET.get("next"), default=reverse("admin:index"))
    if request.user.is_authenticated:
        if not request.user.is_staff:
            raise PermissionDenied(_("The Django admin is only open to superusers. Your account "
                                     "is not one."))
        return redirect(target)
    return redirect(f"{reverse('accounts:login')}?{urlencode({'next': target})}")


@require_http_methods(["POST"])
def logout_view(request):
    if request.user.is_authenticated:
        audit.record("logout", "user", summary=_("Signed out"), object_id=request.user.pk,
                     actor=request.user, client_ip=_client_ip(request))
    logout(request)
    return redirect("accounts:login")


# ── TOTP ────────────────────────────────────────────────────────────────────

@login_required
@require_http_methods(["GET", "POST"])
def totp_setup(request):
    """Enrol a second factor for a local account."""
    import pyotp

    user = request.user
    if user.auth_provider != "local":
        messages.info(request, _("Your identity provider manages multi-factor authentication."))
        return redirect("ui:profile")

    # Replacing an existing factor needs a session that has passed it. The
    # middleware already keeps a half-signed-in session away from this view;
    # this is the second lock on the same door.
    if session_needs_totp(request):
        return redirect("accounts:totp_verify")
    replacing = user.has_totp

    secret = request.session.get("totp_pending_secret")
    if not secret:
        secret = pyotp.random_base32()
        request.session["totp_pending_secret"] = secret

    if request.method == "POST":
        form = TotpSetupForm(request.POST, replacing=replacing)
        if form.is_valid():
            step = matching_totp_step(secret, form.cleaned_data["code"])
            # Like removing the factor: a session that was left open must not
            # be enough to exchange it. Checked second, because it spends the
            # code of the old device.
            if step is not None and replacing and not check_code(
                    request, user, form.cleaned_data["current_code"]):
                messages.error(request, _("The code from the authenticator app you have used so "
                                          "far is not valid."))
            elif step is not None:
                user.set_totp(secret, used_step=step)
                request.session.pop("totp_pending_secret", None)
                request.session[SESSION_KEY] = user.factor_marker
                audit.record("update", "user",
                             summary=(_("Second factor replaced") if replacing
                                      else _("Second factor enabled")),
                             object_id=user.pk, actor=user)
                messages.success(request, _("Two-factor authentication is now active."))
                return redirect("ui:profile")
            else:
                messages.error(request,
                               _("That code is not valid. Check the time on your device."))
    else:
        form = TotpSetupForm(replacing=replacing)

    issuer = settings.AUTH_PROVIDER_CONFIG["local"].get("display_name", "dnsmanager")
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.get_username(), issuer_name="dnsmanager")
    return render(request, "accounts/totp_setup.html",
                  {"form": form, "secret": secret, "otpauth_uri": uri, "issuer": issuer})


@login_required
def totp_qr(request):
    """The enrolment QR code as an SVG, generated locally — never a third party."""
    import io

    import pyotp
    import qrcode
    import qrcode.image.svg

    # Only ever the secret being enrolled. The confirmed one is never shown
    # again: anyone who can see it has the second factor.
    secret = request.session.get("totp_pending_secret")
    if not secret:
        return HttpResponse(status=404)
    uri = pyotp.TOTP(secret).provisioning_uri(name=request.user.get_username(),
                                              issuer_name="dnsmanager")
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    buffer = io.BytesIO()
    image.save(buffer)
    return HttpResponse(buffer.getvalue(), content_type="image/svg+xml")


@login_required
@require_http_methods(["GET", "POST"])
def totp_verify(request):
    user = request.user
    if not session_needs_totp(request):
        return redirect(safe_next(request, request.GET.get("next")))

    form = TotpVerifyForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        if check_code(request, user, form.cleaned_data["code"]):
            # A new session key once the sign-in is complete, so nothing
            # captured from the half-authenticated session carries over.
            request.session.cycle_key()
            request.session[SESSION_KEY] = user.factor_marker
            return redirect(safe_next(request, request.GET.get("next")))
        if user.totp_unreadable:
            logger.error("the TOTP secret of user %s cannot be decrypted; SECRET_KEY has changed "
                         "since it was set up", user.pk)
            messages.error(request, _("Your second factor can no longer be checked. Ask an "
                                      "administrator to reset it."))
        else:
            messages.error(request, _("That code is not valid."))

    return render(request, "accounts/totp_verify.html", {"form": form})


@login_required
@require_http_methods(["POST"])
def totp_disable(request):
    """Remove the second factor — which takes a current code from it.

    Without that, a session that was left open, or a cross-site request,
    is enough to strip an account down to its password.
    """
    user = request.user
    if providers.totp_policy() == "required":
        messages.error(request, _("This installation requires two-factor authentication."))
        return redirect("ui:profile")
    if not check_code(request, user, request.POST.get("code", "")):
        messages.error(request, _("Enter a current code from your authenticator app to "
                                  "remove it."))
        return redirect("ui:profile")
    user.clear_totp()
    audit.record("update", "user", summary=_("Second factor removed"),
                 object_id=user.pk, actor=user)
    messages.success(request, _("Two-factor authentication removed."))
    return redirect("ui:profile")


# ── OIDC ────────────────────────────────────────────────────────────────────

def _oauth_client():
    from authlib.integrations.django_client import OAuth

    conf = settings.AUTH_PROVIDER_CONFIG["oidc"]
    oauth = OAuth()
    oauth.register(
        name="oidc",
        client_id=conf["client_id"],
        client_secret=conf["client_secret"],
        client_kwargs={"scope": conf["scopes"], "default_timeout": idp_metadata.TIMEOUT},
    )
    client = oauth.oidc
    # Ours instead of the library's: it would fetch the document again for
    # every client, that is for every anonymous visitor who starts a sign-in.
    client.server_metadata.update(_oidc_metadata(conf["issuer"]))
    return client


def _oidc_metadata(issuer: str) -> dict:
    import requests

    url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"

    def fetch():
        response = requests.get(url, timeout=idp_metadata.TIMEOUT)
        response.raise_for_status()
        data = response.json()
        if not data.get("authorization_endpoint"):
            raise ValueError("no authorization endpoint in the metadata")
        return data

    return idp_metadata.cached("oidc", url, fetch)


def oidc_start(request):
    if not providers.is_enabled("oidc"):
        messages.error(request, _("Single sign-on is not configured."))
        return redirect("accounts:login")
    redirect_uri = request.build_absolute_uri(reverse("accounts:oidc_callback"))
    try:
        response = _oauth_client().authorize_redirect(request, redirect_uri)
    except Exception:
        logger.warning("OIDC sign-in could not be started", exc_info=True)
        messages.error(request, _("The identity provider cannot be used at the moment. "
                                  "Please try again later."))
        return redirect("accounts:login")
    request.session["post_login_next"] = safe_next(request, request.GET.get("next"))
    return response


def oidc_callback(request):
    if not providers.is_enabled("oidc"):
        return redirect("accounts:login")
    try:
        # Present only when the id token has been verified, nonce included.
        claims = _oauth_client().authorize_access_token(request)["userinfo"]
    except Exception as exc:
        logger.warning("OIDC callback failed: %s", exc)
        audit.record("login_failed", "user", summary=_("OIDC sign-in failed"),
                     success=False, detail=str(exc), client_ip=_client_ip(request))
        messages.error(request, _("Sign-in failed. Please try again."))
        return redirect("accounts:login")

    try:
        user = authenticate(request, oidc_claims=dict(claims))
    except PermissionDenied as exc:
        audit.record("login_failed", "user", summary=str(exc), success=False,
                     detail=str(claims.get("sub", "")), client_ip=_client_ip(request))
        messages.error(request, str(exc))
        return redirect("accounts:login")

    if user is None:
        messages.error(request, _("Your account could not be signed in."))
        return redirect("accounts:login")

    # Before the sign-in, which may start a new session.
    target = request.session.pop("post_login_next", "/")
    _finish_login(request, user, "oidc")
    return redirect(safe_next(request, target))


# ── SAML ────────────────────────────────────────────────────────────────────

def saml_start(request):
    if not providers.is_enabled("saml"):
        messages.error(request, _("SAML sign-in is not configured."))
        return redirect("accounts:login")
    from onelogin.saml2.auth import OneLogin_Saml2_Auth

    try:
        auth = OneLogin_Saml2_Auth(saml.request_data(request), saml.full_settings(request))
        target = auth.login()
    except Exception:
        logger.warning("SAML sign-in could not be started", exc_info=True)
        messages.error(request, _("The identity provider cannot be used at the moment. "
                                  "Please try again later."))
        return redirect("accounts:login")
    response = redirect(target)
    saml.remember_request(request, response, auth.get_last_request_id(),
                          safe_next(request, request.GET.get("next")))
    return response


def _saml_failed(request, detail: str):
    audit.record("login_failed", "user", summary=_("SAML sign-in failed"),
                 success=False, detail=detail, client_ip=_client_ip(request))
    messages.error(request, _("Sign-in failed. Please try again."))
    response = redirect("accounts:login")
    saml.forget_request(response)
    return response


@csrf_exempt
@require_http_methods(["POST"])
def saml_acs(request):
    """Assertion consumer service — where the IdP posts the signed assertion.

    Only the answer to a sign-in started in this very browser counts. A valid
    assertion alone is not enough: anybody with an account at the provider can
    get one, and post it from a stranger's browser.
    """
    if not providers.is_enabled("saml"):
        raise Http404
    from onelogin.saml2.auth import OneLogin_Saml2_Auth

    # Before anything is fetched or parsed for an anonymous caller.
    request_id, target = saml.pending_request(request)
    if request_id is None:
        return _saml_failed(request, "no SAML sign-in was started in this browser")

    try:
        auth = OneLogin_Saml2_Auth(saml.request_data(request), saml.full_settings(request))
        auth.process_response(request_id=request_id)
    except Exception as exc:
        logger.warning("SAML response could not be processed", exc_info=True)
        return _saml_failed(request, str(exc))
    errors = auth.get_errors()
    if errors or not auth.is_authenticated():
        return _saml_failed(request,
                            auth.get_last_error_reason() or ", ".join(errors) or "unknown")
    # The library lets a response without InResponseTo pass; that is the
    # unsolicited kind this view does not take.
    if auth.get_last_response_in_response_to() != request_id:
        return _saml_failed(request, "the response does not name the request it answers")
    if not saml.claim_request(request_id):
        return _saml_failed(request, "the response has been used already")

    try:
        user = authenticate(request, saml_attributes=auth.get_attributes(),
                            saml_name_id=auth.get_nameid())
    except PermissionDenied as exc:
        audit.record("login_failed", "user", summary=str(exc), success=False,
                     detail=str(auth.get_nameid() or ""), client_ip=_client_ip(request))
        messages.error(request, str(exc))
        return redirect("accounts:login")

    if user is None:
        messages.error(request, _("Your account could not be signed in."))
        return redirect("accounts:login")

    _finish_login(request, user, "saml")
    response = redirect(safe_next(request, target))
    saml.forget_request(response)
    return response


def saml_metadata(request):
    """SP metadata, for handing to the identity provider."""
    if not providers.is_enabled("saml"):
        raise Http404
    from onelogin.saml2.settings import OneLogin_Saml2_Settings

    saml_settings = OneLogin_Saml2_Settings(saml.sp_settings(request), sp_validation_only=True)
    metadata = saml_settings.get_sp_metadata()
    errors = saml_settings.validate_metadata(metadata)
    if errors:
        return JsonResponse({"errors": errors}, status=500)
    return HttpResponse(metadata, content_type="text/xml")


# ── API tokens ──────────────────────────────────────────────────────────────

@login_required
@require_http_methods(["GET", "POST"])
def api_tokens(request):
    """List and issue personal API tokens."""
    form = ApiTokenForm(request.POST or None)
    issued = None
    if request.method == "POST" and form.is_valid():
        token, issued = ApiToken.issue(
            request.user,
            form.cleaned_data["name"],
            expires_at=form.cleaned_data["expires_at"],
            read_only=form.cleaned_data["read_only"],
        )
        audit.record("create", "api_token",
                     summary=_("API token '%(name)s' created") % {"name": token.name},
                     object_id=token.pk, actor=request.user)
        form = ApiTokenForm()

    return render(request, "accounts/api_tokens.html", {
        "form": form,
        "tokens": request.user.api_tokens.filter(revoked_at__isnull=True),
        "issued_token": issued,
    })


@login_required
@require_http_methods(["POST"])
def revoke_api_token(request, token_id: int):
    token = request.user.api_tokens.filter(pk=token_id).first()
    if token:
        token.revoked_at = timezone.now()
        token.save(update_fields=["revoked_at"])
        audit.record("delete", "api_token",
                     summary=_("API token '%(name)s' revoked") % {"name": token.name},
                     object_id=token.pk, actor=request.user)
        messages.success(request, _("Token revoked."))
    return redirect("accounts:api_tokens")
