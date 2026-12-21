"""API authentication: bearer tokens, JWT and the session cookie.

Three ways in, one authorisation model behind them. A token or a JWT never
carries permissions of its own — it identifies a user, and that user's group
memberships and zone assignments decide the rest.
"""

from __future__ import annotations

import logging
import time

from django.conf import settings
from django.utils import timezone
from ninja.security import APIKeyCookie, HttpBearer

from apps.accounts.models import ApiToken, User
from apps.core.middleware import _current_actor

logger = logging.getLogger(__name__)

JWT_ALGORITHM = "HS256"
JWT_TTL_SECONDS = 12 * 3600


def _jwt_key() -> bytes:
    """A key for JWTs alone, derived from SECRET_KEY.

    Signing with SECRET_KEY itself would make every JWT a sample of the key
    that also signs sessions, password-reset links and the stored-secret
    encryption — one purpose per key.
    """
    from django.utils.crypto import salted_hmac

    return salted_hmac("dnsmanager.api.jwt", "signing-key").digest()


def _jwt():
    from authlib.jose import JsonWebToken

    # Exactly one algorithm: a token naming any other — "none" included — is
    # refused before its signature is looked at.
    return JsonWebToken([JWT_ALGORITHM])


def issue_jwt(user: User, ttl: int = JWT_TTL_SECONDS) -> dict:
    """Mint a short-lived JWT for a user."""
    now = int(time.time())
    payload = {
        "sub": str(user.pk),
        "username": user.get_username(),
        "iat": now,
        "exp": now + ttl,
        "iss": "dnsmanager",
        # Changes with the password, so a password change ends every token
        # minted before it, like it ends every session.
        "sah": user.get_session_auth_hash(),
        # Likewise for the second factor: a token minted before there was one
        # has not passed it.
        "factor": user.factor_marker,
    }
    token = _jwt().encode({"alg": JWT_ALGORITHM}, payload, _jwt_key())
    return {"access_token": token.decode(), "token_type": "bearer", "expires_in": ttl}


def _user_from_jwt(raw: str) -> User | None:
    from authlib.jose import JoseError
    from django.utils.crypto import constant_time_compare

    try:
        claims = _jwt().decode(raw, _jwt_key(),
                               claims_options={"iss": {"essential": True,
                                                       "value": "dnsmanager"},
                                               "exp": {"essential": True}})
        claims.validate()
    except (JoseError, ValueError):
        return None
    user = User.objects.filter(pk=claims.get("sub"), is_active=True).first()
    if user is None or not constant_time_compare(str(claims.get("sah", "")),
                                                 user.get_session_auth_hash()):
        return None
    if claims.get("factor", "") != user.factor_marker:
        return None
    return user


class BearerAuth(HttpBearer):
    """Accepts both a personal API token and a JWT.

    They are told apart by the prefix rather than by trying each in turn, so a
    malformed token cannot be reported as "expired JWT" and send someone
    debugging in the wrong direction.
    """

    def authenticate(self, request, token):
        user = self._user_for(request, token)
        if user is not None:
            # The middleware attributes changes to the session's user, and a
            # bearer request has none. It also restores the previous actor
            # when the request ends, so nothing has to be undone here.
            _current_actor.set(user)
        return user

    def _user_for(self, request, token):
        if not token:
            return None

        if token.startswith("dnsm_"):
            api_token = ApiToken.resolve(token)
            if api_token is None:
                return None
            ApiToken.objects.filter(pk=api_token.pk).update(last_used_at=timezone.now())
            request.api_token = api_token
            # A read-only token may not reach anything that changes state.
            if api_token.read_only and request.method not in ("GET", "HEAD", "OPTIONS"):
                return None
            return api_token.user

        return _user_from_jwt(token)


class SessionAuth(APIKeyCookie):
    """Lets the UI call the same API with its session cookie."""

    param_name = settings.SESSION_COOKIE_NAME

    def authenticate(self, request, key):
        from apps.accounts.middleware import session_fully_authenticated

        # Only a session that has completed sign-in, second factor included.
        # The 2FA middleware leaves /api/ alone for the sake of bearer tokens,
        # so a session that has only seen the password must be stopped here.
        if session_fully_authenticated(request):
            return request.user
        return None


AUTH = [BearerAuth(), SessionAuth()]
