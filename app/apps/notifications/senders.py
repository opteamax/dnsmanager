"""How a message leaves: SMTP, the Matrix client API, a Teams workflow webhook,
or a JSON webhook signed as Standard Webhooks describes.

Everything in a message is plain text that others typed, record contents
included. Each format here keeps it from turning into links, markup or
mentions.

Error texts are shown to administrators and stored. They never contain the
request: a Teams or webhook URL is a secret, and so is a Matrix token.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import logging
import smtplib
import socket
import threading
import time
from contextvars import ContextVar
from datetime import UTC
from urllib.parse import quote, urlsplit

import requests
from django.conf import settings
from django.core.mail import EmailMessage
from django.core.mail.backends.smtp import EmailBackend
from django.utils import timezone
from django.utils.html import format_html, format_html_join
from django.utils.translation import gettext as _

from apps.core.exceptions import BackendError
from apps.core.models import Branding

#: Seconds without an answer, for one step of an exchange …
TIMEOUT = 15
#: … and for all of it, however slowly the answer trickles in.
DEADLINE = 20
#: The same for a mail, whose exchange has many more steps.
MAIL_DEADLINE = 60
#: How much of an answer is read, to find the error it names.
MAX_ANSWER = 4096


class SendError(BackendError):
    """What went wrong, and whom it concerns.

    ``permanent``: trying this message again later will not help.
    ``target``: every other message would fail as well right now.
    ``blameless``: the message has no part in it, so the attempt does not count.
    """

    def __init__(self, message: str, *, permanent: bool = False, target: bool = False,
                 blameless: bool = False):
        # Much of it is what the other side said, and PostgreSQL stores neither
        # NUL nor half of a surrogate pair.
        message = message.encode("utf-8", "replace").decode()
        super().__init__("".join(c if c.isprintable() else " " for c in message))
        self.permanent = permanent
        self.target = target
        self.blameless = blameless


def send(channel, message: dict, *, recipient: str = "", token: str = "", event: str = "test",
         created=None) -> None:
    """Deliver one message or raise :class:`SendError`."""
    if channel.kind == channel.Kind.EMAIL:
        _send_email(message, recipient)
        return
    if not channel.secret:
        raise SendError(_("The stored credentials are missing or cannot be read any more. "
                          "Enter them again."), permanent=True)
    if channel.kind == channel.Kind.MATRIX:
        _send_matrix(channel, message, token)
    elif channel.kind == channel.Kind.WEBHOOK:
        _send_webhook(channel, message, token, event, created)
    else:
        _request("POST", channel.secret, json=teams_payload(message))


# ── Email ───────────────────────────────────────────────────────────────────

def as_text(message: dict) -> str:
    blocks = [message["title"],
              "\n".join(f"{label}: {value}" for label, value in message["facts"]),
              "\n".join(f"- {line}" for line in message["lines"]),
              message["url"]]
    return "\n\n".join(block for block in blocks if block)


class _WatchedSMTP(smtplib.SMTP):
    """Has its socket ended at the deadline, from the first byte on."""

    deadline: _Deadline

    def _get_socket(self, *args):
        connected = super()._get_socket(*args)
        self.deadline.watch(connected)
        return connected


class _WatchedSMTPSSL(smtplib.SMTP_SSL, _WatchedSMTP):
    """In this order SMTP_SSL gets the watched socket and starts TLS on it."""


class _WatchedBackend(EmailBackend):
    def __init__(self, deadline):
        super().__init__()
        self._deadline = deadline

    @property
    def connection_class(self):
        # smtplib connects while it constructs, so the deadline has to be there before.
        base = _WatchedSMTPSSL if self.use_ssl else _WatchedSMTP
        return type(base.__name__, (base,), {"deadline": self._deadline})


def _send_email(message: dict, recipient: str) -> None:
    if not settings.EMAIL_HOST or not settings.DEFAULT_FROM_EMAIL:
        raise SendError(_("No mail server is configured. Set EMAIL_HOST and EMAIL_FROM."),
                        permanent=True)
    mail = EmailMessage(
        subject=f"[{' '.join(Branding.active().product_name.split())}] {message['title']}",
        body=as_text(message), to=[recipient],
        # No out-of-office replies, please (RFC 3834).
        headers={"Auto-Submitted": "auto-generated"},
    )
    deadline = _Deadline(MAIL_DEADLINE)
    if settings.EMAIL_BACKEND == "django.core.mail.backends.smtp.EmailBackend":
        mail.connection = _WatchedBackend(deadline)
    try:
        with deadline:
            mail.send()
    except smtplib.SMTPRecipientsRefused as exc:
        codes = [code for code, _text in exc.recipients.values()]
        raise SendError(_("The mail server refused the recipient: %(error)s") % {"error": exc},
                        permanent=all(code >= 500 for code in codes)) from exc
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        # A header that cannot be written. Certificate errors are both kinds.
        invalid = isinstance(exc, ValueError) and not isinstance(exc, OSError)
        rejected = isinstance(exc, smtplib.SMTPDataError)
        server = not (invalid or rejected or isinstance(exc, smtplib.SMTPNotSupportedError))
        raise SendError(_("The mail could not be handed over: %(error)s")
                        % {"error": "Timeout" if deadline.expired
                           else str(exc) or type(exc).__name__},
                        permanent=invalid or (rejected and exc.smtp_code >= 500),
                        target=server, blameless=server) from exc


# ── Matrix ──────────────────────────────────────────────────────────────────

def matrix_content(message: dict) -> dict:
    facts = format_html_join("", "<li>{}: {}</li>", message["facts"])
    lines = format_html_join("", "<li>{}</li>", ((line,) for line in message["lines"]))
    html = format_html("<strong>{}</strong>", message["title"])
    for items in (facts, lines):
        if items:
            html += format_html("<ul>{}</ul>", items)
    if message["url"]:
        html += format_html('<a href="{0}">{0}</a>', message["url"])
    return {
        # Not m.notice: clients do not alert for those.
        "msgtype": "m.text",
        "body": as_text(message),
        "format": "org.matrix.custom.html",
        "formatted_body": str(html),
        # Says that "@room" or a user ID in the text is not a mention.
        "m.mentions": {},
    }


def _send_matrix(channel, message: dict, token: str) -> None:
    url = (f"{channel.homeserver.rstrip('/')}/_matrix/client/v3/rooms/"
           f"{quote(channel.room_id, safe='')}/send/m.room.message/{quote(token, safe='')}")
    _request("PUT", url, json=matrix_content(message),
             headers={"Authorization": f"Bearer {channel.secret}"})


# ── Teams ───────────────────────────────────────────────────────────────────

def teams_payload(message: dict) -> dict:
    """An Adaptive Card, as the Teams template "post to a channel when a webhook
    request is received" expects it."""
    def text(*runs) -> dict:
        # A TextBlock would interpret Markdown; text runs do not.
        return {"type": "RichTextBlock", "inlines": [
            {"type": "TextRun", "text": value, **style} for value, style in runs if value]}

    body = [text((message["title"], {"weight": "Bolder", "size": "Medium"}))]
    body += [text((f"{label}: ", {"weight": "Bolder"}), (value, {}))
             for label, value in message["facts"]]
    body += [text((f"• {line}", {})) for line in message["lines"]]
    card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard", "version": "1.4", "body": body,
    }
    if message["url"]:
        card["actions"] = [{"type": "Action.OpenUrl", "title": message["open"],
                            "url": message["url"]}]
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "contentUrl": None, "content": card}]}


# ── Webhook ─────────────────────────────────────────────────────────────────

def webhook_payload(message: dict, event: str, created=None) -> dict:
    """``type`` is for machines; everything in ``data`` is meant to be shown as it is."""
    return {
        "type": event,
        "timestamp": (created or timezone.now()).astimezone(UTC)
        .isoformat(timespec="seconds").replace("+00:00", "Z"),
        "data": {
            "title": message["title"],
            "zone": message.get("zone", ""),
            "facts": [{"label": label, "value": value} for label, value in message["facts"]],
            "lines": message["lines"],
            "url": message["url"],
        },
    }


def signing_key_bytes(key: str) -> bytes:
    """A key in the Standard Webhooks form ``whsec_<base64>`` is used decoded,
    as their libraries do; any other text as it is."""
    if key.startswith("whsec_"):
        return base64.b64decode(key.removeprefix("whsec_"), validate=True)
    return key.encode()


def webhook_headers(body: bytes, key: str, message_id: str, timestamp: int) -> dict:
    headers = {"Content-Type": "application/json", "webhook-id": message_id,
               "webhook-timestamp": str(timestamp)}
    if key:
        signed = f"{message_id}.{timestamp}.".encode() + body
        digest = hmac.new(signing_key_bytes(key), signed, hashlib.sha256).digest()
        headers["webhook-signature"] = "v1," + base64.b64encode(digest).decode()
    return headers


def _send_webhook(channel, message: dict, token: str, event: str, created) -> None:
    key = channel.signing_key
    if channel.signing_key_encrypted and not key:
        # Never send unsigned what the receiver expects signed.
        raise SendError(_("The stored signing key cannot be read any more. Enter it again."),
                        permanent=True)
    body = json.dumps(webhook_payload(message, event, created), ensure_ascii=False).encode()
    try:
        # The same ID on every attempt lets the receiver drop a repeat.
        headers = webhook_headers(body, key, f"msg_{token}", int(time.time()))
    except (binascii.Error, ValueError):
        raise SendError(_("The signing key starts with whsec_ but is not base64."),
                        permanent=True) from None
    _request("POST", channel.secret, data=body, headers=headers)


# ── HTTP ────────────────────────────────────────────────────────────────────

class _Deadline:
    """Ends an exchange by shutting its socket down.

    The timeouts of a socket start again with every byte that arrives, so a
    receiver that answers one byte at a time could hold a worker for hours.
    """

    def __init__(self, seconds: float):
        self.expired = False
        self._socket = None
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True

    def __enter__(self):
        self._timer.start()
        return self

    def __exit__(self, *exc_info):
        self._timer.cancel()
        with self._lock:
            self._release()

    def watch(self, connected) -> None:
        """``connected`` has just been connected; TLS has not started yet."""
        with self._lock:
            if self.expired:
                connected.close()
                raise TimeoutError
            self._release()
            # A second handle on the same connection: TLS takes the first one
            # over and leaves an empty object behind.
            self._socket = connected.dup()

    def _release(self) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            if self._socket is not None:
                with contextlib.suppress(OSError):
                    self._socket.shutdown(socket.SHUT_RDWR)


class _Adapter(requests.adapters.HTTPAdapter):
    """Puts each connection under the deadline as soon as it exists."""

    def __init__(self, deadline: _Deadline):
        super().__init__()
        self._deadline = deadline

    def get_connection_with_tls_context(self, *args, **kwargs):
        pool = super().get_connection_with_tls_context(*args, **kwargs)
        deadline = self._deadline

        class Connection(pool.ConnectionCls):
            def _new_conn(self):
                connected = super()._new_conn()
                deadline.watch(connected)
                return connected

        pool.ConnectionCls = Connection
        return pool


# urllib3 names the complete URL in its log, in a warning about malformed
# headers and for every request at DEBUG. Other users of it keep theirs.
_secret_url = ContextVar("notification_secret_url", default=False)


def _loggable(_record) -> bool:
    return not _secret_url.get()


for _name in ("urllib3.connection", "urllib3.connectionpool", "urllib3.util.retry"):
    logging.getLogger(_name).addFilter(_loggable)


def _request(method: str, url: str, **kwargs) -> None:
    host = "?"
    token = _secret_url.set(True)
    try:
        host = urlsplit(url).hostname or "?"
        with _Deadline(DEADLINE) as deadline, requests.Session() as session:
            for scheme in ("https://", "http://"):
                session.mount(scheme, _Adapter(deadline))
            try:
                # A redirect would carry the message to a place nobody configured.
                with session.request(method, url, timeout=TIMEOUT, allow_redirects=False,
                                     stream=True, **kwargs) as response:
                    _check(host, response)
            except requests.RequestException as exc:
                if isinstance(exc, ValueError):
                    raise
                # Not ``from exc`` and not its text: both name the complete URL.
                raise SendError(
                    _("%(host)s could not be reached (%(error)s).")
                    % {"host": host,
                       "error": "Timeout" if deadline.expired else type(exc).__name__},
                    target=True, blameless=True) from None
    except ValueError as exc:
        # An impossible host name, port or header; the text may quote the secret.
        raise SendError(
            _("%(host)s cannot be addressed: the URL or the credentials are not valid "
              "(%(error)s).") % {"host": host, "error": type(exc).__name__},
            permanent=True) from None
    finally:
        _secret_url.reset(token)


def _check(host: str, response) -> None:
    status = response.status_code
    if 200 <= status < 300:
        return
    target = status in (408, 429) or status >= 500
    raise SendError(
        _("%(host)s answered %(status)s %(reason)s")
        % {"host": host, "status": status, "reason": _reason(response)},
        permanent=not target, target=target,
        # Any other 5xx may be the receiver failing over this very message. It
        # must not hold up the rest for as long as the target has to come back.
        blameless=status in (408, 429, 502, 503, 504))


def _reason(response) -> str:
    """The error a Matrix or Teams server names, if it names one."""
    body = b""
    try:
        for chunk in response.iter_content(MAX_ANSWER):
            body += chunk
            if len(body) >= MAX_ANSWER:
                break
        data = json.loads(body[:MAX_ANSWER])
        error = data.get("error")
        text = error.get("message") if isinstance(error, dict) else error
        return f"{data.get('errcode', '')} {text or ''}".strip()[:300]
    except (requests.RequestException, ValueError, AttributeError, RecursionError):
        return response.reason or ""
