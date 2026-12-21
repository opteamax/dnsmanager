"""Field primitives the record-type catalogue is built from.

A record type is described once — as a list of fields with a kind, a label and
an explanation — and everything else is derived from that description: the
edit form, the client-side validation, the API schema, the parser that splits
a stored record back into fields, and the composer that renders fields into
the wire format PowerDNS stores.

That single description is why adding a record type is a dozen lines and not a
new form, a new serialiser and a new template.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from django.utils.translation import gettext_lazy as _

from apps.core.exceptions import ValidationFailed

# Kinds map to an input widget and a validator. Keep the list short: a kind
# that exists for exactly one record type belongs in that type's validator
# instead.
KIND_TEXT = "text"
KIND_TEXTAREA = "textarea"
KIND_HOSTNAME = "hostname"
KIND_IPV4 = "ipv4"
KIND_IPV6 = "ipv6"
KIND_INTEGER = "integer"
KIND_CHOICE = "choice"
KIND_BASE64 = "base64"
KIND_HEX = "hex"
KIND_EMAIL_NAME = "email_name"   # DNS-encoded mailbox, e.g. hostmaster.example.com.
KIND_DURATION = "duration"       # seconds, rendered with a humanised hint

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:(?!-)[a-z0-9_-]{1,63}(?<!-)\.)+[a-z]{2,63}\.?$", re.IGNORECASE
)
_LABEL_RE = re.compile(r"^(?:\*|(?!-)[a-z0-9_-]{1,63}(?<!-))(?:\.(?!-)[a-z0-9_-]{1,63}(?<!-))*$",
                       re.IGNORECASE)
# RFC 2317 delegates parts of a /24 under names like 0/25.2.0.192.in-addr.arpa.
_ARPA_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_/-]{1,63}\.)+arpa$", re.IGNORECASE)
# The first label is the local part of a mail address; a dot in it is escaped.
_MAILBOX_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_+-]|\\\.)+(?:\.(?!-)[a-z0-9_-]{1,63}(?<!-))*$", re.IGNORECASE
)
_HEX_RE = re.compile(r"^[0-9a-fA-F\s]+$")


def refuse_unstorable(*values: str | None) -> None:
    """Refuse text that PostgreSQL cannot store.

    PowerDNS may take it, and the change would then be live while its audit
    entry fails.
    """
    for value in values:
        if value and any(char == "\0" or "\ud800" <= char <= "\udfff" for char in value):
            raise ValidationFailed(_("The text contains characters that cannot be stored."))


@dataclass(frozen=True)
class Field:
    """One input of a record type."""

    name: str
    label: Any
    kind: str = KIND_TEXT
    help_text: Any = ""
    # Longer background that would crowd the form — rendered as a tooltip.
    tooltip: Any = ""
    required: bool = True
    default: Any = None
    placeholder: str = ""
    choices: tuple = ()
    min_value: int | None = None
    max_value: int | None = None
    # Fields the editor shows only when the operator asks for them.
    advanced: bool = False
    # A field whose value is the remainder of the record (last field only).
    greedy: bool = False

    def clean(self, value: Any) -> Any:
        """Validate and normalise a single submitted value."""
        if value is None or (isinstance(value, str) and not value.strip()):
            if self.required:
                raise ValidationFailed(_("%(label)s is required.") % {"label": self.label})
            return self.default if self.default is not None else ""

        numeric = self.kind in (KIND_INTEGER, KIND_DURATION)
        # A client of the API can send any JSON. A number is no text and no
        # address: 5 would be published as 0.0.0.5.
        if not isinstance(value, str) and (
                not (numeric or self.kind == KIND_CHOICE)
                or not isinstance(value, (int, float)) or isinstance(value, bool)):
            raise ValidationFailed(
                (_("%(label)s must be a whole number.") if numeric
                 else _("%(label)s must be text.")) % {"label": self.label})
        if isinstance(value, str):
            refuse_unstorable(value)
            value = value.strip()

        if numeric:
            try:
                number = int(value)
                if isinstance(value, float) and number != value:
                    raise ValueError
            except (ValueError, OverflowError):
                raise ValidationFailed(
                    _("%(label)s must be a whole number.") % {"label": self.label}
                ) from None
            if self.min_value is not None and number < self.min_value:
                raise ValidationFailed(
                    _("%(label)s must be at least %(min)s.")
                    % {"label": self.label, "min": self.min_value}
                )
            if self.max_value is not None and number > self.max_value:
                raise ValidationFailed(
                    _("%(label)s must be at most %(max)s.")
                    % {"label": self.label, "max": self.max_value}
                )
            return number

        if self.kind == KIND_IPV4:
            try:
                return str(ipaddress.IPv4Address(value))
            except ValueError:
                raise ValidationFailed(
                    _("%(label)s must be an IPv4 address, for example 192.0.2.10.")
                    % {"label": self.label}
                ) from None

        if self.kind == KIND_IPV6:
            try:
                # A zone index ("fe80::1%eth0") means something on one machine
                # only. Python accepts it, DNS cannot carry it.
                if "%" in value:
                    raise ValueError
                return str(ipaddress.IPv6Address(value))
            except ValueError:
                raise ValidationFailed(
                    _("%(label)s must be an IPv6 address, for example 2001:db8::1.")
                    % {"label": self.label}
                ) from None

        if self.kind == KIND_HOSTNAME:
            # "." is the root and a legitimate target for MX/SRV ("no service").
            if value == ".":
                return "."
            candidate = value.removesuffix(".")
            if not (_HOSTNAME_RE.match(candidate) or _LABEL_RE.match(candidate)
                    or _ARPA_RE.match(candidate)):
                raise ValidationFailed(
                    _("%(label)s must be a host name, for example mail.example.com.")
                    % {"label": self.label}
                )
            return candidate + "."

        if self.kind == KIND_EMAIL_NAME:
            if value == ".":
                return "."
            candidate = value.removesuffix(".")
            if not _MAILBOX_RE.match(candidate):
                raise ValidationFailed(
                    _("%(label)s must be a mail address with the @ written as a dot, for "
                      "example hostmaster.example.com. or john\\.doe.example.com.")
                    % {"label": self.label}
                )
            return candidate + "."

        if self.kind == KIND_CHOICE:
            allowed = {str(c[0]) for c in self.choices}
            if str(value) not in allowed:
                raise ValidationFailed(
                    _("%(label)s must be one of: %(choices)s.")
                    % {"label": self.label, "choices": ", ".join(sorted(allowed))}
                )
            return str(value)

        if self.kind == KIND_BASE64:
            compact = re.sub(r"\s+", "", value)
            try:
                base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError):
                raise ValidationFailed(
                    _("%(label)s must be Base64 encoded.") % {"label": self.label}
                ) from None
            return compact

        if self.kind == KIND_HEX:
            if not _HEX_RE.match(value):
                raise ValidationFailed(
                    _("%(label)s must be hexadecimal.") % {"label": self.label}
                )
            # Lower case, as PowerDNS stores it: an id is built from the content
            # and has to match what the server reports.
            return re.sub(r"\s+", "", value).lower()

        return value

    def as_dict(self) -> dict:
        """JSON description of the field, consumed by the API and the editor."""
        return {
            "name": self.name,
            "label": str(self.label),
            "kind": self.kind,
            "help_text": str(self.help_text),
            "tooltip": str(self.tooltip),
            "required": self.required,
            "default": self.default,
            "placeholder": self.placeholder,
            "choices": [{"value": str(v), "label": str(label)} for v, label in self.choices],
            "min_value": self.min_value,
            "max_value": self.max_value,
            "advanced": self.advanced,
        }


# One or more DNS character-strings and nothing else — how dig, zone files and
# opendkim-genkey print a value, the latter in parentheses over several lines.
_STRING = r'"(?:[^"\\]|\\.)*"'
_STRINGS_RE = re.compile(rf"\s*(?:(?:{_STRING}\s*)+|\(\s*(?:{_STRING}\s*)+\)\s*)", re.DOTALL)
_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"', re.DOTALL)
_ESCAPE_RE = re.compile(rb"\\(?:(25[0-5]|2[0-4]\d|[01]\d\d)|(.))", re.DOTALL)


def _encode(text: str) -> bytes:
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        raise ValidationFailed(_("The text contains characters that cannot be encoded.")) from None


def _read_strings(value: str) -> str | None:
    """The text of quoted character-strings, or None if ``value`` is not that.

    Escapes stand for bytes, not characters — "\\195\\169" is one é — so they
    are resolved before decoding. Bytes that are not UTF-8 come back as lone
    surrogates, which :func:`quoted_strings` turns into escapes again.
    """
    if not _STRINGS_RE.fullmatch(value):
        return None
    raw = _encode("".join(_STRING_RE.findall(value)))
    raw = _ESCAPE_RE.sub(lambda m: bytes([int(m[1])]) if m[1] else m[2], raw)
    return raw.decode("utf-8", "surrogateescape")


def _as_text(value: str) -> str:
    """What was meant by a submitted value: quoting and line breaks are layout."""
    text = _read_strings(value)
    return re.sub(r"[\r\n]+", "", value) if text is None else text


def _needs_escape(char: str) -> bool:
    return char < " " or char == "\x7f" or "\udc80" <= char <= "\udcff"


def _escape(text: str) -> str:
    return "".join(
        "\\" + char if char in '"\\'
        else "".join(f"\\{byte:03d}" for byte in _encode(char)) if _needs_escape(char)
        else char
        for char in text
    )


def quoted_string(value: str, *, max_bytes: int | None = None) -> str:
    """Render text as exactly one quoted string, for rdata with fixed columns."""
    text = _as_text(value)
    if max_bytes is not None and len(_encode(text)) > max_bytes:
        raise ValidationFailed(
            _("'%(value)s…' is too long: at most %(max)d bytes are possible here.")
            % {"value": text[:20], "max": max_bytes}
        )
    return f'"{_escape(text)}"'


def quoted_strings(value: str) -> str:
    """Render text as one or more DNS character-strings.

    A TXT string cannot exceed 255 bytes on the wire, so anything longer is
    split into several quoted chunks — which is exactly what PowerDNS stores
    and what every resolver reassembles. Doing this for the operator means a
    long DKIM key can simply be pasted, with or without the quotes the tool
    that made it has printed around it.
    """
    # Split the *value* at 255 bytes, on character boundaries, and escape each
    # piece afterwards. Splitting the escaped text could cut a \" in half —
    # leaving a chunk whose last backslash escapes its own closing quote —
    # and cutting raw bytes dropped the halves of multi-byte characters.
    chunks, current, size = [], [], 0
    for char in _as_text(value):
        width = len(_encode(char))
        if size + width > 255:
            chunks.append("".join(current))
            current, size = [], 0
        current.append(char)
        size += width
    chunks.append("".join(current))
    return " ".join(f'"{_escape(chunk)}"' for chunk in chunks)


def unquote_strings(content: str) -> str:
    """Inverse of :func:`quoted_strings` — join the chunks back into one value.

    Text that would not survive being submitted as plain text — binary data,
    line breaks, spaces at the ends, quotes around the whole — is returned in
    its quoted form, which :func:`quoted_strings` reads as such.
    """
    content = content or ""
    text = _read_strings(content)
    if text is None:
        return content
    if (text and text == text.strip() and _read_strings(text) is None
            and not any(_needs_escape(char) for char in text if char != "\t")):
        return text
    return quoted_strings(content)
