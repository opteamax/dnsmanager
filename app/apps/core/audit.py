"""The one way changes get recorded.

Call :func:`record` after a change has actually taken effect (or failed), not
before: an audit log that lists intentions rather than outcomes is worse than
none, because it reads as if the change happened.
"""

import ipaddress
import logging
import math

from apps.core.middleware import get_current_actor, get_current_source
from apps.core.models import AuditEntry

logger = logging.getLogger("dnsmanager.audit")


def _text(value, field: str = "") -> str:
    """``value`` as text the database takes, cut to the length of ``field``.

    The change has happened by now. Refusing its entry over a character
    PostgreSQL cannot store, or over a long name, would lose the only trace.
    """
    text = str(value).replace("\x00", "").encode("utf-8", "replace").decode()
    return text[:AuditEntry._meta.get_field(field).max_length] if field else text


def _json(value):
    """``value`` as JSON the database takes."""
    if isinstance(value, dict):
        return {_text(key): _json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json(item) for item in value]
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    return _text(value)


def _address(value) -> str | None:
    try:
        # A zone index ("fe80::1%eth0") is no part of the address.
        return str(ipaddress.ip_address(str(value).split("%")[0])) if value else None
    except ValueError:
        return None


def record(
    action: str,
    object_type: str,
    *,
    summary: str,
    object_id: str = "",
    zone: str = "",
    before=None,
    after=None,
    success: bool = True,
    detail: str = "",
    actor=None,
    client_ip=None,
) -> AuditEntry:
    actor = actor if actor is not None else get_current_actor()
    entry = AuditEntry.objects.create(
        actor=actor if getattr(actor, "pk", None) else None,
        actor_label=_text(actor, "actor_label") if actor else "system",
        source=get_current_source(),
        action=action,
        object_type=object_type,
        object_id=_text(object_id or "", "object_id"),
        zone=_text(zone or "", "zone"),
        summary=_text(summary, "summary"),
        before=_json(before),
        after=_json(after),
        success=success,
        detail=_text(detail or ""),
        client_ip=_address(client_ip),
    )
    logger.info(
        "%s %s %s zone=%s object=%s success=%s",
        entry.actor_label,
        action,
        object_type,
        zone or "-",
        object_id or "-",
        success,
    )
    return entry
