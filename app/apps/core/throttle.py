"""Failure budgets for everything that checks a secret.

A password form, a TOTP prompt and an API that takes a password in the body
are all guessing oracles unless failures cost something. Each failure is
counted per account and per client address in a fixed window; over budget the
attempt is refused *before* the secret is checked, with the same answer as a
wrong secret, so the limit itself reveals nothing.

The counters live in the Django cache. In production that is Valkey, shared by
every worker; a per-process cache would multiply the budget by the number of
workers.
"""

from __future__ import annotations

import ipaddress
import unicodedata
from hashlib import sha256

from django.conf import settings
from django.core.cache import cache

WINDOW_SECONDS = 15 * 60


def fold_username(name: str) -> str:
    """``name`` in the form accounts are looked up and failures counted in.

    Both have to agree. A spelling that finds the account but counts as another
    name comes with a failure budget of its own.
    """
    return " ".join(unicodedata.normalize("NFKC", name or "").lower().split())


def _network(ip: str) -> str:
    """What one client holds: an IPv4 address, or the /64 of an IPv6 address."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if address.version == 6:
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network((int(address), 64), strict=False))
    return str(address)


def _key(scope: str, kind: str, value: str) -> str:
    value = fold_username(value) if kind == "user" else _network(value)
    # A digest, because a caller chooses the length: cut off, two long names
    # would share one budget.
    return f"throttle:{scope}:{kind}:{sha256(value.encode()).hexdigest()}"


def _limits() -> dict:
    return {"user": settings.THROTTLE_FAILURES_PER_USER,
            "ip": settings.THROTTLE_FAILURES_PER_IP}


def attempt(scope: str, *, username: str = "", ip: str | None = "") -> bool:
    """Take one guess out of the budget. False: refuse without checking.

    Counted *before* the secret is checked, in one atomic increment. Looking
    first and counting afterwards lets every request that is already running
    through on the same budget. Call :func:`succeeded` when the secret was
    right; a wrong one needs nothing more, it has been counted.
    """
    limits = _limits()
    taken: list[str] = []
    for kind, value in (("user", username), ("ip", ip or "")):
        if not value:
            continue
        key = _key(scope, kind, value)
        taken.append(key)
        if _increment(key) > limits[kind]:
            # A refused attempt costs nothing: one blocked account must not
            # use up the budget of the address it shares with others.
            for refused in taken:
                _decrement(refused)
            return False
    return True


def succeeded(scope: str, *, username: str = "", ip: str | None = "") -> None:
    """The secret was right: forget the account's failures, refund the address.

    Only this attempt is refunded to the address. Its other failures stay, or
    one valid account would buy unlimited guesses at all the others.
    """
    if username:
        cache.delete(_key(scope, "user", username))
    if ip:
        _decrement(_key(scope, "ip", ip))


def _increment(key: str) -> int:
    cache.add(key, 0, WINDOW_SECONDS)
    try:
        count = cache.incr(key)
    except ValueError:
        # Expired between the two calls: a new window starts with this one.
        cache.set(key, 1, WINDOW_SECONDS)
        return 1
    if count <= 1:
        # Had the key expired inside incr, the store would have created it
        # again without an expiry, and the window would never end.
        cache.touch(key, WINDOW_SECONDS)
    return count


def _decrement(key: str) -> None:
    try:
        cache.decr(key)
    except ValueError:
        pass
