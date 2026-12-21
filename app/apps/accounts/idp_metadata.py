"""What an identity provider publishes about itself, kept for a while.

Anybody can start a sign-in, so starting one must not cost a request to the
provider each time, and must not hold a worker while the provider is down.
"""

from __future__ import annotations

import logging
import time
from hashlib import sha256

from django.core.cache import cache

from apps.core.exceptions import BackendError

logger = logging.getLogger(__name__)

# The metadata changes when the provider rotates its signing certificate, and
# providers publish the new one well ahead.
FRESH_SECONDS = 3600
# Past that it is fetched again, but kept as a fallback for this long.
KEEP_SECONDS = 24 * 3600
# After a failed fetch nobody tries again for this long.
RETRY_SECONDS = 30
TIMEOUT = 5


def cached(kind: str, url: str, fetch) -> dict:
    """The metadata at ``url``, from the cache or from ``fetch()``."""
    key = f"{kind}:metadata:{sha256(url.encode()).hexdigest()}"
    entry = cache.get(key)
    if entry and time.time() < entry["fresh_until"]:
        if entry["data"] is None:
            raise BackendError("The identity provider's metadata could not be read.")
        return entry["data"]

    try:
        data = fetch()
    except Exception as exc:
        logger.warning("could not read the identity provider's metadata from %s: %s", url, exc)
        known = entry["data"] if entry else None
        # Without ``fetched_at`` moving, the fallback still ends after a day.
        fetched_at = entry["fetched_at"] if entry else time.time()
        left = KEEP_SECONDS - (time.time() - fetched_at)
        cache.set(key, {"data": known, "fetched_at": fetched_at,
                        "fresh_until": time.time() + RETRY_SECONDS},
                  max(1, int(left)) if known else RETRY_SECONDS)
        if known is None:
            raise BackendError("The identity provider's metadata could not be read.") from exc
        return known

    now = time.time()
    cache.set(key, {"data": data, "fetched_at": now, "fresh_until": now + FRESH_SECONDS},
              KEEP_SECONDS)
    return data
