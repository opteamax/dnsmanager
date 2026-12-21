"""NetBox REST client — only the parts the PTR synchronisation needs."""

from __future__ import annotations

import logging

import requests
from django.conf import settings

from apps.core.exceptions import BackendError, NotFound

logger = logging.getLogger(__name__)


class NetBoxUnavailable(BackendError):
    """NetBox as a whole does not answer, or not to us — no request would work."""


def authorization(token: str) -> str:
    """The ``Authorization`` value for a token of either kind.

    Version 2 tokens (NetBox 4.5 and later) are written ``nbt_<key>.<token>``
    and are bearer tokens; NetBox refuses them under the older scheme.
    """
    scheme = "Bearer" if token.startswith("nbt_") else "Token"
    return f"{scheme} {token}"


class NetBoxClient:
    def __init__(self, url: str | None = None, token: str | None = None,
                 timeout: int | None = None):
        conf = settings.NETBOX
        self.url = (url or conf["url"]).rstrip("/")
        self.token = (token or conf["token"]).strip()
        self.timeout = timeout or conf["timeout"]
        self._session = requests.Session()
        self._session.headers.update({
            "Authorization": authorization(self.token),
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "dnsmanager",
        })

    def _request(self, method: str, path: str, **kwargs):
        url = f"{self.url}/api{path}"
        try:
            response = self._session.request(method, url, timeout=self.timeout, **kwargs)
        except requests.RequestException as exc:
            raise NetBoxUnavailable(f"NetBox unreachable: {exc}") from exc
        if response.status_code == 404:
            raise NotFound("NetBox: object does not exist")
        # Not 403 and 500: a permission with constraints, or a script that fails
        # on one object, says nothing about the others.
        if response.status_code in (401, 429, 502, 503, 504):
            raise NetBoxUnavailable(
                f"NetBox returned {response.status_code}: {response.text[:300]}"
            )
        if response.status_code >= 400:
            raise BackendError(f"NetBox returned {response.status_code}: {response.text[:300]}")
        if response.status_code == 204 or not response.content:
            return None
        return response.json()

    # ── IP addresses ────────────────────────────────────────────────────────

    def find_addresses(self, address: str) -> list[dict]:
        """Every IP address object for ``address``.

        NetBox stores addresses with a mask (``192.0.2.10/24``) and the caller
        rarely knows which one, so the lookup is by the bare address. The same
        one may exist several times: in different VRFs, or by mistake.
        """
        data = self._request("GET", "/ipam/ip-addresses/",
                             params={"address": address, "limit": 100})
        return (data or {}).get("results", [])

    def set_dns_name(self, object_id: int, dns_name: str) -> dict:
        return self._request("PATCH", f"/ipam/ip-addresses/{object_id}/",
                             json={"dns_name": dns_name.rstrip(".")})

    def create_address(self, address: str, dns_name: str = "", status: str = "active",
                       **extra) -> dict:
        payload = {"address": address, "status": status,
                   "dns_name": dns_name.rstrip("."), **extra}
        return self._request("POST", "/ipam/ip-addresses/", json=payload)

    def iter_addresses(self, *, changed_since=None, has_dns_name: bool | None = None,
                       page_size: int = 250):
        """Yield IP address objects, following pagination.

        ``changed_since`` uses NetBox's ``last_updated__gte`` filter so a
        routine sync transfers only what moved.
        """
        params = {"limit": page_size, "offset": 0}
        if changed_since:
            params["last_updated__gte"] = changed_since.isoformat()
        if has_dns_name is True:
            params["dns_name__empty"] = "false"

        while True:
            data = self._request("GET", "/ipam/ip-addresses/", params=params)
            results = (data or {}).get("results", [])
            yield from results
            if not (data or {}).get("next"):
                return
            params["offset"] += page_size

    def status(self) -> dict:
        return self._request("GET", "/status/") or {}


def get_client() -> NetBoxClient:
    return NetBoxClient()
