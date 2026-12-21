"""Thin, typed client for the PowerDNS authoritative HTTP API.

PowerDNS is the source of truth in dnsmanager, so this module is the only
place that talks to it. Everything above works with the shapes returned here
and never reaches into the pdns database.

Two design notes worth keeping in mind when extending this:

* **RRsets, not records.** The API replaces a whole (name, type) set at once.
  Editing "one A record" of a name that has three means sending all three
  back, minus the one you removed — the service layer in ``apps.records``
  does that, and every caller must go through it rather than PATCHing here
  directly.
* **Names are canonical.** pdns returns and expects names with a trailing
  dot. Values are normalised on the way in so callers can be sloppy, and
  passed through unchanged on the way out so what the UI shows is what the
  server actually holds.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import quote

import idna
import requests
from django.conf import settings

from apps.core.exceptions import BackendError, Conflict, NotFound, ValidationFailed

logger = logging.getLogger(__name__)


def canonical(name: str) -> str:
    """Return ``name`` with exactly one trailing dot, lower-cased."""
    name = (name or "").strip().lower()
    if not name:
        return name
    return name if name.endswith(".") else name + "."


def ascii_name(name: str) -> str:
    """Return ``name`` as the DNS carries it: Unicode labels in their A-label form.

    IDNA 2008, as the registries use it. Python's built-in ``idna`` codec
    implements the 2003 standard, which maps "ß" to "ss" — a different name
    that may belong to somebody else. Labels that are ASCII already are left
    alone, because service labels such as ``_dmarc`` are not valid IDNA.

    Raises ``UnicodeError`` for a name that has no A-label form.
    """
    if name.isascii():
        return name
    mapped = idna.uts46_remap(name, std3_rules=False)
    return ".".join(label if label.isascii() else idna.alabel(label).decode("ascii")
                    for label in mapped.split("."))


class PowerDNSClient:
    """Synchronous PowerDNS API client.

    Instantiate with no arguments to use the configured server; pass explicit
    values in tests or when talking to a second server.
    """

    def __init__(self, api_url: str | None = None, api_key: str | None = None,
                 server_id: str | None = None, timeout: int | None = None,
                 verify: bool = True):
        conf = settings.PDNS
        self.api_url = (api_url or conf["api_url"]).rstrip("/")
        self.api_key = api_key or conf["api_key"]
        self.server_id = server_id or conf["server_id"]
        self.timeout = timeout or conf["timeout"]
        self._session = requests.Session()
        # Secondaries are frequently behind a self-signed certificate on a
        # private network; the caller decides, and the default stays strict.
        self._session.verify = verify
        self._session.headers.update({
            "X-API-Key": self.api_key,
            "Accept": "application/json",
            "User-Agent": "dnsmanager",
        })

    # ── plumbing ────────────────────────────────────────────────────────────

    def _url(self, path: str) -> str:
        return f"{self.api_url}/api/v1/servers/{self.server_id}{path}"

    def _request(self, method: str, path: str, **kwargs) -> Any:
        url = self._url(path)
        try:
            response = self._session.request(method, url, timeout=self.timeout, **kwargs)
        except requests.RequestException as exc:
            raise BackendError(f"PowerDNS unreachable: {exc}") from exc

        if response.status_code == 404:
            raise NotFound("PowerDNS: object does not exist")
        if response.status_code == 409:
            raise Conflict(self._error_text(response))
        if response.status_code == 422:
            # pdns validates the record content itself — surfacing its message
            # verbatim is far more useful than anything we could invent.
            raise ValidationFailed(self._error_text(response))
        if response.status_code >= 400:
            raise BackendError(
                f"PowerDNS returned {response.status_code}: {self._error_text(response)}"
            )

        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise BackendError(f"PowerDNS returned malformed JSON: {exc}") from exc

    @staticmethod
    def _error_text(response) -> str:
        try:
            payload = response.json()
        except ValueError:
            return (response.text or "").strip()[:500]
        return str(payload.get("error") or payload)[:500]

    @staticmethod
    def _zone_path(zone: str) -> str:
        return f"/zones/{quote(canonical(zone), safe='')}"

    # ── server ──────────────────────────────────────────────────────────────

    def server_info(self) -> dict:
        """Return the server object — also the cheapest reachability probe."""
        try:
            response = self._session.get(
                f"{self.api_url}/api/v1/servers/{self.server_id}", timeout=self.timeout
            )
        except requests.RequestException as exc:
            raise BackendError(f"PowerDNS unreachable: {exc}") from exc
        if response.status_code == 401:
            raise BackendError("PowerDNS rejected the API key")
        if response.status_code >= 400:
            raise BackendError(f"PowerDNS returned {response.status_code}")
        return response.json()

    def config(self) -> list[dict]:
        """The server's effective configuration, as name/value pairs."""
        return self._request("GET", "/config") or []

    def statistics(self) -> list[dict]:
        return self._request("GET", "/statistics") or []

    def flush_cache(self, domain: str) -> dict:
        target = quote(canonical(domain), safe="")
        return self._request("PUT", f"/cache/flush?domain={target}") or {}

    # ── zones ───────────────────────────────────────────────────────────────

    def list_zones(self, *, with_dnssec: bool = True) -> list[dict]:
        """List all zones (without their records — that would be enormous)."""
        params = {"dnssec": "true" if with_dnssec else "false"}
        return self._request("GET", "/zones", params=params) or []

    def get_zone(self, zone: str, *, with_records: bool = True) -> dict:
        params = {} if with_records else {"rrsets": "false"}
        return self._request("GET", self._zone_path(zone), params=params) or {}

    # The modes PowerDNS accepts for SOA-EDIT-API. Anything else is stored and
    # then ignored — see the note in create_zone.
    SOA_EDIT_API_MODES = frozenset({
        "DEFAULT", "INCREASE", "EPOCH", "SOA-EDIT", "SOA-EDIT-INCREASE",
    })

    def create_zone(
        self,
        name: str,
        *,
        kind: str = "Master",
        nameservers: list[str] | None = None,
        soa_edit_api: str = "DEFAULT",
        masters: list[str] | None = None,
        account: str = "",
        dnssec: bool = False,
    ) -> dict:
        # An empty list is a statement: a slave zone gets its NS records from
        # its primary. Only "not given" falls back to the configured defaults.
        servers = (settings.PDNS["default_nameservers"] if nameservers is None
                   else nameservers)
        # SOA-EDIT-API decides whether the STORED serial moves when a record
        # changes. Only the modes above are honoured; an invalid one (a
        # SOA-EDIT value such as INCEPTION-INCREMENT, say) is accepted by the
        # API, stored, and silently does nothing — the zone then keeps serial 1
        # forever while the served SOA still looks plausible because
        # default-soa-edit rewrites it at query time. Every secondary that has
        # transferred once then serves that snapshot for good.
        if soa_edit_api.upper() not in self.SOA_EDIT_API_MODES:
            raise ValidationFailed(
                f"'{soa_edit_api}' is not a SOA-EDIT-API mode. Use one of: "
                + ", ".join(sorted(self.SOA_EDIT_API_MODES))
            )

        payload = {
            "name": canonical(name),
            "kind": kind,
            "nameservers": [canonical(ns) for ns in servers],
            "soa_edit_api": soa_edit_api,
            "dnssec": dnssec,
        }
        if masters:
            payload["masters"] = masters
        if account:
            payload["account"] = account
        return self._request("POST", "/zones", json=payload) or {}

    def delete_zone(self, zone: str) -> None:
        self._request("DELETE", self._zone_path(zone))

    def update_zone(self, zone: str, **fields) -> None:
        """Change zone-level properties (kind, account, soa_edit_api, masters…)."""
        self._request("PUT", self._zone_path(zone), json=fields)

    def notify(self, zone: str) -> None:
        """Send NOTIFY to the zone's secondaries right now."""
        self._request("PUT", f"{self._zone_path(zone)}/notify")

    def rectify(self, zone: str) -> dict:
        """Recompute DNSSEC ordering/NSEC(3) chain for a zone."""
        return self._request("PUT", f"{self._zone_path(zone)}/rectify") or {}

    def export_zone(self, zone: str) -> str:
        """Return the zone in BIND master-file format."""
        url = self._url(f"{self._zone_path(zone)}/export")
        try:
            response = self._session.get(url, timeout=self.timeout)
        except requests.RequestException as exc:
            raise BackendError(f"PowerDNS unreachable: {exc}") from exc
        if response.status_code == 404:
            raise NotFound(f"Zone {zone} does not exist")
        if response.status_code >= 400:
            raise BackendError(f"PowerDNS returned {response.status_code}")
        # The export endpoint answers JSON with a "zone" key on some versions
        # and plain text on others.
        try:
            return response.json().get("zone", "")
        except ValueError:
            return response.text

    def search(self, query: str, *, max_results: int = 100, object_type: str = "all") -> list[dict]:
        """Search across zones, records and comments (``*`` wildcards allowed)."""
        params = {"q": query, "max": max_results, "object_type": object_type}
        return self._request("GET", "/search-data", params=params) or []

    # ── rrsets ──────────────────────────────────────────────────────────────

    def patch_rrsets(self, zone: str, rrsets: list[dict]) -> None:
        """Apply a list of RRset changes atomically.

        Each entry is ``{"name", "type", "ttl", "changetype", "records"}``.
        A ``changetype`` of ``REPLACE`` with an empty ``records`` list is the
        same as ``DELETE``; both are accepted, and callers use DELETE for
        clarity.
        """
        if not rrsets:
            return
        self._request("PATCH", self._zone_path(zone), json={"rrsets": rrsets})

    def replace_rrset(self, zone: str, name: str, rtype: str, ttl: int,
                      records: list[dict], comments: list[dict] | None = None) -> None:
        rrset = {
            "name": canonical(name),
            "type": rtype.upper(),
            "ttl": int(ttl),
            "changetype": "REPLACE",
            "records": [
                {"content": r["content"], "disabled": bool(r.get("disabled", False))}
                for r in records
            ],
        }
        if comments is not None:
            rrset["comments"] = comments
        self.patch_rrsets(zone, [rrset])

    def delete_rrset(self, zone: str, name: str, rtype: str) -> None:
        self.patch_rrsets(zone, [{
            "name": canonical(name),
            "type": rtype.upper(),
            "changetype": "DELETE",
        }])

    # ── DNSSEC ──────────────────────────────────────────────────────────────

    def list_cryptokeys(self, zone: str) -> list[dict]:
        return self._request("GET", f"{self._zone_path(zone)}/cryptokeys") or []

    def get_cryptokey(self, zone: str, key_id: int) -> dict:
        return self._request("GET", f"{self._zone_path(zone)}/cryptokeys/{int(key_id)}") or {}

    def create_cryptokey(self, zone: str, *, keytype: str = "csk",
                         algorithm: str = "ECDSAP256SHA256", bits: int | None = None,
                         active: bool = True, published: bool = True) -> dict:
        payload: dict[str, Any] = {
            "keytype": keytype,
            "algorithm": algorithm,
            "active": active,
            "published": published,
        }
        if bits:
            payload["bits"] = int(bits)
        return self._request("POST", f"{self._zone_path(zone)}/cryptokeys", json=payload) or {}

    def import_cryptokey(self, zone: str, private_key: str, *, keytype: str = "ksk",
                         active: bool = False, published: bool = False) -> dict:
        payload = {
            "keytype": keytype,
            "content": private_key,
            "active": active,
            "published": published,
        }
        return self._request("POST", f"{self._zone_path(zone)}/cryptokeys", json=payload) or {}

    def update_cryptokey(self, zone: str, key_id: int, *, active: bool | None = None,
                         published: bool | None = None) -> None:
        payload = {}
        if active is not None:
            payload["active"] = active
        if published is not None:
            payload["published"] = published
        self._request("PUT", f"{self._zone_path(zone)}/cryptokeys/{int(key_id)}", json=payload)

    def delete_cryptokey(self, zone: str, key_id: int) -> None:
        self._request("DELETE", f"{self._zone_path(zone)}/cryptokeys/{int(key_id)}")

    # ── metadata & TSIG ─────────────────────────────────────────────────────

    def list_metadata(self, zone: str) -> list[dict]:
        return self._request("GET", f"{self._zone_path(zone)}/metadata") or []

    def get_metadata(self, zone: str, kind: str) -> list[str]:
        data = self._request("GET", f"{self._zone_path(zone)}/metadata/{kind}") or {}
        return data.get("metadata", [])

    def set_metadata(self, zone: str, kind: str, values: list[str]) -> None:
        """Replace one metadata kind (ALSO-NOTIFY, ALLOW-AXFR-FROM, TSIG-ALLOW-AXFR…)."""
        self._request("PUT", f"{self._zone_path(zone)}/metadata/{kind}",
                      json={"kind": kind, "metadata": [str(v) for v in values]})

    def delete_metadata(self, zone: str, kind: str) -> None:
        self._request("DELETE", f"{self._zone_path(zone)}/metadata/{kind}")

    def list_tsigkeys(self) -> list[dict]:
        return self._request("GET", "/tsigkeys") or []

    def create_tsigkey(self, name: str, algorithm: str = "hmac-sha256", key: str = "") -> dict:
        payload = {"name": name, "algorithm": algorithm}
        if key:
            payload["key"] = key
        return self._request("POST", "/tsigkeys", json=payload) or {}

    def delete_tsigkey(self, key_id: str) -> None:
        self._request("DELETE", f"/tsigkeys/{quote(key_id, safe='')}")


def get_client() -> PowerDNSClient:
    """Return a client for the configured PowerDNS server."""
    return PowerDNSClient()
