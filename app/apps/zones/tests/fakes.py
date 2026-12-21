"""A PowerDNS that keeps zones in memory and refuses what the real one refuses."""

import copy
from unittest import mock

from apps.core.exceptions import BackendError, Conflict, NotFound, ValidationFailed
from apps.pdns.client import canonical


class FakePowerDNS:
    def __init__(self):
        self.zones = {}
        self.metadata = {}
        self.patches = []
        self.updates = []
        self.calls = []
        # {"method name": exception to raise}
        self.fail = {}
        # The key that is accepted; None: any. The keys that were sent.
        self.api_key = None
        self.keys = []

    def _called(self, method, zone=""):
        self.calls.append((method, canonical(zone)))
        if method in self.fail:
            raise self.fail[method]

    def _zone(self, name):
        try:
            return self.zones[canonical(name)]
        except KeyError:
            raise NotFound("PowerDNS: object does not exist") from None

    def add_zone(self, name, *rrsets, **fields):
        """Put a zone there without going through the API."""
        name = canonical(name)
        self.zones[name] = {
            "name": name, "kind": "Master", "serial": 2026010101, "dnssec": False,
            "edited_serial": 2026010101, "soa_edit_api": "DEFAULT",
            "rrsets": [
                rrset(name, "SOA", "ns1.example.com. hostmaster.example.com. "
                                   "2026010101 10800 3600 604800 3600"),
                rrset(name, "NS", "ns1.example.com."), *rrsets],
            **fields,
        }
        return self.zones[name]

    def contents(self, zone, name, rtype):
        for entry in self._zone(zone)["rrsets"]:
            if (entry["name"], entry["type"]) == (canonical(name), rtype):
                return [r["content"] for r in entry["records"]]
        return None

    def list_zones(self, **kwargs):
        self._called("list_zones")
        # As the real one: no rrsets and no soa_edit_api in the list.
        return [{k: v for k, v in z.items() if k not in ("rrsets", "soa_edit_api")}
                for z in self.zones.values()]

    def get_zone(self, zone, with_records=True):
        self._called("get_zone", zone)
        data = copy.deepcopy(self._zone(zone))
        if not with_records:
            del data["rrsets"]
        return data

    def create_zone(self, name, *, kind="Master", nameservers=None, masters=None, **kwargs):
        self._called("create_zone", name)
        if canonical(name) in self.zones:
            raise Conflict("Conflict")
        zone = self.add_zone(name, kind=kind, masters=list(masters or []))
        zone["rrsets"][1] = rrset(name, "NS", *(nameservers or ["ns1.example.com."]))

    def delete_zone(self, zone):
        self._called("delete_zone", zone)
        self._zone(zone)
        del self.zones[canonical(zone)]

    def update_zone(self, zone, **fields):
        self._called("update_zone", zone)
        self.updates.append((canonical(zone), fields))
        self._zone(zone).update(fields)

    def export_zone(self, zone):
        self._called("export_zone", zone)
        return f"; {zone}"

    def notify(self, zone):
        self._called("notify", zone)

    def patch_rrsets(self, zone, rrsets):
        self._called("patch_rrsets", zone)
        data = copy.deepcopy(self._zone(zone)["rrsets"])
        for op in rrsets:
            key = (op["name"], op["type"])
            data = [r for r in data if (r["name"], r["type"]) != key]
            if op["changetype"] == "DELETE":
                continue
            others = {r["type"] for r in data if r["name"] == op["name"]}
            if (op["type"] == "CNAME" and others) or "CNAME" in others:
                raise ValidationFailed(
                    f"RRset {op['name']} IN {op['type']}: Conflicts with pre-existing RRset")
            data.append({k: op[k] for k in ("name", "type", "ttl", "records")})
        self._zone(zone)["rrsets"] = data
        self.patches.append((canonical(zone), rrsets))

    def replace_rrset(self, zone, name, rtype, ttl, records, comments=None):
        self.patch_rrsets(zone, [{**rrset(name, rtype, *(r["content"] for r in records), ttl=ttl),
                                  "changetype": "REPLACE"}])

    def get_metadata(self, zone, kind):
        return self.metadata.get(canonical(zone), {}).get(kind, [])

    def set_metadata(self, zone, kind, values):
        self._called("set_metadata", zone)
        self.metadata.setdefault(canonical(zone), {})[kind] = values


def rrset(name, rtype, *contents, ttl=3600):
    return {"name": canonical(name), "type": rtype, "ttl": ttl,
            "records": [{"content": c, "disabled": False} for c in contents]}


def use_powerdns(test, server=None):
    """Let every module talk to one fake server for the duration of a test."""
    server = server or FakePowerDNS()
    for module in ("apps.zones.services", "apps.zones.slaves", "apps.zones.importer",
                   "apps.records.service"):
        patcher = mock.patch(f"{module}.get_client", return_value=server)
        patcher.start()
        test.addCleanup(patcher.stop)
    return server


def use_secondaries(test):
    """API-managed secondaries: one fake server per API URL."""
    servers = {}

    def client(api_url, api_key="", **kwargs):
        server = servers.setdefault(api_url, FakePowerDNS())
        server.keys.append(api_key)
        if server.api_key not in (None, api_key):
            raise BackendError("PowerDNS returned 401: Unauthorized")
        return server

    patcher = mock.patch("apps.zones.slaves.PowerDNSClient", side_effect=client)
    patcher.start()
    test.addCleanup(patcher.stop)
    return servers
