# API

Zones, records, DNSSEC, approvals, imports and certificates are available to
programs, through the same service layer as the web interface: with the same
permissions and the same audit trail. Accounts, notifications, branding and the
audit log are managed in the interface only.

OpenAPI documentation: **`/api/v2/docs`**.

## Authentication

```bash
# Personal API token — create one under Profile → API tokens
curl -H "Authorization: Bearer dnsm_…" https://dnsmanager.example.com/api/v2/zones

# or a JWT, valid 12 hours
curl -X POST https://dnsmanager.example.com/api/v2/auth/token \
     -H 'Content-Type: application/json' \
     -d '{"username":"alice","password":"…","code":"123456"}'
```

A token acts as its owner and can reach exactly what that owner can. A token
marked *read only* is refused on anything that changes state.

## The calls

| Method | Path | Does |
| --- | --- | --- |
| GET | `/record-types` | The catalogue that drives the editor — every type, every field, with help texts. `?zone_id=` filters to what that zone accepts. |
| GET/POST | `/zones` | List, create |
| GET/PATCH/DELETE | `/zones/{id}` | Read, settings, delete. Deleting answers 204, or 200 with `left_behind`: the secondaries that may still have the zone |
| GET | `/zones/{id}/export` | BIND-format zone file |
| POST | `/zones/{id}/notify` | Send NOTIFY now |
| GET | `/zones/{id}/secondaries` | What each secondary is doing with the zone |
| POST | `/zones/{id}/secondaries/check`, `/zones/{id}/secondaries/provision` | Ask every secondary now, create the zone there; both need *Manage zone* |
| GET/PUT | `/zones/{id}/transfer` | NOTIFY targets, AXFR ACL, TSIG |
| GET/POST/DELETE | `/zones/{id}/assignments…` | Who may do what |
| GET/POST | `/zones/{id}/records` | List, add |
| PUT/DELETE | `/zones/{id}/records/{record_id}` | Replace, delete |
| PUT | `/zones/{id}/rrsets` | Replace a whole record set |
| PUT | `/zones/{id}/records/{record_id}/expiry` | Let a live record expire |
| GET | `/zones/{id}/schedules` | Validity windows; `?history=true` includes ended ones |
| DELETE | `/zones/{id}/schedules/{schedule_id}` | Withdraw a window |
| POST/DELETE | `/ptr`, `/ptr/{address}` | Set or remove a PTR by address |
| GET | `/zones/{id}/ptr` | PTR records by address |
| GET/POST/DELETE | `/zones/{id}/dnssec` | Status, sign, unsign |
| POST/PATCH/DELETE | `/zones/{id}/dnssec/keys…` | Key management |
| POST | `/zones/{id}/dnssec/rollovers…` | Start and advance rollovers |
| POST | `/imports`, `/imports/archive` | Stage a zone file or an archive |
| POST | `/imports/{id}/apply`, `/imports/batches/{id}/apply` | Apply |
| GET | `/change-requests` | Changes waiting for approval; `?state=` lists `applied`, `rejected`, `withdrawn` or `failed` ones |
| GET | `/change-requests/{id}` | One change, with the record sets as they were (`before`) and the ones it writes (`operations`) |
| POST | `/change-requests/{id}/approve`, `/change-requests/{id}/reject` | Decide. The JSON body can hold a `comment`; without one, send `{}` |
| POST | `/change-requests/{id}/withdraw` | Take back a change you requested |
| GET/POST/PUT/DELETE | `/nameserver-sets…` | Nameserver sets, for DNS administrators. Removing a server that still holds zones of this installation needs `delete_placed_zones`, see [nameserver-sets.md](nameserver-sets.md) |
| GET | `/health` | Liveness, including PowerDNS reachability |

Records can be sent either as structured fields or as raw wire format:

```json
{"name": "www", "type": "A", "ttl": 3600, "values": {"address": "192.0.2.10"}}
{"name": "www", "type": "A", "ttl": 3600, "content": "192.0.2.10"}
```

`ttl` is optional in every call. Without it an existing record set keeps its
TTL, and a new one gets 3600 (60 for a split-horizon name). When a record is
replaced, the TTL it is listed with counts as not given, so a client can send
back what it has read. Replacing a
record or a record set without `comment` keeps the comment; an empty one clears it.

`ttl` in an answer is the TTL that was asked for. Ahead of an expiry the
nameserver answers with a lower one for a while; listed records have that in
`ttl_served`. See [Scheduled records](records.md#ttl).

## Scheduled records

Adding and replacing a record and writing split answers take `active_from`,
`expires_at` and `valid_for`. What they mean is described in
[Scheduled records](records.md#scheduled-records).

```bash
API=https://dnsmanager.example.com/api/v2/zones/12
AUTH="Authorization: Bearer dnsm_…"

# An ACME challenge that is gone after ten minutes
curl -X POST "$API/records" -H "$AUTH" -H 'Content-Type: application/json' \
     -d '{"name": "_acme-challenge", "type": "TXT", "content": "token", "valid_for": 10}'

# Replace a CNAME by an A record on time, in one step
curl -X PUT "$API/records/$RECORD_ID" -H "$AUTH" -H 'Content-Type: application/json' \
     -d '{"type": "A", "content": "192.0.2.20", "active_from": "2027-01-10T18:00:00+01:00"}'

# Let an existing record expire
curl -X PUT "$API/records/$RECORD_ID/expiry" -H "$AUTH" \
     -H 'Content-Type: application/json' -d '{"valid_for": "2h"}'

# What is planned, and withdrawing it
curl -H "$AUTH" "$API/schedules"
curl -X DELETE -H "$AUTH" "$API/schedules/7?state=pending"
```

Withdrawing a planned record cancels it. Withdrawing one that is already in the
zone removes its end, so it stays. `state=pending` refuses the call if the
record has started in the meantime.

A record that starts later is not in the zone yet:

```json
{"applied": false, "scheduled": true, "schedule_id": 7, "state": "pending",
 "name": "www.example.com.", "type": "A", "content": "192.0.2.20", "ttl": 3600,
 "active_from": "2027-01-10T17:00:00+00:00", "expires_at": null, "…": "…"}
```

`applied: false` with a `change_request_id` instead means that the change waits
for approval. Adding a record that exists already, with an end, only sets the
end and answers `unchanged: true`. Listed and written records have `expires_at`
and `schedule_id`, both `null` for permanent ones. An invalid or conflicting
window is answered with 400. `PUT …/rrsets` writes several records at once and
takes no window.

## ACME clients

The published Opteamax DNS plugins for acme.sh (`dns_opteamax`) and certbot
(`certbot-dns-opteamax` from 3.0.0) work with this installation when they are given
`https://dnsmanager.example.com/api/v2` as address and a `dnsm_…` token. For them the
API also answers these calls:

| Method | Path | Does |
| --- | --- | --- |
| GET | `/dns/domains/` | Forward zones with `domain_id` and `domain`; `?with_ptr=true` adds reverse zones |
| GET/POST | `/dns/domains/{domain_id}/records/` | List, add. Records have a `data_id` |
| DELETE | `/dns/domains/{domain_id}/records/{data_id}/` | Delete |

They never file a change request: in a zone with four-eyes approval they answer 409,
unless [ACME challenges are excepted](permissions.md#four-eyes-approval)
(`acme_without_approval` in `PATCH /zones/{id}`). A challenge name that is answered
through split horizon is not covered by the exception. For anything else use the calls
above.

## Errors

Errors carry the reason and a status you can act on: 400 invalid, 403 not
permitted, 404 does not exist or is not visible to you, 409 conflict (duplicate, CNAME clash), 422 a field that is
missing, has the wrong type or is not one of the allowed choices, 502 PowerDNS
unreachable. `detail` is a text, and for 422 a list that names each field.

A zone you have no access to, and anything in it, is answered exactly like one that
does not exist. So is an import somebody else has uploaded.
