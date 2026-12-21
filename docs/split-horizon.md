# Split horizon

One name, different answers depending on who is asking: clients inside your
own networks get the internal address, everybody else gets the public one.

*Zone → Split horizon.*

## How it is implemented, and why

PowerDNS 5 has native **views**, but only on the LMDB backend. With the
PostgreSQL backend the API accepts the calls and the backend refuses them —
verified against 5.0.7:

```
POST /api/v1/servers/localhost/zones {"name": "example.com..internal"}
→ 422 Creating domain 'example.com..internal' failed: backend refused
```

What does work on every backend is a **LUA record** holding a `view()`
expression, and that is what dnsmanager writes:

```
intranet  LUA  A  "view({{{'10.0.0.0/8'}, {'10.1.2.3'}}, {{'0.0.0.0/0'}, {'203.0.113.10'}}})"
```

You never type that. You give rules — networks, and what those clients get —
and the expression is generated and read back, so the page you edit shows the
rules rather than the Lua.

An expression somebody wrote by hand is listed but not rewritten: it is live,
it answers queries, and guessing at its intent would be worse than leaving it
alone. That includes a `view()` the rules cannot describe completely, such as
one with a branch that calls a function or without an answer for everybody
else.

## Setting one up

1. A DNS administrator enables **Allow LUA records** for the zone (*Zone →
   Settings*). Split answers execute code inside the nameserver on every
   query, so the opt-in is deliberate.
2. The deployment needs `enable-lua-records=yes` — `PDNS_ENABLE_LUA_RECORDS=yes`
   in `.env`. Without it PowerDNS stores the record and never
   answers it; the page says so rather than letting you find out from a
   ticket.
3. *Zone → Split horizon → New split record*: a name, a type (A, AAAA, CNAME
   or TXT), one or more rules, and the answer for everybody else.

Rules are checked in order and the first matching network wins.

A name can have split answers for several types, A and AAAA for example. Each
is a record of its own, edited and removed separately; they share one TTL.

**Ordinary records of the same name and type** would be served to everybody in
addition to the split answers. If they are all part of the answer for
everybody else, saving replaces them in the same write. If not, saving is
refused and names the ones that are missing, so that none gets lost.

Split answers can have a validity window, with the same fields and rules as any
other record; see [Scheduled records](records.md#scheduled-records). Editing
them with a start in the future replaces the ones in force at that time. An
ordinary record with an expiry at a split name joins the public answer and
leaves it again.

## Things that decide whether this works in practice

- **The address matched is the one the query arrives from** — normally a
  resolver's, not the end user's. A laptop on the office LAN using the office
  resolver matches; the same laptop on a phone hotspot using a public resolver
  does not. That is usually exactly what you want, but it is worth being
  explicit about: this is not per-user targeting.
- **Keep the TTL short** (the default is 60). A resolver that cached the
  internal answer serves it to outside clients until it expires, and the
  authoritative server has no say in that.
- **The default rule is mandatory.** Without a catch-all, every client outside
  your networks gets an empty answer — which looks exactly like a broken zone.
  dnsmanager refuses to write a record without one.
- **Every nameserver that answers computes the expression itself**, the
  secondaries included. Each has to be a PowerDNS with `enable-lua-records=yes`;
  one without it answers as if the name did not exist.
- **DNSSEC works only where the zone is signed live**, that is on this primary.
  PowerDNS signs what the expression returns there. A secondary gets a signed
  zone with finished signatures (*presigned*) and has no key to sign a computed
  answer, so it returns **no answer at all** for a split name. With a hidden
  primary, keep split names in a zone that is not signed. Verified with 5.0.11.
- The answers are computed per query rather than stored, so an offline dump of
  the zone will not show them.

## API

| Method | Path |
| --- | --- |
| GET | `/api/v2/zones/{id}/split-horizon` |
| PUT | `/api/v2/zones/{id}/split-horizon` |
| DELETE | `/api/v2/zones/{id}/split-horizon/{name}?query_type=A` |

```json
{
  "name": "intranet",
  "query_type": "A",
  "ttl": 60,
  "rules": [{"networks": ["10.0.0.0/8"], "answers": ["10.1.2.3"]}],
  "default_answers": ["203.0.113.10"]
}
```

`active_from`, `expires_at` and `valid_for` are accepted as well. Through the
API, answers planned for a name that has permanent ones are a conflict: let the
existing ones expire at that time first.
