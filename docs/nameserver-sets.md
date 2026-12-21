# Nameserver sets

A nameserver set states, once, everything a zone inherits about who serves it:
its nameservers (each with its own settings), who may transfer it, and what
goes in the SOA.

| Set-level field | What it becomes |
| --- | --- |
| **This server's role** | Whether this installation's own nameserver is published as an NS record and named in the SOA, or stays hidden. |
| **Allow transfer from** | `ALLOW-AXFR-FROM` — who may pull the zone. |
| **TSIG keys** | `TSIG-ALLOW-AXFR` — which keys may pull it. |
| **This primary's addresses** | What a secondary transfers *from*. On a hidden primary these appear nowhere in DNS, so they have to be stated. |
| **SOA primary / hostmaster** | The `SOA` record of new zones. |

| Per-nameserver field | What it becomes |
| --- | --- |
| **Host name** | An `NS` record at the zone apex, unless it is stealth. |
| **Address** | The `ALSO-NOTIFY` target, and where the API is reached. |
| **Publish as NS record** | Off for a stealth secondary: notified and allowed to transfer, but not advertised. |
| **How zones get there** | Autoprimary, PowerDNS API, or manual — see below. |

Those four facts travel together, and keeping them in one object is the point.
The classic hidden-primary failure is a secondary that appears in the `NS` set
but was never added to `ALSO-NOTIFY`: it answers, it is authoritative, and it
serves yesterday's data until its refresh timer happens to expire. A set makes
that mismatch impossible to create by forgetting.

*Administration → Nameserver sets.* One set can be marked **default**; it is
preselected when a zone is created and used when nothing is chosen.

## Hidden primary or public primary

A set states which this installation is:

| Role | What it means |
| --- | --- |
| **Hidden primary** (default) | This server holds the zones and notifies the secondaries, and nothing points at it. It appears in no NS record, and the SOA names a secondary — resolvers do query the SOA primary, and pointing it at a server the world cannot reach produces timeouts that look like a broken zone. |
| **Public primary** | This server is a nameserver like any other: published first in the NS set, named in the SOA, and reachable by everybody. Give it the name it answers on. |

Switching to public requires *This server's public name* — a public primary
with no name to publish is refused rather than quietly behaving like a hidden
one. Existing zones keep the NS records they already have; apply the set to
them (with *Also rewrite the NS records*) when the delegation is ready for it.

> **Host names in NOTIFY.** PowerDNS does not resolve a host name in
> `ALSO-NOTIFY` — it ignores it. So names are resolved when a zone's metadata
> is written, and anything that does not resolve is reported in the audit log
> rather than dropped. Give an explicit address to any secondary that answers
> on a different address than it publishes.
>
> The same holds for the NOTIFY targets in the settings of a single zone:
> names are replaced by their addresses when you save, and a name that does not
> resolve is refused.

## How zones get onto a secondary

A hidden primary serves nothing to the public: a zone is only live once a
secondary answers for it. What has to happen differs per secondary, so each one
says which of the three it is:

| Mode | What dnsmanager does | What you must have done |
| --- | --- | --- |
| **Autoprimary** (supermaster) | Nothing — the NOTIFY is the trigger | The secondary must already trust this primary's address as an autoprimary, and expect one of the zone's NS names |
| **PowerDNS API** | Creates the zone there as a slave of this primary | Its API URL and key, and the set's *primary addresses* |
| **Prepared manually** | Records that a person has to | Add the zone on that secondary yourself |

API credentials are stored encrypted, and the *test* button in the set list
checks that a secondary's API answers before a zone depends on it.

### Watching it actually work

*Zone → Secondaries* shows what each one is doing, and two buttons:

- **Query the secondaries** asks each one over DNS for the zone's SOA and
  compares serials. This is the only honest check — the primary's own view is
  always healthy, an API call only proves the zone object exists, and an
  autoprimary may have ignored the NOTIFY. The comparison is with the serial
  this primary serves, which can be higher than the stored one
  (`default-soa-edit`).
- **Prepare the secondaries** re-runs provisioning. Safe to repeat. If the zone
  already exists on an API-managed secondary as a secondary zone, it is made to
  transfer from this set's primary addresses, also when it had another primary
  before. If it is there as a primary or native zone, with content of its own,
  it is not touched and the secondary is reported as failed.

A secondary that is unreachable never fails the zone. The zone is created here
regardless and the failure is recorded against that secondary, because a
broken secondary at 09:00 is not a reason to refuse to create a zone.

## Creating a zone

The zone form offers the sets, with the default preselected. Everything else
follows from it — the `NS` records, the `SOA`, the NOTIFY targets and the
transfer ACL are applied as the zone is created.

If a step after the creation itself fails, the zone stays, with its
description, assignments and approval setting, and the failed step is in the
audit log. Applying the set again makes up for it.

A zone that PowerDNS already has, but that is not listed here, is **adopted**:
its records and its SOA stay as they are, so the serial does not go backwards.

A zone that genuinely does not follow any set can still name its nameservers
explicitly in the same form; it then has no set, and its transfer settings are
whatever is set on the zone itself.

## Changing a zone's set

*Zone → Settings → Nameserver set.* Changing it applies the new set's NOTIFY
targets and transfer ACL **immediately** — those are invisible from outside,
and a zone that claims a set it does not have is worse than no set at all.

The apex **`NS` records are not rewritten** unless *Also rewrite the NS records
at the apex* is ticked. That is deliberate: `NS` is what the world is told to
query, the parent zone's delegation has to match it, and getting it wrong takes
the zone off the internet for as long as the old records are cached. It is
never a side effect of an unrelated edit.

### The secondaries of the old set

They still have the zone, and from now on get no updates. The *Secondaries*
page of the zone keeps listing them as *No longer in the set*:

- As long as the zone's own NS records name such a server, it keeps the zone:
  resolvers are still being sent there. When the NS records **and** the
  delegation in the parent zone have changed, and the old TTLs have run out,
  press **Prepare the secondaries**. That removes the zone from the old
  API-managed servers.
- An API-managed server the NS records do not name loses the zone at once.
- From autoprimary and manual secondaries you have to remove it by hand. The
  entry disappears when *Query the secondaries* finds the zone gone.

A server that is in both sets (same host name, address or API URL) is left
alone.

## Changing a set that zones already use

Editing a set does not touch its zones on its own — fixing a typo in a
description should not rewrite NOTIFY targets on three hundred zones. Two ways
to roll a change out:

- tick **Apply to every zone using this set** when saving, or
- press **Apply to zones** in the set list.

Both run in the background, and the set list shows the progress. Starting again
while one is running replaces it. They push the metadata only. NS records are left alone; if a set's nameservers
really changed, do that per zone (with the checkbox above) after the parent
delegation has been updated — or use the API, where `update_ns_records=true`
is available on the bulk apply as well.

A bulk apply keeps going when a zone fails and reports which ones did, rather
than stopping halfway.

New *primary addresses* reach the zones that already exist on API-managed
secondaries with the next apply. On the others somebody has to change them.

### Removing a server from a set

An API-managed server goes on answering for the zones it was given, and once
dnsmanager has forgotten the server, nobody updates or deletes them there. So
removing it is **refused while it has zones that were put there from here**.
Entering another machine in its place, with another address and API URL, counts
as removing the old one, also under the same host name. Either

- keep the server, and only take it out of the NS records by switching
  *Publish as NS record* off, or
- tick **Delete our zones on servers that are removed** (`delete_placed_zones`
  in the API). Every one of these zones is deleted on that server, immediately,
  and then the server is removed. Do this only when the NS records and the
  delegations no longer name the server and the old TTLs have run out.

If one of the deletions fails, the server stays in the set. Zones deleted there
by then are listed in the audit log; *Prepare the secondaries* creates them
again. Copies that do not transfer from this set's primary addresses are left
alone. The interface, and the API in `left_behind`, name them.

An entry counts as the same server while its address, or its API URL, stays. If
no address is entered, a new URL on the same host counts as well, a new host does
not. When it is the same server all the same, change it in two steps: enter its
address and save, then change its API settings. An entry that gets the API URL of
another entry of the set always counts as a change of server.

Renaming a server, or deleting its entry and adding it again with the same API
URL in one step, does not affect its zones, and they stay on record. Two
servers with different API URLs are two servers, also on one host or address. So
do not list one server under two URLs: removing one of the entries with the tick
deletes the zones for the other one too, until the set is applied again.

**Changing the mode** of a server, for example to close its API, deletes
nothing: it stays in the set and goes on transferring. But dnsmanager can no
longer delete zones there, nor give them new primary addresses. When you delete
a zone, the server or the set later, the interface, and the API in
`left_behind`, say what has to be deleted there by hand.

If creating a zone on a server failed, the zone may be there all the same, for
example when only the answer was lost. Removing the server then asks for the
tick as well. If the server cannot be reached to delete these zones, it is
removed nevertheless, and they are named.

A server that no longer exists cannot delete the zones it is known to have. Set
it to *Prepared manually* and save, then remove it: nothing is deleted, and the
zones it was given are named.

## Deleting a set

Refused while any zone still uses it, naming the count. Move those zones to
another set first — a zone whose set vanished would keep working but would no
longer describe where it is served from, which is exactly the state these sets
exist to prevent.

It is also refused while an API-managed server of the set still has zones that
have moved to another set. Change the NS records of those zones so that they no
longer name it, then prepare their secondaries or apply their new set; that
removes them there, see [The secondaries of the old set](#the-secondaries-of-the-old-set).

## Deleting a zone

The zone is deleted on this primary first, and only then on the secondaries: if
the first step fails, the public nameservers go on answering. Before that, the
content is saved in the audit log. If PowerDNS cannot export it, nothing is
deleted.

Zones are removed from API-managed secondaries automatically, unless the copy
there comes from another primary, as during a migration. Autoprimary and
manual secondaries keep the zone until somebody removes it there. After the
deletion the interface lists every secondary that may still have the zone. The
API answers `204` if there is none, otherwise `200` with the list in
`left_behind`.

## Zones that disappear from PowerDNS

Every 15 minutes the zone list is compared with PowerDNS. New zones are
adopted. A zone PowerDNS no longer has is **never deleted here**: it is marked
as missing, the audit log gets an entry, and its assignments, settings and
change requests stay. That way a PowerDNS that comes up with an empty database
does not take the permissions with it.

- When the zone is back, for example after a restore, the mark disappears.
- An administrator can also create it here again, or import its file. The serial
  then goes on above the last one known, so that the secondaries follow.
- If it was removed on purpose, with `pdnsutil` for instance, an administrator
  deletes it here as well, with the ordinary delete button.

## On first start

If no set exists, one called **Default** is created from
`PDNS_DEFAULT_NAMESERVERS` / `PDNS_DEFAULT_SOA_MAIL`, with every nameserver set
to **prepared manually**. That is the only assumption that cannot quietly do
the wrong thing: claiming a secondary is provisioned automatically when nobody
configured it is how a zone ends up live nowhere. Set the real mode, the
addresses, and this primary's addresses before relying on it.

## API

| Method | Path | Does |
| --- | --- | --- |
| GET/POST | `/api/v2/nameserver-sets` | List, create (with a `servers` list) |
| PUT/DELETE | `/api/v2/nameserver-sets/{id}` | Update (replaces `servers`), delete |
| POST | `/api/v2/nameserver-sets/{id}/apply?update_ns_records=` | Push to every zone using it, in the background → 202; `rollout` of the set is the progress |
| GET | `/api/v2/zones/{id}/secondaries` | Per-secondary state for a zone |
| POST | `/api/v2/zones/{id}/secondaries/provision` | Create the zone where it is missing |
| POST | `/api/v2/zones/{id}/secondaries/check` | Ask each secondary over DNS |

A `PUT` replaces the `servers` list, so it describes the desired state rather
than accumulating rows. An `api_key` that is not sent is kept — otherwise every
update made without the secret would silently disable provisioning. For the
modes without an API, `api_url` and `api_key` are not kept. Leaving out
an API-managed server that still has zones of ours, or sending the address and
API URL of another machine under its name, answers `409`, unless
`delete_placed_zones` is `true`; see
[Removing a server from a set](#removing-a-server-from-a-set).

`POST /api/v2/zones` takes `nameserver_set_id`; `PATCH /api/v2/zones/{id}`
takes `nameserver_set_id` and `update_ns_records`. The latter also works alone, for
the set the zone already has. On a zone with four-eyes approval the NS records
are not written but submitted for approval.
