# Users, groups and access

Zones are assigned to **groups** and to individual **users**. A zone may be
assigned to any number of both, and a user's effective access is the highest
level that applies to them.

## The four levels

| Level | May |
| --- | --- |
| **Read** | See the zone and its records. |
| **Edit records** | Add, change and delete ordinary records. Not SOA, NS or DNSSEC material. |
| **Approve** | Review and release other people's changes on zones with four-eyes enabled. |
| **Manage zone** | Everything on that zone: DNSSEC, transfer settings, TSIG, assignments, the approval switch. |

Two rules are deliberate rather than incidental:

- **Approve does not imply edit.** A reviewer who cannot make changes
  themselves is the entire point of separating the two. Grant both if you want
  somebody to do both.
- **Creating and deleting zones is global.** It belongs to DNS administrators,
  not to a zone level — a group that could create zones could claim any name in
  the tree, including one that belongs to somebody else.

A user with no assignment on a zone does not see it at all: it is absent from
their zone list, their search and their audit log, and both the interface and
the API answer as if it did not exist. Somebody who may see the zone, but whose
level is too low for an action, is told so (403).

## Record types that need more than "edit"

| Type | Required |
| --- | --- |
| SOA, NS | Manage zone — they define the zone and its delegation. |
| DS, DNSKEY, CDS, CDNSKEY, NSEC3PARAM | Manage zone — DNSSEC is managed on its own page. |
| RRSIG, NSEC, NSEC3, TKEY, TSIG | Nobody: PowerDNS maintains them, and an edit would be overwritten at the next rectify. |
| LUA | The zone must have LUA enabled *and* the actor must be a DNS administrator. |

## Four-eyes approval

Enable it per zone in the zone's settings. Every change to that zone —
through the interface or the API — is then stored as a
change request instead of being applied, and shows the reviewer exactly which
record sets would change.

Nobody can approve their own change, including administrators. Anyone who
manages a zone can switch the requirement *on*; only an administrator can
switch it off, which is a visible, audited action — nobody can step around it
silently. A zone-file import into such a zone becomes a change request too,
and needs the same per-type rights as editing record by record.

Switching the requirement off does not settle requests that are still open:
administrators go on seeing them, and the decided ones, in the list.

**Except ACME challenges from approval** in the same settings lets changes
through that touch nothing but TXT records whose name begins with the label
`_acme-challenge`, so that ACME clients can work unattended. It is off by default,
and only an administrator can switch it on: whoever may edit records can then
obtain certificates for names in the zone without a second person. Imports and
split-horizon answers are never excepted.

A change request records the record sets as they were when it was made, also
that one did not exist yet. If any of them changed in the meantime, approving
it is refused rather than silently undoing the newer change; reject it and
submit it again. The same goes for a request that holds no such record.

If the server is stopped in the middle of applying an approved change, the
request is compared with the nameserver after five minutes: it becomes
*applied* if the change is live, goes back to *waiting for approval* if
nothing has changed, and is marked *failed* if neither is certain. It is never
applied a second time without a new approval.

## Groups from an identity provider

Set `OIDC_GROUP_MAP` (or the LDAP/SAML equivalent) to mirror provider groups
onto dnsmanager groups:

```
OIDC_GROUP_MAP=e3f1…-guid:Hostmasters,other-guid:NOC
```

Only mapped groups are touched on sign-in. Memberships an administrator
granted by hand are left alone — a provider that says nothing about a group is
not saying "remove them from it".

## The audit log

Every change that left the application is recorded with who made it, where
from (interface, API, background task), and the state
before and after. Administrators see everything; everybody else sees the zones
they have access to plus their own actions. The log is append-only: the Django
admin can read it and nothing can edit it.
