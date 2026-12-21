# The record editor

Every record type PowerDNS supports is described in one catalogue
(`apps/records/types.py`): what the type is for, which fields it has, what
each field means, and how those fields become the wire format PowerDNS stores.

The edit form, the validation, the API schema and the parser that reads an
existing record back into fields are all generated from that description. So
an MX record is two labelled fields — *Preference* and *Mail server* — rather
than one box called "content" that you have to know the syntax for.

## What the editor does for you

- **Names** may be written relative (`www`) or absolute (`www.example.com.`),
  and `@` means the zone itself. Unicode names are converted to the form the DNS
  carries (`bücher` → `xn--bcher-kva`). A name PowerDNS cannot store is refused.
- **Host names** get their trailing dot added; a value that is not a host name
  is refused with the reason, before it reaches PowerDNS.
- **TXT values** are quoted, and split into 255-byte chunks when they are
  longer than a DNS character-string may be — so a DKIM key can simply be
  pasted, and comes back unsplit when you edit it again. A value that is
  already quoted, as `dig` or `opendkim-genkey` print it, is read as the text
  inside the quotes; line breaks in a pasted value are removed. Text that
  cannot be shown plainly (binary data, spaces at the ends) appears in its
  quoted form, with bytes as `\DDD`, and can be edited that way.
- **Mailboxes** (SOA contact, RP, …) are written with a dot for the `@`; a dot
  *before* the `@` is escaped: `john\.doe.example.com.`
- **RRsets** are handled correctly: editing one A record of a name that has
  three rewrites the set with the other two intact, including whether they
  are disabled. Moving a record to another name leaves the TTL and comment of
  the ones that stay alone.
- **Simultaneous edits** of one zone are written one after the other, so two
  jobs adding a record to the same name both succeed. A write that has waited
  30 seconds for its turn is refused, and can be repeated.
- **CNAME conflicts** are caught with the name of the record that is in the
  way, rather than PowerDNS' 422.
- **The zone stays reachable**: the SOA record and the last NS record at the
  zone's own name can be changed, but not removed.
- **Delegations** to a child zone hosted here are written in the parent: NS
  and DS at the child's name, and A/AAAA for nameservers inside the child once
  an NS record points to them. Everything else belongs in the child zone and
  is refused in the parent. The message names the child zone only to users who
  may see it. A change that waited for approval is checked again: if the child zone
  has been created since, it cannot be approved.
- **Classless reverse delegation** (RFC 2317) works with CNAME records in the
  reverse zone, e.g. `5` → `5.0/25.2.0.192.in-addr.arpa.` A slash is accepted
  only in names below `.arpa`.
- **Comments** belong to the whole set of a name and type. Emptying the field when
  editing removes the comment; adding a record without one keeps it. In the API,
  leave `comment` out to keep it and send `""` to remove it.
- **LUA records** keep other records away: an ordinary record is refused where a
  LUA record already answers the same type, because every client would get both.
- **Longer explanations** live in tooltips next to the field, so the form
  stays readable.

## Scheduled records

A record can have a validity window. The form for a new or changed record has
three optional fields, and so do the APIs:

| Field | API | Meaning |
| --- | --- | --- |
| Valid from | `active_from` | The record is written to the zone only at this time |
| Valid until | `expires_at` | The record is removed at this time |
| or lifetime | `valid_for` | Instead of an end: a number of minutes (`10`), or with a unit `90s`, `10m`, `2h`, `7d`. Counts from *Valid from*, or from now |

Points in time are ISO 8601 or, in the APIs, Unix seconds. Without an offset
they are in the server's time zone (`TIME_ZONE`, Europe/Berlin by default). A
start in the past means "now". A window lasts at least 60 seconds and ends within
100 years; leave the end empty for a record that stays. Unix seconds before the
year 2000 are refused, because they are usually a date without its hyphens.

**Schedule** next to a record opens a page for it: set or remove an expiry, or
replace the record at a set time. *Scheduled records* below the zone's records
lists what is planned and what expires, and can show the history with the
reason where something failed. Withdrawing a planned record means it is never
written; withdrawing an expiry means the record stays for good.

### Replacing a record at a set time

Changing a record with a start in the future changes nothing now. At that time
the old record is removed and the new one written, **in one step**: no resolver
ever sees the name without an answer, which it would remember. The new record
may have another type, so a CNAME can be replaced by an A record on time.

Windows are half-open. A record that ends at 18:00 and one that starts at 18:00
do not overlap, so the same swap can also be planned in two steps. An expiry you
set yourself is kept, though, whatever becomes of the new record.

Withdrawing only the new record leaves the expiry of the old one in place.
Withdraw that too, or the name is empty afterwards. If you plan another
replacement instead, the old record stays until that one starts.

If the new record **cannot be written** — something is in its way, PowerDNS refuses
it, or its window passed during an outage — the old one stays, and the failure
message says until when: until the next planned record that takes its place, else
until the end it had before, else for good. With several replacements for the same
time, one that works is enough for the old record to go.

### What is refused

Two records that cannot share a name may not share an instant either: a CNAME
and anything else, two CNAMEs, the same record twice, two split-horizon
definitions of a type, a scheduled split and a scheduled ordinary record of one
type. The message names the record in the way. A second A record is no conflict.
Split-horizon answers that only end because others replace them accept an ordinary
record that ends no later than they do.

Records written immediately are checked against what is planned, too, except by
a zone file import. Every planned record is checked once more when its time
comes. If somebody has put something in its way by then, it is not written,
nothing is overwritten, and the schedule ends as *failed*. The same happens at once
to a record that PowerDNS refuses. What else is due in the zone is written anyway.

The SOA record cannot be limited in time. The last NS record of a zone and the
last answer for everybody else of a split name cannot be given an expiry; if
they become the last one later, they stay until there is another.

### TTL

For a record to leave every cache on time, its TTL is lowered step by step
before it expires: it is halved each time the time left demands it, in about ten
writes from one day down to 30 seconds. The TTL belongs to all records of the
same name and type, and the earliest end among them decides. Once that end is
over, withdrawn or moved to later, the TTL goes back up as far as the next one
allows.

Lists, forms and the API show the TTL that was asked for, and next to it the
one served at the moment if that is lower. Saving a record as it was shown
therefore changes nothing. Another TTL applies at once, or as soon as no end is
in its way. A replacement planned without another TTL takes over the one the
set has when it starts.

### Details

- A scheduler looks every minute and queues what is due within the next one for
  its exact second. It needs the `worker` and `beat` containers. If PowerDNS
  cannot be reached, everything is tried again every minute until it succeeds,
  a start as long as its window has not passed. After five attempts it is
  reported once.
- If PowerDNS does not answer while a record with an expiry is written, the
  editor reports the error, but the record may be there. The scheduler looks:
  if it is, it gets its expiry; if it has not turned up after five minutes, the
  expiry is forgotten. Simply try again: within an hour the same record is
  accepted once more, and the expiry given then, or none, is the one that counts.
- A planned record whose write got no answer cannot be withdrawn for five minutes,
  nor while PowerDNS is unreachable, because it may be in the zone already or still
  get there. An expiry cannot be withdrawn while PowerDNS is unreachable, because
  the TTL has to be restored with it.
  A withdrawal that arrives while the record is just being written is refused too:
  the record has started, and keeps its expiry.
- Deleting a record by hand withdraws its expiry. Editing it moves the expiry
  to the edited record.
- An import writes permanent records. What has expired stays expired in the
  schedule, also when an import brings the record back.
- In a zone with [four-eyes approval](permissions.md) the window is stored with
  the request and planned on approval. A start that has passed by then means
  "at once", a lifetime counts from the approval, and a request whose end has
  passed is rejected. Setting and withdrawing an expiry need approval as well.
  Withdrawing a planned record is refused if it has started by then.
  Where ACME challenges are excepted from approval, a planned one is checked
  again when it starts: it fails if the name has split answers by then.
- Planning, withdrawing, activation, expiry and failures are in the audit log.
  The scheduler's entries are the system's and name who planned them.
  Activation, expiry and failures can also be [reported](notifications.md) by
  mail or chat.

## Types

Grouped in the type picker as: common, mail, services and applications,
security and certificates, reverse zones, DNSSEC, infrastructure, legacy, and
special.

The catalogue covers A, AAAA, CNAME, MX, TXT, NS, PTR, SRV, CAA, ALIAS, SVCB,
HTTPS, NAPTR, URI, KX, DNAME, TLSA, SSHFP, SMIMEA, OPENPGPKEY, CERT, IPSECKEY,
DHCID, SOA, LOC, HINFO, RP, AFSDB, EUI48, EUI64, NID, L32, L64, LP, APL,
CSYNC, DS, DNSKEY, CDS, CDNSKEY, NSEC3PARAM, RRSIG, NSEC, NSEC3, ZONEMD, DLV,
KEY, SIG, SPF, MB, MG, MR, MINFO, MD, MF, RKEY, A6, WKS, TKEY, TSIG and LUA.

MD, MF, SIG, A6 and WKS are obsolete and refused by PowerDNS 5, so they are not
offered for new records.

Types PowerDNS maintains itself (RRSIG, NSEC, NSEC3, TKEY, TSIG) are listed
and shown, but not editable.

### LUA records

A LUA record runs an expression inside the nameserver on every query. It is
genuinely useful — health-checked failover, geographic steering — and
genuinely dangerous. It is therefore off in three places at once, all of which
must be on:

1. `PDNS_ENABLE_LUA_RECORDS=yes` in the deployment,
2. the zone's *Allow LUA records* setting, which only a DNS administrator can
   turn on,
3. the acting user being a DNS administrator.

The expression is entered without the surrounding double quotes. Use single
quotes inside it: PowerDNS has no way to escape a double quote there.

## Adding a type

Append one `RecordType` to the catalogue with its fields. No form, serialiser
or template changes. Set `supported=False` if PowerDNS refuses the type. Add a
sample of its stored content to the round-trip test
(`apps/records/tests/test_types.py`), which fails without one.
