# 4. Records

## Adding a record

1. Open the zone and choose **Add record**.
2. Choose the **record type**. The form changes to match, and the box on the
   right explains the type and shows an example.
3. Fill in the fields and choose **Add record**.

![Adding an MX record](../images/en/record-new.png)

| Field | What to enter |
| --- | --- |
| **Name** | The part in front of the zone name: `www` for `www.example.com`. Empty or `@` for the zone itself |
| Type-specific fields | For example preference and mail server for MX. The question mark next to a field explains more |
| **TTL** | How long others may remember the answer. 3600 (one hour) suits most records |
| **Comment** | A note for your colleagues, shared by all records of the same name and type. It is not published in DNS |
| **Valid from**, **Valid until**, **lifetime** | Only for records with a [time limit](#records-with-a-time-limit) |

The record takes effect immediately, unless the zone requires
[approval](08-approvals-audit.md).

## The most common types

| Goal | Type | Example |
| --- | --- | --- |
| Name → IPv4 address | A | `www` → `192.0.2.10` |
| Name → IPv6 address | AAAA | `www` → `2001:db8::10` |
| Name → another name | CNAME | `shop` → `shops.example.net` |
| Receive mail | MX | `@` → `10 mail.example.com` |
| SPF, DKIM, verifications | TXT | `@` → `v=spf1 mx -all` |
| Who may issue certificates | CAA | `@` → `0 issue "letsencrypt.org"` |
| Location of a service | SRV | `_sip._tcp` → `10 60 5060 sip.example.com` |

What the editor does for you:

- Host names get the dot at the end automatically.
- TXT values are quoted and split correctly. Paste a DKIM key as it is.
- Invalid values are refused with the reason, before anything is written.
- A CNAME cannot share its name with other records. The message names the record
  that is in the way.

> **The bare domain cannot be a CNAME**, because it always has SOA and NS records.
> Use A and AAAA records there. The type ALIAS, which is meant for this, needs a
> resolver configured on every nameserver that answers (`expand-alias` in
> PowerDNS). The stack does not set this up; without it there is simply no answer.

## Changing and deleting

**Edit** and **Delete** are at the end of each line. If a name has several
records of the same type, only the chosen one changes. They share one TTL,
though: changing it on one changes it on all.

Other DNS servers keep the old answer until its TTL has passed. **Before a
planned move, lower the TTL** to 300, for example, at least as long in advance as
the old TTL lasts. Or let dnsmanager do it, as described next.

## Records with a time limit

A record can start later, end by itself, or both. Examples: a page for a
campaign, a temporary test server, a move on Saturday at 22:00.

| Field | Meaning |
| --- | --- |
| **Valid from** | The record is written at this time. Empty: at once |
| **Valid until** | The record is removed at this time. Empty: stays for good |
| **or lifetime** | Instead of an end: `10` (minutes), `90s`, `2h`, `7d` |

Times are in the time zone of the server. The shortest window is one minute.

In the zone, an expiring record has a badge with its end. The list **Scheduled
records** below shows everything that is planned; **Show history** adds what is
over, with the reason if something failed. An administrator can also have these events
[reported](13-administration.md#notifications) by email or chat.

### Adding or removing an end later

Choose **Schedule** next to the record.

![Schedule of a record](../images/en/record-schedule.png)

**Set expiry** gives it an end. **Remove expiry** makes it permanent again. The
TTL is lowered beforehand by itself, so the record also disappears from other
servers' memory on time. Meanwhile the list shows your TTL and, in brackets, the
one in use at the moment. Your own applies again afterwards.

### Replacing a record at a set time

Use this for moves. The old and the new record change places in a single step, so
there is no gap.

1. Choose **Schedule** next to the old record.
2. Under **Replace at a set time**, enter the type, the new content and the time.
   The type may differ; a CNAME can become an A record.
3. Choose **Schedule the replacement**.

**To call it off**, choose **Withdraw** in the list of scheduled records. A move
consists of two entries, the end of the old record and the start of the new one.
Withdraw both. Otherwise the old record ends without a successor. To correct a
move, withdraw the new record and plan the replacement again.

If the new record cannot be written at that time, the old one stays, at the longest
until the next change you have planned for it. If the
nameserver cannot be reached, the change is made as soon as it is back.

More on this, including what is refused: [records.md](../../records.md#scheduled-records).

## Records you cannot edit

- **SOA, NS** and DNSSEC records need the level *Manage zone*.
- Records marked **managed** are maintained by PowerDNS.
- **LUA** records need an administrator and the zone setting *Allow LUA records*.
- The SOA record and the last NS record of a zone can be changed but not deleted.
