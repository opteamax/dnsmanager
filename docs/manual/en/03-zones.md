# 3. Zones

## The zone list

![Zone list](../images/en/zones.png)

Search by name, or limit the list to forward or reverse zones. The badges mean:

| Badge | Meaning |
| --- | --- |
| **signed** / **unsigned** | Whether the zone is signed with [DNSSEC](10-dnssec.md) |
| **four eyes** | Changes need [approval](08-approvals-audit.md) |
| **LUA** | The zone may contain LUA records, which [split horizon](06-split-horizon.md) needs |

## Creating a zone

Only DNS administrators can create and delete zones.

1. Choose **New zone**.
2. Enter the name: `example.com`, or for reverse DNS `2.0.192.in-addr.arpa`.
3. Choose the [nameserver set](09-nameservers.md). It determines the NS records
   and which servers get a copy. The default is preselected.
4. If needed, add a description and tick **Require four-eyes approval**.
5. Choose **Create zone**.

![New zone](../images/en/zone-new.png)

Leave **Nameservers (override)** empty unless the zone follows no set.

Two things then remain:

- Check under **Secondaries** that the public nameservers answer for the zone.
- Have the registrar of the domain enter these nameservers. Until then nobody
  looks for the zone there.

A zone that PowerDNS already has is taken over with its records unchanged.

## Inside a zone

![A zone with its records](../images/en/zone.png)

| Button | Does |
| --- | --- |
| **Secondaries** | Shows whether the public nameservers are up to date |
| **Export** | Downloads the zone as a file |
| **Split horizon** | Different answers for different networks |
| **DNSSEC** | Signature and keys |
| **Send NOTIFY** | Tells the secondaries to fetch the zone now. Normally happens by itself |
| **Settings** | Access, nameservers, approval; see below |
| **Add record** | Opens the [record editor](04-records.md) |

You see only the buttons your access level allows.

## Zone settings

![Zone settings](../images/en/zone-settings.png)

The page needs the level *Manage zone*.

**Policy**

| Setting | Effect |
| --- | --- |
| **Description** | Shown in the zone list |
| **Nameserver set** | When you choose another one, its transfer rights and notifications apply immediately. The NS records stay as they are unless you also tick **Also rewrite the NS records at the apex** |
| **Four-eyes approval** | A second person approves every change. Zone managers can switch it on, only administrators can switch it off |
| **Except ACME challenges from approval** | Administrators only. Lets [acme.sh and certbot](12-acme-clients.md#3-zones-with-four-eyes-approval) work in a zone with approval |
| **Synchronise with IPAM** | For reverse zones: keeps PTR records and NetBox in step |
| **Allow LUA records** | Administrators only. Needed for split horizon |

> Rewrite the NS records only when the registrar has the new nameservers, or is
> about to enter them. If the two do not match, the zone can become unreachable.

**Access** gives a group or a person a level on this zone:

| Level | Allows |
| --- | --- |
| **Read** | View the zone and its records |
| **Edit records** | Also add, change and delete records, except for SOA, NS and DNSSEC records |
| **Approve** | View, and approve changes of others. Does not include editing |
| **Manage zone** | Everything in this zone, including its settings |

Choose the group or user and the level, then **Grant access**. If several levels
apply to a person, all of them count: somebody who should edit *and* approve gets
both.

**Zone transfer and notification** lists who is notified and who may copy the
zone. The values come from the nameserver set. Change them only for an exception.

## Deleting a zone

*Settings → Danger zone → Delete zone.* Administrators only.

The zone disappears from this server and from secondaries that are managed
through their API. From other secondaries somebody has to remove it by hand; the
messages after deleting say which ones, and also where the removal failed.

The last content is kept in the audit log, so it can be
[imported again](07-import-export.md#bringing-back-a-deleted-zone). If it cannot be
saved, because PowerDNS does not answer, the zone is not deleted.
