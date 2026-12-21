# 6. Split horizon

With split horizon, one name has different answers: clients inside your own
network get the internal address, everybody else gets the public one.

## Preparing it

Once per installation and once per zone, an administrator has to:

1. set `PDNS_ENABLE_LUA_RECORDS=yes` in `.env` and run `docker compose up -d`;
2. tick **Allow LUA records** in the [zone's settings](03-zones.md#zone-settings).

Both are needed because the answers are computed by an expression inside the
nameserver. For the same reason only administrators can edit split records.

**The secondaries have to support this too.** They compute the answer themselves,
so each must be a PowerDNS with `enable-lua-records=yes`. Other nameserver
software cannot serve these records.

**It does not work together with DNSSEC on secondaries.** They receive a signed
zone with finished signatures and cannot compute and sign an answer of their own.
The name then has no answer on them. In a signed zone, split records only work if
this server answers the public itself (*Public primary*). Otherwise put the names
in a zone of their own that is not signed, for example `int.example.com`.

## Creating a split record

1. Open the zone and choose **Split horizon → New split record**.
2. Enter the name and choose the type: A, AAAA, CNAME or TXT.
3. Enter at least one rule: the **client networks**, one per line, and what
   **they get**.
4. Enter the **answer for everybody else**. It is mandatory.
5. Choose **Save**.

![New split record](../images/en/split-new.png)

Rules are checked from top to bottom; the first match wins. Put the smaller
network above the larger one that contains it.

![Split records of a zone](../images/en/split.png)

If the name already has ordinary records, include them in the answer for
everybody else. Otherwise saving is refused, so that none gets lost.

## What to keep in mind

- **What counts is the address of the resolver**, not that of the device. Clients
  have to use your internal DNS server to get the internal answer. Somebody using
  a public DNS server in your office gets the public one.
- If clients are behind NAT, the nameserver sees the translated address. That one
  belongs in the rule.
- **Keep the TTL short**; 60 is preset. A device that moves from inside to outside
  keeps the old answer for that long.

## Testing it

Ask a nameserver directly, once from inside and once from outside:

```bash
dig @ns1.example.com intranet.example.com A +short
```

If there is no answer at all, the secondary either lacks the setting
`enable-lua-records=yes`, or the zone is signed (see above).
