# 10. DNSSEC

DNSSEC protects a zone against forged answers. It always takes two steps: sign the
zone here, and enter its fingerprint (the DS record) at the registrar. Without the
second step nothing is protected, but nothing can fail either.

Everything on this page needs the level *Manage zone*.

> Do not sign a zone with [split-horizon](06-split-horizon.md) records if
> secondaries answer for it. The split names would have no answer there.

## Switching it on

### 1. Sign

Open the zone and choose **DNSSEC**. The defaults suit almost every zone. Choose
**Sign this zone**.

![Signing a zone](../images/en/dnssec-off.png)

| Choice | When to change it |
| --- | --- |
| **Algorithm** | RSA only if your registry insists |
| **Key layout** | Separate keys only if you want to change the signing key regularly without the registrar |
| **Use NSEC3** | If it should not be easy to list all names of the zone |

### 2. Wait for the secondaries

Check under **Secondaries** that all of them have the new version. If the DS
record is published before that, the domain fails for part of the internet.

### 3. Enter the DS record at the registrar

![DNSSEC page of a signed zone](../images/en/dnssec.png)

Under **Delegation (DS records)** you find the values. They consist of key tag,
algorithm, digest type and digest:

```
48558 13 2 c412c43e868f2f0d…
```

Enter the one with digest type 2 (SHA-256) at your registrar. Many have a form
with these four fields.

### 4. Check and record it

After some time, ask a public DNS server:

```bash
dig DS example.com +short @9.9.9.9
dig example.com +dnssec @9.9.9.9 | grep flags
```

The first shows your DS record, the second contains `ad` (verified). Then tick the
published records on the DNSSEC page, enter the registrar and choose **Record
delegation state**. dnsmanager uses this to warn you before a dangerous step.

## Changing a key

A key is replaced step by step, with waiting times in between. The page leads you
through it:

1. Choose the key under **Key rollover** and then **Start rollover**.
2. When the page asks for it, enter the **new DS** at the registrar and remove the
   old one.
3. Once `dig DS` shows only the new one, confirm it on the page.
4. After the waiting time, take the remaining steps. The old key is deleted at the
   end.

Come back when the page says that the next step is possible. **Continue anyway**
skips the waiting time. Use it only if you are certain that nobody can remember
the old values any more.

With separate keys, changing the *zone signing key* needs no step at the registrar.

## Switching it off

**In this order, otherwise the domain fails:**

1. Have the DS record removed at the registrar.
2. Wait until `dig DS example.com +short @9.9.9.9` no longer shows anything, and
   then at least 48 hours more.
3. On the DNSSEC page, untick the DS records and save with **Record delegation
   state**.
4. Choose **Unsign zone**.

dnsmanager also refuses to unsign for 48 hours after you have recorded that the DS
is gone, because it does not know when that happened. If you have already waited, a
DNS administrator can choose **Unsign without waiting**.

More details: [dnssec.md](../../dnssec.md).
