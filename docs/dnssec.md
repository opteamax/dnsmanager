# DNSSEC

PowerDNS does the cryptography. dnsmanager decides what is safe to do next and
says what each step means — which is the part that goes wrong in practice.

## Signing a zone

*Zone → DNSSEC → Sign this zone.*

| Choice | Guidance |
| --- | --- |
| Algorithm | ECDSA P-256/SHA-256 (13). Small signatures, universally supported. Use RSA only where a registry insists. |
| Key layout | **One combined key (CSK)** unless you have a reason. A **KSK/ZSK split** lets you roll the signing key without touching the registrar. |
| NSEC3 | Optional. Hashes names so the zone cannot simply be walked; costs a little more per query. Leave iterations at **0** (RFC 9276); more than 100 are refused. |

If a step of signing fails, the new keys are removed again and the zone stays
unsigned.

Signing alone changes nothing for resolvers. The zone is validated only once
the **parent publishes a DS record** — which is the next step.

## The DS hand-off

The DNSSEC page shows the DS records to give your registrar. Once they are
live in the parent zone, record that on the same page: tick the DS records the
parent publishes and note the registrar.

That record is what lets dnsmanager warn you when the keys move away from what
the parent still points at — the state in which validating resolvers fail the
entire zone. The warning appears at the top of the page.

Unsigning a zone whose DS is still published is refused for the same reason:
remove the DS at the registrar first, wait for it to expire from caches, then
unsign. Once you record that the parent publishes no DS any more, unsigning
stays refused for another 48 hours. A DNS administrator who knows that the DS had
a shorter TTL can use *Unsign without waiting* (API: `DELETE
/api/v2/zones/{id}/dnssec?force=true`); the audit log records it as forced.

## Key rollovers

*Zone → DNSSEC → Key rollover.* Each step is offered only once enough time has
passed since the previous one, with the reason stated:

1. **New key published** — it signs next to the old key from the start, so the
   zone validates through the old and the new DS alike.
2. **Submit the new DS** to the registrar, replacing the old one.
3. **Confirm the new DS is visible** in the parent and the old one is gone —
   check with `dig DS` at the parent's nameserver, not by the registrar's
   confirmation screen. This also updates the recorded delegation.
4. **Withdraw the old key** once no resolver can still hold the old DS.
5. **Finish** — the old key is deleted.

The page offers the rollovers that fit the zone's keys:

- **Combined key or KSK**: the steps above.
- **ZSK** (split layout only): no registrar step — that is what the split
  layout buys you. The new key is published first, starts signing once
  resolvers know it, and the old key is withdrawn after its signatures expired.
- **Algorithm**: replaces every key of the zone, both of a KSK/ZSK pair (RFC
  6781, section 4.1.4). The new signatures are added one step *before* the new
  keys are published, and the old ones stay one step *longer* than the old
  keys, because some resolvers insist on signatures of every algorithm they
  see a key for. The zone must hold exactly the keys it signs with; remove
  spare ones first.

If a new key turns out not to be signing or not to be published, the next step
repairs that first and starts its waiting period again.

The waiting periods are deliberately conservative (24h propagation, 48h around
DS changes). If you know your published TTLs are shorter, *Continue anyway*
takes the step and records in the audit log that it was forced.

## Guard rails

- A key cannot be stopped, withdrawn or deleted if the zone would no longer
  validate without it. An active ZSK is no replacement for the KSK, and a key
  whose DS the parent does not publish is none for the one it does.
- A key that signs the zone data alone has to stop signing before it can be
  deleted; wait until its signatures have expired in between.
- A key cannot take over signing alone right after it was added, because
  resolvers do not know it yet. Add it published but not signing. dnsmanager does
  not know when a key was published, so *Start signing* then asks whether that was
  at least 24 hours ago (API: `"force": true`).
- The keys of an open rollover are changed by its steps only.
- A rollover can be cancelled until the new DS goes to the registrar. If the
  registrar refuses the DS, *The new DS will not be published* takes that step
  back; cancelling is possible 48 hours later, when no resolver can hold the
  new DS any more. New keys of another algorithm are unpublished first, for the
  same reason. Once the new DS is confirmed, the only way is forward.
- Unsigning a zone closes an open rollover. It is refused while a new DS is on
  its way to the parent.
- RRSIG, NSEC and NSEC3 records are read-only everywhere in the interface.

## Zones signed with opt-out by mistake

A zone signed through the API with `nsec3_narrow` may carry the NSEC3 opt-out
flag: its parameters start with `1 1` instead of `1 0`. It validates, but its
answers prove less about names that do not exist. To find and correct such
zones:

```bash
docker compose exec web python manage.py fix_nsec3_optout          # list them
docker compose exec web python manage.py fix_nsec3_optout --fix    # correct them
```

Keys and DS records do not change. Zones with opt-out but without narrow are left
alone, because there it can be intended; name such a zone to change it as well.
