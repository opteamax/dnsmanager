# Importing zones

Import is always two steps: parse and compare first, apply only after somebody
has looked at what would change. A zone file pasted from a ticket is exactly
the kind of input that quietly contains a stale NS set, a wrong SOA, or three
thousand records meant for a different zone.

## A single zone file

*Zones → Import zone file.* Upload it or paste it. The zone name is taken from
the SOA record's owner name, failing that from `$ORIGIN`, failing that from
the file name — and you can always state it explicitly.

The review page shows what would be added, changed and deleted. Nothing is
written until you confirm. What you confirm is that comparison: if the zone
has been created, deleted or changed since, the import is refused and the file
has to be uploaded again. Only what the comparison shows is written.

Records that are disabled in the zone are marked as such. A file knows no
disabled records: where it has the same name and type, they are switched on.

A file is refused, with the reason, if it

- contains names outside the zone, for example a stray `mail.other.example.`;
- contains no records, or is not a text file;
- has more than 200,000 records after `$GENERATE` is expanded, or more than two
  million lines.

## What an import may write

The same as the record editor. Every record type in the file needs the right to
edit that type, names that belong to a child zone hosted here are refused
(except its delegation), and so is a plain record on a name with split-horizon
answers. In a zone with four-eyes approval the import becomes a change request,
also if ACME challenges are excepted from approval there.

All of this is checked before anything is written. If PowerDNS rejects the
content of a zone the import has just created, that zone is removed again. The
secondaries are only told about a new zone once its content is there.

### Restoring an exported or deleted zone

An export can be imported again, including `ALIAS` and `LUA` records. The last
content of a deleted zone is in its audit log entry. `LUA` records are only
accepted for zones that allow them, so a zone that has some takes three steps:
create the zone, switch on *Allow LUA records* in its settings, then import the
file with *Replace*.

Not part of an export, and therefore not restored: disabled records, comments
and DNSSEC keys. `ipv4hint=auto` and `ipv6hint=auto` in `SVCB`/`HTTPS` records
have to be replaced by addresses in the file first.

## An archive of zone files

The same page accepts an archive — **zip, tar, tar.gz, tar.bz2 or tar.xz** —
containing any number of zone files, which is the shape a migration from
another nameserver usually arrives in.

Each file inside is matched to its zone the same way (SOA owner → `$ORIGIN` →
file name), parsed and diffed on its own. The review page lists every zone
with its counts, so before anything happens you can see that 300 zones will be
created and one existing zone will lose forty records.

- Individual zones can be **deselected** before applying.
- A file that fails to parse is recorded with its error and excluded; the rest
  of the batch is unaffected.
- If the archive has several files for one zone — the views of a BIND server,
  for example — none of them is selected. Choose the one you want; the others
  are refused once it has been applied.
- Every file that is not imported is listed under *Skipped files* with the
  reason: binary files such as BIND journals, documentation, dotfiles, and
  files that could not be attributed to a zone. A file with an unusual name
  (`example.md`, `readme.io`) is read if it contains an SOA record.
- An archive that is damaged, protected with a password or beyond the limits
  below is refused as a whole, and nothing of it is stored.
- Applying is per zone: one failure does not abandon the others, and the batch
  ends as *Applied* or *Applied with failures* with each outcome recorded.

Applying runs in the background, in the worker. You can leave the page. If the
worker is stopped in the middle, the import goes on when the task is delivered
again; after about 16 minutes without progress it can also be started again by
hand. Zones that are done are not applied twice, and one that was interrupted
after its content was written ends as applied.

### Replace or merge

| Setting | Effect |
| --- | --- |
| **Replace** (default) | The zone is made to match the file: record sets not in the file are deleted. This is what a migration wants. |
| Merge | The file is added on top of what the zone already holds. Nothing is deleted. |

The **SOA of an existing zone is never replaced** by the file's: importing an
old serial would stop every secondary from transferring until the file's
serial was passed. New zones get the SOA from their file, with a higher serial
if PowerDNS has already begun to count above it.

DNSSEC material in a file (RRSIG, NSEC, NSEC3, DNSKEY, CDS, CDNSKEY,
NSEC3PARAM) is never imported — PowerDNS derives it from the zone's own keys,
and copied signatures do not verify.

### Limits

Enforced while unpacking, not afterwards: 5000 files per archive, 32 MB per
file, 256 MB unpacked in total. All files of an archive together may have as many
records and lines as a single file: 200,000 and two million. Split a larger
migration into several archives. Paths that try to escape the archive
(`../`, absolute paths) and symlinks are refused and listed.

## Restoring zones PowerDNS has lost

A zone that is listed here but missing from PowerDNS keeps its settings and
assignments and is marked as missing. Importing its file, alone or in an
archive, creates it in PowerDNS again under the same entry. Only a DNS
administrator can do that. A zone that needs approval is refused: switch
approval off for the restore, and on again afterwards.

## From the API

```bash
curl -X POST https://dnsmanager.example.com/api/v2/imports/archive?replace_existing=true \
     -H "Authorization: Bearer dnsm_…" -F file=@zones.tar.gz
# → {"id": 5, "state": "parsed", "zones": [...]}

curl -X POST https://dnsmanager.example.com/api/v2/imports/batches/5/apply \
     -H "Authorization: Bearer dnsm_…"
# → 202, {"id": 5, "state": "applying", "zones": [...]}

curl https://dnsmanager.example.com/api/v2/imports/batches/5 \
     -H "Authorization: Bearer dnsm_…"
# repeat until "state" is "applied" or "partial"
```

Permissions apply per zone, not per upload: a batch may mix zones you own with
zones you do not, and the ones you own still import.
