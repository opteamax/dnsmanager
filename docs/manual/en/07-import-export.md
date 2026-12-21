# 7. Import and export

An import always has two steps: first you see what would change, then you confirm.
Nothing is written before that.

## Importing a zone file

1. Choose **Zones → Import zone file**.
2. Select a file or paste its text. BIND format is expected.
3. Enter the **zone name** only if it does not follow from the file.
4. Decide about **Replace**:

| Replace | Effect | Suitable for |
| --- | --- | --- |
| ticked | The zone matches the file afterwards. **Records that are not in the file are deleted** | moving a zone here |
| not ticked | Records from the file are added. Of a name and type that exist in both, the file's version wins | adding something |

5. Choose **Parse and compare**.

![Import](../images/en/import.png)

The next page shows the difference. Check the deletions in particular, then
choose **Apply import** or **Discard**. If somebody changes the zone in the
meantime, the import is refused: upload the file again to see the new difference.

Disabled records are marked. If the file contains them, the import switches them on.

![Reviewing an import](../images/en/import-review.png)

## Importing many zones at once

Upload an archive (zip, tar, tar.gz, tar.bz2, tar.xz) with any number of zone
files on the same page.

![Reviewing an archive](../images/en/import-batch.png)

Each zone has its own line with the number of changes. Remove the tick from zones
you do not want and choose **Save selection**, then **Import selected zones**.
This runs in the background; you can leave the page.

Files that could not be read are listed under *Skipped files* with the reason.
They do not affect the others.

One archive may contain 200,000 records in total. If yours has more, it is refused
as a whole; split it into several.

## What is not taken over

- The **SOA** of an existing zone stays as it is, so that secondaries keep
  following.
- **DNSSEC** signatures and keys are not imported. Sign the zone here again, see
  [chapter 10](10-dnssec.md).

## Moving a zone from another provider

1. Export the zone there, or have the zone file sent to you.
2. If the zone is signed, have the DS record removed at the registrar and wait
   until it has expired everywhere. Otherwise the domain fails when it moves.
3. Import the file here. New zones can only be created by administrators.
4. Check the **NS records**: they should name your nameservers, not the old ones.
5. Check under **Secondaries** that all public nameservers answer.
6. Compare a few answers of the old and the new nameserver with `dig`.
7. Only now have the registrar change the nameservers.
8. Leave the zone at the old provider for a few more days.

## Exporting

**Export** in a zone downloads it as a zone file. Comments, disabled records and
DNSSEC keys are not part of it. An export is no substitute for a
[backup](15-operation.md#backup).

## Bringing back a deleted zone

The last content of a deleted zone is kept in the audit log.

1. On the host, write it to a file. Mind the dot after the zone name:

   ```bash
   docker compose exec -T web python manage.py shell -v 0 -c "
   from apps.core.models import AuditEntry
   print(AuditEntry.objects.filter(zone='example.com.', action='delete').latest('at').before['zonefile'])" > example.com.zone
   ```

2. Import this file as described above.
3. Assign access and settings again, and sign the zone again if it was signed.

If the zone contained LUA or split records, first create it empty and tick
**Allow LUA records**, then import with **Replace**.
