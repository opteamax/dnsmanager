# 7. Import und Export

Ein Import hat immer zwei Schritte: Erst sehen Sie, was sich ändern würde, dann
bestätigen Sie. Vorher wird nichts geschrieben.

## Eine Zonendatei importieren

1. Wählen Sie **Zonen → Zonendatei importieren**.
2. Wählen Sie eine Datei aus oder fügen Sie ihren Text ein. Erwartet wird das
   BIND-Format.
3. Tragen Sie den **Zonennamen** nur ein, wenn er nicht aus der Datei hervorgeht.
4. Entscheiden Sie über **Ersetzen**:

| Ersetzen | Wirkung | Geeignet für |
| --- | --- | --- |
| gesetzt | Die Zone entspricht danach der Datei. **Records, die nicht in der Datei stehen, werden gelöscht** | den Umzug einer Zone hierher |
| nicht gesetzt | Records aus der Datei kommen hinzu. Gibt es Name und Typ auf beiden Seiten, gilt die Datei | Ergänzungen |

5. Wählen Sie **Einlesen und vergleichen**.

![Import](../images/de/import.png)

Die nächste Seite zeigt den Unterschied. Achten Sie besonders auf Löschungen und
wählen Sie dann **Import anwenden** oder **Verwerfen**. Ändert inzwischen jemand die
Zone, wird der Import abgelehnt: Laden Sie die Datei erneut hoch, um den neuen
Unterschied zu sehen.

Deaktivierte Records sind gekennzeichnet. Stehen sie in der Datei, schaltet der Import
sie ein.

![Import prüfen](../images/de/import-review.png)

## Viele Zonen auf einmal importieren

Laden Sie auf derselben Seite ein Archiv (zip, tar, tar.gz, tar.bz2, tar.xz) mit
beliebig vielen Zonendateien hoch.

![Archiv prüfen](../images/de/import-batch.png)

Jede Zone hat eine eigene Zeile mit der Zahl der Änderungen. Entfernen Sie den Haken
bei Zonen, die Sie nicht wollen, und wählen Sie **Auswahl speichern**, dann
**Ausgewählte Zonen importieren**. Das läuft im Hintergrund; Sie können die Seite
verlassen.

Nicht lesbare Dateien stehen mit Begründung unter *Übersprungene Dateien*. Die
anderen sind davon nicht betroffen.

Ein Archiv darf insgesamt 200.000 Records enthalten. Sind es mehr, wird es als Ganzes
abgelehnt; teilen Sie es auf mehrere auf.

## Was nicht übernommen wird

- Der **SOA-Record** einer vorhandenen Zone bleibt, damit die Secondaries weiter
  folgen.
- **DNSSEC**-Signaturen und -Schlüssel werden nicht importiert. Signieren Sie die
  Zone hier neu, siehe [Kapitel 10](10-dnssec.md).

## Eine Zone von einem anderen Anbieter umziehen

1. Exportieren Sie die Zone dort oder lassen Sie sich die Zonendatei schicken.
2. Ist die Zone signiert, lassen Sie den DS-Record beim Registrar entfernen und
   warten Sie, bis er überall abgelaufen ist. Sonst fällt die Domain beim Umzug aus.
3. Importieren Sie die Datei hier. Neue Zonen können nur Administratoren anlegen.
4. Prüfen Sie die **NS-Records**: Dort müssen Ihre Nameserver stehen, nicht die
   alten.
5. Prüfen Sie unter **Secondaries**, ob alle öffentlichen Nameserver antworten.
6. Vergleichen Sie mit `dig` einige Antworten des alten und des neuen Nameservers.
7. Erst jetzt lassen Sie den Registrar die Nameserver umstellen.
8. Lassen Sie die Zone beim alten Anbieter noch einige Tage bestehen.

## Exportieren

**Export** in einer Zone lädt sie als Zonendatei herunter. Kommentare, deaktivierte
Records und DNSSEC-Schlüssel gehören nicht dazu. Ein Export ersetzt keine
[Sicherung](15-operation.md#sicherung).

## Eine gelöschte Zone zurückholen

Der letzte Inhalt einer gelöschten Zone bleibt im Audit-Log erhalten.

1. Schreiben Sie ihn auf dem Host in eine Datei. Achten Sie auf den Punkt nach dem
   Zonennamen:

   ```bash
   docker compose exec -T web python manage.py shell -v 0 -c "
   from apps.core.models import AuditEntry
   print(AuditEntry.objects.filter(zone='example.com.', action='delete').latest('at').before['zonefile'])" > example.com.zone
   ```

2. Importieren Sie diese Datei wie oben beschrieben.
3. Vergeben Sie Zugriff und Einstellungen neu, und signieren Sie die Zone neu, falls
   sie signiert war.

Enthielt die Zone LUA- oder Split-Records, legen Sie sie zuerst leer an und setzen
**LUA-Records erlauben**; importieren Sie dann mit **Ersetzen**.
