# 3. Zonen

## Die Zonenliste

![Zonenliste](../images/de/zones.png)

Suchen Sie nach dem Namen oder beschränken Sie die Liste auf Vorwärts- oder
Reverse-Zonen. Die Kennzeichen bedeuten:

| Kennzeichen | Bedeutung |
| --- | --- |
| **signiert** / **nicht signiert** | Ob die Zone mit [DNSSEC](10-dnssec.md) signiert ist |
| **Vier Augen** | Änderungen brauchen eine [Freigabe](08-approvals-audit.md) |
| **LUA** | Die Zone darf LUA-Records enthalten; [Split-Horizon](06-split-horizon.md) braucht sie |

## Eine Zone anlegen

Nur DNS-Administratoren können Zonen anlegen und löschen.

1. Wählen Sie **Neue Zone**.
2. Geben Sie den Namen ein: `example.com`, oder für Reverse DNS
   `2.0.192.in-addr.arpa`.
3. Wählen Sie das [Nameserver-Set](09-nameservers.md). Es bestimmt die NS-Records
   und welche Server eine Kopie bekommen. Das Standard-Set ist vorausgewählt.
4. Tragen Sie bei Bedarf eine Beschreibung ein und setzen Sie **Vier-Augen-Freigabe
   verlangen**.
5. Wählen Sie **Zone anlegen**.

![Neue Zone](../images/de/zone-new.png)

Lassen Sie **Nameserver (abweichend)** leer, außer die Zone folgt keinem Set.

Danach bleiben zwei Dinge zu tun:

- Prüfen Sie unter **Secondaries**, ob die öffentlichen Nameserver für die Zone
  antworten.
- Lassen Sie den Registrar der Domain diese Nameserver eintragen. Vorher sucht
  niemand die Zone dort.

Eine Zone, die PowerDNS schon hat, wird mit unveränderten Records übernommen.

## In einer Zone

![Eine Zone mit ihren Records](../images/de/zone.png)

| Schaltfläche | Wirkung |
| --- | --- |
| **Secondaries** | Zeigt, ob die öffentlichen Nameserver auf dem aktuellen Stand sind |
| **Export** | Lädt die Zone als Datei herunter |
| **Split-Horizon** | Unterschiedliche Antworten je nach Netz |
| **DNSSEC** | Signatur und Schlüssel |
| **NOTIFY senden** | Fordert die Secondaries auf, die Zone jetzt zu holen. Geschieht sonst von selbst |
| **Einstellungen** | Zugriff, Nameserver, Freigabe; siehe unten |
| **Record hinzufügen** | Öffnet den [Record-Editor](04-records.md) |

Sie sehen nur die Schaltflächen, die Ihre Zugriffsstufe erlaubt.

## Zoneneinstellungen

![Zoneneinstellungen](../images/de/zone-settings.png)

Die Seite setzt die Stufe *Zone verwalten* voraus.

**Richtlinie**

| Einstellung | Wirkung |
| --- | --- |
| **Beschreibung** | Erscheint in der Zonenliste |
| **Nameserver-Set** | Wählen Sie ein anderes, gelten dessen Übertragungsrechte und Benachrichtigungen sofort. Die NS-Records bleiben, außer Sie setzen auch **Auch die NS-Records am Apex neu schreiben** |
| **Vier-Augen-Freigabe** | Eine zweite Person gibt jede Änderung frei. Einschalten dürfen es Zonenverwalter, ausschalten nur Administratoren |
| **ACME-Challenges von der Freigabe ausnehmen** | Nur für Administratoren. Damit funktionieren [acme.sh und certbot](12-acme-clients.md#3-zonen-mit-vier-augen-freigabe) auch in einer Zone mit Freigabe |
| **Mit dem IPAM synchronisieren** | Für Reverse-Zonen: hält PTR-Records und NetBox gleich |
| **LUA-Records erlauben** | Nur für Administratoren. Nötig für Split-Horizon |

> Schreiben Sie die NS-Records erst neu, wenn der Registrar die neuen Nameserver hat
> oder gleich einträgt. Passt beides nicht zusammen, kann die Zone unerreichbar
> werden.

**Zugriff** gibt einer Gruppe oder Person eine Stufe für diese Zone:

| Stufe | Erlaubt |
| --- | --- |
| **Lesen** | Die Zone und ihre Records ansehen |
| **Records bearbeiten** | Zusätzlich Records hinzufügen, ändern und löschen, außer SOA-, NS- und DNSSEC-Records |
| **Freigeben** | Ansehen und Änderungen anderer freigeben. Bearbeiten gehört nicht dazu |
| **Zone verwalten** | Alles in dieser Zone, auch ihre Einstellungen |

Wählen Sie Gruppe oder Benutzer und die Stufe, dann **Zugriff erteilen**. Treffen
auf eine Person mehrere Stufen zu, gelten alle: Wer bearbeiten *und* freigeben soll,
bekommt beide.

**Zonenübertragung und Benachrichtigung** nennt, wer benachrichtigt wird und wer die
Zone kopieren darf. Die Werte stammen aus dem Nameserver-Set. Ändern Sie sie nur für
eine Ausnahme.

## Eine Zone löschen

*Einstellungen → Gefahrenbereich → Zone löschen.* Nur für Administratoren.

Die Zone verschwindet von diesem Server und von Secondaries, die über ihre API
verwaltet werden. Von anderen Secondaries muss sie jemand von Hand entfernen; die
Meldungen nach dem Löschen nennen sie, auch wenn das Entfernen irgendwo fehlschlug.

Der letzte Inhalt bleibt im Audit-Log und lässt sich
[wieder importieren](07-import-export.md#eine-gelöschte-zone-zurückholen). Lässt er
sich nicht sichern, weil PowerDNS nicht antwortet, wird die Zone nicht gelöscht.
