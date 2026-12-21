# 4. Records

## Einen Record hinzufügen

1. Öffnen Sie die Zone und wählen Sie **Record hinzufügen**.
2. Wählen Sie den **Record-Typ**. Das Formular passt sich an, und der Kasten rechts
   erklärt den Typ und zeigt ein Beispiel.
3. Füllen Sie die Felder aus und wählen Sie **Record hinzufügen**.

![Einen MX-Record hinzufügen](../images/de/record-new.png)

| Feld | Was Sie eintragen |
| --- | --- |
| **Name** | Der Teil vor dem Zonennamen: `www` für `www.example.com`. Leer oder `@` für die Zone selbst |
| Felder des Typs | Zum Beispiel Präferenz und Mailserver bei MX. Das Fragezeichen an einem Feld erklärt mehr |
| **TTL** | Wie lange andere sich die Antwort merken dürfen. 3600 (eine Stunde) passt meistens |
| **Kommentar** | Eine Notiz für Ihre Kollegen, gemeinsam für alle Records mit demselben Namen und Typ. Wird nicht im DNS veröffentlicht |
| **Gültig ab**, **Gültig bis**, **Lebensdauer** | Nur für [zeitlich begrenzte Records](#zeitlich-begrenzte-records) |

Der Record gilt sofort, außer die Zone verlangt eine
[Freigabe](08-approvals-audit.md).

## Die häufigsten Typen

| Ziel | Typ | Beispiel |
| --- | --- | --- |
| Name → IPv4-Adresse | A | `www` → `192.0.2.10` |
| Name → IPv6-Adresse | AAAA | `www` → `2001:db8::10` |
| Name → anderer Name | CNAME | `shop` → `shops.example.net` |
| E-Mail empfangen | MX | `@` → `10 mail.example.com` |
| SPF, DKIM, Bestätigungen | TXT | `@` → `v=spf1 mx -all` |
| Wer Zertifikate ausstellen darf | CAA | `@` → `0 issue "letsencrypt.org"` |
| Ort eines Dienstes | SRV | `_sip._tcp` → `10 60 5060 sip.example.com` |

Was der Editor für Sie erledigt:

- Hostnamen bekommen den Punkt am Ende von selbst.
- TXT-Werte werden richtig in Anführungszeichen gesetzt und aufgeteilt. Fügen Sie
  einen DKIM-Schlüssel einfach ein, wie er ist.
- Ungültige Werte werden mit Begründung abgelehnt, bevor etwas geschrieben wird.
- Ein CNAME kann seinen Namen nicht mit anderen Records teilen. Die Meldung nennt
  den Record, der im Weg ist.

> **Die Domain selbst kann kein CNAME sein**, denn sie hat immer SOA- und
> NS-Records. Verwenden Sie dort A- und AAAA-Records. Der dafür gedachte Typ ALIAS
> braucht auf jedem antwortenden Nameserver einen eingerichteten Resolver
> (`expand-alias` in PowerDNS). Diese Installation richtet das nicht ein; ohne es
> kommt einfach keine Antwort.

## Ändern und löschen

**Bearbeiten** und **Löschen** stehen am Ende jeder Zeile. Hat ein Name mehrere
Records desselben Typs, ändert sich nur der gewählte. Sie teilen sich aber eine TTL:
Wer sie bei einem ändert, ändert sie bei allen.

Andere DNS-Server behalten die alte Antwort, bis deren TTL abgelaufen ist. **Senken
Sie vor einem geplanten Umzug die TTL**, etwa auf 300, und zwar mindestens so lange
vorher, wie die alte TTL dauert. Oder überlassen Sie das dnsmanager, wie im nächsten
Abschnitt beschrieben.

## Zeitlich begrenzte Records

Ein Record kann später beginnen, von selbst enden oder beides. Beispiele: eine
Kampagnenseite, ein Testserver auf Zeit, ein Umzug am Samstag um 22:00 Uhr.

| Feld | Bedeutung |
| --- | --- |
| **Gültig ab** | Der Record wird zu diesem Zeitpunkt geschrieben. Leer: sofort |
| **Gültig bis** | Der Record wird zu diesem Zeitpunkt entfernt. Leer: bleibt dauerhaft |
| **oder Lebensdauer** | Anstelle eines Endes: `10` (Minuten), `90s`, `2h`, `7d` |

Es gilt die Zeitzone des Servers. Die kürzeste Dauer ist eine Minute.

Ein ablaufender Record trägt in der Zone ein Kennzeichen mit seinem Ende. Die Liste
**Geplante Records** darunter zeigt alles, was ansteht; **Verlauf anzeigen** ergänzt
Vergangenes, mit dem Grund, falls etwas fehlgeschlagen ist. Ein Administrator kann diese
Ereignisse auch per E-Mail oder Chat [melden lassen](13-administration.md#benachrichtigungen).

### Ein Ende nachträglich setzen oder entfernen

Wählen Sie beim Record **Zeitplan**.

![Zeitplan eines Records](../images/de/record-schedule.png)

**Ablauf setzen** gibt ihm ein Ende. **Ablauf entfernen** macht ihn wieder dauerhaft.
Die TTL wird vorher von selbst gesenkt, damit der Record auch bei anderen Servern
pünktlich verschwindet. Solange zeigt die Liste Ihre TTL und in Klammern
die gerade verwendete. Danach gilt wieder Ihre.

### Einen Record zu einem Zeitpunkt ersetzen

Das ist der richtige Weg für Umzüge. Alter und neuer Record wechseln in einem
einzigen Schritt, es entsteht keine Lücke.

1. Wählen Sie beim alten Record **Zeitplan**.
2. Tragen Sie unter **Zu einem Zeitpunkt ersetzen** Typ, neuen Inhalt und Zeitpunkt
   ein. Der Typ darf abweichen; aus einem CNAME kann ein A-Record werden.
3. Wählen Sie **Ersatz planen**.

**Zum Absagen** wählen Sie in der Liste der geplanten Records **Zurückziehen**. Ein
Umzug besteht aus zwei Einträgen, dem Ende des alten und dem Beginn des neuen
Records. Ziehen Sie beide zurück. Sonst endet der alte Record ohne Nachfolger. Um
einen Umzug zu berichtigen, ziehen Sie den neuen Record zurück und planen Sie die
Ersetzung noch einmal.

Kann der neue Record dann nicht geschrieben werden, bleibt der alte bestehen, längstens
bis zur nächsten Änderung, die Sie dafür geplant haben. Ist der
Nameserver nicht erreichbar, wird der Wechsel nachgeholt, sobald er wieder da ist.

Mehr dazu, auch was abgelehnt wird: [records.md](../../records.md#scheduled-records).

## Records, die Sie nicht bearbeiten können

- **SOA-, NS-** und DNSSEC-Records brauchen die Stufe *Zone verwalten*.
- Records mit dem Kennzeichen **verwaltet** pflegt PowerDNS.
- **LUA-Records** brauchen einen Administrator und die Zoneneinstellung *LUA-Records
  erlauben*.
- Den SOA-Record und den letzten NS-Record einer Zone können Sie ändern, aber nicht
  löschen.
