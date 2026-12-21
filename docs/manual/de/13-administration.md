# 13. Verwaltung

Für alles hier brauchen Sie einen DNS-Administrator. Öffnen Sie **Verwaltung**.

![Verwaltung](../images/de/admin.png)

## Benutzer

![Benutzer](../images/de/users.png)

**Neuer Benutzer** legt ein lokales Konto an. Bei einem vorhandenen wählen Sie **Bearbeiten**.

![Einen Benutzer bearbeiten](../images/de/user-edit.png)

| Feld | Bedeutung |
| --- | --- |
| **Aktiv** | Ausschalten, um jemanden auszusperren. Besser als löschen, weil der Verlauf die Namen behält |
| **DNS-Administrator** | Darf alles in allen Zonen und verwaltet diese Installation. Vergeben Sie das sparsam |
| **Sprache** | Feste Sprache oder *Wie im Browser* |
| **Passwort** | Leer lassen, um das bisherige zu behalten |

Ein neuer Benutzer sieht noch keine Zonen. Nehmen Sie ihn in eine Gruppe auf oder geben Sie ihm
direkt Zugriff auf eine Zone.

### Zweiten Faktor zurücksetzen

Hat jemand sein Gerät verloren, führen Sie auf dem Host aus:

```bash
docker compose exec web python manage.py reset_second_factor alice
```

Vergewissern Sie sich, dass die Bitte wirklich von dieser Person kommt. Danach kann sie sich mit
dem Passwort anmelden und ein neues Gerät einrichten.

## Gruppen

Weisen Sie Zonen lieber Gruppen zu als einzelnen Personen. Kommt oder geht jemand, ändern Sie
dann nur die Mitgliedschaft.

![Eine Gruppe bearbeiten](../images/de/group-edit.png)

1. Legen Sie mit **Neue Gruppe** eine Gruppe an.
2. Fügen Sie Personen hinzu: Benutzer öffnen, Gruppe wählen, **Zu Gruppe hinzufügen**.
3. Geben Sie der Gruppe Zugriff: in den [Einstellungen der Zone](03-zones.md#zoneneinstellungen).

Eine bewährte Aufteilung:

| Gruppe | Stufe |
| --- | --- |
| Webteam | *Records bearbeiten* für die Zonen der Websites |
| Prüfer | *Freigeben* für Zonen mit Vier-Augen-Freigabe |
| DNS-Team | *Zone verwalten* für alle Zonen |

## Anmeldung mit Single Sign-on

Neben lokalen Konten ist die Anmeldung über OpenID Connect (etwa Microsoft Entra ID oder
Keycloak), LDAP/Active Directory und SAML möglich. Eingerichtet wird sie in der `.env`:

```
AUTH_PROVIDERS=oidc,local
```

Ein Beispiel für Entra ID:

```
OIDC_DISPLAY_NAME=Mit Microsoft anmelden
OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
OIDC_CLIENT_ID=…
OIDC_CLIENT_SECRET=…
OIDC_REQUIRED_GROUP=<Objekt-ID der Gruppe, die sich anmelden darf>
OIDC_GROUP_MAP=<Objekt-ID>:Webteam;<Objekt-ID>:DNS-Team
```

Tragen Sie beim Anbieter `https://dnsmanager.example.com/login/oidc/callback/` als
Umleitungs-URI ein und führen Sie dann `docker compose up -d` aus.

`OIDC_GROUP_MAP` nimmt Personen bei jeder Anmeldung in dnsmanager-Gruppen auf. Was diese Gruppen
dürfen, legen Sie weiterhin hier fest.

Lassen Sie `local` in der Liste und behalten Sie einen lokalen Administrator mit starkem Passwort
und zweitem Faktor, für den Tag, an dem der Anbieter ausfällt.

Alle Einstellungen und eine Schritt-für-Schritt-Anleitung für Entra ID:
[authentication.md](../../authentication.md).

## Zweiten Faktor vorschreiben

`LOCAL_TOTP_POLICY=required` in der `.env` verlangt von allen lokalen Konten einen zweiten Faktor.
Programme, die sich mit einem Passwort anmelden, funktionieren dann nicht mehr; stellen Sie sie
vorher auf API-Tokens um.

## Darstellung

Unter **Darstellung** passen Sie Namen, Logos, Farben und Schrift an Ihre Organisation an.
**Speichern und aktivieren** gilt sofort für alle.

![Darstellung](../images/de/appearance.png)

Mehrere Designs können gespeichert sein, eines ist aktiv. Sie lassen sich auch als Dateien
sichern, siehe [theming.md](../../theming.md).

## Benachrichtigungen

Unter **Benachrichtigungen** legen Sie fest, wer wovon erfährt. Jeder Kanal sendet an ein Ziel:
E-Mail-Adressen, einen Matrix-Raum, einen Teams-Kanal oder einen Webhook. Solange es keinen Kanal gibt, wird
niemand benachrichtigt.

![Benachrichtigungskanäle](../images/de/notifications.png)

Wählen Sie **Neu: E-Mail**, **Neu: Matrix**, **Neu: Microsoft Teams** oder **Neu: Allgemeiner Webhook**, füllen Sie das Formular
aus und speichern Sie. Wählen Sie danach **Test senden**. Stimmt etwas nicht, zeigt die Seite den
Fehler.

![Ein neuer E-Mail-Kanal](../images/de/notification-email.png)

| Feld | Bedeutung |
| --- | --- |
| **Melden, wenn** | Die Ereignisse, die dieser Kanal meldet. Vorausgewählt ist, was jemand bearbeiten muss |
| **Nur Zonen dieser Gruppe** | Für den Kanal eines Teams: meldet nur Zonen, die dieser Gruppe zugewiesen sind, und keine Zertifikate |
| **Sprache der Nachrichten** | Englisch oder Deutsch, für alle im Kanal |
| **Aktiv** | Entfernen Sie den Haken, um den Kanal anzuhalten. Was in der Zwischenzeit geschieht, wird nicht nachgeholt |

Die Nachrichten nennen die Zone, die Änderung und die Personen und verlinken die Seite in
dnsmanager. **Sie verlassen dnsmanager**: Wer den Raum oder Kanal lesen kann, sieht Namen und Inhalte
von Records, auch ohne Zugriff auf die Zone.

### E-Mail

Geben Sie dnsmanager in der `.env` Ihren Mailserver an und führen Sie dann `docker compose up -d` aus:

```
EMAIL_HOST=mail.example.com
EMAIL_PORT=587
EMAIL_HOST_USER=dnsmanager
EMAIL_HOST_PASSWORD=…
EMAIL_FROM=dnsmanager@example.com
```

So wird STARTTLS verwendet. Für Port 465 setzen Sie zusätzlich `EMAIL_USE_SSL=true`, für einen Server
ohne Verschlüsselung `EMAIL_USE_TLS=false`.

**Empfänger** bekommen jede Nachricht. **Auch die Beteiligten** ergänzt je nach Ereignis, wer die
wartende Änderung freigeben darf, sie beantragt oder den Record geplant hat. Die Adresse kommt aus dem
jeweiligen Konto. Können in einer Zone nur Administratoren freigeben, werden diese gefragt.

### Matrix

1. Legen Sie auf Ihrem Homeserver ein Konto für dnsmanager an und laden Sie es in den Raum ein. Nehmen
   Sie die Einladung mit diesem Konto an.
2. Holen Sie ein Zugriffstoken dafür:

   ```bash
   curl -s https://matrix.example.com/_matrix/client/v3/login -d '{
     "type": "m.login.password", "password": "…",
     "identifier": {"type": "m.id.user", "user": "dnsmanager"},
     "initial_device_display_name": "dnsmanager"}'
   ```

   Die Antwort enthält `access_token`. Es gilt, bis diese Sitzung abgemeldet wird.
3. Tragen Sie Homeserver, Token und Raum-ID ein. In Element steht die ID in den
   Raumeinstellungen unter **Erweitert**. Sie beginnt mit `!`.

Die Nachrichten sind nicht verschlüsselt, auch nicht in einem verschlüsselten Raum.

![Ein neuer Matrix-Kanal](../images/de/notification-matrix.png)

### Microsoft Teams

1. Öffnen Sie in Teams das Menü des Kanals und wählen Sie **Workflows**.
2. Wählen Sie die Vorlage, die bei einer Webhook-Anforderung in einen Kanal postet, und schließen Sie
   den Assistenten ab.
3. Kopieren Sie die am Ende angezeigte URL in das Feld **Webhook-URL**.

Behandeln Sie die URL wie ein Passwort: Wer sie hat, kann in den Kanal posten. Der Workflow gehört der
Person, die ihn angelegt hat; tragen Sie deshalb einen zweiten Besitzer ein. Die alten Connectors
(„Eingehender Webhook“) hat Microsoft abgeschaltet.

![Ein neuer Teams-Kanal](../images/de/notification-teams.png)

### Allgemeiner Webhook

Ein Webhook übergibt die Nachrichten an Ihre eigenen Systeme, etwa eine
Automatisierungsplattform, ein Ticketsystem oder ein Skript.

1. Tragen Sie die **URL** ein, die die Nachrichten empfangen soll. dnsmanager schickt einen
   `POST` mit JSON dorthin. Die URL wird verschlüsselt gespeichert, weil sie oft ein Token
   enthält.
2. Optional: Tragen Sie einen **Signaturschlüssel** ein, den auch Ihr Empfänger kennt.
   dnsmanager signiert dann jede Anfrage, und der Empfänger kann echte von gefälschten
   Nachrichten unterscheiden. Ein Schlüssel der Form `whsec_…` funktioniert mit den
   Bibliotheken von [Standard Webhooks](https://www.standardwebhooks.com/). Um später
   nicht mehr zu signieren, haken Sie **Ab jetzt unsigniert senden** an.
3. Speichern Sie und wählen Sie **Test senden**. Ihr Empfänger erhält eine Nachricht vom
   Typ `test`.

Das Format der Nachricht und die Prüfung der Signatur beschreibt
[docs/notifications.md](../../notifications.md#webhooks) (auf Englisch). Verwenden Sie
`https://`, sobald der Empfänger außerhalb Ihres eigenen Netzes steht.

![Ein neuer Webhook-Kanal](../images/de/notification-webhook.png)

### Wenn eine Nachricht nicht ankommt

**Letzte Nachrichten** zeigt die jüngsten mit Zustand und Fehler. Ist ein Server nicht erreichbar,
warten alle Nachrichten des Kanals, und dnsmanager versucht es etwa einen Tag lang erneut. Speichern
Sie den Kanal oder gelingt ein Test, endet das Warten. Falsche Zugangsdaten oder ein unbekannter Raum
werden nicht erneut versucht; korrigieren Sie den Kanal und senden Sie einen Test. Wen Sie inzwischen
entfernt haben, der bekommt eine wartende Nachricht nicht mehr. Die Liste reicht 30 Tage zurück.

## IPAM-Synchronisation

dnsmanager kann die Namen von IP-Adressen in NetBox und im Reverse DNS gleich halten. In der
`.env`:

```
NETBOX_ENABLED=true
NETBOX_URL=https://netbox.example.com
NETBOX_TOKEN=…
```

Das Token braucht das Recht, IP-Adressen anzusehen und zu ändern. Setzen Sie nach `docker compose
up -d` in den Einstellungen der betreffenden Reverse-Zonen **Mit dem IPAM synchronisieren**.

![IPAM-Synchronisation](../images/de/ipam.png)

Die Seite zeigt, was abgeglichen wurde, und mögliche Konflikte. Wurde ein Name auf beiden Seiten
geändert, gewinnt die neuere Änderung; der Konflikt bleibt gelistet, bis Sie ihn als gesehen
markieren. Adressen, die es in NetBox nicht gibt, werden dort nicht angelegt.

Mehr: [ipam.md](../../ipam.md).
