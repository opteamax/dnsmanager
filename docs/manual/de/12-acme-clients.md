# 12. acme.sh und certbot für andere Hosts

Auch Ihre Web- und Mailserver brauchen Zertifikate. Mit der **DNS-Prüfung** müssen
sie nicht aus dem Internet erreichbar sein, und Wildcard-Zertifikate sind möglich.
Das Programm auf dem Server legt dafür einen TXT-Record `_acme-challenge` an, wartet
die Prüfung ab und entfernt ihn wieder.

Dieses Kapitel zeigt die Einrichtung mit acme.sh und certbot. Für das Zertifikat von
dnsmanager selbst brauchen Sie beides nicht, siehe [Kapitel 11](11-certificates.md).

## Wo liegt die Zone?

Die Plugins wurden für den DNS-Dienst von Opteamax geschrieben. dnsmanager
beantwortet dieselben Aufrufe, deshalb funktionieren sie auch mit Zonen in Ihrer
eigenen Installation. Nur Adresse und Token unterscheiden sich:

| Die Zone liegt | Adresse der API | Token |
| --- | --- | --- |
| **im eigenen dnsmanager** | `https://dnsmanager.example.com/api/v2` | beginnt mit `dnsm_` |
| **bei Opteamax** | keine Angabe nötig, sie ist voreingestellt | beginnt mit `oxt_` |

| Programm | Plugin | Herkunft |
| --- | --- | --- |
| acme.sh | `dns_opteamax` | in acme.sh enthalten |
| certbot | `certbot-dns-opteamax`, **ab Version 3.0.0** | [GitHub](https://github.com/plieven/certbot-dns-opteamax) |

## dnsmanager vorbereiten

Überspringen Sie diesen Teil, wenn die Zone bei Opteamax liegt. Dort erstellen Sie das
Token im Kundenbereich unter **API-Tokens** und erlauben ihm den Bereich *DNS*.

### 1. Ein Konto nur für diesen Zweck

So richtet ein gestohlenes Token möglichst wenig Schaden an.

1. Wählen Sie als Administrator *Verwaltung → Benutzer → Neuer Benutzer*, zum Beispiel
   `acme`. Kein DNS-Administrator.
2. Geben Sie diesem Benutzer in den Einstellungen der Zone unter **Zugriff** die Stufe
   **Records bearbeiten**. Nur in Zonen, die es brauchen.

Dieses Konto kann alle Records der Zone ändern. Ist das zu viel, legen Sie eine eigene
Zone `_acme-challenge.www.example.com` an, geben dem Konto nur darauf Zugriff und
delegieren sie mit NS-Records in `example.com`. **Das geht nur mit acme.sh**; das
Plugin für certbot findet eine solche Zone nicht.

### 2. Ein Token

1. Melden Sie sich **als dieser Benutzer** an, öffnen Sie oben rechts Ihr Konto und
   wählen Sie **Tokens verwalten**.
2. Geben Sie einen Namen ein, zum Beispiel den Hostnamen des Servers. Lassen Sie **Nur
   lesen** aus.
3. Wählen Sie **Token erstellen** und kopieren Sie den Wert. Er wird nur dieses eine Mal
   angezeigt.

![API-Tokens](../images/de/tokens.png)

### 3. Zonen mit Vier-Augen-Freigabe

Ein Programm kann nicht warten, bis ein Mensch seinen Record freigibt. Ein Administrator
kann die Challenges deshalb ausnehmen:

*Zone → Einstellungen →* **ACME-Challenges von der Freigabe ausnehmen** setzen, dann
**Speichern**.

![Zoneneinstellungen](../images/de/zone-settings.png)

Sofort geschrieben werden dann nur TXT-Records, deren Name mit `_acme-challenge`
beginnt. Jede andere Änderung braucht weiterhin eine Freigabe.

> **Was Sie damit aufgeben:** Wer in dieser Zone Records bearbeiten darf, kann dann ohne
> zweite Person Zertifikate für ihre Namen erhalten. Prüfen Sie vorher, wer Zugriff hat.

Ohne die Ausnahme werden die Plugins sofort mit einer entsprechenden Meldung abgelehnt.

### 4. Die öffentlichen Nameserver müssen funktionieren

Die Zertifizierungsstelle fragt die Secondaries, nicht dnsmanager. Prüfen Sie sie in der
Zone unter **Secondaries**.

## acme.sh

Führen Sie alles als `root` auf dem Server aus, der das Zertifikat braucht.

1. Installieren Sie acme.sh, falls noch nicht geschehen, und öffnen Sie danach ein neues
   Terminal:

   ```bash
   curl https://get.acme.sh | sh -s email=hostmaster@example.com
   ```

2. Fordern Sie das Zertifikat an:

   ```bash
   # Nur für den eigenen dnsmanager; bei Zonen bei Opteamax diese Zeile weglassen
   export OPTEAMAX_Api="https://dnsmanager.example.com/api/v2"

   export OPTEAMAX_Token="dnsm_…"
   acme.sh --issue --server letsencrypt --dns dns_opteamax \
       -d example.com -d '*.example.com'
   ```

acme.sh merkt sich Adresse und Token für Erneuerungen. Vor der Prüfung fragt es
öffentliche DNS-Server, ob der Record sichtbar ist. Erreicht der Server diese nicht,
ergänzen Sie stattdessen `--dnssleep 60` für eine feste Wartezeit.

3. Legen Sie fest, wohin die Dateien kommen und was danach geschieht. Das Verzeichnis
   muss vorhanden sein:

   ```bash
   acme.sh --install-cert -d example.com \
       --key-file       /etc/nginx/tls/example.com.key \
       --fullchain-file /etc/nginx/tls/example.com.pem \
       --reloadcmd      "systemctl reload nginx"
   ```

Die Erneuerung ist damit eingerichtet: acme.sh legt bei der Installation einen täglichen
Auftrag an.

Dokumentation des Plugins:
[acme.sh-Wiki](https://github.com/acmesh-official/acme.sh/wiki/dnsapi2#dns_opteamax).

## certbot

1. Installieren Sie certbot und das Plugin in einer eigenen Umgebung. Ein certbot aus den
   Paketen Ihrer Distribution sieht mit pip installierte Plugins nicht. `git` muss
   installiert sein.

   ```bash
   python3 -m venv /opt/certbot
   /opt/certbot/bin/pip install certbot dnspython \
       git+https://github.com/plieven/certbot-dns-opteamax.git
   /opt/certbot/bin/pip show certbot-dns-opteamax | grep Version
   ```

   Die letzte Zeile muss **3.0.0 oder neuer** zeigen. Ältere Versionen kennen weder Tokens
   noch eine andere Adresse.

   Mit `dnspython` prüft das Plugin, ob der Record auf allen Nameservern sichtbar ist.
   Ohne wartet es immer drei Minuten.

2. Legen Sie `/etc/letsencrypt/opteamax.ini` an:

   ```ini
   dns_opteamax_token = dnsm_…
   # Nur für den eigenen dnsmanager; bei Zonen bei Opteamax diese Zeile weglassen
   dns_opteamax_api_url = https://dnsmanager.example.com/api/v2
   ```

   Niemand sonst darf sie lesen:

   ```bash
   chmod 600 /etc/letsencrypt/opteamax.ini
   ```

3. Fordern Sie das Zertifikat an:

   ```bash
   /opt/certbot/bin/certbot certonly \
       --authenticator dns-opteamax \
       --dns-opteamax-credentials /etc/letsencrypt/opteamax.ini \
       -d example.com -d '*.example.com'
   ```

   Die Dateien liegen danach in `/etc/letsencrypt/live/example.com/`.

4. Eine Installation mit pip hat keine automatische Erneuerung. Richten Sie sie in
   `/etc/cron.d/certbot` ein:

   ```
   17 3 * * * root /opt/certbot/bin/certbot renew -q --deploy-hook "systemctl reload nginx"
   ```

   Testen Sie sie mit `/opt/certbot/bin/certbot renew --dry-run`.

Das Plugin gibt seinen Records eine Lebensdauer von einer Stunde. Wird ein Lauf
unterbrochen, entfernt dnsmanager sie von selbst.

### Umstieg von Version 2

Version 2 arbeitete mit Benutzername und Passwort. Version 3 nimmt beides nicht mehr an.
Aktualisieren Sie das Plugin mit `pip install --upgrade`, ersetzen Sie die beiden Zeilen in
der INI-Datei durch `dns_opteamax_token` und ergänzen Sie für den eigenen dnsmanager
`dns_opteamax_api_url`.

## Wenn dnsmanager ein Zertifikat einer internen Zertifizierungsstelle hat

Beide Programme lehnen eine Adresse ab, deren Zertifikat sie nicht vertrauen:

- acme.sh: Ergänzen Sie `--ca-bundle /pfad/zu/ca-bundle.pem`.
- certbot: Stellen Sie dem Befehl `SSL_CERT_FILE=/pfad/zu/ca-bundle.pem` voran, auch im
  Cron-Auftrag.

Die Datei muss auch die öffentlichen Zertifizierungsstellen enthalten.

## Fehlersuche

Versuchen Sie es zuerst mit der Testumgebung; die Produktivumgebung sperrt Sie nach
mehreren Fehlschlägen für eine Weile. Bei acme.sh ist das `--server letsencrypt_test`, bei
certbot `--dry-run`.

| Meldung | Ursache |
| --- | --- |
| `Could not find a zone for …` (acme.sh), `Could not find Opteamax domain id …` (certbot) | Das Konto hat keinen Zugriff auf die Zone, die Zone liegt anderswo, oder die Adresse fehlt |
| `Changes to … need approval` | Die Zone verlangt eine Freigabe, und Challenges sind nicht ausgenommen, siehe [oben](#3-zonen-mit-vier-augen-freigabe) |
| `Unauthorized`, `HTTP 401` | Token falsch, abgelaufen, widerrufen oder nur zum Lesen |
| `HTTP 403` | Das Konto darf die Zone ansehen, aber keine Records bearbeiten |
| `Missing properties … dns_opteamax_username` (certbot) | Das Plugin ist älter als 3.0.0 |
| `CERTIFICATE_VERIFY_FAILED`, `curl … error code: 60` | Dem Zertifikat von dnsmanager wird nicht vertraut, siehe oben |
| Die Zertifizierungsstelle findet keinen oder einen alten TXT-Record | Die Secondaries hängen hinterher, siehe [Kapitel 15](15-operation.md#ein-secondary-hat-alte-daten) |

Jeder Record, den diese Programme schreiben oder entfernen, steht unter dem Namen des
Kontos im [Audit-Log](08-approvals-audit.md#audit-log).
