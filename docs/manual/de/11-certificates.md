# 11. Zertifikate für dnsmanager

In diesem Kapitel geht es um HTTPS für Oberfläche und API dieser Installation. Zertifikate für
*andere* Server behandelt [Kapitel 12](12-acme-clients.md).

*Verwaltung → Zertifikate* zeigt die Zertifikate und ihre Restlaufzeit.

![Zertifikate](../images/de/certificates.png)

## Welcher Weg passt?

| Lage | Verfahren |
| --- | --- |
| Der Host ist aus dem Internet auf Port 80 erreichbar | **Automatisch (ACME)** mit HTTP-Prüfung |
| Ist er nicht, aber die Zone seines Namens wird in diesem dnsmanager verwaltet | **Automatisch (ACME)** mit DNS-Prüfung |
| Ist er nicht, und die Zone liegt bei einem anderen Anbieter | **Automatisch über acme.sh** |
| Ihr Unternehmen hat eine eigene Zertifizierungsstelle | **Schlüssel und CSR hier** |
| Sie haben bereits Zertifikat und Schlüssel | **Schlüssel und Zertifikat hochgeladen** |

## Automatisch mit Let's Encrypt

### 1. Ein Konto bei der Zertifizierungsstelle anlegen

Das ist nur einmal nötig.

1. Wählen Sie **Konto hinzufügen**.
2. Geben Sie einen beliebigen Namen und Ihre **Mailadresse** ein.
3. Wählen Sie die Zertifizierungsstelle. Nehmen Sie für den ersten Versuch *Let's Encrypt —
   Staging (zum Testen)*: Browser vertrauen diesen Zertifikaten nicht, dafür werden Sie nach
   Fehlversuchen nicht gesperrt.
4. Akzeptieren Sie die Nutzungsbedingungen und wählen Sie **Speichern und registrieren**.

![Neues Konto](../images/de/acme-account.png)

Klappt alles, stellen Sie dasselbe Konto auf *Let's Encrypt* um und fordern das Zertifikat
erneut an.

### 2. Das Zertifikat anlegen

![Neues Zertifikat](../images/de/certificate-new.png)

1. Wählen Sie **Neues Zertifikat**.
2. Geben Sie einen kurzen Namen und unter **Domains** `dnsmanager.example.com` ein.
3. Lassen Sie das Verfahren auf **Automatisch (ACME / Let's Encrypt)** und wählen Sie Ihr Konto.
4. Wählen Sie die **Prüfung**:

| Prüfung | Voraussetzung |
| --- | --- |
| **HTTP** | Der Name zeigt auf diesen Host, und Port 80 ist von überall erreichbar |
| **DNS** | Die Zone wird hier verwaltet, und ihre öffentlichen Nameserver funktionieren. Auch für Wildcards wie `*.example.com` |

5. Wählen Sie **Speichern**.

### 3. Anfordern

Wählen Sie auf der nächsten Seite **Zertifikat anfordern**. Die Seite aktualisiert sich selbst.
Die HTTP-Prüfung dauert Sekunden, die DNS-Prüfung bis zu einigen Minuten.

![Ein ausgestelltes Zertifikat](../images/de/certificate.png)

Bei mehreren Zertifikaten legt **Für die Oberfläche verwenden** fest, welches gilt, wenn kein
Name passt.

Ab jetzt werden unverschlüsselte Aufrufe auf HTTPS umgeleitet, und das Zertifikat wird 30 Tage
vor Ablauf von selbst erneuert.

### Wenn es nicht klappt

Auf der Seite des Zertifikats steht die Antwort der Zertifizierungsstelle. Die häufigsten
Gründe:

| Meldung | Was zu tun ist |
| --- | --- |
| *Connection refused*, *Timeout* | Port 80 ist nicht erreichbar. Firewall und `HTTP_PORT=80` prüfen |
| *NXDOMAIN*, *no valid A records* | Den Namen gibt es öffentlich nicht. Record anlegen, Delegation prüfen |
| *CAA record … prevents issuance* | Ein CAA-Record der Domain erlaubt diese Zertifizierungsstelle nicht |
| *too many failed authorizations* | Warten und mit Staging testen |

## Automatisch über acme.sh

Für DNS-Anbieter, die der eingebaute Client nicht kennt. acme.sh gehört zur Installation und
kennt über hundert.

1. Legen Sie ein Zertifikat mit dem Verfahren **Automatisch über acme.sh** an.
2. **acme.sh-CA**: `letsencrypt`, zum Testen `letsencrypt_test`.
3. **Mailadresse des CA-Kontos**: Ihre Adresse.
4. **DNS-API von acme.sh**: der Name des Plugins aus der
   [Liste von acme.sh](https://github.com/acmesh-official/acme.sh/wiki/dnsapi).
5. **Zugangsdaten der DNS-API**: die Variablen, die das Plugin erwartet, eine pro Zeile.

Liegt die Zone zum Beispiel bei Opteamax:

```
DNS-API:       dns_opteamax
Zugangsdaten:  OPTEAMAX_Token=oxt_…
```

Die Zugangsdaten werden verschlüsselt gespeichert und nicht wieder angezeigt. acme.sh selbst
bewahrt eine Kopie im Klartext auf dem Zertifikats-Volume auf, die nur dnsmanager lesen kann.
Behandeln Sie Sicherungen dieses Volumes als geheim.

## Mit eigener Zertifizierungsstelle

1. Legen Sie ein Zertifikat mit dem Verfahren **Schlüssel und CSR hier** an.
2. Tragen Sie die Angaben ein, die Ihre Zertifizierungsstelle verlangt, und wählen Sie
   **Schlüssel und CSR erstellen**.
3. Wählen Sie **CSR herunterladen** und lassen Sie ihn signieren.
4. Fügen Sie unter **Zertifikat installieren** das signierte Zertifikat **samt
   Zwischenzertifikaten** ein.

![Schlüssel und CSR](../images/de/certificate-csr.png)

Der private Schlüssel verlässt den Host nie. Diese Zertifikate erneuern sich nicht von selbst;
rückt das Ende näher, steht ein Eintrag im Verlauf. Erstellen Sie rechtzeitig einen neuen CSR.
Das alte Zertifikat bleibt in Gebrauch, bis das neue da ist.

## Ein vorhandenes Zertifikat hochladen

Wählen Sie das Verfahren **Schlüssel und Zertifikat hochgeladen** und fügen Sie beides im
PEM-Format ein. Der Schlüssel darf kein Passwort haben, und ein RSA-Schlüssel braucht mindestens
2048 Bit. dnsmanager prüft, ob beide zusammengehören und alle Namen abgedeckt sind.
