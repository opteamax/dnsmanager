# 15. Betrieb und Fehlersuche

Alle Befehle werden im Verzeichnis der Installation ausgeführt.

## Befehle für den Alltag

```bash
docker compose ps                   # Zustand der Container
docker compose logs -f web          # Meldungen der Anwendung
docker compose logs --since 1h worker beat pdns
docker compose restart web          # einen Dienst neu starten
docker compose up -d                # Änderungen an der .env übernehmen
```

| Dienst | Aufgabe |
| --- | --- |
| `nginx` | HTTPS, leitet an `web` weiter |
| `web` | Oberfläche und API |
| `worker` | Hintergrundarbeit: Zertifikate, Importe, Secondaries |
| `beat` | Taktgeber für wiederkehrende Arbeit und geplante Records |
| `pdns` | PowerDNS |
| `db`, `pdns-db` | Datenbanken von dnsmanager und PowerDNS |
| `redis` | Warteschlange für Hintergrundarbeit |

## Überwachung

```bash
curl -s https://dnsmanager.example.com/api/v2/health
```

antwortet `{"status": "ok", "powerdns": "ok"}`. **Prüfen Sie den Text**, nicht nur den
Statuscode: Ist PowerDNS nicht erreichbar, bleibt der Code 200, aber `status` ist `degraded`.

Überwachen Sie außerdem:

- ob jeder öffentliche Nameserver für eine wichtige Zone mit derselben Seriennummer antwortet
  (`dig SOA example.com @ns1.example.com`);
- ob alle Container laufen, auch `beat` und `worker`;
- die Restlaufzeit des Zertifikats und den freien Speicherplatz.

## Sicherung

```bash
#!/bin/sh
# /usr/local/bin/dnsmanager-backup
set -e
umask 077
cd /opt/dnsmanager                       # Verzeichnis der Installation
OUT=/var/backups/dnsmanager/$(date +%F)
mkdir -p "$OUT"
docker compose exec -T db      pg_dump -U dnsmanager --clean --if-exists dnsmanager > "$OUT/app.sql"
docker compose exec -T pdns-db pg_dump -U pdns       --clean --if-exists pdns       > "$OUT/pdns.sql"
docker compose exec -T web tar czf - -C /etc/dnsmanager/tls . > "$OUT/tls.tar.gz"
docker compose exec -T web tar czf - -C /app/mediafiles .     > "$OUT/media.tar.gz"
cp .env "$OUT/env"
```

Lassen Sie das jede Nacht per Cron laufen und kopieren Sie das Ergebnis auf einen anderen Host.
Es enthält alle Schlüssel und Passwörter, schützen Sie es entsprechend. Bewahren Sie die Dateien
einer Nacht immer zusammen auf.

## Wiederherstellung

Auf einem neuen Host, oder nach `docker compose down -v`, **das alle Daten löscht**:

```bash
git clone https://github.com/opteamax/dnsmanager.git && cd dnsmanager
B=/var/backups/dnsmanager/2027-01-15
cp "$B/env" .env
docker compose build                     # entfällt beim veröffentlichten Image
docker compose up -d --wait db pdns-db
docker compose exec -T db      psql -q -v ON_ERROR_STOP=1 -U dnsmanager dnsmanager < "$B/app.sql"
docker compose exec -T pdns-db psql -q -v ON_ERROR_STOP=1 -U pdns       pdns       < "$B/pdns.sql"
docker compose run --rm -T --no-deps --entrypoint tar web xzf - -C /etc/dnsmanager/tls < "$B/tls.tar.gz"
docker compose run --rm -T --no-deps --entrypoint tar web xzf - -C /app/mediafiles     < "$B/media.tar.gz"
docker compose up -d
```

Verwenden Sie dieselbe Version von dnsmanager wie zur Zeit der Sicherung und aktualisieren Sie
danach. Hat sich die Adresse des Hosts geändert, passen Sie `PDNS_DNS_BIND`, die Nameserver-Sets
und die Secondaries an.

Nach dem Einspielen eines älteren Stands können Seriennummern niedriger sein als auf den
Secondaries. Diese ignorieren den Primary dann. Setzen Sie die Seriennummer im SOA-Record der
betroffenen Zonen über den Wert der Secondaries.

Üben Sie das einmal, bevor Sie es brauchen.

## Aktualisieren

1. Lesen Sie das [Änderungsprotokoll](../../../CHANGELOG.md) (auf Englisch).
2. Machen Sie eine Sicherung.
3. Aktualisieren Sie:

   ```bash
   git pull
   docker compose pull --ignore-buildable
   docker compose build --pull --no-cache
   docker compose up -d
   docker compose restart nginx pdns
   ```

Tun Sie das regelmäßig, auch ohne neue Version von dnsmanager: So bekommen Sie die aktuellen
Sicherheitsupdates für das Betriebssystem im Image, PowerDNS, die Datenbanken und nginx.
`docker compose up -d --build` allein genügt dafür nicht. Möchten Sie statt des selbst gebauten das
veröffentlichte Image verwenden, lesen Sie
[deployment.md](../../deployment.md#using-the-published-image).

Die Oberfläche ist kurz nicht erreichbar. Die Secondaries antworten weiter, Ihre Domains sind also
nicht betroffen. Für Versionen vor 1.0.0 siehe
[deployment.md](../../deployment.md#from-a-version-before-100).

## Häufige Probleme

### Die Anmeldung endet mit „403 Forbidden“

Die Seite wurde mit `http://` geöffnet. Verwenden Sie `https://` oder, solange es kein Zertifikat
gibt, den [SSH-Tunnel](01-installation.md#4-zum-ersten-mal-anmelden). Prüfen Sie hinter einem
eigenen Proxy `CSRF_TRUSTED_ORIGINS` und `TRUSTED_PROXIES`.

### „Bad Request (400)“ auf jeder Seite

Der Name aus der Adresszeile fehlt in `ALLOWED_HOSTS` in der `.env`.

### Der Container `web` startet immer wieder neu

`docker compose logs web` nennt den Grund. Oft ist der `SECRET_KEY` zu kurz, oder das Passwort in
`DATABASE_URL` weicht von `POSTGRES_PASSWORD` ab.

### „port is already allocated“ oder „address already in use“

Ein anderes Programm belegt den Port. `ss -tulpn` zeigt, welches. Ändern Sie den Port in der
`.env`; für Port 53 setzen Sie `PDNS_DNS_BIND` auf eine einzelne Adresse des Hosts.

### Ein Secondary hat alte Daten

1. Öffnen Sie die Zone, wählen Sie **Secondaries → Secondaries abfragen** und warten Sie eine
   Minute.
2. Testen Sie vom Secondary aus, ob er die Zone holen darf:

   ```bash
   dig AXFR example.com @203.0.113.5
   ```

| Ergebnis | Ursache |
| --- | --- |
| Zeitüberschreitung | Firewall, oder `PDNS_DNS_BIND` ist nicht gesetzt |
| *Transfer failed* | Seine Adresse fehlt unter **Zonenübertragung erlauben für** |
| Die Zone wird ausgegeben | Die Benachrichtigung kommt nicht an: Adresse im Nameserver-Set und `allow-notify-from` auf dem Secondary prüfen. Dann **NOTIFY senden** |

### Eine Änderung ist nicht sichtbar

- Wartet sie unter **Freigaben**?
- Steckt die alte Antwort noch in einem Cache? Fragen Sie einen öffentlichen Nameserver der Zone
  direkt: `dig @ns1.example.com www.example.com`. Stimmt die Antwort dort, warten Sie die TTL ab.
- Ist der Secondary aktuell? Siehe oben.

### Eine Domain fällt nur bei manchen aus

Oft liegt es an DNSSEC. `dig example.com @9.9.9.9` antwortet `SERVFAIL`, mit `+cd` kommt die
Antwort. DS-Record beim Registrar und Schlüssel passen nicht zusammen. Die DNSSEC-Seite der Zone
zeigt eine Warnung und die richtigen Werte.

### Ein geplanter Record ist nicht erschienen

Lassen Sie sich unter den Records der Zone den Verlauf anzeigen; dort steht der Grund. Prüfen Sie
dann, ob `worker` und `beat` laufen.

### Eine Zone fehlt in der Liste

Sie sehen nur Zonen, auf die Sie Zugriff haben. Außerhalb von dnsmanager angelegte Zonen erscheinen
innerhalb von 15 Minuten, oder sofort mit:

```bash
docker compose exec web python manage.py sync_zones
```

## Hilfe bekommen

Melden Sie Fehler bitte im Projekt auf GitHub, mit der Version und den passenden Zeilen aus dem
Protokoll. Entfernen Sie vorher Passwörter, Tokens und Namen, die nicht öffentlich sein sollen.
Sicherheitsprobleme melden Sie wie in [SECURITY.md](../../../SECURITY.md) beschrieben, nicht
öffentlich.
