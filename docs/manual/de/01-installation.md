# 1. Installation

dnsmanager läuft als Gruppe von Docker-Containern auf einem Host. PowerDNS, beide
Datenbanken und der Webserver gehören dazu; Sie müssen nichts weiter installieren.

## Voraussetzungen

Sie brauchen:

- einen Linux-Host mit Docker und dem Compose-Plugin (`docker compose version`
  muss funktionieren), `git` und `openssl`;
- ausgehenden Internetzugang, um die Images zu laden;
- einen DNS-Namen für die Oberfläche, in diesem Handbuch
  `dnsmanager.example.com`, der auf den Host zeigt;
- diese eingehenden Ports:

| Port | Von | Wofür |
| --- | --- | --- |
| 443/TCP | Ihren Benutzern | Oberfläche und API |
| 80/TCP | überall | nur für Zertifikate mit HTTP-Prüfung; sonst Ihre Benutzer, für die Umleitung auf HTTPS |
| 53/TCP und UDP | Ihren Secondary-Nameservern | Zonenübertragungen |

Auf vielen Distributionen belegt ein lokaler Resolver (`systemd-resolved`) bereits
Port 53 auf `127.0.0.53`. Das stört nicht, wenn Sie DNS wie unten auf der eigenen
Adresse des Hosts veröffentlichen statt auf allen Adressen.

## 1. Software holen und Geheimnisse erzeugen

```bash
git clone https://github.com/opteamax/dnsmanager.git
cd dnsmanager
cp .env.example .env
chmod 600 .env
```

In der Vorlage sind alle Geheimnisse leer, und ohne sie startet die Anwendung
nicht. So füllen Sie sie mit Zufallswerten:

```bash
random() { openssl rand -base64 64 | tr -d '\n/+='; }
DB=$(random)
sed -i \
  -e "s|^SECRET_KEY=.*|SECRET_KEY=$(random)|" \
  -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$DB|" \
  -e "s|<POSTGRES_PASSWORD>|$DB|" \
  -e "s|^PDNS_POSTGRES_PASSWORD=.*|PDNS_POSTGRES_PASSWORD=$(random)|" \
  -e "s|^PDNS_API_KEY=.*|PDNS_API_KEY=$(random)|" .env
```

Führen Sie das nur einmal aus. Bewahren Sie eine Kopie der `.env` sicher auf: Ohne
den `SECRET_KEY` sind gespeicherte Zugangsdaten und zweite Faktoren nach einer
Wiederherstellung nicht mehr lesbar.

## 2. Einstellungen anpassen

Öffnen Sie die `.env` und setzen Sie mindestens:

| Einstellung | Wert |
| --- | --- |
| `ALLOWED_HOSTS` | `dnsmanager.example.com,localhost`. Lassen Sie `localhost` stehen, die erste Anmeldung braucht es |
| `CSRF_TRUSTED_ORIGINS` | `https://dnsmanager.example.com` |
| `HTTP_PORT`, `HTTPS_PORT` | `80` und `443`. Die Vorlage hat 8080 und 8443, zum Ausprobieren |
| `PDNS_DEFAULT_NAMESERVERS` | Ihre öffentlichen Nameserver, durch Komma getrennt, jeweils mit Punkt am Ende |
| `PDNS_DEFAULT_SOA_MAIL` | Kontaktadresse der Zonen, mit Punkt statt `@`: `hostmaster.example.com.` |
| `TIME_ZONE`, `LANGUAGE_CODE` | zum Beispiel `Europe/Berlin` und `de` |

Fügen Sie am Ende diese Zeilen hinzu:

```
# Wo DNS veröffentlicht wird: eine Adresse dieses Hosts, die die Secondaries erreichen
PDNS_DNS_BIND=203.0.113.5
# Erster Administrator; beide Zeilen nach der ersten Anmeldung entfernen
BOOTSTRAP_ADMIN_USERNAME=admin
BOOTSTRAP_ADMIN_PASSWORD=ein-langes-passwort
```

Ohne `PDNS_DNS_BIND` antwortet DNS nur auf `127.0.0.1`, und kein Secondary kann es
erreichen. `0.0.0.0` veröffentlicht es auf allen Adressen.

Enthält ein Wert, den Sie selbst eintragen, `$`, `#`, ein Anführungszeichen oder ein
Leerzeichen, setzen Sie ihn in einfache Anführungszeichen:
`EMAIL_HOST_PASSWORD='pa$wort #1'`. Sonst geht ohne Fehlermeldung ein Teil verloren.
Ein einfaches Anführungszeichen darin schreiben Sie als `\'`.

Alle Einstellungen stehen in [deployment.md](../../deployment.md#environment).

## 3. Starten

```bash
docker compose up -d --build
docker compose ps
curl http://localhost/api/v2/health
```

Der erste Start dauert einige Minuten, weil das Image gebaut wird. Der letzte
Befehl sollte `{"status": "ok", "powerdns": "ok"}` antworten. Mit einem anderen
`HTTP_PORT` gehört dieser in die Adresse: `http://localhost:8080/…`.

## 4. Zum ersten Mal anmelden

Noch gibt es kein Zertifikat, und ohne HTTPS lehnt die Oberfläche eine Anmeldung
unter ihrem richtigen Namen ab (*403*): Ihre Cookies werden nur über
verschlüsselte Verbindungen gesendet. Für `localhost` machen Browser eine Ausnahme.
Bauen Sie deshalb von Ihrem Rechner einen SSH-Tunnel zum Host auf:

```bash
ssh -L 8080:localhost:80 sie@dnsmanager.example.com
```

Solange er offen ist, rufen Sie in Chrome, Edge oder Firefox
<http://localhost:8080/> auf und melden sich mit dem Konto aus der `.env` an.

![Anmeldeseite](../images/de/login.png)

Entfernen Sie danach die beiden Zeilen `BOOTSTRAP_ADMIN_…` aus der `.env` und
führen Sie erneut `docker compose up -d` aus.

Auch ohne diese Einstellungen können Sie jederzeit einen Administrator anlegen:

```bash
docker compose exec web python manage.py createsuperuser
```

## 5. HTTPS einrichten

Fordern Sie, noch im Tunnel, unter *Verwaltung → Zertifikate* ein Zertifikat an.
[Kapitel 11](11-certificates.md) beschreibt jeden Schritt. Sobald es da ist, öffnen
Sie <https://dnsmanager.example.com/>; der Tunnel wird nicht mehr gebraucht.

Übernimmt bei Ihnen bereits ein anderer Webserver oder Load Balancer HTTPS, lesen
Sie [Behind another proxy](../../deployment.md#behind-another-proxy).

## 6. Wie es weitergeht

1. Richten Sie Ihren zweiten Faktor ein ([Kapitel 2](02-first-steps.md)).
2. Tragen Sie Ihre öffentlichen Nameserver ein ([Kapitel 9](09-nameservers.md)).
   **Vorher ist keine Zone öffentlich sichtbar.**
3. Legen Sie Benutzer und Gruppen an ([Kapitel 13](13-administration.md)).
4. Legen Sie die erste Zone an ([Kapitel 3](03-zones.md)) oder importieren Sie
   vorhandene ([Kapitel 7](07-import-export.md)).
5. Richten Sie eine Sicherung ein ([Kapitel 15](15-operation.md)).
6. Legen Sie fest, wer bei wartenden Freigaben und fehlgeschlagenen Erneuerungen
   [benachrichtigt](13-administration.md#benachrichtigungen) wird.
